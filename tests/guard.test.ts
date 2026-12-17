import { spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalizeExistingRoot,
  maskSecrets,
  resolveSafePath,
  SecurityError,
  validateTaskSlug,
} from "../src/guard.ts";

let rootDir = "";
let outsideDir = "";

beforeEach(() => {
  rootDir = mkdtempSync(join(tmpdir(), "gpm-guard-root-"));
  outsideDir = mkdtempSync(join(tmpdir(), "gpm-guard-out-"));
  mkdirSync(join(rootDir, "src"), { recursive: true });
  writeFileSync(join(rootDir, "src", "app.ts"), "export const ok = 1;\n", "utf8");
  writeFileSync(join(outsideDir, "secret.txt"), "outside\n", "utf8");
});

afterEach(() => {
  rmSync(rootDir, { recursive: true, force: true });
  rmSync(outsideDir, { recursive: true, force: true });
});

describe("guard: Windows 10 path isolation", () => {
  it("blocks UNC, extended \\\\?\\, \\\\.\\, drive-relative, ../, reserved names, and NTFS ADS before fs", () => {
    const canon = canonicalizeExistingRoot(rootDir);
    const badInputs = [
      "\\\\192.0.2.1\\share\\evil.txt",
      "//192.0.2.1/share/evil.txt",
      "\\\\?\\C:\\Windows\\System32\\drivers\\etc\\hosts",
      "\\\\.\\NUL",
      "E:relative.txt",
      "..\\outside.txt",
      "src\\..\\..\\outside.txt",
      "CON",
      "nul.txt",
      "src/COM1.log",
      "src/app.ts:hidden_stream",
      "src/app.ts\0.txt",
    ];
    for (const bad of badInputs) {
      const t0 = performance.now();
      assert.throws(() => resolveSafePath(bad, canon), SecurityError, `Expected SecurityError for: ${bad}`);
      // UNC/ADS rejection is pure string check and must return immediately without network SMB timeout.
      assert.ok(performance.now() - t0 < 50, `Path check took too long for ${bad}`);
    }
  });

  it("handles Windows drive-letter case insensitivity", () => {
    const canon = canonicalizeExistingRoot(rootDir);
    const lowerDrive = join(canon[0]!.toLowerCase() + canon.slice(1), "src", "app.ts");
    const resolved = resolveSafePath(lowerDrive, canon);
    assert.equal(resolved.toLowerCase(), join(canon, "src", "app.ts").toLowerCase());
  });

  it("blocks NTFS directory junction escape outside workspace root", () => {
    const canon = canonicalizeExistingRoot(rootDir);
    const junctionPath = join(canon, "escape_junction");
    if (process.platform === "win32") {
      const mk = spawnSync("cmd.exe", ["/c", "mklink", "/J", junctionPath, outsideDir], { windowsHide: true });
      assert.equal(mk.status, 0);
      assert.throws(() => resolveSafePath("escape_junction/secret.txt", canon), SecurityError);
    }
  });

  it("hard-denies .env, private keys, .git/config, .logs, *.sqlite, secrets.json, cloud/ssh/keystore secrets, and workspace denyPaths", () => {
    const canon = canonicalizeExistingRoot(rootDir);
    mkdirSync(join(canon, ".git"), { recursive: true });
    mkdirSync(join(canon, ".logs"), { recursive: true });
    mkdirSync(join(canon, ".private-data"), { recursive: true });
    mkdirSync(join(canon, ".aws"), { recursive: true });
    mkdirSync(join(canon, ".ssh"), { recursive: true });
    writeFileSync(join(canon, ".env"), "SECRET=1\n", "utf8");
    writeFileSync(join(canon, ".env.local"), "SECRET=2\n", "utf8");
    writeFileSync(join(canon, "server.key"), "KEY\n", "utf8");
    writeFileSync(join(canon, "wallet.sqlite"), "SQLITE\n", "utf8");
    writeFileSync(join(canon, "secrets.json"), "{}\n", "utf8");
    writeFileSync(join(canon, "daemon.local.json"), "{}\n", "utf8");
    writeFileSync(join(canon, "state.json"), "{}\n", "utf8");
    writeFileSync(join(canon, "apple.p8"), "P8\n", "utf8");
    writeFileSync(join(canon, "trust.jks"), "JKS\n", "utf8");
    writeFileSync(join(canon, "release.keystore"), "KS\n", "utf8");
    writeFileSync(join(canon, "office.ovpn"), "OVPN\n", "utf8");
    writeFileSync(join(canon, "kubeconfig"), "apiVersion: v1\n", "utf8");
    writeFileSync(join(canon, ".aws", "credentials"), "[default]\n", "utf8");
    writeFileSync(join(canon, ".ssh", "config"), "Host x\n", "utf8");
    writeFileSync(join(canon, ".git", "config"), "[core]\n", "utf8");
    writeFileSync(join(canon, ".logs", "audit.jsonl"), "{}\n", "utf8");
    writeFileSync(join(canon, ".private-data", "tx.csv"), "a,b\n", "utf8");

    for (const p of [
      ".env",
      ".env.local",
      "server.key",
      "wallet.sqlite",
      "secrets.json",
      "daemon.local.json",
      "state.json",
      "apple.p8",
      "trust.jks",
      "release.keystore",
      "office.ovpn",
      "kubeconfig",
      ".aws/credentials",
      ".ssh/config",
      ".git/config",
      ".git",
      ".logs/audit.jsonl",
    ]) {
      assert.throws(() => resolveSafePath(p, canon), SecurityError, `Should block ${p}`);
    }
    assert.throws(() => resolveSafePath(".private-data/tx.csv", canon, { denyPaths: [".private-data"] }), SecurityError);
    assert.throws(() => resolveSafePath(".private-data", canon, { denyPaths: [".private-data"] }), SecurityError);
  });

  it("never leaks canonicalRoot absolute path in resolveSafePath SecurityError messages", () => {
    const canon = canonicalizeExistingRoot(rootDir);
    const canonLower = canon.toLowerCase();
    const cases: Array<() => void> = [
      () => resolveSafePath("../outside.txt", canon),
      () => resolveSafePath("missing/file.txt", canon),
      () => resolveSafePath("daemon.local.json", canon),
      () => resolveSafePath(".private-data/tx.csv", canon, { denyPaths: [".private-data"] }),
    ];
    if (process.platform === "win32") {
      const junctionPath = join(canon, "leak_test_junction");
      const mk = spawnSync("cmd.exe", ["/c", "mklink", "/J", junctionPath, outsideDir], { windowsHide: true });
      assert.equal(mk.status, 0);
      cases.push(() => resolveSafePath("leak_test_junction/secret.txt", canon));
    }
    for (const fn of cases) {
      assert.throws(
        fn,
        (err: unknown) => {
          assert.ok(err instanceof SecurityError);
          assert.equal(err.message.toLowerCase().includes(canonLower), false, `Error leaked canonicalRoot: ${err.message}`);
          return true;
        },
      );
    }
  });
});

describe("guard: enhanced Secret Shield", () => {
  it("masks lowercase apiKey, JSON/YAML passwords, __Secure-1PSID cookies, Bearer, and PEM blocks", () => {
    const sample = [
      '{"apiKey": "my-lowercase-secret-12345", "password": "hunter2"}',
      "db_password: super_secret_yaml_pass",
      "Cookie: __Secure-1PSID=abcdef1234567890; SID=xyz",
      "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
      "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
    ].join("\n");

    const { text, maskedCount } = maskSecrets(sample);
    assert.ok(maskedCount >= 5);
    assert.equal(text.includes("my-lowercase-secret-12345"), false);
    assert.equal(text.includes("hunter2"), false);
    assert.equal(text.includes("super_secret_yaml_pass"), false);
    assert.equal(text.includes("abcdef1234567890"), false);
    assert.equal(text.includes("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="), false);
    assert.equal(text.includes("sk-ant-api03"), false);
  });
});

describe("guard: task slug validation", () => {
  it("accepts valid lowercase slugs and rejects traversal, uppercase, spaces, overlong, and Windows reserved names", () => {
    for (const ok of ["a", "readonly-hints", "task_2026_12", "v14-annotations-task-isolation"]) {
      assert.equal(validateTaskSlug(ok), ok);
    }
    for (const bad of ["", "   ", "BadUpper", "with space", "../evil", "a/b", "a\\b", "con", "NUL", "com1", "-leading-dash", "a".repeat(49)]) {
      assert.throws(() => validateTaskSlug(bad), SecurityError, `Expected SecurityError for task slug: ${bad}`);
    }
  });
});
