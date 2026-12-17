import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { maskSecrets } from "../src/guard.ts";

interface Finding {
  file: string;
  line: number;
  rule: string;
  snippet: string;
}

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const FORBIDDEN_FILE_PATTERNS: ReadonlyArray<RegExp> = [
  /^workspaces\.json$/i,
  /^daemon\.local\.json$/i,
  /\.local\.json$/i,
  /^profiles\/PLANNER_PROFILE\.local\.md$/i,
  /^state\.json$/i,
  /^\.env(?:\..+)?$/i,
  /^\.logs(?:\/|$)/i,
  /^\.handoff(?:\/|$)/i,
  /\.log(?:\.\d+)?$/i,
  /\.(?:pem|key|pfx|p12|p8|jks|keystore|ovpn|sqlite|sqlite3|db|kdbx)$/i,
  /(?:^|\/)kubeconfig(?:\..+)?$/i,
];

const WIN_ABS_PATH_RE = /(?:^|[^A-Za-z0-9_])([A-Za-z]:\\{1,2}[^\s"'`<>|;,)\]}]+)/g;
const UNIX_HOME_PATH_RE = /(?<!\w)(\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/[^\s"'`<>|;,)\]}]*)?)/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const IPV4_RE = /\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g;

const ALLOWED_WIN_PATH_PREFIXES = [
  "c:\\projects\\",
  "c:\\\\projects\\\\",
  "c:\\path\\to\\",
  "c:\\\\path\\\\to\\\\",
  "c:\\users\\<",
  "c:\\\\users\\\\<",
];

const ALLOWED_UNIX_HOMES = new Set(["<user>", "user", "username", "your-user", "example", "runner", "ubuntu"]);

const ALLOWED_EMAIL_DOMAINS = [
  "example.com",
  "example.org",
  "example.net",
  "users.noreply.github.com",
  "localhost",
];

function isAllowedIpv4(ip: string): boolean {
  if (ip === "127.0.0.1" || ip === "0.0.0.0") return true;
  // RFC 5737 documentation / test ranges
  if (ip.startsWith("192.0.2.") || ip.startsWith("198.51.100.") || ip.startsWith("203.0.113.")) return true;
  return false;
}

function isAllowedWinPath(rawPath: string, relFile: string): boolean {
  const lower = rawPath.toLowerCase();
  if (ALLOWED_WIN_PATH_PREFIXES.some((p) => lower.startsWith(p))) return true;
  if (
    relFile === "tests/guard.test.ts"
    && (lower.startsWith("c:\\windows\\system32\\") || lower.startsWith("c:\\\\windows\\\\system32\\\\"))
  ) {
    return true;
  }
  if (relFile === "scripts/check-privacy.ts") return true;
  return false;
}

function isAllowedUnixHome(rawPath: string): boolean {
  const seg = rawPath.split("/")[2]?.toLowerCase() ?? "";
  return ALLOWED_UNIX_HOMES.has(seg) || seg.startsWith("<");
}

function isAllowedEmail(email: string): boolean {
  const domain = email.split("@")[1]?.toLowerCase() ?? "";
  return ALLOWED_EMAIL_DOMAINS.some((d) => domain === d || domain.endsWith(`.${d}`));
}

function collectCandidateFiles(): string[] {
  if (existsSync(join(repoRoot, ".git"))) {
    const res = spawnSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], {
      cwd: repoRoot,
      encoding: "utf8",
      windowsHide: true,
    });
    if (res.status === 0) {
      return res.stdout
        .split("\0")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => s.replaceAll("\\", "/"));
    }
  }

  const out: string[] = [];
  const skipDirs = new Set([".git", "node_modules"]);
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = join(dir, entry.name);
      const rel = relative(repoRoot, full).replaceAll("\\", "/");
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        out.push(rel);
      }
    }
  };
  walk(repoRoot);
  return out;
}

function buildExtraDenylist(): string[] {
  const raw = process.env.GPM_PRIVACY_DENYLIST?.trim() ?? "";
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length >= 2);
}

const HIGH_CONFIDENCE_SECRET_PATTERNS: ReadonlyArray<RegExp> = [
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/i,
  /\bsk-ant-[A-Za-z0-9_-]{24,}/,
  /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}/,
  /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\b(?:AKID[A-Za-z0-9]{20,}|LTAI[A-Za-z0-9]{16,})\b/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\b(?:gpm|gpms|gma|gmr)_[A-Za-z0-9_-]{16,}\b/,
  /\bhttps?:\/\/[^:\s/@"']+:[^@\s/"']+@/i,
  /\b(?:__Secure-1PSID(?:TS)?|__Secure-3PSID|SAPISID|APISID|HSID|SSID)=[^;\s"']+/i,
];

const QUOTED_SECRET_ASSIGN_RE =
  /\b[A-Za-z0-9_.-]*(?:api_?key|secret|token|password|passwd|private_?key|client_secret|access_key|auth_token|credentials?)\b\s*[:=]\s*["']([^"'\r\n]{6,})["']/gi;

function checkSourceLineForSecrets(line: string): string | null {
  for (const re of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    if (re.test(line)) {
      return maskSecrets(line).text.trim().slice(0, 140);
    }
  }
  QUOTED_SECRET_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = QUOTED_SECRET_ASSIGN_RE.exec(line)) !== null) {
    const val = m[1] ?? "";
    if (!/^(?:<[^>]+>|\[.*hidden\]|\$\{[^}]+\}|placeholder|your[-_].+|example.*)$/i.test(val) && !val.includes("${")) {
      return maskSecrets(line).text.trim().slice(0, 140);
    }
  }
  return null;
}

function scanFile(relFile: string, extraDeny: readonly string[], findings: Finding[]): void {
  for (const pat of FORBIDDEN_FILE_PATTERNS) {
    if (pat.test(relFile)) {
      findings.push({
        file: relFile,
        line: 0,
        rule: "forbidden-local-file",
        snippet: `File matches forbidden local/runtime pattern: ${relFile}`,
      });
      return;
    }
  }

  const fullPath = join(repoRoot, relFile);
  let st;
  try {
    st = statSync(fullPath);
  } catch {
    return;
  }
  if (!st.isFile() || st.size > 5 * 1024 * 1024) return;

  const rawBuf = readFileSync(fullPath);
  if (rawBuf.subarray(0, Math.min(rawBuf.byteLength, 4096)).includes(0)) return;
  const content = rawBuf.toString("utf8");
  const lines = content.split(/\r?\n/);

  if (relFile === "package-lock.json") {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      const resolvedMatch = line.match(/"resolved"\s*:\s*"([^"]+)"/);
      if (resolvedMatch && !resolvedMatch[1]!.startsWith("https://registry.npmjs.org/")) {
        findings.push({
          file: relFile,
          line: i + 1,
          rule: "non-public-registry",
          snippet: line.trim().slice(0, 140),
        });
      }
    }
    return;
  }

  const isTestFile = relFile.startsWith("tests/");
  const isPrivacyScript = relFile === "scripts/check-privacy.ts";
  const isGuardSource = relFile === "src/guard.ts";

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const lineNo = i + 1;

    // 1. Extra user-supplied private denylist terms (via GPM_PRIVACY_DENYLIST)
    for (const term of extraDeny) {
      if (line.toLowerCase().includes(term.toLowerCase())) {
        findings.push({
          file: relFile,
          line: lineNo,
          rule: "custom-denylist",
          snippet: line.trim().slice(0, 140),
        });
      }
    }

    // 2. Windows absolute paths (excluding explicit generic placeholders)
    WIN_ABS_PATH_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = WIN_ABS_PATH_RE.exec(line)) !== null) {
      const matchedPath = m[1]!;
      if (!isAllowedWinPath(matchedPath, relFile)) {
        findings.push({
          file: relFile,
          line: lineNo,
          rule: "windows-absolute-path",
          snippet: matchedPath.slice(0, 120),
        });
      }
    }

    // 3. Unix user home paths
    UNIX_HOME_PATH_RE.lastIndex = 0;
    while ((m = UNIX_HOME_PATH_RE.exec(line)) !== null) {
      const matchedPath = m[1]!;
      if (!isAllowedUnixHome(matchedPath)) {
        findings.push({
          file: relFile,
          line: lineNo,
          rule: "unix-home-path",
          snippet: matchedPath.slice(0, 120),
        });
      }
    }

    // 4. Real email addresses
    EMAIL_RE.lastIndex = 0;
    while ((m = EMAIL_RE.exec(line)) !== null) {
      const email = m[1]!;
      if (!isAllowedEmail(email)) {
        findings.push({
          file: relFile,
          line: lineNo,
          rule: "real-email",
          snippet: email,
        });
      }
    }

    // 5. Real non-documentation IPv4 addresses
    IPV4_RE.lastIndex = 0;
    while ((m = IPV4_RE.exec(line)) !== null) {
      const ip = m[1]!;
      if (!isAllowedIpv4(ip)) {
        findings.push({
          file: relFile,
          line: lineNo,
          rule: "real-ipv4",
          snippet: ip,
        });
      }
    }

    // 6. Plaintext secrets via maskSecrets (code files check high-confidence tokens + quoted literals to avoid TS syntax false positives)
    if (!isTestFile && !isGuardSource && !isPrivacyScript) {
      if (/\.(?:ts|tsx|js|mjs|cjs)$/i.test(relFile)) {
        const hit = checkSourceLineForSecrets(line);
        if (hit) {
          findings.push({
            file: relFile,
            line: lineNo,
            rule: "unmasked-secret",
            snippet: hit,
          });
        }
      } else {
        const masked = maskSecrets(line);
        if (masked.maskedCount > 0) {
          findings.push({
            file: relFile,
            line: lineNo,
            rule: "unmasked-secret",
            snippet: masked.text.trim().slice(0, 140),
          });
        }
      }
    }
  }
}

function main(): void {
  const files = collectCandidateFiles();
  const extraDeny = buildExtraDenylist();
  const findings: Finding[] = [];

  for (const relFile of files) {
    scanFile(relFile, extraDeny, findings);
  }

  if (findings.length > 0) {
    console.error(`[check:privacy] FAILED with ${findings.length} finding(s):`);
    for (const f of findings) {
      const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      console.error(`  - [${f.rule}] ${loc} -> ${f.snippet}`);
    }
    process.exit(1);
  }

  console.log(`[check:privacy] PASS: scanned ${files.length} file(s), 0 privacy/secret findings.`);
}

main();
