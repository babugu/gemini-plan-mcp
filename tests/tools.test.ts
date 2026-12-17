import { spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalizeExistingRoot } from "../src/guard.ts";
import { OAuthService } from "../src/oauth.ts";
import { defaultAuditPath, startPlanHttpServer } from "../src/server.ts";

let stateDir = "";
let rootDir = "";
let outsideDir = "";
let serverHandle: Awaited<ReturnType<typeof startPlanHttpServer>> | null = null;
let accessToken = "";
let baseUrl = "";

async function mcpCall(method: string, params: Record<string, unknown> = {}, id = 1) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  assert.equal(res.status, 200);
  return (await res.json()) as { result?: Record<string, unknown>; error?: Record<string, unknown> };
}

beforeEach(async () => {
  stateDir = mkdtempSync(join(tmpdir(), "gpm-tools-state-"));
  rootDir = mkdtempSync(join(tmpdir(), "gpm-tools-root-"));
  outsideDir = mkdtempSync(join(tmpdir(), "gpm-tools-out-"));
  mkdirSync(join(rootDir, "src"), { recursive: true });
  mkdirSync(join(rootDir, ".venv"), { recursive: true });
  mkdirSync(join(rootDir, ".private-data"), { recursive: true });
  mkdirSync(join(rootDir, ".handoff", "tasks", "task-a"), { recursive: true });
  mkdirSync(join(rootDir, ".handoff", "tasks", "task-b"), { recursive: true });
  writeFileSync(join(rootDir, ".venv", "ignored.py"), "x = 1\n", "utf8");
  writeFileSync(join(rootDir, ".private-data", "notes.txt"), "private notes\n", "utf8");
  writeFileSync(join(rootDir, "src", "demo.ts"), 'const apiKey = "sk-ant-abcdefghijklmnopqrstuvwxyz0123456789";\nconst regexLiteral = "a+b(c)?";\n', "utf8");
  writeFileSync(join(rootDir, "src", "zh.txt"), "中文安全截断测试数据一二三四五六七八九十", "utf8");
  writeFileSync(join(rootDir, ".handoff", "tasks", "task-a", "RESULT.md"), "# Result A\nPrevious execution OK for task-a\n", "utf8");
  writeFileSync(join(rootDir, ".handoff", "tasks", "task-b", "PLAN.md"), "# Plan B\nSecret-free task-b body should not leak into task-a\n", "utf8");
  writeFileSync(join(rootDir, ".handoff", "RESULT.md"), "# Legacy Result\nLegacy body should not auto-inject\n", "utf8");
  writeFileSync(join(rootDir, "TASK_CONTEXT.md"), `# Task Context\n${"long line ".repeat(600)}\napi_key: sk-ant-secret12345678901234567890123456\n`, "utf8");
  writeFileSync(join(rootDir, ".env"), "SECRET_TOKEN=should_never_be_read\n", "utf8");

  spawnSync("git", ["init"], { cwd: rootDir, windowsHide: true });
  spawnSync("git", ["config", "user.email", "test@example.com"], { cwd: rootDir, windowsHide: true });
  spawnSync("git", ["config", "user.name", "Test"], { cwd: rootDir, windowsHide: true });
  spawnSync("git", ["add", "src/demo.ts"], { cwd: rootDir, windowsHide: true });
  spawnSync("git", ["commit", "-m", "init"], { cwd: rootDir, windowsHide: true });

  const oauth = new OAuthService({ stateDir, publicBaseUrl: "http://127.0.0.1", trustProxy: false });
  const { clientId, clientSecret } = oauth.resetCredentials();
  serverHandle = await startPlanHttpServer({
    port: 0,
    canonicalRoot: canonicalizeExistingRoot(rootDir),
    workspaces: { main: canonicalizeExistingRoot(rootDir), alt: canonicalizeExistingRoot(outsideDir) },
    workspaceDenyPaths: { main: [".private-data"] },
    defaultWorkspace: "main",
    oauth,
    auditLogPath: defaultAuditPath(rootDir),
    profileFile: join(process.cwd(), "profiles", "PLANNER_PROFILE.example.md"),
  });
  baseUrl = `http://127.0.0.1:${serverHandle.port}`;

  const verifier = "verifier_tools_test_abcdefghijklmnopqrstuvwxyz_0123456";
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const redirectUri = "https://oauth-redirect.googleusercontent.com/r/tools-test";
  const getRes = await fetch(
    `${baseUrl}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
  );
  const csrf = (await getRes.text()).match(/name="csrf_nonce" value="([^"]+)"/)![1]!;
  const cookie = getRes.headers.get("set-cookie")!.split(";")[0]!;
  const postRes = await fetch(`${baseUrl}/oauth/authorize`, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
    body: new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "mcp:tools",
      csrf_nonce: csrf,
      pin: oauth.getLatestPin()!,
      decision: "approve",
    }),
  });
  const code = new URL(postRes.headers.get("location")!).searchParams.get("code")!;
  const tokRes = await fetch(`${baseUrl}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      client_secret: clientSecret,
      code_verifier: verifier,
    }),
  });
  accessToken = ((await tokRes.json()) as { access_token: string }).access_token;
});

afterEach(async () => {
  if (serverHandle) {
    await serverHandle.close();
    serverHandle = null;
  }
  rmSync(stateDir, { recursive: true, force: true });
  rmSync(rootDir, { recursive: true, force: true });
  rmSync(outsideDir, { recursive: true, force: true });
});

describe("MCP 6-tool boundary, context injection, UTF-8 safety, and write_plan safety", () => {
  it("exposes exactly the 6 approved tools via tools/list with readOnlyHint annotations", async () => {
    const listed = await mcpCall("tools/list");
    const tools = (listed.result?.tools as Array<{ name: string; annotations?: Record<string, unknown> }>) ?? [];
    const names = tools.map((t) => t.name).sort();
    assert.deepEqual(names, ["get_workspace_context", "git_inspect", "list_directory", "read_file", "search_files", "write_plan"]);

    const byName = new Map(tools.map((t) => [t.name, t.annotations]));
    for (const ro of ["get_workspace_context", "list_directory", "read_file", "search_files", "git_inspect"]) {
      assert.equal(byName.get(ro)?.readOnlyHint, true, `${ro} should set readOnlyHint: true`);
      assert.equal(byName.get(ro)?.destructiveHint, false, `${ro} should set destructiveHint: false`);
    }
    assert.equal(byName.get("write_plan")?.readOnlyHint, false, "write_plan should set readOnlyHint: false");
    assert.equal(byName.get("write_plan")?.destructiveHint, false, "write_plan should set destructiveHint: false");
  });

  it("injects _plannerStandards once per cold-start, skips .venv, masks secrets in audit, and slices UTF-8 cleanly", async () => {
    const list1 = await mcpCall("tools/call", { name: "list_directory", arguments: {} });
    const list1Obj = JSON.parse(((list1.result?.content as Array<{ text: string }>)[0]!).text) as Record<string, unknown>;
    assert.ok(typeof list1Obj._plannerStandards === "string");
    assert.equal(JSON.stringify(list1Obj.items).includes(".venv"), false);

    // Second call within 15m must NOT repeat _plannerStandards
    const readRes = await mcpCall("tools/call", { name: "read_file", arguments: { path: "src/demo.ts" } });
    const readText = ((readRes.result?.content as Array<{ text: string }>)[0]!).text;
    const readObj = JSON.parse(readText) as Record<string, unknown>;
    assert.equal("_plannerStandards" in readObj, false);
    assert.equal(readText.includes("sk-ant-"), false);
    assert.ok(readText.includes("[Anthropic key hidden]"));

    // UTF-8 safe truncation on odd byte limit must never emit U+FFFD
    const zhRes = await mcpCall("tools/call", { name: "read_file", arguments: { path: "src/zh.txt", maxBytes: 257 } });
    const zhObj = JSON.parse(((zhRes.result?.content as Array<{ text: string }>)[0]!).text) as { content: string };
    assert.equal(zhObj.content.includes("\uFFFD"), false);

    // get_workspace_context without task returns index only and MUST NOT leak task-a/task-b/legacy bodies
    const idxRes = await mcpCall("tools/call", { name: "get_workspace_context", arguments: {} });
    const idxText = ((idxRes.result?.content as Array<{ text: string }>)[0]!).text;
    const idxObj = JSON.parse(idxText) as {
      handoffTasks: Array<{ task: string; hasPlan: boolean; hasResult: boolean }>;
      legacyHandoffFiles?: string[];
    };
    assert.ok(idxText.includes("Gemini Web Planner Charter"));
    assert.ok(idxObj.handoffTasks.some((t) => t.task === "task-a" && t.hasResult));
    assert.ok(idxObj.handoffTasks.some((t) => t.task === "task-b" && t.hasPlan));
    assert.deepEqual(idxObj.legacyHandoffFiles, [".handoff/RESULT.md"]);
    assert.equal(idxText.includes("Previous execution OK for task-a"), false);
    assert.equal(idxText.includes("Secret-free task-b body"), false);
    assert.equal(idxText.includes("Legacy body should not auto-inject"), false);
    assert.equal(idxText.includes(".private-data"), false);
    assert.equal(idxText.includes("sk-ant-secret"), false);

    // get_workspace_context with explicit task loads ONLY that task's docs despite long TASK_CONTEXT.md
    const ctxRes = await mcpCall("tools/call", { name: "get_workspace_context", arguments: { task: "task-a" } });
    const ctxText = ((ctxRes.result?.content as Array<{ text: string }>)[0]!).text;
    const ctxObj = JSON.parse(ctxText) as { activeTask?: { task: string; exists: boolean } };
    assert.equal(ctxObj.activeTask?.task, "task-a");
    assert.equal(ctxObj.activeTask?.exists, true);
    assert.ok(ctxText.includes("Previous execution OK for task-a"));
    assert.equal(ctxText.includes("Secret-free task-b body"), false);

    // Invalid task slug must fail cleanly
    const badTask = await mcpCall("tools/call", { name: "get_workspace_context", arguments: { task: "../evil" } });
    assert.equal(badTask.result?.isError, true);

    // denyPaths blocks list_directory, read_file, and search_files for .private-data
    const deniedRead = await mcpCall("tools/call", { name: "read_file", arguments: { path: ".private-data/notes.txt" } });
    assert.equal(deniedRead.result?.isError, true);
    const deniedSearch = await mcpCall("tools/call", { name: "search_files", arguments: { pattern: "private notes" } });
    assert.equal(JSON.parse(((deniedSearch.result?.content as Array<{ text: string }>)[0]!).text).count, 0);

    // ReDoS nested quantifier regex must be rejected
    const redos = await mcpCall("tools/call", { name: "search_files", arguments: { pattern: "(a+)+$", isRegex: true } });
    assert.equal(redos.result?.isError, true);

    // Audit log accurately counts masked secrets
    const auditLines = readFileSync(defaultAuditPath(rootDir), "utf8").trim().split("\n").map((l) => JSON.parse(l) as { tool: string; maskedCount: number });
    const readAudit = auditLines.find((a) => a.tool === "read_file");
    assert.ok(readAudit && readAudit.maskedCount >= 1);

    // Literal search for regex metacharacters must succeed when isRegex defaults to false.
    const litSearch = await mcpCall("tools/call", { name: "search_files", arguments: { pattern: "a+b(c)?" } });
    const litText = ((litSearch.result?.content as Array<{ text: string }>)[0]!).text;
    assert.ok(litText.includes("src/demo.ts"));

    const gitRes = await mcpCall("tools/call", { name: "git_inspect", arguments: { action: "status" } });
    assert.equal(Boolean(gitRes.result?.isError), false);

    // Unknown workspace must be rejected
    const badWs = await mcpCall("tools/call", { name: "list_directory", arguments: { workspace: "nonexistent" } });
    assert.equal(badWs.result?.isError, true);

    // Allowed alt workspace works
    writeFileSync(join(outsideDir, "alt.txt"), "hello alt\n", "utf8");
    const altRes = await mcpCall("tools/call", { name: "read_file", arguments: { workspace: "alt", path: "alt.txt" } });
    assert.ok(((altRes.result?.content as Array<{ text: string }>)[0]!).text.includes("hello alt"));
  });

  it("enforces write_plan explicit workspace, valid task slug isolation, 5-section template, secret block, .bak backup, and junction block", async () => {
    const validPlan = (title: string, extra = "") => [
      `# 执行计划：${title}`,
      "## 1. 目标与约束\n- ok",
      "## 2. 涉及文件与精确改动\n- a.ts",
      "## 3. 分步实施顺序\n1. step",
      "## 4. 风险与回滚点\n- none",
      "## 5. 本地验收命令\n- node --test",
      extra,
    ].join("\n");

    // Missing explicit workspace in multi-workspace mode must fail
    const noWs = await mcpCall("tools/call", { name: "write_plan", arguments: { task: "t1", content: validPlan("NoWs") } });
    assert.equal(noWs.result?.isError, true);

    // Missing or invalid task slug must fail
    const noTask = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", content: validPlan("NoTask") } });
    assert.equal(Boolean(noTask.error || noTask.result?.isError), true);
    for (const badSlug of ["../evil", "CON", "BadUpper"]) {
      const bad = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: badSlug, content: validPlan("Bad") } });
      assert.equal(bad.result?.isError, true, `Expected rejection for task=${badSlug}`);
    }

    // Missing required sections must fail
    const badSections = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "t1", content: "# Short Plan\n" } });
    assert.equal(badSections.result?.isError, true);

    // Partially missing section (missing Verification / 本地验收) must fail
    const partialEn = [
      "# Execution Plan: Partial",
      "## 1. Goals & Constraints\n- ok",
      "## 2. Files & Changes\n- a.ts",
      "## 3. Implementation Steps\n1. step",
      "## 4. Risks & Rollback\n- none",
    ].join("\n");
    const badPartial = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "t-partial", content: partialEn } });
    assert.equal(badPartial.result?.isError, true);

    // Valid English 5-section plan must succeed
    const validEnPlan = [
      "# Execution Plan: English Support",
      "## 1. Goals & Constraints\n- ok",
      "## 2. Files & Changes\n- src/tools.ts",
      "## 3. Implementation Steps\n1. step",
      "## 4. Risks & Rollback\n- rollback cleanly",
      "## 5. Verification\n- node --test",
    ].join("\n");
    const okEn = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "task-en", content: validEnPlan } });
    assert.equal(Boolean(okEn.result?.isError), false);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-en", "PLAN.md"), "utf8"), validEnPlan);

    // Unmasked secret must be blocked, while <placeholder> is allowed
    const secretPlan = await mcpCall("tools/call", {
      name: "write_plan",
      arguments: { workspace: "main", task: "t1", content: validPlan("Secret", "api_key: sk-ant-abcdefghijklmnopqrstuvwxyz0123456789") },
    });
    assert.equal(secretPlan.result?.isError, true);

    const oversized = "x".repeat(262_145);
    const errRes = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "t1", content: oversized } });
    assert.equal(errRes.result?.isError, true);

    const p1 = validPlan("v1", "api_key: <placeholder>");
    const ok1 = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "task-alpha", content: p1 } });
    assert.equal(Boolean(ok1.result?.isError), false);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-alpha", "PLAN.md"), "utf8"), p1);

    // Concurrent task-beta does NOT overwrite task-alpha
    const pb = validPlan("beta");
    const okBeta = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "task-beta", content: pb } });
    assert.equal(Boolean(okBeta.result?.isError), false);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-beta", "PLAN.md"), "utf8"), pb);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-alpha", "PLAN.md"), "utf8"), p1);

    // Updating task-alpha preserves its own .bak without touching task-beta
    const p2 = validPlan("v2");
    const ok2 = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "task-alpha", content: p2 } });
    assert.equal(Boolean(ok2.result?.isError), false);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-alpha", "PLAN.md"), "utf8"), p2);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-alpha", "PLAN.md.bak"), "utf8"), p1);
    assert.equal(readFileSync(join(rootDir, ".handoff", "tasks", "task-beta", "PLAN.md"), "utf8"), pb);

    if (process.platform === "win32") {
      rmSync(join(rootDir, ".handoff", "tasks"), { recursive: true, force: true });
      spawnSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, ".handoff", "tasks"), outsideDir], { windowsHide: true });
      const blockedTasks = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "pwn", content: validPlan("Pwn") } });
      assert.equal(blockedTasks.result?.isError, true);
      assert.equal(existsSync(join(outsideDir, "pwn", "PLAN.md")), false);

      rmSync(join(rootDir, ".handoff"), { recursive: true, force: true });
      spawnSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, ".handoff"), outsideDir], { windowsHide: true });
      const blocked = await mcpCall("tools/call", { name: "write_plan", arguments: { workspace: "main", task: "pwn", content: validPlan("Pwn") } });
      assert.equal(blocked.result?.isError, true);
      assert.equal(existsSync(join(outsideDir, "tasks", "pwn", "PLAN.md")), false);
    }
  });
});
