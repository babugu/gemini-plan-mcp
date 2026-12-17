import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult, ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { COMPACT_PLANNER_STANDARDS, loadWorkspaceContext, sliceUtf8Safe } from "./context.ts";
import {
  isDeniedRelativePath,
  isPathInside,
  isSensitiveSegment,
  maskSecrets,
  resolveSafePath,
  SecurityError,
  validateTaskSlug,
} from "./guard.ts";

const MAX_READ_BYTES = 262_144; // 256 KB
const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;
const MAX_PLAN_BYTES = 262_144; // 256 KB
const MAX_SEARCH_FILES = 5000;
const MAX_SEARCH_FILE_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set(["node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".next", ".logs"]);
const REQUIRED_PLAN_SECTIONS: ReadonlyArray<{ label: string; patterns: readonly string[] }> = [
  { label: "目标与约束 / Goals & Constraints", patterns: ["目标与约束", "goals & constraints"] },
  { label: "涉及文件 / Files & Changes", patterns: ["涉及文件", "files & changes"] },
  { label: "分步实施 / Implementation Steps", patterns: ["分步实施", "implementation steps"] },
  { label: "风险与回滚 / Risks & Rollback", patterns: ["风险与回滚", "risks & rollback"] },
  { label: "本地验收 / Verification", patterns: ["本地验收", "verification"] },
];
const NESTED_QUANTIFIER_RE = /\([^)]*[+*?][^)]*\)\s*(?:[+*?]|\{\d+,?\d*\})/;

const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const WRITE_PLAN_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface ToolAuditEvent {
  ts: string;
  tool: string;
  ok: boolean;
  durationMs: number;
  maskedCount: number;
  summary: string;
}

export interface ToolsContext {
  canonicalRoot: string;
  workspaces?: Record<string, string>;
  workspaceDenyPaths?: Record<string, string[]>;
  defaultWorkspace?: string;
  profileFile?: string;
  focusFile?: string;
  consumeColdStartStandards?: () => boolean;
  onAudit?: (event: ToolAuditEvent) => void;
}

function jsonRes(data: unknown): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function errRes(message: string): CallToolResult {
  return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: message }) }] };
}

function sanitizeResult(res: CallToolResult): { res: CallToolResult; maskedCount: number } {
  let maskedCount = 0;
  const content = res.content.map((item) => {
    if (item.type !== "text") return item;
    const m = maskSecrets(item.text);
    maskedCount += m.maskedCount;
    return m.maskedCount > 0 ? { ...item, text: m.text } : item;
  });
  return { res: maskedCount > 0 ? { ...res, content } : res, maskedCount };
}

function globToRegex(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DS__")
    .replace(/\*/g, "[^/]*")
    .replace(/__DS__/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`(^|/)${escaped}$`, "i");
}

function buildSanitizedGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) {
    if (k.toUpperCase().startsWith("GIT_")) delete env[k];
  }
  env.GIT_TERMINAL_PROMPT = "0";
  env.GIT_OPTIONAL_LOCKS = "0";
  env.GIT_NO_LAZY_FETCH = "1";
  env.GIT_ALLOW_PROTOCOL = "";
  return env;
}

function runSubprocess(
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeoutMs = 15_000,
): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
  return new Promise((resolvePromise) => {
    const child = spawn(cmd, args, { cwd, env, shell: false, windowsHide: true });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outLen = 0;
    let errLen = 0;
    let truncated = false;
    let settled = false;
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    child.stdout.on("data", (c: Buffer) => {
      if (outLen < MAX_READ_BYTES) {
        const take = c.subarray(0, MAX_READ_BYTES - outLen);
        outChunks.push(take);
        outLen += take.length;
      }
      if (outLen >= MAX_READ_BYTES && !truncated) {
        truncated = true;
        child.kill("SIGTERM");
      }
    });
    child.stderr.on("data", (c: Buffer) => {
      if (errLen < 16_384) {
        errChunks.push(c.subarray(0, 16_384 - errLen));
        errLen += c.length;
      }
    });
    child.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({ exitCode: 1, stdout: "", stderr: e.message, truncated });
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({
        exitCode: code ?? 1,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
        truncated,
      });
    });
  });
}

function findRg(): string | null {
  const probe = spawnSync(process.platform === "win32" ? "where.exe" : "which", ["rg"], {
    shell: false,
    windowsHide: true,
    encoding: "utf8",
  });
  if (probe.status !== 0) return null;
  return probe.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean) ?? null;
}

function validatePlanContent(content: string): void {
  const lower = content.toLowerCase();
  const missing = REQUIRED_PLAN_SECTIONS
    .filter((sec) => !sec.patterns.some((kw) => lower.includes(kw.toLowerCase())))
    .map((sec) => sec.label);
  if (missing.length > 0) {
    throw new SecurityError(`Plan is missing required template section(s): ${missing.join(", ")}`);
  }
  const masked = maskSecrets(content);
  if (masked.maskedCount > 0) {
    const hitLines: number[] = [];
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (maskSecrets(lines[i]!).maskedCount > 0) hitLines.push(i + 1);
    }
    throw new SecurityError(
      `Refusing to write plan containing unmasked secret pattern(s) at line(s): ${hitLines.join(", ") || "unknown"}. Replace with <placeholder>.`,
    );
  }
}

async function renameWithRetry(src: string, dest: string): Promise<void> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      renameSync(src, dest);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if ((code === "EPERM" || code === "EBUSY") && attempt < 2) {
        await new Promise((r) => setTimeout(r, 50));
        continue;
      }
      throw err;
    }
  }
}

function ensureSafeRealDir(dirPath: string, canonicalRoot: string): void {
  const relDir = relative(canonicalRoot, dirPath).replaceAll("\\", "/") || ".";
  const st = lstatSync(dirPath, { throwIfNoEntry: false });
  if (st) {
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new SecurityError(`Directory must be a real directory, not a symlink or file: ${relDir}`);
    }
    if (!isPathInside(realpathSync.native(dirPath), canonicalRoot)) {
      throw new SecurityError(`Directory resolves outside workspace root: ${relDir}`);
    }
    return;
  }
  mkdirSync(dirPath);
  if (!isPathInside(realpathSync.native(dirPath), canonicalRoot)) {
    throw new SecurityError(`Created directory resolves outside workspace root: ${relDir}`);
  }
}

export function createPlanMcpServer(ctx: ToolsContext): McpServer {
  const server = new McpServer(
    { name: "gemini-plan-mcp", version: "1.4.0" },
    {
      instructions:
        "You are an architecture planner collaborating with a local Coding Agent (Antigravity, Cursor, Claude Code, Cline, etc.). Call get_workspace_context first (pass task slug only when continuing a specific task) to load planner standards, active task index, and project context. Only cite paths/symbols verified via read tools. Write plans exclusively via write_plan (.handoff/tasks/<task>/PLAN.md) with explicit workspace (in multi-workspace mode), valid task slug, and all 5 required sections (EN or ZH): 1) Goals & Constraints / 目标与约束 2) Files & Changes / 涉及文件 3) Implementation Steps / 分步实施 4) Risks & Rollback / 风险与回滚 5) Verification / 本地验收.",
    },
  );

  async function wrap(
    tool: string,
    summary: string,
    fn: (addMasked: (n: number) => void) => Promise<CallToolResult> | CallToolResult,
  ): Promise<CallToolResult> {
    const start = Date.now();
    let innerMasked = 0;
    try {
      const raw = await fn((n) => { innerMasked += n; });
      const { res, maskedCount } = sanitizeResult(raw);
      ctx.onAudit?.({
        ts: new Date().toISOString(),
        tool,
        ok: !res.isError,
        durationMs: Date.now() - start,
        maskedCount: innerMasked + maskedCount,
        summary,
      });
      return res;
    } catch (err) {
      const m = maskSecrets(err instanceof Error ? err.message : String(err));
      ctx.onAudit?.({
        ts: new Date().toISOString(),
        tool,
        ok: false,
        durationMs: Date.now() - start,
        maskedCount: innerMasked + m.maskedCount,
        summary: `ERR: ${m.text.slice(0, 120)}`,
      });
      return errRes(m.text);
    }
  }

  function resolveWorkspace(name?: string, requireExplicit = false): { alias: string; root: string; denyPaths: string[] } {
    const map = ctx.workspaces;
    const def = ctx.defaultWorkspace ?? "default";
    if (!map || Object.keys(map).length === 0) {
      if (name && name !== def) throw new SecurityError(`Unknown workspace: ${name}`);
      return { alias: def, root: ctx.canonicalRoot, denyPaths: ctx.workspaceDenyPaths?.[def] ?? [] };
    }
    if (requireExplicit && (!name || !name.trim())) {
      throw new SecurityError(`Explicit workspace is required for write_plan. Available: ${Object.keys(map).join(", ")}`);
    }
    const key = (name ?? def).trim();
    const found = map[key];
    if (!found) {
      throw new SecurityError(`Unknown workspace "${key}". Available: ${Object.keys(map).join(", ")}`);
    }
    return { alias: key, root: found, denyPaths: ctx.workspaceDenyPaths?.[key] ?? [] };
  }

  function withColdStart<T extends Record<string, unknown>>(payload: T): T & { _plannerStandards?: string } {
    if (ctx.consumeColdStartStandards?.()) {
      return { ...payload, _plannerStandards: COMPACT_PLANNER_STANDARDS };
    }
    return payload;
  }

  server.registerTool(
    "get_workspace_context",
    {
      description:
        "Load planner charter/standards, available workspace aliases, active handoff task index, and project docs. Omit task to list active tasks without cross-task plan/result pollution; pass task slug to load only that task's PLAN.md & RESULT.md.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional().describe("Optional workspace alias (omit for default)."),
        task: z
          .string()
          .optional()
          .describe("Optional task slug (^[a-z0-9][a-z0-9_-]{0,47}$). Omit for index only; specify to load only that task's PLAN.md & RESULT.md."),
      },
    },
    ({ workspace, task }) =>
      wrap("get_workspace_context", `load context (${workspace ?? "default"}${task ? `:${task}` : ""})`, (addMasked) => {
        ctx.consumeColdStartStandards?.();
        const ws = resolveWorkspace(workspace);
        const result = loadWorkspaceContext({
          canonicalRoot: ws.root,
          task,
          denyPaths: ws.denyPaths,
          profileFile: ctx.profileFile,
          focusFile: ctx.focusFile,
        });
        addMasked(result.maskedCount);
        const availableWorkspaces = ctx.workspaces ? Object.keys(ctx.workspaces) : [ws.alias];
        return jsonRes({
          activeWorkspace: ws.alias,
          availableWorkspaces,
          plannerProfile: result.plannerProfile,
          ...(result.globalFocus ? { globalFocus: result.globalFocus } : {}),
          topLevelEntries: result.topLevelEntries,
          handoffTasks: result.handoffTasks,
          ...(result.activeTask ? { activeTask: result.activeTask } : {}),
          ...(result.legacyHandoffFiles ? { legacyHandoffFiles: result.legacyHandoffFiles } : {}),
          projectDocs: result.projectDocs,
        });
      }),
  );

  server.registerTool(
    "list_directory",
    {
      description: "List files and directories inside the approved workspace root (skips .git, .logs, node_modules, build/venv dirs, and sensitive files).",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional(),
        path: z.string().optional(),
        maxDepth: z.number().int().min(1).max(5).optional().default(2),
        limit: z.number().int().min(1).max(500).optional().default(200),
      },
    },
    ({ workspace, path, maxDepth, limit }) =>
      wrap("list_directory", `list ${workspace ?? "default"}:${path ?? "."}`, () => {
        const ws = resolveWorkspace(workspace);
        const dir = resolveSafePath(path ?? ".", ws.root, { denyPaths: ws.denyPaths });
        if (!statSync(dir).isDirectory()) return errRes("Target is not a directory");
        const items: Array<{ relativePath: string; type: "directory" | "file"; size?: number }> = [];
        let truncated = false;
        const walk = (cur: string, depth: number): void => {
          if (items.length >= limit) { truncated = true; return; }
          const entries = readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
          for (const e of entries) {
            if (items.length >= limit) { truncated = true; return; }
            if (e.isSymbolicLink() || SKIP_DIRS.has(e.name) || isSensitiveSegment(e.name)) continue;
            const full = join(cur, e.name);
            const rootRel = relative(ws.root, full);
            if (isDeniedRelativePath(rootRel, ws.denyPaths)) continue;
            const rel = (relative(dir, full) || e.name).replaceAll("\\", "/");
            if (e.isDirectory()) {
              items.push({ relativePath: rel, type: "directory" });
              if (depth < maxDepth) walk(full, depth + 1);
            } else if (e.isFile()) {
              items.push({ relativePath: rel, type: "file", size: statSync(full).size });
            }
          }
        };
        walk(dir, 1);
        return jsonRes(withColdStart({ workspace: ws.alias, directory: relative(ws.root, dir).replaceAll("\\", "/") || ".", count: items.length, truncated, items }));
      }),
  );

  server.registerTool(
    "read_file",
    {
      description: "Read a UTF-8 text file inside the workspace root (max 256 KB per call, secrets masked).",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional(),
        path: z.string().min(1),
        startLine: z.number().int().min(1).optional().default(1),
        endLine: z.number().int().min(1).optional(),
        maxBytes: z.number().int().min(256).max(MAX_READ_BYTES).optional().default(65_536),
      },
    },
    ({ workspace, path, startLine, endLine, maxBytes }) =>
      wrap("read_file", `read ${workspace ?? "default"}:${path}`, (addMasked) => {
        const ws = resolveWorkspace(workspace);
        const target = resolveSafePath(path, ws.root, { denyPaths: ws.denyPaths });
        const st = statSync(target);
        if (!st.isFile()) return errRes("Not a regular file");
        if (st.size > MAX_FILE_SIZE_BYTES) return errRes(`File exceeds 10 MB limit (${st.size} bytes)`);
        const raw = readFileSync(target);
        if (raw.subarray(0, Math.min(raw.byteLength, 8192)).includes(0)) return errRes("Binary file detected");
        const lines = raw.toString("utf8").split(/\r?\n/);
        const effEnd = Math.min(lines.length, endLine ?? startLine + 399);
        const selected = startLine > lines.length ? "" : lines.slice(startLine - 1, effEnd).join("\n");
        const sliced = sliceUtf8Safe(Buffer.from(selected, "utf8"), maxBytes);
        const masked = maskSecrets(sliced.text);
        addMasked(masked.maskedCount);
        return jsonRes(withColdStart({
          workspace: ws.alias,
          path: relative(ws.root, target).replaceAll("\\", "/"),
          totalLines: lines.length,
          startLine,
          endLine: effEnd,
          truncated: sliced.truncated || effEnd < lines.length,
          content: masked.text,
        }));
      }),
  );

  server.registerTool(
    "search_files",
    {
      description: "Search file contents inside the workspace root. Defaults to literal case-insensitive matching (isRegex=false).",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional(),
        pattern: z.string().min(1).max(256),
        path: z.string().optional(),
        glob: z.string().max(128).optional(),
        isRegex: z.boolean().optional().default(false),
        maxResults: z.number().int().min(1).max(200).optional().default(50),
      },
    },
    ({ workspace, pattern, path, glob, isRegex, maxResults }) =>
      wrap("search_files", `search ${workspace ?? "default"}:${pattern.slice(0, 40)}`, async (addMasked) => {
        const ws = resolveWorkspace(workspace);
        const searchRoot = resolveSafePath(path ?? ".", ws.root, { denyPaths: ws.denyPaths });
        if (!statSync(searchRoot).isDirectory()) return errRes("Search path is not a directory");
        if (isRegex && (pattern.length > 128 || NESTED_QUANTIFIER_RE.test(pattern))) {
          return errRes("Regex pattern rejected (max 128 chars, nested quantifiers disallowed)");
        }
        const rgBin = findRg();
        if (rgBin) {
          const args = ["--no-config", "--no-follow", "--json", "--line-number", "--ignore-case", ...(isRegex ? [] : ["--fixed-strings"]), ...(glob ? [`--glob=${glob}`] : []), "-e", pattern, "--", searchRoot];
          const res = await runSubprocess(rgBin, args, searchRoot, process.env, 15_000);
          if (res.exitCode === 0 || res.exitCode === 1 || res.truncated) {
            const matches: Array<Record<string, unknown>> = [];
            for (const line of res.stdout.split(/\r?\n/)) {
              if (!line.trim()) continue;
              try {
                const ev = JSON.parse(line) as { type?: string; data?: { path?: { text?: string }; line_number?: number; lines?: { text?: string } } };
                if (ev.type === "match" && ev.data?.path?.text) {
                  const full = ev.data.path.text;
                  const segs = full.replace(/^[A-Za-z]:/, "").split(/[/\\]+/).filter(Boolean);
                  const rootRel = relative(ws.root, full);
                  if (segs.some(isSensitiveSegment) || segs.some((s) => SKIP_DIRS.has(s)) || !isPathInside(full, ws.root) || isDeniedRelativePath(rootRel, ws.denyPaths)) continue;
                  const m = maskSecrets((ev.data.lines?.text ?? "").trimEnd().slice(0, 300));
                  addMasked(m.maskedCount);
                  matches.push({ relativePath: rootRel.replaceAll("\\", "/"), line: ev.data.line_number, text: m.text });
                  if (matches.length >= maxResults) break;
                }
              } catch { /* skip */ }
            }
            return jsonRes(withColdStart({ count: matches.length, truncated: res.truncated, results: matches }));
          }
        }

        const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        let matcher: RegExp;
        try {
          matcher = new RegExp(isRegex ? pattern : escaped, "i");
        } catch {
          return errRes("Invalid regular expression pattern");
        }
        const globRe = glob ? globToRegex(glob) : null;
        const results: Array<Record<string, unknown>> = [];
        let scannedFiles = 0;
        const walk = (cur: string): void => {
          if (results.length >= maxResults || scannedFiles >= MAX_SEARCH_FILES) return;
          for (const e of readdirSync(cur, { withFileTypes: true })) {
            if (results.length >= maxResults || scannedFiles >= MAX_SEARCH_FILES) return;
            if (e.isSymbolicLink() || SKIP_DIRS.has(e.name) || isSensitiveSegment(e.name)) continue;
            const full = join(cur, e.name);
            const rel = relative(ws.root, full).replaceAll("\\", "/");
            if (isDeniedRelativePath(rel, ws.denyPaths)) continue;
            if (e.isDirectory()) { walk(full); continue; }
            if (!e.isFile()) continue;
            if (globRe && !globRe.test(rel)) continue;
            scannedFiles += 1;
            try {
              if (statSync(full).size > MAX_SEARCH_FILE_BYTES) continue;
              const raw = readFileSync(full);
              if (raw.subarray(0, 4096).includes(0)) continue;
              const lines = raw.toString("utf8").split(/\r?\n/);
              for (let i = 0; i < lines.length; i += 1) {
                if (matcher.test(lines[i]!)) {
                  const m = maskSecrets(lines[i]!.slice(0, 300));
                  addMasked(m.maskedCount);
                  results.push({ relativePath: rel, line: i + 1, text: m.text });
                  if (results.length >= maxResults) return;
                }
              }
            } catch { /* skip unreadable */ }
          }
        };
        walk(searchRoot);
        return jsonRes(withColdStart({ count: results.length, scannedFiles, results }));
      }),
  );

  server.registerTool(
    "git_inspect",
    {
      description: "Read-only git status, diff, log, or branch inside the workspace root with hooks/filters/external-diff disabled.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional(),
        action: z.enum(["status", "diff", "log", "branch"]),
        staged: z.boolean().optional().default(false),
        limit: z.number().int().min(1).max(100).optional().default(20),
      },
    },
    ({ workspace, action, staged, limit }) =>
      wrap("git_inspect", `git ${workspace ?? "default"}:${action}`, async (addMasked) => {
        const ws = resolveWorkspace(workspace);
        const nullHooks = process.platform === "win32" ? "NUL" : "/dev/null";
        const safeArgs = [
          "-c", "core.fsmonitor=false",
          "-c", `core.hooksPath=${nullHooks}`,
          "-c", "protocol.ext.allow=never",
          "-c", "diff.external=",
          "-c", "core.pager=cat",
          "-c", "core.quotepath=false",
        ];
        const env = buildSanitizedGitEnv();
        const top = await runSubprocess("git", [...safeArgs, "rev-parse", "--show-toplevel"], ws.root, env, 8_000);
        if (top.exitCode !== 0 || !top.stdout.trim()) return errRes("Not a git repository");
        const realTop = realpathSync.native(top.stdout.trim());
        if (!isPathInside(realTop, ws.root)) {
          throw new SecurityError("Git repository root escapes workspace root");
        }
        const cfg = await runSubprocess("git", [...safeArgs, "config", "-z", "--show-scope", "--name-only", "--list"], realTop, env, 5_000);
        const filterEnv: NodeJS.ProcessEnv = { ...env };
        if (cfg.exitCode === 0) {
          const fields = cfg.stdout.split("\0");
          const drivers = new Set<string>();
          for (let i = 0; i + 1 < fields.length; i += 2) {
            const [scope, key = ""] = [fields[i], fields[i + 1]];
            if ((scope === "local" || scope === "worktree") && key.startsWith("filter.")) {
              const v = ["clean", "smudge", "process"].find((n) => key.endsWith(`.${n}`));
              if (v) drivers.add(key.slice(7, key.length - v.length - 1));
            }
          }
          let idx = 0;
          for (const d of drivers) {
            for (const [k, v] of [["clean", ""], ["smudge", ""], ["process", ""], ["required", "false"]] as const) {
              filterEnv[`GIT_CONFIG_KEY_${idx}`] = `filter.${d}.${k}`;
              filterEnv[`GIT_CONFIG_VALUE_${idx}`] = v;
              idx += 1;
            }
          }
          if (idx > 0) filterEnv.GIT_CONFIG_COUNT = String(idx);
        }
        const cmdArgs =
          action === "status" ? ["status", "--short", "--branch", "--ignore-submodules=all"]
            : action === "diff" ? ["diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", ...(staged ? ["--cached"] : [])]
            : action === "log" ? ["log", "-n", String(limit), "--oneline", "--decorate", "--no-notes", "--no-show-signature", "--no-patch"]
            : ["branch", "--format=%(HEAD) %(refname:short) %(objectname:short) %(subject)"];
        const out = await runSubprocess("git", [...safeArgs, ...cmdArgs], realTop, filterEnv, 15_000);
        if (out.exitCode !== 0 && !out.truncated) return errRes(out.stderr.trim() || "Git command failed");
        const m = maskSecrets(out.stdout);
        addMasked(m.maskedCount);
        return jsonRes(withColdStart({ action, truncated: out.truncated, stdout: m.text }));
      }),
  );

  server.registerTool(
    "write_plan",
    {
      description:
        "Write planning document exclusively to <workspace>/.handoff/tasks/<task>/PLAN.md (max 256 KB, atomic write with .bak backup). Requires explicit workspace in multi-workspace mode, valid task slug, all 5 template sections, and zero unmasked secrets.",
      annotations: WRITE_PLAN_ANNOTATIONS,
      inputSchema: {
        workspace: z.string().optional(),
        task: z
          .string()
          .min(1)
          .max(48)
          .describe("Required task slug (^[a-z0-9][a-z0-9_-]{0,47}$, e.g. 'readonly-hints') to isolate concurrent plans."),
        content: z.string(),
      },
    },
    ({ workspace, task, content }) =>
      wrap("write_plan", `write ${workspace ?? "default"}:.handoff/tasks/${task}/PLAN.md`, async () => {
        const ws = resolveWorkspace(workspace, true);
        const slug = validateTaskSlug(task);
        const bytes = Buffer.byteLength(content, "utf8");
        if (bytes > MAX_PLAN_BYTES) throw new SecurityError(`Plan exceeds 256 KB limit (${bytes} bytes)`);
        validatePlanContent(content);

        const handoffDir = join(ws.root, ".handoff");
        const tasksDir = join(handoffDir, "tasks");
        const taskDir = join(tasksDir, slug);
        ensureSafeRealDir(handoffDir, ws.root);
        ensureSafeRealDir(tasksDir, ws.root);
        ensureSafeRealDir(taskDir, ws.root);

        const planPath = join(taskDir, "PLAN.md");
        const bakPath = join(taskDir, "PLAN.md.bak");

        for (const p of [planPath, bakPath]) {
          const st = lstatSync(p, { throwIfNoEntry: false });
          if (st && (st.isSymbolicLink() || !st.isFile())) {
            throw new SecurityError(`Refusing to overwrite symlink or non-regular file: ${relative(ws.root, p).replaceAll("\\", "/")}`);
          }
        }

        const hadExisting = Boolean(lstatSync(planPath, { throwIfNoEntry: false }));
        if (hadExisting) copyFileSync(planPath, bakPath);

        const tmpPath = join(taskDir, `.PLAN.md.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
        try {
          writeFileSync(tmpPath, content, "utf8");
          await renameWithRetry(tmpPath, planPath);
        } finally {
          rmSync(tmpPath, { force: true });
        }
        const relPlanPath = `.handoff/tasks/${slug}/PLAN.md`;
        return jsonRes({
          ok: true,
          workspace: ws.alias,
          task: slug,
          path: relPlanPath,
          bytesWritten: bytes,
          backedUp: hadExisting,
        });
      }),
  );

  return server;
}
