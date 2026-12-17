import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, relative } from "node:path";
import { isDeniedRelativePath, isPathInside, isSensitiveSegment, maskSecrets, validateTaskSlug } from "./guard.ts";

const TOTAL_CONTEXT_BUDGET = 12_288; // 12 KB cap
const HANDOFF_RESERVED_BUDGET = 4_096; // Reserved for active task PLAN.md & RESULT.md
const DOC_SLICE_CAP = 2_560;

export const COMPACT_PLANNER_STANDARDS = [
  "Role: Architecture planner collaborating with a local Coding Agent (Antigravity / Cursor / Claude Code / Cline). Never fabricate paths or symbols not read via tools.",
  "Rules: Call get_workspace_context first (pass task slug when resuming a specific task). Keep all outputs inside approved project workspaces. Never hardcode secrets; use <placeholder>.",
  "write_plan requires explicit workspace and task slug (^[a-z0-9][a-z0-9_-]{0,47}$) -> .handoff/tasks/<task>/PLAN.md with 5 required sections (EN or ZH): 1) Goals & Constraints / 目标与约束 2) Files & Changes / 涉及文件 3) Implementation Steps / 分步实施 4) Risks & Rollback / 风险与回滚 5) Verification / 本地验收.",
].join(" ");

/** Slice a Buffer cleanly at UTF-8 character boundaries (avoids splitting multi-byte chars into U+FFFD). */
export function sliceUtf8Safe(buf: Buffer, maxBytes: number): { text: string; truncated: boolean } {
  if (buf.byteLength <= maxBytes) {
    return { text: buf.toString("utf8"), truncated: false };
  }
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0b1100_0000) === 0b1000_0000) {
    end -= 1;
  }
  if (end > 0) {
    const lead = buf[end - 1]!;
    let expectedLen = 1;
    if ((lead & 0b1110_0000) === 0b1100_0000) expectedLen = 2;
    else if ((lead & 0b1111_0000) === 0b1110_0000) expectedLen = 3;
    else if ((lead & 0b1111_1000) === 0b1111_0000) expectedLen = 4;
    if (end - 1 + expectedLen > maxBytes) {
      end -= 1;
    }
  }
  return { text: buf.subarray(0, end).toString("utf8"), truncated: true };
}

function readSafeSnippet(filePath: string, maxBytes: number): { text: string; maskedCount: number } | null {
  try {
    const st = lstatSync(filePath, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile()) return null;
    const raw = readFileSync(filePath);
    if (raw.subarray(0, Math.min(raw.byteLength, 4096)).includes(0)) return null;
    const { text, truncated } = sliceUtf8Safe(raw, maxBytes);
    const masked = maskSecrets(text);
    return {
      text: truncated ? `${masked.text}\n... [truncated]` : masked.text,
      maskedCount: masked.maskedCount,
    };
  } catch {
    return null;
  }
}

export interface HandoffTaskSummary {
  task: string;
  title?: string;
  hasPlan: boolean;
  hasResult: boolean;
  updatedAt: string;
}

export interface ActiveTaskInfo {
  task: string;
  exists: boolean;
  planPath: string;
  resultPath: string;
}

export interface WorkspaceContextResult {
  plannerProfile: string;
  globalFocus?: string;
  topLevelEntries: string[];
  handoffTasks: HandoffTaskSummary[];
  activeTask?: ActiveTaskInfo;
  legacyHandoffFiles?: string[];
  projectDocs: Record<string, string>;
  maskedCount: number;
}

function isSafeRealDir(dirPath: string, canonicalRoot: string): boolean {
  const st = lstatSync(dirPath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isDirectory()) return false;
  try {
    return isPathInside(realpathSync.native(dirPath), canonicalRoot);
  } catch {
    return false;
  }
}

function isSafeRegularFile(filePath: string, canonicalRoot: string): { ok: boolean; mtimeMs: number } {
  const st = lstatSync(filePath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile()) return { ok: false, mtimeMs: 0 };
  try {
    if (!isPathInside(realpathSync.native(filePath), canonicalRoot)) return { ok: false, mtimeMs: 0 };
    return { ok: true, mtimeMs: st.mtimeMs };
  } catch {
    return { ok: false, mtimeMs: 0 };
  }
}

function scanHandoffTasks(
  canonicalRoot: string,
  denyPaths?: readonly string[],
): { tasks: HandoffTaskSummary[]; legacyFiles: string[]; maskedCount: number } {
  let maskedCount = 0;
  const legacyFiles: string[] = [];
  const tasks: HandoffTaskSummary[] = [];

  if (isDeniedRelativePath(".handoff", denyPaths)) {
    return { tasks, legacyFiles, maskedCount };
  }
  const handoffDir = join(canonicalRoot, ".handoff");
  if (!isSafeRealDir(handoffDir, canonicalRoot)) {
    return { tasks, legacyFiles, maskedCount };
  }

  for (const legacyName of ["PLAN.md", "RESULT.md"]) {
    const rel = `.handoff/${legacyName}`;
    if (!isDeniedRelativePath(rel, denyPaths) && isSafeRegularFile(join(handoffDir, legacyName), canonicalRoot).ok) {
      legacyFiles.push(rel);
    }
  }

  if (isDeniedRelativePath(".handoff/tasks", denyPaths)) {
    return { tasks, legacyFiles, maskedCount };
  }
  const tasksDir = join(handoffDir, "tasks");
  if (!isSafeRealDir(tasksDir, canonicalRoot)) {
    return { tasks, legacyFiles, maskedCount };
  }

  try {
    for (const e of readdirSync(tasksDir, { withFileTypes: true })) {
      if (e.isSymbolicLink() || !e.isDirectory()) continue;
      let slug: string;
      try {
        slug = validateTaskSlug(e.name);
        if (slug !== e.name) continue;
      } catch {
        continue;
      }
      if (isDeniedRelativePath(`.handoff/tasks/${slug}`, denyPaths)) continue;
      const taskDir = join(tasksDir, slug);
      if (!isSafeRealDir(taskDir, canonicalRoot)) continue;

      const planInfo = isSafeRegularFile(join(taskDir, "PLAN.md"), canonicalRoot);
      const resultInfo = isSafeRegularFile(join(taskDir, "RESULT.md"), canonicalRoot);
      if (!planInfo.ok && !resultInfo.ok) continue;

      let title: string | undefined;
      if (planInfo.ok) {
        const snip = readSafeSnippet(join(taskDir, "PLAN.md"), 512);
        if (snip) {
          maskedCount += snip.maskedCount;
          const firstLine = snip.text
            .split(/\r?\n/)
            .map((l) => l.trim())
            .find(Boolean);
          if (firstLine) {
            title = firstLine.replace(/^#+\s*/, "").slice(0, 80);
          }
        }
      }

      tasks.push({
        task: slug,
        ...(title ? { title } : {}),
        hasPlan: planInfo.ok,
        hasResult: resultInfo.ok,
        updatedAt: new Date(Math.max(planInfo.mtimeMs, resultInfo.mtimeMs)).toISOString(),
      });
    }
  } catch { /* ignore */ }

  tasks.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  return { tasks: tasks.slice(0, 20), legacyFiles, maskedCount };
}

export function loadWorkspaceContext(opts: {
  canonicalRoot: string;
  task?: string;
  denyPaths?: readonly string[];
  profileFile?: string;
  focusFile?: string;
}): WorkspaceContextResult {
  let maskedCount = 0;
  let budgetLeft = TOTAL_CONTEXT_BUDGET;

  let plannerProfile = COMPACT_PLANNER_STANDARDS;
  if (opts.profileFile && existsSync(opts.profileFile)) {
    const p = readSafeSnippet(opts.profileFile, 3_500);
    if (p) {
      plannerProfile = p.text;
      maskedCount += p.maskedCount;
    }
  }
  budgetLeft -= Buffer.byteLength(plannerProfile, "utf8");

  let globalFocus: string | undefined;
  if (opts.focusFile && existsSync(opts.focusFile) && budgetLeft > HANDOFF_RESERVED_BUDGET + 512) {
    const f = readSafeSnippet(opts.focusFile, Math.min(2_048, budgetLeft - HANDOFF_RESERVED_BUDGET));
    if (f) {
      globalFocus = f.text;
      maskedCount += f.maskedCount;
      budgetLeft -= Buffer.byteLength(globalFocus, "utf8");
    }
  }

  const topLevelEntries: string[] = [];
  try {
    for (const e of readdirSync(opts.canonicalRoot, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (e.isSymbolicLink() || e.name === "node_modules" || isSensitiveSegment(e.name)) continue;
      const rel = relative(opts.canonicalRoot, join(opts.canonicalRoot, e.name));
      if (isDeniedRelativePath(rel, opts.denyPaths)) continue;
      topLevelEntries.push(e.isDirectory() ? `${e.name}/` : e.name);
      if (topLevelEntries.length >= 60) break;
    }
  } catch { /* ignore */ }

  const projectDocs: Record<string, string> = {};
  const loadDoc = (rel: string, cap: number) => {
    if (budgetLeft < 256 || isDeniedRelativePath(rel, opts.denyPaths)) return;
    const full = join(opts.canonicalRoot, rel);
    const st = lstatSync(full, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile()) return;
    try {
      if (!isPathInside(realpathSync.native(full), opts.canonicalRoot)) return;
    } catch { return; }
    const snip = readSafeSnippet(full, Math.min(cap, budgetLeft));
    if (snip) {
      projectDocs[rel] = snip.text;
      maskedCount += snip.maskedCount;
      budgetLeft -= Buffer.byteLength(snip.text, "utf8");
    }
  };

  const scanned = scanHandoffTasks(opts.canonicalRoot, opts.denyPaths);
  maskedCount += scanned.maskedCount;

  let activeTask: ActiveTaskInfo | undefined;
  const trimmedTask = opts.task?.trim();
  if (trimmedTask) {
    const slug = validateTaskSlug(trimmedTask);
    const planRel = `.handoff/tasks/${slug}/PLAN.md`;
    const resultRel = `.handoff/tasks/${slug}/RESULT.md`;
    const handoffDir = join(opts.canonicalRoot, ".handoff");
    const tasksDir = join(handoffDir, "tasks");
    const taskDir = join(tasksDir, slug);
    if (
      isSafeRealDir(handoffDir, opts.canonicalRoot) &&
      isSafeRealDir(tasksDir, opts.canonicalRoot) &&
      isSafeRealDir(taskDir, opts.canonicalRoot)
    ) {
      // Priority 1: Reserve up to 4 KB strictly for the requested task's PLAN.md and RESULT.md
      loadDoc(planRel, Math.floor(HANDOFF_RESERVED_BUDGET / 2));
      loadDoc(resultRel, Math.floor(HANDOFF_RESERVED_BUDGET / 2));
    }
    activeTask = {
      task: slug,
      exists: Boolean(projectDocs[planRel] || projectDocs[resultRel]),
      planPath: planRel,
      resultPath: resultRel,
    };
  }

  // Priority 2: Load remaining project docs within leftover budget
  for (const rel of ["TASK_CONTEXT.md", "AGENTS.md", "CLAUDE.md", "README.md"]) {
    if (budgetLeft < 512) break;
    loadDoc(rel, DOC_SLICE_CAP);
  }

  return {
    plannerProfile,
    ...(globalFocus ? { globalFocus } : {}),
    topLevelEntries,
    handoffTasks: scanned.tasks,
    ...(activeTask ? { activeTask } : {}),
    ...(scanned.legacyFiles.length > 0 ? { legacyHandoffFiles: scanned.legacyFiles } : {}),
    projectDocs,
    maskedCount,
  };
}
