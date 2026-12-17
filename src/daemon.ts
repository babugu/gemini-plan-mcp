import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalizeExistingRoot, SecurityError } from "./guard.ts";
import { OAuthService, type DiagnosticLogEntry } from "./oauth.ts";
import { appendJsonl, defaultAuditPath, startPlanHttpServer } from "./server.ts";

interface WorkspacesConfig {
  default: string;
  workspaces: Record<string, string>;
  denyPaths?: Record<string, string[]>;
}

function defaultStateDir(): string {
  if (process.platform === "win32") {
    return join(process.env.LOCALAPPDATA?.trim() || join(process.env.USERPROFILE ?? ".", "AppData", "Local"), "gemini-plan-mcp");
  }
  return join(process.env.HOME ?? ".", ".config", "gemini-plan-mcp");
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

interface DaemonLocalConfig {
  port?: number;
  publicUrl?: string;
  sshHost?: string;
  noTunnel?: boolean;
}

function isOverlyBroadRoot(canon: string): boolean {
  if (/^[A-Za-z]:\\?$/.test(canon) || canon === "/") return true;
  const rawHome = homedir();
  if (!rawHome) return false;
  let canonHome: string;
  try {
    canonHome = realpathSync.native(rawHome);
  } catch {
    canonHome = resolve(rawHome);
  }
  const normCanon = canon.replace(/[\\/]+$/, "");
  const normHome = canonHome.replace(/[\\/]+$/, "");
  if (process.platform === "win32" || process.platform === "darwin") {
    return normCanon.toLowerCase() === normHome.toLowerCase();
  }
  return normCanon === normHome;
}

function loadDaemonLocalConfig(projectDir: string): DaemonLocalConfig {
  const cfgPath = join(projectDir, "daemon.local.json");
  if (!existsSync(cfgPath)) return {};
  return JSON.parse(readFileSync(cfgPath, "utf8")) as DaemonLocalConfig;
}

function loadWorkspaces(configPath: string): {
  defaultWorkspace: string;
  workspaces: Record<string, string>;
  workspaceDenyPaths: Record<string, string[]>;
} {
  const raw = JSON.parse(readFileSync(configPath, "utf8")) as WorkspacesConfig;
  const workspaces: Record<string, string> = {};
  for (const [alias, dir] of Object.entries(raw.workspaces ?? {})) {
    if (!/^[a-zA-Z0-9_-]{1,32}$/.test(alias)) {
      throw new SecurityError(`Invalid workspace alias: ${alias}`);
    }
    const canon = canonicalizeExistingRoot(dir);
    if (isOverlyBroadRoot(canon)) {
      throw new SecurityError(`Refusing overly broad workspace root: ${alias}`);
    }
    workspaces[alias] = canon;
  }
  if (!raw.default || !workspaces[raw.default]) {
    throw new SecurityError("workspaces.json default workspace is missing or invalid");
  }
  const workspaceDenyPaths: Record<string, string[]> = {};
  for (const [alias, list] of Object.entries(raw.denyPaths ?? {})) {
    if (!Array.isArray(list)) continue;
    const cleaned: string[] = [];
    for (const item of list) {
      if (typeof item !== "string" || !item.trim() || item.includes("\0") || item.includes("..") || /^[A-Za-z]:|^[/\\]/.test(item.trim())) {
        throw new SecurityError(`Invalid denyPaths entry for ${alias}: ${String(item)}`);
      }
      cleaned.push(item.trim());
    }
    workspaceDenyPaths[alias] = cleaned;
  }
  return { defaultWorkspace: raw.default, workspaces, workspaceDenyPaths };
}

function appendDaemonLog(logPath: string, line: string): void {
  const msg = `[${new Date().toISOString()}] ${line}`;
  console.log(msg);
  try {
    mkdirSync(dirname(logPath), { recursive: true });
    try {
      if (statSync(logPath).size > 2 * 1024 * 1024) renameSync(logPath, `${logPath}.1`);
    } catch { /* new file */ }
    appendFileSync(logPath, `${msg}\n`, "utf8");
  } catch { /* ignore */ }
}

function parseDaemonArgs(argv: string[], projectDir: string) {
  const localCfg = loadDaemonLocalConfig(projectDir);
  let port = typeof localCfg.port === "number" ? localCfg.port : 3847;
  let publicUrl = typeof localCfg.publicUrl === "string" ? localCfg.publicUrl.trim() : "";
  let sshHost = typeof localCfg.sshHost === "string" ? localCfg.sshHost.trim() : "";
  let noTunnel = Boolean(localCfg.noTunnel);
  let unlockAuth = false;
  let stateDir = defaultStateDir();

  if (process.env.GPM_PORT?.trim()) port = Number(process.env.GPM_PORT.trim());
  if (process.env.GPM_PUBLIC_URL?.trim()) publicUrl = process.env.GPM_PUBLIC_URL.trim();
  if (process.env.GPM_SSH_HOST !== undefined) sshHost = process.env.GPM_SSH_HOST.trim();
  if (process.env.GPM_NO_TUNNEL?.trim()) {
    noTunnel = /^(?:1|true|yes)$/i.test(process.env.GPM_NO_TUNNEL.trim());
  }

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--port" && argv[i + 1]) port = Number(argv[++i]);
    else if (a === "--public-url" && argv[i + 1]) publicUrl = argv[++i]!.trim();
    else if (a === "--ssh-host" && argv[i + 1]) sshHost = argv[++i]!.trim();
    else if (a === "--state-dir" && argv[i + 1]) stateDir = resolve(argv[++i]!);
    else if (a === "--unlock-auth") unlockAuth = true;
    else if (a === "--no-tunnel") noTunnel = true;
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`Error: invalid port "${port}". Set --port, GPM_PORT, or "port" in daemon.local.json.`);
    process.exit(1);
  }
  if (!publicUrl) {
    console.error(
      "Error: publicUrl is required. Provide --public-url <https://...>, set GPM_PUBLIC_URL, or create daemon.local.json from daemon.example.json.",
    );
    process.exit(1);
  }

  return { port, publicUrl: publicUrl.replace(/\/+$/, ""), sshHost, unlockAuth, noTunnel, stateDir };
}

async function main() {
  const projectDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const args = parseDaemonArgs(process.argv.slice(2), projectDir);
  const logPath = join(projectDir, ".logs", "daemon.log");
  const pidPath = join(args.stateDir, "daemon.pid");
  mkdirSync(args.stateDir, { recursive: true, mode: 0o700 });

  if (existsSync(pidPath)) {
    const existingPid = Number(readFileSync(pidPath, "utf8").trim());
    if (existingPid !== process.pid && isPidAlive(existingPid)) {
      appendDaemonLog(logPath, `Daemon already running (PID ${existingPid}); exiting.`);
      process.exit(1);
    }
  }
  writeFileSync(pidPath, String(process.pid), "utf8");

  const { defaultWorkspace, workspaces, workspaceDenyPaths } = loadWorkspaces(join(projectDir, "workspaces.json"));
  const canonicalRoot = workspaces[defaultWorkspace]!;

  const onDiagnostic = (entry: DiagnosticLogEntry) => {
    appendDaemonLog(logPath, `[oauth-diag] ${entry.method} ${entry.path} -> ${entry.status}${entry.reason ? ` (${entry.reason})` : ""}`);
    appendJsonl(join(projectDir, ".logs", "oauth-diag.jsonl"), entry);
  };

  const oauth = new OAuthService({
    stateDir: args.stateDir,
    publicBaseUrl: args.publicUrl,
    trustProxy: true,
    lockAuthorize: !args.unlockAuth,
    onDiagnostic,
    onPinRotated: (pin) => console.log(`[${new Date().toISOString()}] New Owner PIN (rotated): ${pin}`),
  });

  const localProfile = join(projectDir, "profiles", "PLANNER_PROFILE.local.md");
  const exampleProfile = join(projectDir, "profiles", "PLANNER_PROFILE.example.md");
  const profileFile = existsSync(localProfile) ? localProfile : exampleProfile;

  const handle = await startPlanHttpServer({
    port: args.port,
    canonicalRoot,
    workspaces,
    workspaceDenyPaths,
    defaultWorkspace,
    oauth,
    auditLogPath: defaultAuditPath(projectDir),
    profileFile,
  });

  appendDaemonLog(logPath, `MCP daemon listening on 127.0.0.1:${handle.port} (lockAuthorize=${!args.unlockAuth}, default=${defaultWorkspace}, workspaces=${Object.keys(workspaces).join(",")})`);
  if (args.unlockAuth) {
    appendDaemonLog(logPath, "UNLOCKED AUTH MODE active (Owner PIN printed to stdout only; never written to daemon.log).");
    console.log(`[${new Date().toISOString()}] UNLOCKED AUTH MODE - Owner PIN: ${oauth.getLatestPin()}`);
  }

  let shuttingDown = false;
  let tunnelChild: ChildProcess | null = null;
  let backoffMs = 3_000;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  const startTunnel = () => {
    if (shuttingDown) return;
    if (args.noTunnel || !args.sshHost) {
      appendDaemonLog(
        logPath,
        args.noTunnel
          ? "Built-in SSH tunnel disabled (--no-tunnel / config); expecting external tunnel (e.g. Cloudflare Tunnel)."
          : "No sshHost configured; skipping built-in SSH tunnel (expecting external tunnel such as Cloudflare Tunnel).",
      );
      return;
    }
    const sshBin = process.platform === "win32" ? "ssh.exe" : "ssh";
    const sshArgs = [
      "-N",
      "-o", "BatchMode=yes",
      "-o", "ExitOnForwardFailure=yes",
      "-o", "ServerAliveInterval=30",
      "-o", "ServerAliveCountMax=3",
      "-R", `127.0.0.1:${args.port}:127.0.0.1:${args.port}`,
      args.sshHost,
    ];
    const startedAt = Date.now();
    tunnelChild = spawn(sshBin, sshArgs, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    appendDaemonLog(logPath, `SSH tunnel started (PID ${tunnelChild.pid ?? "?"}) -> ${args.sshHost}`);
    tunnelChild.stderr?.on("data", (d: Buffer) => {
      const text = d.toString("utf8").trim();
      if (text) appendDaemonLog(logPath, `[ssh] ${text}`);
    });
    tunnelChild.on("exit", (code) => {
      tunnelChild = null;
      if (shuttingDown) return;
      if (Date.now() - startedAt > 60_000) backoffMs = 3_000;
      appendDaemonLog(logPath, `SSH tunnel exited (code ${code ?? "?"}); reconnecting in ${backoffMs / 1000}s...`);
      reconnectTimer = setTimeout(() => {
        backoffMs = Math.min(backoffMs * 2, 30_000);
        startTunnel();
      }, backoffMs);
    });
  };

  startTunnel();

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    if (tunnelChild) tunnelChild.kill("SIGTERM");
    await handle.close();
    rmSync(pidPath, { force: true });
    appendDaemonLog(logPath, "Daemon stopped cleanly.");
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
  process.on("uncaughtException", (err) => {
    appendDaemonLog(logPath, `FATAL uncaughtException: ${err.stack ?? err.message}`);
    process.exit(1);
  });
  process.on("unhandledRejection", (reason) => {
    appendDaemonLog(logPath, `FATAL unhandledRejection: ${reason instanceof Error ? reason.stack ?? reason.message : String(reason)}`);
    process.exit(1);
  });
}

void main();
