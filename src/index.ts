import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalizeExistingRoot } from "./guard.ts";
import { OAuthService, type DiagnosticLogEntry } from "./oauth.ts";
import { appendJsonl, defaultAuditPath, startPlanHttpServer } from "./server.ts";

function defaultStateDir(): string {
  if (process.platform === "win32") {
    return join(process.env.LOCALAPPDATA?.trim() || join(process.env.USERPROFILE ?? ".", "AppData", "Local"), "gemini-plan-mcp");
  }
  return join(process.env.HOME ?? ".", ".config", "gemini-plan-mcp");
}

function parseArgs(argv: string[]) {
  let root = "";
  let publicUrl = "";
  let port = 3847;
  let stateDir = defaultStateDir();
  let profileFile = "";
  let focusFile = "";
  let trustProxy = false;
  let resetCredentials = false;
  let revokeAll = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root" && argv[i + 1]) root = argv[++i]!;
    else if (arg === "--public-url" && argv[i + 1]) publicUrl = argv[++i]!;
    else if (arg === "--port" && argv[i + 1]) port = Number(argv[++i]);
    else if (arg === "--state-dir" && argv[i + 1]) stateDir = resolve(argv[++i]!);
    else if (arg === "--profile-file" && argv[i + 1]) profileFile = resolve(argv[++i]!);
    else if (arg === "--focus-file" && argv[i + 1]) focusFile = resolve(argv[++i]!);
    else if (arg === "--trust-proxy") trustProxy = true;
    else if (arg === "--reset-credentials") resetCredentials = true;
    else if (arg === "--revoke-all") revokeAll = true;
    else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node src/index.ts --root <abs-path> [--public-url https://...] [--port 3847] [--state-dir <dir>] [--profile-file <path>] [--focus-file <path>] [--trust-proxy] [--reset-credentials] [--revoke-all]");
      process.exit(0);
    }
  }
  return { root, publicUrl, port, stateDir, profileFile, focusFile, trustProxy, resetCredentials, revokeAll };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const projectDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const auditLogPath = defaultAuditPath(projectDir);
  const publicBaseUrl = (args.publicUrl || `http://127.0.0.1:${args.port}`).replace(/\/+$/, "");

  const onDiagnostic = (entry: DiagnosticLogEntry) => {
    console.log(`[oauth-diag] ${entry.method} ${entry.path} -> ${entry.status}${entry.reason ? ` (${entry.reason})` : ""} query=${JSON.stringify(entry.queryKeys)}${entry.bodyKeys ? ` body=${JSON.stringify(entry.bodyKeys)}` : ""}`);
    appendJsonl(join(projectDir, ".logs", "oauth-diag.jsonl"), entry);
  };

  const oauth = new OAuthService({
    stateDir: args.stateDir,
    publicBaseUrl,
    trustProxy: args.trustProxy,
    onDiagnostic,
    onPinRotated: (newPin) => console.log(`[gemini-plan-mcp] New Owner PIN (rotated): ${newPin}`),
  });

  if (args.resetCredentials) {
    const creds = oauth.resetCredentials();
    console.log("[gemini-plan-mcp] Reset pre-registered OAuth client (shown ONCE):");
    console.log(`  Client ID:     ${creds.clientId}`);
    console.log(`  Client Secret: ${creds.clientSecret}`);
    if (!args.root) return;
  }
  if (args.revokeAll) {
    console.log(`[gemini-plan-mcp] Revoked ${oauth.revokeAllTokens()} token(s).`);
    if (!args.root) return;
  }
  if (!args.root) {
    console.error("Error: --root <abs-path> is required.");
    process.exit(1);
  }
  if (!Number.isInteger(args.port) || args.port < 1 || args.port > 65535) {
    console.error("Error: invalid --port.");
    process.exit(1);
  }

  const canonicalRoot = canonicalizeExistingRoot(args.root);
  const localProfile = join(projectDir, "profiles", "PLANNER_PROFILE.local.md");
  const exampleProfile = join(projectDir, "profiles", "PLANNER_PROFILE.example.md");
  const profileFile = args.profileFile || (existsSync(localProfile) ? localProfile : exampleProfile);
  const handle = await startPlanHttpServer({
    port: args.port,
    canonicalRoot,
    oauth,
    auditLogPath,
    profileFile,
    ...(args.focusFile ? { focusFile: args.focusFile } : {}),
  });

  console.log(`[gemini-plan-mcp] Listening on http://127.0.0.1:${handle.port}`);
  console.log(`[gemini-plan-mcp] Public URL:   ${publicBaseUrl}/mcp`);
  console.log(`[gemini-plan-mcp] Workspace:    ${canonicalRoot}`);
  console.log(`[gemini-plan-mcp] Owner PIN:    ${oauth.getLatestPin()}`);

  const shutdown = async () => {
    await handle.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

void main();
