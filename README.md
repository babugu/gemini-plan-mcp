# gemini-plan-mcp

English | [简体中文](README.zh-CN.md)

A **minimal-privilege local planning MCP server** (Node.js 22+ & TypeScript, OAuth 2.1 + stateless Streamable HTTP) that lets **Gemini Web** (via Official Custom Connector) safely read your local repositories and write structured, task-isolated execution plans to `<workspace>/.handoff/tasks/<task>/PLAN.md` for your local Coding Agent (**Antigravity**, **Cursor**, **Claude Code**, **Cline**, etc.) to execute.

---

## Architecture & Data Flow

```text
+-------------------------------------------------------------------+
|  Gemini Web (Official Custom Connector)                           |
|  - Discovers RFC 9728 / RFC 8414 metadata                         |
|  - Authenticates with OAuth 2.1 (PKCE S256 + Confidential Client) |
+---------------------------------+---------------------------------+
                                  | HTTPS (Bearer token)
                                  v
+-------------------------------------------------------------------+
|  Public Ingress (Choose One)                                      |
|  Option A: Cloudflare Named Tunnel (cloudflared -> 127.0.0.1:3847)|
|  Option B: VPS + Caddy TLS + Built-in SSH Reverse Tunnel          |
+---------------------------------+---------------------------------+
                                  | 127.0.0.1:3847
                                  v
+-------------------------------------------------------------------+
|  gemini-plan-mcp (Local Daemon, Stateless Streamable HTTP)        |
|  - /oauth/authorize LOCKED (HTTP 403) by default in daemon mode   |
|  - 5 Read-Only Tools + 1 Restricted write_plan                    |
|  - Path/Symlink/ADS Guard + Sensitive Deny + Secret Shield        |
+----------------+---------------------------------+----------------+
                 | Read-only inspection            | Write-only (validated)
                 v                                 v
      <workspace> codebase              <workspace>/.handoff/tasks/<task>/
      (filtered by denyPaths)             |- PLAN.md  (written by Gemini Web)
                                          +- RESULT.md (written by Local Agent)
                                                     ^
                                                     | Executes & verifies locally
                                        +------------+------------+
                                        | Local Coding Agent      |
                                        | Antigravity / Cursor /  |
                                        | Claude Code / Cline     |
                                        +-------------------------+
```

---

## Exposed Tools (6 Fixed Tools) & Security Baseline

| Tool | Annotations | Purpose & Guardrails |
| :--- | :--- | :--- |
| `get_workspace_context` | `readOnlyHint: true` | Loads planner charter, workspace aliases, active `.handoff/tasks/*` index, and project docs. Omit `task` to list active tasks without cross-task leakage; pass `task` to reserve 4 KB specifically for that task's `PLAN.md` and `RESULT.md`. |
| `list_directory` | `readOnlyHint: true` | Lists workspace files/directories while skipping `.git`, `.logs`, `node_modules`, `.venv`, symlinks, sensitive files, and `denyPaths`. |
| `read_file` | `readOnlyHint: true` | Reads UTF-8 text files (256 KB per call, UTF-8 boundary-safe truncation, automatic Secret Shield masking). |
| `search_files` | `readOnlyHint: true` | Searches code (literal case-insensitive by default; regex length & nested-quantifier ReDoS protection; skips sensitive files & `denyPaths`; masks secrets). |
| `git_inspect` | `readOnlyHint: true` | Read-only `status`, `diff`, `log`, `branch` with hooks, `fsmonitor`, external diff, and local repo filters neutralized. |
| `write_plan` | `readOnlyHint: false`, `destructiveHint: false` | Writes **exclusively** to `<workspace>/.handoff/tasks/<task>/PLAN.md` (256 KB max). Requires explicit `workspace` (in multi-workspace mode), valid `task` slug (`^[a-z0-9][a-z0-9_-]{0,47}$`), all 5 required template sections (English or Chinese), zero unmasked secrets, real non-symlink directories, and atomic write with `.bak` backup. |

### Security Highlights
- **Default `/oauth/authorize` 403 Lock**: Daemon mode blocks new OAuth consent attempts on the public internet while keeping token refresh active. Plaintext Owner PINs in `--unlock-auth` mode are printed **only to stdout** and never persisted to `.logs/daemon.log`.
- **No Dynamic Client Registration**: `/oauth/register` returns `404`; only the pre-registered confidential client is accepted.
- **Zero Absolute Path Leakage**: `resolveSafePath` errors return relative or caller-supplied paths rather than revealing host drive letters, usernames, or `canonicalRoot`.
- **Broad Root Protection**: Refuses drive roots (`C:\`), Unix `/`, and the user home directory (`os.homedir()`).
- See [SECURITY.md](SECURITY.md) for the full threat model and operational checklist.

---

## 3-Minute Quick Start

### 1. Prerequisites & Install
- **Node.js 22+** (Node.js 24+ runs `.ts` natively with `node src/daemon.ts` and `node --test`)
- **Git** (optional: `rg` / ripgrep for faster `search_files`)

```bash
git clone https://github.com/babugu/gemini-plan-mcp.git
cd gemini-plan-mcp
npm ci
```

### 2. Create Local Private Configs (Gitignored)

Copy the tracked example templates to your local gitignored files:

```bash
cp workspaces.example.json workspaces.json
cp daemon.example.json daemon.local.json
# Optional: customize your personal planner charter
cp profiles/PLANNER_PROFILE.example.md profiles/PLANNER_PROFILE.local.md
```

Edit `workspaces.json` with your real local project directories (and optional `denyPaths`):

```json
{
  "default": "my-app",
  "workspaces": {
    "my-app": "C:\\Projects\\my-app",
    "backend-api": "/path/to/backend-api"
  },
  "denyPaths": {
    "my-app": [".local-secrets", "private-notes"]
  }
}
```

### 3. Expose `127.0.0.1:3847` Over HTTPS (Choose Option A or Option B)

#### Option A: Cloudflare Tunnel (Recommended, No VPS Required)
1. Create a Cloudflare Named Tunnel pointing `https://plan.example.com` -> `http://127.0.0.1:3847`.
2. In `daemon.local.json`, set `"noTunnel": true` and `"sshHost": ""`:
   ```json
   {
     "port": 3847,
     "publicUrl": "https://plan.example.com",
     "sshHost": "",
     "noTunnel": true
   }
   ```
3. Start the daemon (cross-platform):
   ```bash
   node src/daemon.ts --no-tunnel
   ```

#### Option B: Self-Hosted VPS + Caddy + Built-in SSH Reverse Tunnel
1. Configure a passwordless SSH alias (e.g., `your-vps`) in `~/.ssh/config`.
2. Configure Caddy on your VPS with a strict route allowlist and body cap:
   ```caddyfile
   plan.example.com {
       request_body {
           max_size 512KB
       }

       @allowed {
           path /healthz /.well-known/* /oauth/* /mcp
       }

       handle @allowed {
           reverse_proxy 127.0.0.1:3847 {
               header_up X-Real-IP {remote_host}
           }
       }

       handle {
           respond "Not Found" 404
       }
   }
   ```
3. Set `publicUrl` and `sshHost` in `daemon.local.json` (or via `GPM_PUBLIC_URL` / `GPM_SSH_HOST`), then start:
   ```bash
   # Linux / macOS / Windows
   node src/daemon.ts
   ```
   On Windows, you can also register a background logon task with `manage-daemon.ps1`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 install
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 status
   ```

### 4. Pair with Gemini Web Custom Connector
1. Start a temporary foreground unlock session so `/oauth/authorize` accepts consent and prints your **Client ID / Client Secret** (first run) and **Owner PIN** (stdout only):
   ```bash
   # Cross-platform
   node src/daemon.ts --unlock-auth

   # Or on Windows via manage-daemon.ps1
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 unlock-auth
   ```
2. In Gemini Web Custom Connector settings, enter:
   - Server URL: `https://plan.example.com/mcp`
   - OAuth Client ID & Client Secret printed in the terminal
3. Complete the consent screen using the one-time **Owner PIN** shown in stdout.
4. Press `Ctrl+C` to stop the unlocked session, then start normal daemon mode (`node src/daemon.ts` or `manage-daemon.ps1 start`) so `/oauth/authorize` returns `403 Forbidden`.

---

## Configuration Precedence & Three-Layer Privacy Isolation

`src/daemon.ts`, `manage-daemon.ps1`, and `start-plan.ps1` resolve configuration in strict precedence order:

```text
CLI flags  >  Environment variables (GPM_PUBLIC_URL, GPM_SSH_HOST, GPM_PORT, GPM_NO_TUNNEL)  >  daemon.local.json
```

Privacy is isolated across three layers:
1. **Tracked Templates (Safe for Git)**: `workspaces.example.json`, `daemon.example.json`, `profiles/PLANNER_PROFILE.example.md`.
2. **Gitignored Local Overrides**: `workspaces.json`, `daemon.local.json`, `profiles/PLANNER_PROFILE.local.md`, `.logs/`, `.handoff/`.
3. **OS-Private OAuth State**: `state.json` and `daemon.pid` live outside the repo in `%LOCALAPPDATA%\gemini-plan-mcp` (Windows) or `~/.config/gemini-plan-mcp` (macOS/Linux) with `0700`/`0600` permissions.

---

## Bilingual 5-Section Plan Format

`write_plan` accepts either English or Chinese headings for all 5 required sections:

1. `Goals & Constraints` / `目标与约束`
2. `Files & Changes` / `涉及文件`
3. `Implementation Steps` / `分步实施`
4. `Risks & Rollback` / `风险与回滚`
5. `Verification` / `本地验收`

---

## Optional Companion Channel: Google Drive Artifact Bridge

Because `gemini-plan-mcp` is intentionally **text-only** (`read_file` rejects binary files and caps reads at 256 KB, while `write_plan` writes only Markdown plans), you can pair it with a dedicated **Google Drive** exchange folder to pass binary or large artifacts between **Gemini Web** (native Drive integration) and your local Coding Agent (e.g., **Antigravity** with the Google Drive plugin, or any agent using a Drive MCP/CLI):

| Channel | Scope | Typical Payloads |
| :--- | :--- | :--- |
| **`gemini-plan-mcp`** (Code & Plan Plane) | Live read-only repo inspection + task-isolated plan write-back | Source code, `git_inspect` diffs, `.handoff/tasks/<task>/PLAN.md` & `RESULT.md` |
| **Google Drive Bridge** (Optional Artifact Plane) | Asynchronous binary / rich-media exchange via a dedicated folder (e.g., `Agent-Handoff/<project>/`) | UI screenshots, design mockups, PDFs, diagrams, spreadsheets, large logs |

### Sanitization & Privacy Rules for the Drive Channel
- **Dedicated folder only**: Scope uploads/reads to a single exchange folder (e.g., `Agent-Handoff/<project>/`); never expose your entire Drive root.
- **No runtime or secret files**: Never upload `.env*`, `workspaces.json`, `daemon.local.json`, `state.json`, `.logs/`, private keys, tokens, or unredacted terminal screenshots.
- **Scrub metadata before upload**: Strip EXIF/GPS/XMP metadata from images and personal author/path metadata from PDFs before placing them in the exchange folder.
- **Keep Drive identifiers out of Git**: Never commit real Google Drive folder IDs, share URLs, account emails, or OAuth tokens into repositories — use `<drive-folder-id>` placeholders in docs and configs.

---

## Local Verification & Privacy Pre-Flight Check

```bash
npm run typecheck
npm test
npm run check:privacy
```

`npm run check:privacy` scans candidate repository files for forbidden local runtime files, real Windows/Unix user paths, real emails/IPv4 addresses, non-`registry.npmjs.org` lockfile URLs, and unmasked secrets. You can also pass extra private terms locally via `GPM_PRIVACY_DENYLIST="term1,term2" npm run check:privacy`.

---

## Acknowledgements

The OAuth 2.1 metadata/redirect/PKCE compatibility contract, stateless Streamable HTTP lifecycle, and read-only Git inspection hardening in `gemini-plan-mcp` were distilled from and inspired by upstream [`gemination`](PROTOCOL_NOTES.md) (documented in [PROTOCOL_NOTES.md](PROTOCOL_NOTES.md)).

## License

[MIT](LICENSE)
