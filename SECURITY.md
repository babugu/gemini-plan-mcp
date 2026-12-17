# Security Policy

## Security Model & Least-Privilege Guarantees

`gemini-plan-mcp` is designed as a **minimal-privilege planning bridge** between a remote LLM planner (such as Gemini Web Custom Connector) and your local repositories:

1. **Fixed 6-Tool Surface (5 Read-Only + 1 Restricted Plan Writer)**
   - No arbitrary shell execution, no arbitrary file writes, no file deletion, no network proxy tools.
   - `get_workspace_context`, `list_directory`, `read_file`, `search_files`, and `git_inspect` are strictly read-only (`readOnlyHint: true`, `destructiveHint: false`).
   - `write_plan` is restricted exclusively to `<workspace>/.handoff/tasks/<task>/PLAN.md` (max 256 KB, validated task slug `^[a-z0-9][a-z0-9_-]{0,47}$`, required 5-section template, atomic write with `.bak` backup, rejects symlinks/junctions across all directory levels, and blocks unmasked secret patterns).
2. **Strict Path, Symlink, and Sensitive-File Isolation**
   - Blocks UNC paths (`\\...`, `//...`), Windows extended device paths (`\\?\`, `\\.\`), drive-relative paths (`C:foo`), NTFS Alternate Data Streams (`:stream`), NUL bytes, Windows reserved device names (`CON`, `NUL`, `COM1`, etc.), and symlinks/NTFS junctions.
   - Refuses overly broad workspace roots (drive roots like `C:\`, Unix `/`, and the user's home directory).
   - Hard-denies sensitive segments including `.git`, `.logs`, `.aws`, `.ssh`, `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.p8`, `*.jks`, `*.keystore`, `*.ovpn`, `kubeconfig*`, `*.sqlite*`, `*.db`, `*.kdbx`, `credentials*.json`, `secrets.*`, `daemon.local.json`, `state.json`, `.npmrc`, `.pypirc`, and `.netrc`, plus per-workspace `denyPaths`.
   - Error messages from `resolveSafePath` never echo the server's `canonicalRoot` absolute path.
3. **Secret Shield (Outbound Masking & Inbound Write Blocking)**
   - Tool outputs and audit summaries are scrubbed via `maskSecrets` for common API keys, Bearer/Basic tokens, JWTs, PEM private keys, cookies, and credential assignments.
   - `write_plan` refuses to write any plan containing unmasked secret patterns.
4. **Hardened OAuth 2.1 with Default `/oauth/authorize` 403 Lock**
   - Pre-registered confidential client only (Dynamic Client Registration `/oauth/register` is disabled with `404`).
   - Enforces PKCE `S256`, Google official `redirect_uri` host allowlist, RFC 8707 `resource` audience binding, CSRF double-submit cookie, and per-IP + global PIN rate limiting.
   - **Daemon mode locks `/oauth/authorize` (`HTTP 403`) by default.** Existing refresh tokens keep working seamlessly, while no new OAuth consent flow can be initiated from the public internet.
   - To pair or re-authorize a connector, run the daemon temporarily in foreground `--unlock-auth` mode. Plaintext Owner PINs are printed **only to stdout** and are **never written to `.logs/daemon.log`**.

## Local Runtime Files — Never Commit or Share

The following files hold local machine paths, private URLs, OAuth hashes/tokens, or execution logs. They are gitignored by default and **must never be committed or uploaded**:

- `workspaces.json` (your real local workspace paths and `denyPaths`)
- `daemon.local.json` (your real public domain and SSH host alias)
- `profiles/PLANNER_PROFILE.local.md` (your personal planner charter overrides)
- `state.json` (OAuth client credentials hash, PIN hash, and active token records — stored in OS-private `%LOCALAPPDATA%\gemini-plan-mcp` or `~/.config/gemini-plan-mcp` with `0700`/`0600` permissions)
- `.logs/` (`daemon.log`, `audit.jsonl`, `oauth-diag.jsonl`)
- `.handoff/` (task plans and execution results)
- Any Google Drive folder IDs, share URLs, account emails, or OAuth tokens if you also use the optional Google Drive artifact bridge (never upload local runtime/secret files or unredacted screenshots/PDFs to a shared Drive folder).

Before pushing changes or opening a pull request, always run:

```bash
npm run check:privacy
```

## Reporting a Vulnerability

If you discover a security vulnerability in `gemini-plan-mcp`:

1. **Do not** open a public issue with exploit details or sensitive logs.
2. Report it privately via GitHub **Security Advisories** ("Report a vulnerability" in the repository's **Security** tab).
3. Include affected files/routes, reproduction steps, and potential impact. We aim to acknowledge reports promptly and coordinate a fix before public disclosure.
