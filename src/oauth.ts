import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";

const ALLOWED_REDIRECT_HOSTS = new Set([
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "oauth-redirect-test.googleusercontent.com",
  "vertexaisearch.cloud.google.com",
]);
const ALLOWED_SCOPES = new Set(["mcp:tools", "offline_access"]);
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CSRF_TTL_MS = 10 * 60 * 1000;
const PIN_WINDOW_MS = 5 * 60 * 1000;
const PIN_IP_MAX = 5;
const PIN_GLOBAL_MAX = 25;
const MAX_STATE_BYTES = 16_384;
const PIN_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export interface DiagnosticLogEntry {
  ts: string;
  method: string;
  path: string;
  queryKeys: string[];
  bodyKeys?: string[];
  status: number;
  reason?: string;
}

interface TokenRecord {
  kind: "access" | "refresh";
  clientId: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  revoked: boolean;
  pairedAccessHash?: string;
}

interface PersistedState {
  version: 1;
  clientId: string;
  clientSecretHash: string;
  pinSalt: string;
  pinHash: string;
  tokens: Record<string, TokenRecord>;
}

interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  used: boolean;
}

export interface OAuthOptions {
  stateDir: string;
  publicBaseUrl: string;
  trustProxy: boolean;
  lockAuthorize?: boolean;
  onDiagnostic?: (entry: DiagnosticLogEntry) => void;
  onPinRotated?: (newPin: string) => void;
}

function sha256Hex(v: string): string {
  return createHash("sha256").update(v, "utf8").digest("hex");
}

function sha256Base64Url(v: string): string {
  return createHash("sha256").update(v, "utf8").digest("base64url");
}

function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

function safeEqualUtf8(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function safeEqualHex(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || aHex.length === 0) return false;
  return timingSafeEqual(Buffer.from(aHex, "hex"), Buffer.from(bHex, "hex"));
}

function generatePin(): string {
  const bytes = randomBytes(12);
  let out = "";
  for (let i = 0; i < 12; i += 1) out += PIN_ALPHABET[bytes[i]! % PIN_ALPHABET.length];
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}`;
}

function hashPin(pin: string): { pinSalt: string; pinHash: string } {
  const pinSalt = randomBytes(16).toString("hex");
  const pinHash = scryptSync(pin.trim().toUpperCase(), pinSalt, 32).toString("hex");
  return { pinSalt, pinHash };
}

function escapeHtml(v: string): string {
  return v.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

export function normalizeResource(value: string): string {
  try {
    const u = new URL(value.trim());
    u.hash = "";
    const p = u.pathname.replace(/\/+$/, "") || "/";
    u.pathname = p === "/" ? "" : p;
    return u.toString().replace(/\/$/, "");
  } catch {
    return value.trim().replace(/\/+$/, "");
  }
}

export function isRedirectUriAllowed(raw: string): boolean {
  if (!raw || raw.length > 2048) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" || u.hash || u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (!ALLOWED_REDIRECT_HOSTS.has(host)) return false;
  if (host === "vertexaisearch.cloud.google.com") {
    return u.pathname === "/oauth-redirect" || u.pathname.startsWith("/oauth-redirect/");
  }
  return u.pathname.startsWith("/r/") || u.pathname.startsWith("/a/");
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

export function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    ...headers,
  });
  res.end(payload);
}

export class OAuthService {
  private readonly statePath: string;
  private readonly opts: OAuthOptions;
  private state: PersistedState;
  private stateMtimeMs = 0;
  private currentPinPlain?: string;
  private readonly authCodes = new Map<string, AuthCodeRecord>();
  private readonly csrfNonces = new Map<string, number>();
  private readonly ipFailures = new Map<string, number[]>();
  private globalFailures: number[] = [];

  constructor(opts: OAuthOptions) {
    this.opts = { ...opts, publicBaseUrl: opts.publicBaseUrl.replace(/\/+$/, "") };
    mkdirSync(this.opts.stateDir, { recursive: true, mode: 0o700 });
    this.statePath = join(this.opts.stateDir, "state.json");
    this.state = this.loadOrInitState();
  }

  private persist(): void {
    const now = Date.now();
    for (const [h, t] of Object.entries(this.state.tokens)) {
      if (t.revoked || t.expiresAt <= now) delete this.state.tokens[h];
    }
    const tmp = `${this.statePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(this.state, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(tmp, this.statePath);
    try {
      this.stateMtimeMs = statSync(this.statePath).mtimeMs;
    } catch { /* ignore */ }
  }

  private syncStateIfChanged(): void {
    try {
      const mtime = statSync(this.statePath).mtimeMs;
      if (mtime !== this.stateMtimeMs) {
        this.state = JSON.parse(readFileSync(this.statePath, "utf8")) as PersistedState;
        this.stateMtimeMs = mtime;
      }
    } catch { /* ignore */ }
  }

  private loadOrInitState(): PersistedState {
    if (existsSync(this.statePath)) {
      const parsed = JSON.parse(readFileSync(this.statePath, "utf8")) as PersistedState;
      const pin = generatePin();
      const { pinSalt, pinHash } = hashPin(pin);
      parsed.pinSalt = pinSalt;
      parsed.pinHash = pinHash;
      this.currentPinPlain = pin;
      this.state = parsed;
      this.persist();
      return parsed;
    }
    const clientId = `gpm_${randomBytes(12).toString("hex")}`;
    const clientSecret = `gpms_${randomToken(24)}`;
    const pin = generatePin();
    const { pinSalt, pinHash } = hashPin(pin);
    this.currentPinPlain = pin;
    this.state = {
      version: 1,
      clientId,
      clientSecretHash: sha256Hex(clientSecret),
      pinSalt,
      pinHash,
      tokens: {},
    };
    this.persist();
    console.log("[gemini-plan-mcp] Initialized pre-registered OAuth confidential client (shown ONCE):");
    console.log(`  Client ID:     ${clientId}`);
    console.log(`  Client Secret: ${clientSecret}`);
    return this.state;
  }

  resetCredentials(): { clientId: string; clientSecret: string } {
    const clientId = `gpm_${randomBytes(12).toString("hex")}`;
    const clientSecret = `gpms_${randomToken(24)}`;
    this.state.clientId = clientId;
    this.state.clientSecretHash = sha256Hex(clientSecret);
    this.state.tokens = {};
    this.authCodes.clear();
    this.persist();
    return { clientId, clientSecret };
  }

  revokeAllTokens(): number {
    const count = Object.keys(this.state.tokens).length;
    this.state.tokens = {};
    this.authCodes.clear();
    this.persist();
    return count;
  }

  getLatestPin(): string | undefined {
    return this.currentPinPlain;
  }

  rotatePin(): string {
    const pin = generatePin();
    const { pinSalt, pinHash } = hashPin(pin);
    this.state.pinSalt = pinSalt;
    this.state.pinHash = pinHash;
    this.currentPinPlain = pin;
    this.persist();
    this.opts.onPinRotated?.(pin);
    return pin;
  }

  private diag(req: IncomingMessage, url: URL, status: number, reason?: string, bodyKeys?: string[]): void {
    this.opts.onDiagnostic?.({
      ts: new Date().toISOString(),
      method: req.method ?? "GET",
      path: url.pathname,
      queryKeys: [...new Set(url.searchParams.keys())],
      ...(bodyKeys ? { bodyKeys } : {}),
      status,
      ...(reason ? { reason } : {}),
    });
  }

  private getClientIp(req: IncomingMessage): string {
    if (this.opts.trustProxy) {
      const cfIp = req.headers["cf-connecting-ip"];
      if (typeof cfIp === "string" && cfIp.trim()) return cfIp.trim();
      const realIp = req.headers["x-real-ip"];
      if (typeof realIp === "string" && realIp.trim()) return realIp.trim();
    }
    return req.socket.remoteAddress ?? "127.0.0.1";
  }

  private isRateLimited(ip: string, now: number): boolean {
    this.globalFailures = this.globalFailures.filter((t) => now - t < PIN_WINDOW_MS);
    if (this.globalFailures.length >= PIN_GLOBAL_MAX) return true;
    const list = (this.ipFailures.get(ip) ?? []).filter((t) => now - t < PIN_WINDOW_MS);
    this.ipFailures.set(ip, list);
    return list.length >= PIN_IP_MAX;
  }

  private recordFailure(ip: string, now: number): void {
    this.globalFailures.push(now);
    if (!this.ipFailures.has(ip) && this.ipFailures.size >= 1024) {
      for (const [k, list] of this.ipFailures) {
        const fresh = list.filter((t) => now - t < PIN_WINDOW_MS);
        if (fresh.length === 0) this.ipFailures.delete(k);
        else this.ipFailures.set(k, fresh);
      }
      if (this.ipFailures.size >= 1024) {
        const oldestKey = this.ipFailures.keys().next().value;
        if (oldestKey !== undefined) this.ipFailures.delete(oldestKey);
      }
    }
    const list = (this.ipFailures.get(ip) ?? []).filter((t) => now - t < PIN_WINDOW_MS);
    list.push(now);
    this.ipFailures.set(ip, list);
  }

  private isResourceAcceptable(resource: string | null): boolean {
    if (!resource) return true;
    const norm = normalizeResource(resource);
    const base = normalizeResource(this.opts.publicBaseUrl);
    return norm === base || norm === `${base}/mcp`;
  }

  handleWellKnown(req: IncomingMessage, res: ServerResponse, url: URL): boolean {
    const p = url.pathname;
    if (req.method === "GET" && (p === "/.well-known/oauth-protected-resource" || p === "/.well-known/oauth-protected-resource/mcp")) {
      this.diag(req, url, 200);
      sendJson(res, 200, {
        resource: `${this.opts.publicBaseUrl}/mcp`,
        authorization_servers: [this.opts.publicBaseUrl],
        bearer_methods_supported: ["header"],
        scopes_supported: [...ALLOWED_SCOPES],
      });
      return true;
    }
    if (
      req.method === "GET"
      && (p === "/.well-known/oauth-authorization-server"
        || p === "/.well-known/oauth-authorization-server/mcp"
        || p === "/.well-known/openid-configuration")
    ) {
      this.diag(req, url, 200);
      sendJson(res, 200, {
        issuer: this.opts.publicBaseUrl,
        authorization_endpoint: `${this.opts.publicBaseUrl}/oauth/authorize`,
        token_endpoint: `${this.opts.publicBaseUrl}/oauth/token`,
        revocation_endpoint: `${this.opts.publicBaseUrl}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
        scopes_supported: [...ALLOWED_SCOPES],
      });
      return true;
    }
    return false;
  }

  private validateAuthorize(params: Record<string, string | null>) {
    if (params.client_id !== this.state.clientId) return { ok: false as const, err: "invalid_client", msg: "Unknown client_id" };
    if (params.response_type !== "code") return { ok: false as const, err: "unsupported_response_type", msg: "Only code is supported" };
    if (!params.redirect_uri || !isRedirectUriAllowed(params.redirect_uri)) {
      return { ok: false as const, err: "invalid_request", msg: "Disallowed redirect_uri" };
    }
    if (!params.code_challenge || params.code_challenge_method !== "S256") {
      return { ok: false as const, err: "invalid_request", msg: "PKCE S256 is required" };
    }
    if (!this.isResourceAcceptable(params.resource)) {
      return { ok: false as const, err: "invalid_target", msg: "Invalid resource" };
    }
    if (params.state && Buffer.byteLength(params.state, "utf8") > MAX_STATE_BYTES) {
      return { ok: false as const, err: "invalid_request", msg: "state too large" };
    }
    const scopes = (params.scope ?? "mcp:tools").split(/\s+/).filter(Boolean);
    if (scopes.length === 0 || scopes.some((s) => !ALLOWED_SCOPES.has(s))) {
      return { ok: false as const, err: "invalid_scope", msg: "Unsupported scope" };
    }
    return {
      ok: true as const,
      clientId: params.client_id,
      redirectUri: params.redirect_uri,
      codeChallenge: params.code_challenge,
      scopes,
      state: params.state ?? undefined,
      resource: params.resource ? normalizeResource(params.resource) : `${normalizeResource(this.opts.publicBaseUrl)}/mcp`,
    };
  }

  private renderConsent(res: ServerResponse, fields: Record<string, string | undefined>, csrf: string, status = 200, errorMsg?: string): void {
    const hidden = Object.entries(fields)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v!)}">`)
      .join("\n");
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Authorize gemini-plan-mcp</title></head>
<body style="font-family:sans-serif;max-width:460px;margin:40px auto;padding:16px">
<h2>Authorize Local Planning MCP</h2>
<p>Redirect: <code>${escapeHtml(fields.redirect_uri ?? "")}</code></p>
${errorMsg ? `<p style="color:#b91c1c">${escapeHtml(errorMsg)}</p>` : ""}
<form method="post" action="/oauth/authorize">
${hidden}
<input type="hidden" name="csrf_nonce" value="${escapeHtml(csrf)}">
<label>Owner PIN: <input type="password" name="pin" autocomplete="one-time-code" autofocus></label><br><br>
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form></body></html>`;
    const secureFlag = this.opts.trustProxy || this.opts.publicBaseUrl.startsWith("https://") ? "; Secure" : "";
    const redirectOrigin = fields.redirect_uri ? new URL(fields.redirect_uri).origin : "";
    const formAction = redirectOrigin ? `'self' ${redirectOrigin} https:` : "'self' https:";
    res.writeHead(status, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action ${formAction}`,
      "Set-Cookie": `gpm_csrf=${csrf}; Path=/oauth/authorize; HttpOnly; SameSite=Lax${secureFlag}`,
    });
    res.end(html);
  }

  private issueCsrfNonce(): string {
    const now = Date.now();
    for (const [k, exp] of this.csrfNonces) if (exp <= now) this.csrfNonces.delete(k);
    const nonce = randomToken(18);
    this.csrfNonces.set(nonce, now + CSRF_TTL_MS);
    return nonce;
  }

  handleAuthorizeGet(req: IncomingMessage, res: ServerResponse, url: URL): void {
    if (this.opts.lockAuthorize) {
      this.diag(req, url, 403, "authorization_locked");
      sendJson(res, 403, { error: "authorization_locked", error_description: "OAuth authorization endpoint is locked in daemon mode" });
      return;
    }
    const sp = url.searchParams;
    const v = this.validateAuthorize({
      client_id: sp.get("client_id"),
      response_type: sp.get("response_type"),
      redirect_uri: sp.get("redirect_uri"),
      code_challenge: sp.get("code_challenge"),
      code_challenge_method: sp.get("code_challenge_method"),
      scope: sp.get("scope"),
      state: sp.get("state"),
      resource: sp.get("resource"),
    });
    if (!v.ok) {
      this.diag(req, url, 400, v.msg);
      sendJson(res, 400, { error: v.err, error_description: v.msg });
      return;
    }
    const csrf = this.issueCsrfNonce();
    this.diag(req, url, 200);
    this.renderConsent(res, {
      response_type: "code",
      client_id: v.clientId,
      redirect_uri: v.redirectUri,
      code_challenge: v.codeChallenge,
      code_challenge_method: "S256",
      scope: v.scopes.join(" "),
      state: v.state,
      resource: sp.get("resource") ?? undefined,
    }, csrf);
  }

  handleAuthorizePost(req: IncomingMessage, res: ServerResponse, url: URL, rawBody: string): void {
    if (this.opts.lockAuthorize) {
      this.diag(req, url, 403, "authorization_locked");
      sendJson(res, 403, { error: "authorization_locked", error_description: "OAuth authorization endpoint is locked in daemon mode" });
      return;
    }
    const params = new URLSearchParams(rawBody);
    const bodyKeys = [...new Set(params.keys())];
    const v = this.validateAuthorize({
      client_id: params.get("client_id"),
      response_type: params.get("response_type"),
      redirect_uri: params.get("redirect_uri"),
      code_challenge: params.get("code_challenge"),
      code_challenge_method: params.get("code_challenge_method"),
      scope: params.get("scope"),
      state: params.get("state"),
      resource: params.get("resource"),
    });
    if (!v.ok) {
      this.diag(req, url, 400, v.msg, bodyKeys);
      sendJson(res, 400, { error: v.err, error_description: v.msg });
      return;
    }

    const nonce = params.get("csrf_nonce") ?? "";
    const cookieNonce = parseCookies(req.headers.cookie).gpm_csrf ?? "";
    const expiry = this.csrfNonces.get(nonce);
    if (!nonce || !safeEqualUtf8(nonce, cookieNonce) || !expiry || expiry <= Date.now()) {
      this.diag(req, url, 403, "Invalid CSRF nonce", bodyKeys);
      sendJson(res, 403, { error: "invalid_request", error_description: "Invalid or expired CSRF token" });
      return;
    }
    this.csrfNonces.delete(nonce);

    if (params.get("decision") === "deny") {
      const target = new URL(v.redirectUri);
      target.searchParams.set("error", "access_denied");
      if (v.state) target.searchParams.set("state", v.state);
      this.diag(req, url, 302, "user_denied", bodyKeys);
      res.writeHead(302, { Location: target.toString(), "Cache-Control": "no-store" });
      res.end();
      return;
    }

    const safeRerenderFields = (vData: typeof v): Record<string, string | undefined> => ({
      response_type: "code",
      client_id: vData.clientId,
      redirect_uri: vData.redirectUri,
      code_challenge: vData.codeChallenge,
      code_challenge_method: "S256",
      scope: vData.scopes.join(" "),
      state: vData.state,
      resource: params.get("resource") ?? undefined,
    });

    const ip = this.getClientIp(req);
    const now = Date.now();
    if (this.isRateLimited(ip, now)) {
      this.diag(req, url, 429, "PIN rate limit exceeded", bodyKeys);
      this.renderConsent(res, safeRerenderFields(v), this.issueCsrfNonce(), 429, "Too many failed PIN attempts.");
      return;
    }

    const pinInput = (params.get("pin") ?? "").trim().toUpperCase();
    const derived = pinInput ? scryptSync(pinInput, this.state.pinSalt, 32).toString("hex") : "";
    if (!pinInput || !safeEqualHex(derived, this.state.pinHash)) {
      this.recordFailure(ip, now);
      this.diag(req, url, 401, "Invalid PIN", bodyKeys);
      this.renderConsent(res, safeRerenderFields(v), this.issueCsrfNonce(), 401, "Invalid owner PIN.");
      return;
    }

    this.ipFailures.delete(ip);
    this.rotatePin();
    const code = randomToken(32);
    this.authCodes.set(sha256Hex(code), {
      clientId: v.clientId,
      redirectUri: v.redirectUri,
      codeChallenge: v.codeChallenge,
      scopes: v.scopes,
      resource: v.resource,
      expiresAt: now + AUTH_CODE_TTL_MS,
      used: false,
    });
    const target = new URL(v.redirectUri);
    target.searchParams.set("code", code);
    if (v.state) target.searchParams.set("state", v.state);
    this.diag(req, url, 302, "approved", bodyKeys);
    res.writeHead(302, { Location: target.toString(), "Cache-Control": "no-store" });
    res.end();
  }

  private parseBodyParams(req: IncomingMessage, rawBody: string): Record<string, string> {
    const ct = (req.headers["content-type"] ?? "").toLowerCase();
    if (ct.includes("application/json")) {
      const parsed = JSON.parse(rawBody) as Record<string, unknown>;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) if (typeof v === "string") out[k] = v;
      return out;
    }
    return Object.fromEntries(new URLSearchParams(rawBody).entries());
  }

  private authenticateClient(req: IncomingMessage, fields: Record<string, string>): boolean {
    let cid = fields.client_id;
    let csec = fields.client_secret;
    const auth = req.headers.authorization;
    if (auth && auth.toLowerCase().startsWith("basic ")) {
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
        const idx = decoded.indexOf(":");
        if (idx !== -1) {
          cid = decodeURIComponent(decoded.slice(0, idx));
          csec = decodeURIComponent(decoded.slice(idx + 1));
        }
      } catch {
        return false;
      }
    }
    return cid === this.state.clientId && Boolean(csec) && safeEqualHex(sha256Hex(csec!), this.state.clientSecretHash);
  }

  private issueTokens(scopes: string[], resource: string) {
    const now = Date.now();
    const accessToken = `gma_${randomToken(32)}`;
    const refreshToken = `gmr_${randomToken(32)}`;
    const accessHash = sha256Hex(accessToken);
    this.state.tokens[accessHash] = { kind: "access", clientId: this.state.clientId, scopes, resource, expiresAt: now + ACCESS_TOKEN_TTL_MS, revoked: false };
    this.state.tokens[sha256Hex(refreshToken)] = { kind: "refresh", clientId: this.state.clientId, scopes, resource, expiresAt: now + REFRESH_TOKEN_TTL_MS, revoked: false, pairedAccessHash: accessHash };
    this.persist();
    return { access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TOKEN_TTL_MS / 1000, refresh_token: refreshToken, scope: scopes.join(" ") };
  }

  handleToken(req: IncomingMessage, res: ServerResponse, url: URL, rawBody: string): void {
    this.syncStateIfChanged();
    let fields: Record<string, string>;
    try {
      fields = this.parseBodyParams(req, rawBody);
    } catch {
      this.diag(req, url, 400, "Malformed body");
      sendJson(res, 400, { error: "invalid_request", error_description: "Malformed body" });
      return;
    }
    const keys = Object.keys(fields);
    if (!this.authenticateClient(req, fields)) {
      this.diag(req, url, 401, "Invalid client credentials", keys);
      sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client credentials" });
      return;
    }
    if (fields.grant_type === "authorization_code") {
      const code = fields.code ?? "";
      const rec = this.authCodes.get(sha256Hex(code));
      this.authCodes.delete(sha256Hex(code));
      if (!rec || rec.used || rec.expiresAt <= Date.now()) {
        this.diag(req, url, 400, "Invalid or expired code", keys);
        sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired authorization code" });
        return;
      }
      rec.used = true;
      if (fields.redirect_uri !== rec.redirectUri) {
        this.diag(req, url, 400, "redirect_uri mismatch", keys);
        sendJson(res, 400, { error: "invalid_grant", error_description: "redirect_uri mismatch" });
        return;
      }
      if (!fields.code_verifier || !safeEqualUtf8(sha256Base64Url(fields.code_verifier), rec.codeChallenge)) {
        this.diag(req, url, 400, "PKCE verification failed", keys);
        sendJson(res, 400, { error: "invalid_grant", error_description: "PKCE verification failed" });
        return;
      }
      if (fields.resource && normalizeResource(fields.resource) !== rec.resource) {
        this.diag(req, url, 400, "resource mismatch", keys);
        sendJson(res, 400, { error: "invalid_target", error_description: "Resource mismatch" });
        return;
      }
      this.diag(req, url, 200, "token_issued", keys);
      sendJson(res, 200, this.issueTokens(rec.scopes, rec.resource));
      return;
    }
    if (fields.grant_type === "refresh_token") {
      const hash = sha256Hex(fields.refresh_token ?? "");
      const rec = this.state.tokens[hash];
      if (!rec || rec.kind !== "refresh" || rec.revoked || rec.expiresAt <= Date.now()) {
        this.diag(req, url, 400, "Invalid refresh_token", keys);
        sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid refresh token" });
        return;
      }
      rec.revoked = true;
      if (rec.pairedAccessHash && this.state.tokens[rec.pairedAccessHash]) this.state.tokens[rec.pairedAccessHash]!.revoked = true;
      delete this.state.tokens[hash];
      this.diag(req, url, 200, "token_refreshed", keys);
      sendJson(res, 200, this.issueTokens(rec.scopes, rec.resource));
      return;
    }
    this.diag(req, url, 400, "Unsupported grant_type", keys);
    sendJson(res, 400, { error: "unsupported_grant_type", error_description: "Unsupported grant_type" });
  }

  handleRevoke(req: IncomingMessage, res: ServerResponse, url: URL, rawBody: string): void {
    let fields: Record<string, string>;
    try {
      fields = this.parseBodyParams(req, rawBody);
    } catch {
      this.diag(req, url, 400, "Malformed body");
      sendJson(res, 400, { error: "invalid_request", error_description: "Malformed body" });
      return;
    }
    const keys = Object.keys(fields);
    if (!this.authenticateClient(req, fields)) {
      this.diag(req, url, 401, "Invalid client credentials", keys);
      sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client credentials" });
      return;
    }
    if (fields.token) {
      const h = sha256Hex(fields.token);
      const rec = this.state.tokens[h];
      if (rec) {
        rec.revoked = true;
        if (rec.pairedAccessHash && this.state.tokens[rec.pairedAccessHash]) this.state.tokens[rec.pairedAccessHash]!.revoked = true;
        for (const t of Object.values(this.state.tokens)) if (t.pairedAccessHash === h) t.revoked = true;
        this.persist();
      }
    }
    this.diag(req, url, 200, "revoked", keys);
    res.writeHead(200, { "Cache-Control": "no-store" });
    res.end();
  }

  verifyBearer(authHeader: string | undefined): { ok: true; clientId: string; scopes: string[]; tokenHash: string } | { ok: false; wwwAuthenticate: string; error: string; desc: string } {
    this.syncStateIfChanged();
    const meta = `${this.opts.publicBaseUrl}/.well-known/oauth-protected-resource/mcp`;
    const baseChallenge = `Bearer realm="gemini-plan-mcp", resource_metadata="${meta}"`;
    if (!authHeader || !authHeader.toLowerCase().startsWith("bearer ")) {
      return { ok: false, wwwAuthenticate: baseChallenge, error: "unauthorized", desc: "Missing Bearer token" };
    }
    const token = authHeader.slice(7).trim();
    const tokenHash = token ? sha256Hex(token) : "";
    const rec = tokenHash ? this.state.tokens[tokenHash] : undefined;
    if (!rec || rec.kind !== "access" || rec.revoked || rec.expiresAt <= Date.now()) {
      return { ok: false, wwwAuthenticate: `${baseChallenge}, error="invalid_token"`, error: "invalid_token", desc: "Invalid or expired token" };
    }
    const expBase = normalizeResource(this.opts.publicBaseUrl);
    if (rec.resource !== expBase && rec.resource !== `${expBase}/mcp`) {
      return { ok: false, wwwAuthenticate: `${baseChallenge}, error="invalid_token"`, error: "invalid_token", desc: "Token audience mismatch" };
    }
    return { ok: true, clientId: rec.clientId, scopes: rec.scopes, tokenHash };
  }
}
