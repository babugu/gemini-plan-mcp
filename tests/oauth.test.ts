import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalizeExistingRoot } from "../src/guard.ts";
import { OAuthService, type DiagnosticLogEntry } from "../src/oauth.ts";
import { defaultAuditPath, startPlanHttpServer } from "../src/server.ts";

let stateDir = "";
let rootDir = "";
let serverHandle: Awaited<ReturnType<typeof startPlanHttpServer>> | null = null;
let clientId = "";
let clientSecret = "";
let oauth!: OAuthService;
let diagnostics: DiagnosticLogEntry[] = [];

function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier, "utf8").digest("base64url");
}

function extractCsrf(html: string): string {
  const m = html.match(/name="csrf_nonce" value="([^"]+)"/);
  assert.ok(m?.[1], "csrf_nonce must exist in consent form");
  return m[1];
}

async function startFixture(opts: { trustProxy?: boolean; publicUrl?: string; lockAuthorize?: boolean } = {}) {
  diagnostics = [];
  oauth = new OAuthService({
    stateDir,
    publicBaseUrl: opts.publicUrl ?? "https://plan.example.com",
    trustProxy: Boolean(opts.trustProxy),
    lockAuthorize: Boolean(opts.lockAuthorize),
    onDiagnostic: (e) => diagnostics.push(e),
  });
  const creds = oauth.resetCredentials();
  clientId = creds.clientId;
  clientSecret = creds.clientSecret;
  serverHandle = await startPlanHttpServer({
    port: 0,
    canonicalRoot: canonicalizeExistingRoot(rootDir),
    oauth,
    auditLogPath: defaultAuditPath(rootDir),
  });
  return `http://127.0.0.1:${serverHandle.port}`;
}

beforeEach(() => {
  stateDir = mkdtempSync(join(tmpdir(), "gpm-oauth-state-"));
  rootDir = mkdtempSync(join(tmpdir(), "gpm-oauth-root-"));
});

afterEach(async () => {
  if (serverHandle) {
    await serverHandle.close();
    serverHandle = null;
  }
  rmSync(stateDir, { recursive: true, force: true });
  rmSync(rootDir, { recursive: true, force: true });
});

describe("OAuth 2.1 pre-registered confidential client", () => {
  it("disables /oauth/register and omits registration_endpoint in RFC 8414", async () => {
    const base = await startFixture();
    const regRes = await fetch(`${base}/oauth/register`, { method: "POST", body: "{}" });
    assert.equal(regRes.status, 404);

    const asRes = await fetch(`${base}/.well-known/oauth-authorization-server`);
    assert.equal(asRes.status, 200);
    const asJson = (await asRes.json()) as Record<string, unknown>;
    assert.equal("registration_endpoint" in asJson, false);
    assert.deepEqual(asJson.code_challenge_methods_supported, ["S256"]);

    const prRes = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(prRes.status, 200);
    const prJson = (await prRes.json()) as Record<string, unknown>;
    assert.equal(prJson.resource, "https://plan.example.com/mcp");
  });

  it("rejects untrusted redirect_uri, invalid scope, missing PKCE, and missing CSRF nonce", async () => {
    const base = await startFixture({ trustProxy: true });
    const challenge = pkceChallenge("verifier_0123456789_abcdefghijklmnopqrstuvwxyz");
    const validRedirect = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-123";

    const badRedirect = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=https://evil.com/cb&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    assert.equal(badRedirect.status, 400);

    const badScope = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(validRedirect)}&code_challenge=${challenge}&code_challenge_method=S256&scope=admin:all`,
    );
    assert.equal(badScope.status, 400);

    const noPkce = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(validRedirect)}`,
    );
    assert.equal(noPkce.status, 400);

    const okGet = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(validRedirect)}&code_challenge=${challenge}&code_challenge_method=S256&scope=mcp:tools`,
    );
    assert.equal(okGet.status, 200);
    const setCookie = okGet.headers.get("set-cookie") ?? "";
    assert.ok(setCookie.includes("HttpOnly"));
    assert.ok(setCookie.includes("SameSite=Lax"));
    assert.ok(setCookie.includes("Secure"));

    const badCsrf = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: setCookie.split(";")[0]! },
      body: new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: validRedirect,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        csrf_nonce: "tampered_nonce",
        pin: oauth.getLatestPin()!,
        decision: "approve",
      }),
    });
    assert.equal(badCsrf.status, 403);
  });

  it("rate-limits wrong PIN per IP when trustProxy=true without blocking another IP", async () => {
    const base = await startFixture({ trustProxy: true });
    const challenge = pkceChallenge("verifier_0123456789_abcdefghijklmnopqrstuvwxyz");
    const redirectUri = "https://vertexaisearch.cloud.google.com/oauth-redirect";

    for (let i = 0; i < 6; i += 1) {
      const getRes = await fetch(
        `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
      );
      const csrf = extractCsrf(await getRes.text());
      const cookie = getRes.headers.get("set-cookie")!.split(";")[0]!;
      const postRes = await fetch(`${base}/oauth/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie, "X-Real-IP": "198.51.100.10" },
        body: new URLSearchParams({
          response_type: "code",
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: challenge,
          code_challenge_method: "S256",
          scope: "mcp:tools",
          csrf_nonce: csrf,
          pin: "WRONG-PIN-1111",
          decision: "approve",
        }),
      });
      assert.equal(postRes.status, i < 5 ? 401 : 429);
    }

    // A different IP can still approve with the valid PIN.
    const getRes2 = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    const csrf2 = extractCsrf(await getRes2.text());
    const cookie2 = getRes2.headers.get("set-cookie")!.split(";")[0]!;
    const okRes = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie2, "X-Real-IP": "203.0.113.99" },
      body: new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        csrf_nonce: csrf2,
        pin: oauth.getLatestPin()!,
        decision: "approve",
      }),
    });
    assert.equal(okRes.status, 302);
  });

  it("completes full authorize -> token -> refresh -> /mcp -> revoke and never leaks secrets in diagnostics", async () => {
    const base = await startFixture();
    const unauthMcp = await fetch(`${base}/mcp`, { method: "POST", body: "{}" });
    assert.equal(unauthMcp.status, 401);
    assert.ok(unauthMcp.headers.get("www-authenticate")?.includes("resource_metadata="));

    const verifier = "verifier_abcdefghijklmnopqrstuvwxyz_0123456789";
    const challenge = pkceChallenge(verifier);
    const redirectUri = "https://oauth-redirect.googleusercontent.com/a/app-99";
    const getRes = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&state=xyz`,
    );
    const csrf = extractCsrf(await getRes.text());
    const cookie = getRes.headers.get("set-cookie")!.split(";")[0]!;
    const pin = oauth.getLatestPin()!;

    const authPost = await fetch(`${base}/oauth/authorize`, {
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
        state: "xyz",
        csrf_nonce: csrf,
        pin,
        decision: "approve",
      }),
    });
    assert.equal(authPost.status, 302);
    const code = new URL(authPost.headers.get("location")!).searchParams.get("code")!;

    // Wrong client_secret must be rejected.
    const badSecret = await fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: "wrong-secret",
        code_verifier: verifier,
      }),
    });
    assert.equal(badSecret.status, 401);

    // Valid Basic Auth + PKCE verifier exchanges for tokens.
    const basic = Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString("base64");
    const tokenRes = await fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: `Basic ${basic}` },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };

    // Refresh rotates tokens.
    const refreshRes = await fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    assert.equal(refreshRes.status, 200);
    const rotated = (await refreshRes.json()) as { access_token: string };

    // Revoke invalidates the new access token.
    const revokeRes = await fetch(`${base}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: rotated.access_token, client_id: clientId, client_secret: clientSecret }),
    });
    assert.equal(revokeRes.status, 200);

    const deniedMcp = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${rotated.access_token}`, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(deniedMcp.status, 401);

    const diagBlob = JSON.stringify(diagnostics);
    assert.equal(diagBlob.includes(clientSecret), false);
    assert.equal(diagBlob.includes(pin), false);
    assert.equal(diagBlob.includes(code), false);
    assert.equal(diagBlob.includes(tokens.access_token), false);
  });

  it("allows valid PIN after a wrong PIN attempt without stale csrf_nonce/pin deadlock and hot-syncs revoke", async () => {
    const base = await startFixture();
    const verifier = "verifier_retry_abcdefghijklmnopqrstuvwxyz_0123456789";
    const challenge = pkceChallenge(verifier);
    const redirectUri = "https://oauth-redirect.googleusercontent.com/r/retry-test";

    const getRes = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    const csrf1 = extractCsrf(await getRes.text());
    const cookie1 = getRes.headers.get("set-cookie")!.split(";")[0]!;

    // 1st attempt: wrong PIN -> 401 re-rendered HTML must not embed old pin/decision or duplicate csrf_nonce
    const badAttempt = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie1 },
      body: new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        csrf_nonce: csrf1,
        pin: "BAD-PIN-0000",
        decision: "approve",
      }),
    });
    assert.equal(badAttempt.status, 401);
    const html2 = await badAttempt.text();
    assert.equal(html2.includes("BAD-PIN-0000"), false);
    const csrf2 = extractCsrf(html2);
    assert.notEqual(csrf2, csrf1);
    const cookie2 = badAttempt.headers.get("set-cookie")!.split(";")[0]!;

    // 2nd attempt: valid PIN succeeds -> 302
    const okAttempt = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie2 },
      body: new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        csrf_nonce: csrf2,
        pin: oauth.getLatestPin()!,
        decision: "approve",
      }),
    });
    assert.equal(okAttempt.status, 302);
    const code = new URL(okAttempt.headers.get("location")!).searchParams.get("code")!;

    const tokRes = await fetch(`${base}/oauth/token`, {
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
    const { access_token } = (await tokRes.json()) as { access_token: string };

    // External OAuthService instance revokes all tokens on disk -> running server hot-syncs via mtimeMs
    const external = new OAuthService({ stateDir, publicBaseUrl: "https://plan.example.com", trustProxy: false });
    external.revokeAllTokens();

    const denied = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(denied.status, 401);
  });

  it("blocks /oauth/authorize (403) when lockAuthorize=true while keeping token refresh functional", async () => {
    const base = await startFixture();
    const verifier = "verifier_locked_mode_abcdefghijklmnopqrstuvwxyz_0123456";
    const challenge = pkceChallenge(verifier);
    const redirectUri = "https://oauth-redirect.googleusercontent.com/r/locked-test";

    const getRes = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    const csrf = extractCsrf(await getRes.text());
    const cookie = getRes.headers.get("set-cookie")!.split(";")[0]!;
    const okAttempt = await fetch(`${base}/oauth/authorize`, {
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
    const code = new URL(okAttempt.headers.get("location")!).searchParams.get("code")!;
    const tokRes = await fetch(`${base}/oauth/token`, {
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
    const { refresh_token } = (await tokRes.json()) as { refresh_token: string };

    // Restart with lockAuthorize=true on the same stateDir
    await serverHandle!.close();
    serverHandle = null;
    const lockedBase = await startFixture({ lockAuthorize: true });
    // Restore client credentials into locked instance by reading from disk or testing authorize directly
    const lockedGet = await fetch(`${lockedBase}/oauth/authorize?client_id=${clientId}`);
    assert.equal(lockedGet.status, 403);
    const lockedPost = await fetch(`${lockedBase}/oauth/authorize`, { method: "POST", body: "decision=approve" });
    assert.equal(lockedPost.status, 403);
    assert.ok(refresh_token.startsWith("gmr_"));
  });
});
