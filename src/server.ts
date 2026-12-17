import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname, join } from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { sendJson, type DiagnosticLogEntry, type OAuthService } from "./oauth.ts";
import { createPlanMcpServer, type ToolAuditEvent } from "./tools.ts";

const MAX_OAUTH_BODY = 32_768;
const MAX_MCP_BODY = 1_048_576;
const MAX_LOG_BYTES = 2 * 1024 * 1024;
const COLD_START_TTL_MS = 15 * 60 * 1000;

export interface HttpServerOptions {
  port: number;
  canonicalRoot: string;
  workspaces?: Record<string, string>;
  workspaceDenyPaths?: Record<string, string[]>;
  defaultWorkspace?: string;
  oauth: OAuthService;
  auditLogPath: string;
  profileFile?: string;
  focusFile?: string;
}

function setCorsHeaders(res: ServerResponse): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version");
  res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate");
}

function readBodyText(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function appendJsonl(filePath: string, entry: DiagnosticLogEntry | ToolAuditEvent): void {
  try {
    mkdirSync(dirname(filePath), { recursive: true });
    try {
      if (statSync(filePath).size > MAX_LOG_BYTES) {
        renameSync(filePath, `${filePath}.1`);
      }
    } catch { /* file does not exist yet */ }
    appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf8", mode: 0o600 });
  } catch {
    // Non-fatal logging failure.
  }
}

export function startPlanHttpServer(opts: HttpServerOptions): Promise<{ server: Server; port: number; close: () => Promise<void> }> {
  const onAudit = (ev: ToolAuditEvent) => appendJsonl(opts.auditLogPath, ev);
  const coldStartSeenAt = new Map<string, number>();

  const makeColdStartConsumer = (tokenHash: string) => () => {
    const now = Date.now();
    const prev = coldStartSeenAt.get(tokenHash);
    if (prev !== undefined && now - prev < COLD_START_TTL_MS) {
      return false;
    }
    if (coldStartSeenAt.size >= 256) coldStartSeenAt.clear();
    coldStartSeenAt.set(tokenHash, now);
    return true;
  };

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const p = url.pathname;
    setCorsHeaders(res);

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET" && p === "/healthz") {
      sendJson(res, 200, { ok: true, name: "gemini-plan-mcp", version: "1.0.0" });
      return;
    }

    if (opts.oauth.handleWellKnown(req, res, url)) return;

    if (p === "/oauth/register") {
      sendJson(res, 404, { error: "not_found", message: "Dynamic client registration is disabled" });
      return;
    }

    if (req.method === "GET" && p === "/oauth/authorize") {
      opts.oauth.handleAuthorizeGet(req, res, url);
      return;
    }

    if (req.method === "POST" && p === "/oauth/authorize") {
      try {
        const body = await readBodyText(req, MAX_OAUTH_BODY);
        opts.oauth.handleAuthorizePost(req, res, url, body);
      } catch {
        sendJson(res, 413, { error: "invalid_request", error_description: "Payload too large" });
      }
      return;
    }

    if (req.method === "POST" && p === "/oauth/token") {
      try {
        const body = await readBodyText(req, MAX_OAUTH_BODY);
        opts.oauth.handleToken(req, res, url, body);
      } catch {
        sendJson(res, 413, { error: "invalid_request", error_description: "Payload too large" });
      }
      return;
    }

    if (req.method === "POST" && p === "/oauth/revoke") {
      try {
        const body = await readBodyText(req, MAX_OAUTH_BODY);
        opts.oauth.handleRevoke(req, res, url, body);
      } catch {
        sendJson(res, 413, { error: "invalid_request", error_description: "Payload too large" });
      }
      return;
    }

    if (p === "/mcp") {
      const auth = opts.oauth.verifyBearer(req.headers.authorization);
      if (!auth.ok) {
        sendJson(res, 401, { error: auth.error, error_description: auth.desc }, { "WWW-Authenticate": auth.wwwAuthenticate });
        return;
      }
      if (req.method !== "POST") {
        sendJson(res, 405, { jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed in stateless mode" }, id: null }, { Allow: "POST, OPTIONS" });
        return;
      }

      let parsedBody: unknown;
      try {
        const raw = await readBodyText(req, MAX_MCP_BODY);
        parsedBody = JSON.parse(raw);
      } catch {
        sendJson(res, 400, { jsonrpc: "2.0", error: { code: -32700, message: "Invalid JSON body" }, id: null });
        return;
      }

      const mcpServer = createPlanMcpServer({
        canonicalRoot: opts.canonicalRoot,
        workspaces: opts.workspaces,
        workspaceDenyPaths: opts.workspaceDenyPaths,
        defaultWorkspace: opts.defaultWorkspace,
        profileFile: opts.profileFile,
        focusFile: opts.focusFile,
        consumeColdStartStandards: makeColdStartConsumer(auth.tokenHash),
        onAudit,
      });
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      try {
        await mcpServer.connect(transport);
        await transport.handleRequest(req, res, parsedBody);
      } catch (err) {
        if (!res.headersSent) {
          sendJson(res, 500, { jsonrpc: "2.0", error: { code: -32603, message: err instanceof Error ? err.message : String(err) }, id: null });
        }
      } finally {
        await Promise.allSettled([transport.close(), mcpServer.close()]);
      }
      return;
    }

    sendJson(res, 404, { error: "not_found", message: `No route for ${req.method} ${p}` });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, "127.0.0.1", () => {
      const addr = server.address();
      const boundPort = typeof addr === "object" && addr ? addr.port : opts.port;
      resolve({
        server,
        port: boundPort,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

export function defaultAuditPath(projectDir: string): string {
  return join(projectDir, ".logs", "audit.jsonl");
}
