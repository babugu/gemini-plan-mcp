# Gemini Web Custom Connector MCP 协议契约备忘

> 提炼自 `gemination`（commit `50f5c69`）的 `src/oauth.ts`、`src/http-server.ts`、`src/git-inspection.ts`，供 `gemini-plan-mcp` 最小权限实现核对。

---

## 1. Google 官方 OAuth 回调域名白名单（`DEFAULT_REDIRECT_HOSTS`）

来源：`src/oauth.ts:34-39`、`tests/oauth.test.ts:96-104`

- `oauth-redirect.googleusercontent.com`
- `oauth-redirect-sandbox.googleusercontent.com`
- `oauth-redirect-test.googleusercontent.com`
- `vertexaisearch.cloud.google.com`

实测常见回调路径模式（带动态后缀，仅允许 `https:`，禁止 `userinfo` 与 `#fragment`）：
- `https://oauth-redirect.googleusercontent.com/r/<app-id>`
- `https://oauth-redirect.googleusercontent.com/a/<app-id>`
- `https://oauth-redirect-sandbox.googleusercontent.com/r/<app-id>` / `/a/<app-id>`
- `https://oauth-redirect-test.googleusercontent.com/r/<app-id>` / `/a/<app-id>`
- `https://vertexaisearch.cloud.google.com/oauth-redirect`

> 在 `/oauth/authorize` 阶段按主机白名单 + 合法路径前缀校验；签发授权码时绑定完整 `redirect_uri`，在 `/oauth/token` 阶段做**逐字节精确相等**校验。

---

## 2. RFC 9728 与 RFC 8414 元数据路径与精确 JSON 字段

来源：`src/http-server.ts:308-323`、`src/oauth.ts:521-545`

### 2.1 RFC 9728 Protected Resource Metadata
- 路由：
  - `GET /.well-known/oauth-protected-resource`
  - `GET /.well-known/oauth-protected-resource/mcp`
- 响应（`200 OK`, `application/json; charset=utf-8`）：
```json
{
  "resource": "<publicBaseUrl>/mcp",
  "authorization_servers": ["<publicBaseUrl>"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["mcp:tools", "offline_access"]
}
```

### 2.2 RFC 8414 Authorization Server Metadata（预注册机密客户端模式，无 DCR）
- 路由：
  - `GET /.well-known/oauth-authorization-server`
  - `GET /.well-known/oauth-authorization-server/mcp`
  - `GET /.well-known/openid-configuration`
- 响应（省略 `registration_endpoint`；`/oauth/register` 返回 `404`）：
```json
{
  "issuer": "<publicBaseUrl>",
  "authorization_endpoint": "<publicBaseUrl>/oauth/authorize",
  "token_endpoint": "<publicBaseUrl>/oauth/token",
  "revocation_endpoint": "<publicBaseUrl>/oauth/revoke",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "scopes_supported": ["mcp:tools", "offline_access"]
}
```

### 2.3 重要兼容细节
- `state` 参数上限须支持至 **16,384 bytes**（Google OAuth `state` 可能超过 4 KB）。
- RFC 8707 `resource` 归一化规则：去除 `#fragment` 与末尾 `/`，同时接受 `<publicBaseUrl>/mcp` 与 `<publicBaseUrl>`，并绑定至签发的 Access/Refresh Token。
- `POST /oauth/token` 需同时支持 `application/x-www-form-urlencoded`（标准）与 `application/json`，并兼容 `client_secret_basic`（`Authorization: Basic` + `decodeURIComponent`）和 `client_secret_post`（表单字段 `client_id` / `client_secret`）。

---

## 3. `/mcp` 未鉴权响应格式（401 + `WWW-Authenticate`）

来源：`src/http-server.ts:345-366`、`src/oauth.ts:1375-1427`

- 状态码：`401 Unauthorized`
- 响应头：
  - 缺少 Bearer Token 时：
    `WWW-Authenticate: Bearer realm="gemini-plan-mcp", resource_metadata="<publicBaseUrl>/.well-known/oauth-protected-resource/mcp"`
  - Token 无效 / 过期 / 已吊销 / `resource` 不匹配时：
    `WWW-Authenticate: Bearer realm="gemini-plan-mcp", resource_metadata="<publicBaseUrl>/.well-known/oauth-protected-resource/mcp", error="invalid_token"`
  - `Cache-Control: no-store`
  - `Content-Type: application/json; charset=utf-8`
- 响应体：
```json
{
  "error": "unauthorized",
  "error_description": "Missing Bearer token"
}
```

---

## 4. Streamable HTTP 传输层生命周期

来源：`src/http-server.ts:368-436`、`docs/architecture.md:44-46`

- **无状态模式**：每次已鉴权的 `POST /mcp` 请求独立实例化 `McpServer` 与 `StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true })`。
- **执行与释放**：`await mcpServer.connect(transport)` → `await transport.handleRequest(req, res, parsedBody)` → `finally { await Promise.allSettled([transport.close(), mcpServer.close()]); }`。
- **非 POST 方法**：已鉴权的 `GET /mcp`、`DELETE /mcp` 返回 `405 Method Not Allowed`（`Allow: POST, OPTIONS`）及 JSON-RPC 错误体；`OPTIONS` 返回 `204` 并带 CORS 头（`Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version`；暴露 `Mcp-Session-Id, WWW-Authenticate`）。

---

## 5. Git 只读检查安全基线

来源：`src/git-inspection.ts:7-12, 90-103, 173-206`

- 必带 `-c` 覆写：`core.fsmonitor=false`、`core.hooksPath=NUL`（Win32）/ `/dev/null`、`protocol.ext.allow=never`、`diff.external=`、`core.pager=cat`、`core.quotepath=false`。
- 清洗子进程中全部 `GIT_*` 环境变量，显式设 `GIT_TERMINAL_PROMPT=0`、`GIT_OPTIONAL_LOCKS=0`、`GIT_NO_LAZY_FETCH=1`、`GIT_ALLOW_PROTOCOL=""`。
- 先通过 `rev-parse --show-toplevel` 确认仓库根落在批准 `--root` 内，并枚举 `local`/`worktree` 作用域下的 `filter.*.(clean|smudge|process)` 通过 `GIT_CONFIG_COUNT/KEY/VALUE` 全部中和。
- `diff` 强制附加 `--no-ext-diff --no-textconv --ignore-submodules=all`；`status` 强制附加 `--ignore-submodules=all`。
