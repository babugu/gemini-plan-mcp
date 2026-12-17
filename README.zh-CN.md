# gemini-plan-mcp

[English](README.md) | 简体中文

面向 **Gemini Web** 官方 Custom Connector 的**最小权限本地规划专用 MCP 服务端**（Node.js 22+ & TypeScript，OAuth 2.1 + 无状态 Streamable HTTP）。让 Gemini Web 安全地只读调研本机项目代码，并将任务隔离的执行计划写入 `<workspace>/.handoff/tasks/<task>/PLAN.md`，交由本地 Coding Agent（**Antigravity** / **Cursor** / **Claude Code** / **Cline** 等）落地执行与验收。

---

## 架构与数据流

```text
+-------------------------------------------------------------------+
|  Gemini Web（官方 Custom Connector）                               |
|  - 自动发现 RFC 9728 / RFC 8414 元数据                             |
|  - OAuth 2.1 鉴权（PKCE S256 + 预注册机密客户端）                   |
+---------------------------------+---------------------------------+
                                  | HTTPS (Bearer Token)
                                  v
+-------------------------------------------------------------------+
|  公网接入层（二选一）                                              |
|  方案 A：Cloudflare Named Tunnel（cloudflared -> 127.0.0.1:3847） |
|  方案 B：自建 VPS + Caddy 反代 + 内置 SSH 反向隧道                 |
+---------------------------------+---------------------------------+
                                  | 127.0.0.1:3847
                                  v
+-------------------------------------------------------------------+
|  gemini-plan-mcp（本机守护进程，无状态 Streamable HTTP）           |
|  - 守护模式默认封锁 /oauth/authorize（返回 HTTP 403）              |
|  - 5 个只读工具 + 1 个受限 write_plan                              |
|  - 路径/符号链接/ADS 防护 + 敏感路径拦截 + Secret Shield 脱敏      |
+----------------+---------------------------------+----------------+
                 | 只读调研                         | 仅写受控计划文件
                 v                                 v
      <workspace> 项目代码              <workspace>/.handoff/tasks/<task>/
      （受 denyPaths 过滤）               |- PLAN.md  （Gemini Web 写入）
                                          +- RESULT.md（本地 Agent 回写）
                                                     ^
                                                     | 本地改码、测试与验收
                                        +------------+------------+
                                        | 本地 Coding Agent       |
                                        | Antigravity / Cursor /  |
                                        | Claude Code / Cline     |
                                        +-------------------------+
```

---

## 暴露的 6 个工具与安全基线

| 工具名 | MCP 注解 | 能力与安全边界 |
| :--- | :--- | :--- |
| `get_workspace_context` | `readOnlyHint: true` | 加载规划师宪章、可用工作区列表、活跃 `.handoff/tasks/*` 任务索引及项目文档。不传 `task` 时仅返回任务索引，避免并行任务串味；传入 `task` 时优先预留 4 KB 加载该任务的 `PLAN.md` 与 `RESULT.md`。 |
| `list_directory` | `readOnlyHint: true` | 列出工作区目录结构（跳过 `.git`、`.logs`、`node_modules`、`.venv`、符号链接、敏感文件与 `denyPaths`）。 |
| `read_file` | `readOnlyHint: true` | 读取 UTF-8 文本文件（单次上限 256 KB，UTF-8 字符边界安全截断，自动脱敏）。 |
| `search_files` | `readOnlyHint: true` | 检索代码（默认字面量不区分大小写；正则限制长度与嵌套量词防 ReDoS；跳过敏感文件与 `denyPaths` 并自动脱敏）。 |
| `git_inspect` | `readOnlyHint: true` | 只读执行 `status` / `diff` / `log` / `branch`，禁用 hooks、`fsmonitor`、external diff 并中和本地仓库 filter。 |
| `write_plan` | `readOnlyHint: false`, `destructiveHint: false` | **仅允许**写入 `<workspace>/.handoff/tasks/<task>/PLAN.md`（上限 256 KB）。多工作区模式强制显式指定 `workspace` 与合法 `task` slug（`^[a-z0-9][a-z0-9_-]{0,47}$`），校验中/英文 5 段式模板，拦截明文凭据，三级目录拒绝符号链接/Junction，自动 `.bak` 备份并原子替换。 |

### 安全机制摘要
- **默认 `/oauth/authorize` 403 锁定**：守护进程常态运行下拒绝公网发起新授权，仅保留已有 Token 刷新与调用；仅在首次配对时临时前台运行 `--unlock-auth`，且明文 Owner PIN **仅输出到控制台 stdout，绝不落盘写入 `.logs/daemon.log`**。
- **禁用动态客户端注册（DCR）**：`/oauth/register` 固定返回 `404`，仅允许预注册机密客户端 + Google 官方回调域名白名单。
- **零本机绝对路径泄露**：`resolveSafePath` 报错仅返回相对路径或入参，不拼接本机 `canonicalRoot`、盘符或用户名。
- **宽泛根目录保护**：自动拒绝盘符根（如 `C:\`）、Unix 根（`/`）及当前用户家目录（`os.homedir()`）。
- 完整威胁模型与运维红线见 [SECURITY.md](SECURITY.md)。

---

## 3 分钟快速上手

### 1. 环境准备与安装
- **Node.js 22+**（推荐 Node.js 24+，可直接原生执行 `.ts` 与 `node --test`）
- **Git**（可选：安装 `rg` / ripgrep 加速 `search_files`）

```bash
git clone https://github.com/babugu/gemini-plan-mcp.git
cd gemini-plan-mcp
npm ci
```

### 2. 生成本地私有配置（已被 `.gitignore` 忽略）

从仓库内置模板复制本地配置文件：

```bash
cp workspaces.example.json workspaces.json
cp daemon.example.json daemon.local.json
# 可选：自定义个人规划师宪章
cp profiles/PLANNER_PROFILE.example.md profiles/PLANNER_PROFILE.local.md
```

编辑 `workspaces.json` 填入本机真实项目路径与需屏蔽的子目录 `denyPaths`：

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

### 3. 将 `127.0.0.1:3847` 暴露至公网 HTTPS（双方案任选其一）

#### 方案 A：Cloudflare Tunnel（推荐，无需自购 VPS）
1. 在 Cloudflare Zero Trust 创建 Named Tunnel，将 `https://plan.example.com` 映射至 `http://127.0.0.1:3847`。
2. 在 `daemon.local.json` 中关闭内置 SSH 隧道（`"noTunnel": true`）：
   ```json
   {
     "port": 3847,
     "publicUrl": "https://plan.example.com",
     "sshHost": "",
     "noTunnel": true
   }
   ```
3. 启动守护进程（Windows / macOS / Linux 通用）：
   ```bash
   node src/daemon.ts --no-tunnel
   ```

#### 方案 B：自建 VPS + Caddy 反代 + 内置 SSH 反向隧道
1. 在本机 `~/.ssh/config` 中配置免密登录的 VPS 别名（例如 `your-vps`）。
2. 在 VPS 上配置 Caddy 最小路由白名单与请求体上限：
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
3. 在 `daemon.local.json`（或环境变量 `GPM_PUBLIC_URL`、`GPM_SSH_HOST`）中配置域名与 SSH 主机名，然后启动：
   ```bash
   # Linux / macOS / Windows 通用
   node src/daemon.ts
   ```
   Windows 平台也可使用 `manage-daemon.ps1` 注册开机登录后台守护任务：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 install
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 status
   ```

### 4. 在 Gemini Web 中完成首次 OAuth 配对
1. 临时启动前台解锁模式，开放 `/oauth/authorize` 并在终端 stdout 打印 **Client ID / Client Secret**（首次初始化）与一次性 **Owner PIN**：
   ```bash
   # 跨平台
   node src/daemon.ts --unlock-auth

   # 或 Windows 使用管理脚本
   powershell -ExecutionPolicy Bypass -File .\manage-daemon.ps1 unlock-auth
   ```
2. 在 Gemini Web Custom Connector 中填入 `https://plan.example.com/mcp` 及终端打印的 Client ID / Client Secret。
3. 在授权页输入终端输出的 **Owner PIN** 完成授权。
4. 按 `Ctrl+C` 结束解锁会话，重新以常态守护模式启动（`node src/daemon.ts` 或 `manage-daemon.ps1 start`），确认 `/oauth/authorize` 恢复 `403` 锁定状态。

---

## 配置优先级与三层隐私隔离

`src/daemon.ts`、`manage-daemon.ps1` 与 `start-plan.ps1` 均遵循统一的配置优先级：

```text
命令行参数  >  环境变量（GPM_PUBLIC_URL / GPM_SSH_HOST / GPM_PORT / GPM_NO_TUNNEL）  >  daemon.local.json
```

仓库通过三层结构隔离敏感信息：
1. **入库模板层（可公开）**：`workspaces.example.json`、`daemon.example.json`、`profiles/PLANNER_PROFILE.example.md`。
2. **本地覆盖层（已 gitignore）**：`workspaces.json`、`daemon.local.json`、`profiles/PLANNER_PROFILE.local.md`、`.logs/`、`.handoff/`。
3. **系统私有状态层（仓库外）**：`state.json` 与 `daemon.pid` 存放于 `%LOCALAPPDATA%\gemini-plan-mcp`（Windows）或 `~/.config/gemini-plan-mcp`（macOS/Linux），目录权限 `0700`、文件权限 `0600`。

---

## 中英文双语 5 段式规划校验

`write_plan` 自动兼容中文与英文标准章节标题：

1. `目标与约束` / `Goals & Constraints`
2. `涉及文件` / `Files & Changes`
3. `分步实施` / `Implementation Steps`
4. `风险与回滚` / `Risks & Rollback`
5. `本地验收` / `Verification`

---

## 可选协同通道：Google Drive 二进制与大文件传递管道

`gemini-plan-mcp` 有意保持**纯文本最小权限边界**（`read_file` 拒绝二进制文件且单次上限 256 KB，`write_plan` 仅写 Markdown 计划）。如需在 **Gemini Web**（原生支持 Google Drive 附件/读取）与本地 Coding Agent（如启用 Google Drive 插件的 **Antigravity**，或其他集成 Drive MCP/CLI 的本地 Agent）之间传递截图、PDF 或大文件，可配合一个**专用 Google Drive 交换目录**组成双通道闭环：

| 通道 | 职责定位 | 典型载体 |
| :--- | :--- | :--- |
| **`gemini-plan-mcp`**（代码与规划通道） | 实时只读调研代码库 + 任务隔离的计划落盘 | 源码、`git_inspect` 变更、`.handoff/tasks/<task>/PLAN.md` 与 `RESULT.md` |
| **Google Drive 管道**（可选附件通道） | 借助专用交换目录（如 `Agent-Handoff/<project>/`）异步互传非文本与大体积产物 | UI 截图、设计稿、PDF、图表、表格、长日志等 |

### 云盘管道脱敏与隐私红线
- **单目录隔离**：仅使用专用交换子目录（如 `Agent-Handoff/<project>/`），切勿向 Agent 敞开整个云盘根目录。
- **严禁上传运行态与凭据**：绝不上传 `.env*`、`workspaces.json`、`daemon.local.json`、`state.json`、`.logs/`、私钥、Token 或含未打码凭据/路径/邮箱的截图。
- **上传前先清洗元数据**：图片剥离 EXIF/GPS/XMP，PDF 清除作者名与本机路径等隐藏属性后再放入交换目录。
- **云盘标识不入库**：真实 Google Drive 文件夹 ID、分享链接、Google 账号邮箱与 OAuth 凭据严禁写入 Git 仓库，文档与配置示例统一使用 `<drive-folder-id>` 占位符。

---

## 本地校验与防泄密自检

```bash
npm run typecheck
npm test
npm run check:privacy
```

`npm run check:privacy` 会扫描待提交文件，阻断本地运行态文件、真实 Windows/Unix 路径、真实邮箱/IP、非 `registry.npmjs.org` 镜像源以及未脱敏凭据。也可在本地临时传入私有敏感词列表加强校验：

```powershell
$env:GPM_PRIVACY_DENYLIST = "custom-term-1,custom-term-2"; npm.cmd run check:privacy
```

---

## Acknowledgements / 致谢

本项目所遵循的 Gemini Web Custom Connector OAuth 2.1 元数据/回调/PKCE 协议契约、无状态 Streamable HTTP 生命周期与只读 Git 检查安全基线，提炼并致敬自上游项目 [`gemination`](PROTOCOL_NOTES.md)（协议细节见 [PROTOCOL_NOTES.md](PROTOCOL_NOTES.md)）。

## License

[MIT](LICENSE)
