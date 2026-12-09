# 部署 yu-desk

yu-desk 是在官方开源 RustDesk Server（hbbs/hbbr，AGPL-3.0）基础上扩展的服务端，与原版 RustDesk 客户端兼容。本项目与 RustDesk 官方无关。

目前已实现（第一、二期）：

- 账户登录：本地用户名密码，以及通过 Logto（或任意 OIDC 提供方）单点登录
- 在客户端里修改设备 ID
- 设备清单：客户端自动上报系统信息、在线状态；在哪台设备上登录，该设备就归到谁名下
- 地址簿：每人一个个人地址簿，另可建共享地址簿并按用户或对所有人设置只读 / 读写 / 完全控制
- 客户端的“群组”页：列出自己名下的设备（管理员看到全部用户和设备）
- Web 控制台：设备、地址簿、用户管理（中/英文）

尚未实现：用户组与设备组、访问控制、审计日志、策略下发、两步验证等（见根目录的规划）。

## 1. 启动

需要 Docker。在仓库根目录先取子模块，再到本目录启动：

```bash
git submodule update --init
```

```bash
cd deploy && cp .env.example .env
```

编辑 `.env`（至少填 `RELAY_HOST`），然后：

```bash
docker compose up -d --build
```

首次启动会创建管理员账户 `admin`。如果没有在 `.env` 里设置 `ADMIN_PASSWORD`，随机密码只在日志里出现一次：

```bash
docker logs yu-desk-hbbs 2>&1 | grep "first account"
```

**从现有的 RustDesk 服务器迁移**：把 `.env` 里的 `DATA_DIR` 指向原来的数据目录（含 `id_ed25519`、`id_ed25519.pub`、`db_v2.sqlite3`），停掉旧容器后启动本项目即可。密钥不变，已部署的客户端不用改 Key。数据库只会新增 `yd_` 开头的表，原有的 `peer` 表保持不变；建议先备份该目录。

## 2. 端口

| 端口 | 用途 |
|---|---|
| TCP 21114 | API 与 Web 控制台（新增） |
| TCP 21115、TCP/UDP 21116 | ID 服务器 |
| TCP 21117 | 中继 |
| TCP 21118、21119 | WebSocket（可选） |

推荐用反向代理给 21114 加上 HTTPS，见 `Caddyfile`。单点登录的回调地址必须是 Logto 里登记过的地址，所以用 Logto 时基本都需要域名 + HTTPS。

## 3. 接入 Logto

1. 在 Logto 控制台新建应用，类型选 **Traditional Web**。
2. Redirect URI 填 `https://<你的域名>/api/oidc/callback`。
3. 把 Logto 的 Endpoint、App ID、App Secret 填进 `.env` 的 `LOGTO_ENDPOINT`、`LOGTO_APP_ID`、`LOGTO_APP_SECRET`，并设置 `PUBLIC_URL=https://<你的域名>`。
4. `docker compose up -d` 重启。

之后客户端登录窗口和 Web 控制台都会出现"使用 Logto 登录"按钮。

在客户端里点这个按钮后，浏览器会打开 Logto；登录完成后回到本服务器，显示"确认登录"页面，列出正在登录的设备，点 **允许** 后客户端才登录成功。这一步是为了防止别人把他发起的登录链接发给你、借你的身份登录他的设备——不是你自己刚发起的请求就点拒绝。从 Web 控制台发起的登录在同一个浏览器里完成，不需要这一步。

- `OIDC_AUTO_REGISTER=Y`（默认）：能在 Logto 登录的人首次登录时自动建账户。设为 `N` 时，只有管理员事先建好、且邮箱与 Logto 里已验证邮箱一致的账户才能登录。
- `OIDC_ADMIN_ROLE`：填一个 Logto 角色名后，是否为管理员在每次登录时由该角色决定。

## 4. 客户端设置

在 RustDesk 客户端的 设置 → 网络 → ID/中继服务器 中填写：

- ID 服务器：`<你的域名或 IP>`
- API 服务器：`https://<你的域名>`（没有反向代理时可留空，客户端会自动使用 `http://<ID 服务器>:21114`）
- Key：`id_ed25519.pub` 的内容

然后即可在客户端里登录账户，以及在 设置 中修改本机 ID（6–16 位，字母开头，可含字母、数字、`_`、`-`）。

### 地址簿

登录后，客户端的“地址簿”页会同步到服务器，换一台设备登录同一账户就能看到同样的列表。

- **个人地址簿**只有本人能看，管理员也不能。客户端连接成功后保存的密码（以哈希形式）存在这里。
- **共享地址簿**任何用户都可以在控制台的“地址簿”页新建，然后在“共享”里指定给某个用户或所有人。针对某个用户的规则优先于“所有人”的规则；所有者和管理员始终有完全控制权。
- 共享地址簿里给设备填的“共享密码”会以明文保存在服务器数据库中，并下发给所有能打开该地址簿的人，这是客户端协议决定的。只在信得过的人之间使用，并保管好数据目录。
- 按用户组共享要等用户组（下一期）实现后才能用。

## 5. 维护

忘记密码或所有管理员都无法登录时，在数据目录里重置：

```bash
docker exec -it yu-desk-hbbs rustdesk-utils set_password admin '<新密码>'
```

| 环境变量 | 说明 |
|---|---|
| `PUBLIC_URL` | 对外访问地址，用于单点登录回调 |
| `LOGTO_ENDPOINT` / `LOGTO_APP_ID` / `LOGTO_APP_SECRET` | Logto 接入；通用 OIDC 可改用 `OIDC_ISSUER` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` |
| `OIDC_NAME`、`OIDC_SCOPES`、`OIDC_AUTO_REGISTER`、`OIDC_ADMIN_ROLE` | 单点登录的可选项 |
| `ADMIN_PASSWORD` | 首次启动时 `admin` 的密码 |
| `API_PORT` | API 端口，默认是 ID 服务器端口减 2（21114） |
| `WEB_DIR` | 控制台静态文件目录（镜像内已设置） |

## 6. 本地开发

```bash
cargo test
```

```bash
cd web && pnpm install && pnpm build
```

在一个空目录里运行 `hbbs`，并用 `WEB_DIR` 指向 `web/dist` 即可。Rust 工具链版本由根目录的 `rust-toolchain.toml` 固定。
