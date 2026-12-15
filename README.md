# my-oidc-gateway

轻量级、可扩展的标准 OIDC 代理网关（Rust / Axum），用于对接 **Logto** 等 OIDC 客户端，解决企业微信、微信、QQ 等上游身份提供商**不返回邮箱或未验证邮箱**导致 Logto 强制弹出邮箱验证拦截页的问题。

## 特性

- **标准 OIDC 协议**：完整实现 `/.well-known/openid-configuration`、`/jwks.json`、`/authorize`、`/token`（RS256 `id_token`、支持 `client_secret_basic` / `client_secret_post` 与 PKCE `S256`/`plain`）、`/userinfo`。
- **多 Provider 隔离路由**：通过 TOML `[[providers]]` 配置多个上游渠道，每个渠道拥有独立的 Issuer（`/{provider}`），在 Logto 中可分别创建独立连接器，互不干扰。
- **按 Provider 自定义邮箱后缀**：支持为不同渠道配置不同的 `email_domain`（如 `wecom.no-email.local`、`wechat.no-email.local`、`qq.no-email.local`）及 `email_fallback_mode`（`when_missing` / `always`），并自动下发 `email_verified: true`。
- **内置企业微信（WeCom）、微信开放平台（WeChat）与 QQ 互联（QQ Connect）代理**：
  - 企业微信支持新版网页扫码（`wwlogin`）、旧版扫码（`qr_connect`）、企业微信内授权（`oauth2`），内置 `access_token` 缓存与过期自动重试。
  - 微信开放平台支持网站应用 PC 扫码登录（`qrconnect` / `snsapi_login`）与微信内网页授权（`oauth2`），支持 `unionid_or_openid` / `unionid_only` / `openid_only` 主体策略。
  - QQ 互联（`connect.qq.com`）支持标准 OAuth2 授权、JSON/JSONP/表单多种响应格式兼容、`openid_only`（默认）/ `unionid_or_openid` / `unionid_only` 主体策略及头像昵称拉取。
- **高可扩展性**：基于 `IdentityProvider` trait + `UpstreamProviderConfig` 枚举，后续接入微信、QQ 等仅需新增一个 provider 模块。

## 快速开始

### 1. 生成持久化 RSA 私钥（推荐）

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oidc-private.pem
```

（若不配置 `oidc.private_key_path`，启动时会自动生成临时 RSA-2048 密钥对。）

### 2. 准备配置文件

```bash
cp config.example.toml config.toml
# 编辑 config.toml，填入公网域名、企业微信 corp_id/agent_id/corp_secret 及 Logto 回调白名单
```

### 3. 启动网关

**本地运行：**

```bash
# 默认读取当前目录 config.toml，也可通过参数或 CONFIG_PATH 环境变量指定
cargo run --release -- ./config.toml
# 或
CONFIG_PATH=/etc/my-oidc-gateway/config.toml cargo run --release
```

**Docker Compose 运行（Alpine 镜像）：**

```bash
docker compose up -d --build
```

默认将宿主机 `./config.toml` 只读挂载到 `/app/config/config.toml`（如需挂载持久化 RSA 私钥，可在 `docker-compose.yaml` 中取消 `oidc-private.pem` 挂载注释并将 `oidc.private_key_path` 设为 `/app/config/oidc-private.pem`）。

## 在 Logto 中配置

1. 在 Logto 控制台进入 **Connectors（连接器）** -> 添加 **OIDC** 社交连接器（或 Enterprise SSO OIDC 连接器）。
2. 填写以下配置（以 `id = "wecom"` 为例）：
   - **Issuer / Discovery URL**：`https://oidc-gw.example.com/wecom/.well-known/openid-configuration`
   - **Client ID**：与 `config.toml` 中该 provider 的 `client_id` 一致
   - **Client Secret**：与 `config.toml` 中该 provider 的 `client_secret` 一致
   - **Scope**：`openid profile email`
3. 将 Logto 连接器页面显示的 **Callback URI** 复制到 `config.toml` 的 `allowed_redirect_uris` 中（网关强制要求配置白名单，生产环境仅允许 `https`）。
4. 在企业微信后台自建应用的「企业微信授权登录」中，将回调域名配置为 `oidc-gw.example.com`（实际回调地址为 `https://oidc-gw.example.com/wecom/callback`）。
5. **安全建议**：在 Logto 中关闭「按相同邮箱自动关联账号（Automatic account linking）」，以 `iss + sub` 作为唯一身份标识，避免占位邮箱或未验证邮箱引发错误关联。

## 后续扩展微信 / QQ Provider

1. 在 `src/config.rs` 的 `UpstreamProviderConfig` 枚举中新增变体（如 `Wechat(WechatConfig)`、`Qq(QqConfig)`）。
2. 在 `src/providers/` 下新建模块（如 `wechat.rs`、`qq.rs`），实现 `IdentityProvider` trait 的两个方法：
   - `build_authorize_url(&self, callback_url: &str, state: &str)`
   - `exchange_code(&self, code: &str, callback_url: &str) -> Result<UpstreamUser, AppError>`
3. 在 `src/providers/mod.rs` 的 `build_registry` 中注册对应分支。
4. 在 `config.toml` 中追加 `[[providers]]` 配置并指定各自的 `email_domain` 即可。
