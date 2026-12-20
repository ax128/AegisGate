# 上游接入 AegisGate（CLIProxyAPI / Sub2API / AIClient-2-API）

> **前置条件**：请先按上游的官方文档完成安装和配置，确认上游本身可用，再接入网关。AegisGate 是独立的安全代理层，不管理也不约束上游服务。

## 已验证的上游

| 上游 | 官方文档 | 默认端口 | Docker 服务名 |
|------|----------|:--------:|---------------|
| CLIProxyAPI | https://github.com/router-for-me/CLIProxyAPI | 8317 | `cli-proxy-api` |
| Sub2API | https://github.com/Wei-Shaw/sub2api | 8080 | `sub2api` |
| AIClient-2-API | https://github.com/justlovemaki/AIClient-2-API | 3000 | `aiclient2api` |
| 任意 OpenAI 兼容 API | — | 自定 | — |

下文用 `<PORT>` 表示上表中的默认端口，用 `<SERVICE>` 表示 Docker 服务名。

## 同机部署（网关与上游在同一台服务器）

客户端 Base URL 改为：

```
http://<网关IP>:18080/v1/__gw__/t/<PORT>
```

完成。客户端 `Authorization` 头直接透传到上游，无需注册 token、无需编辑配置、无需重启网关。

对应到三个上游：

| 上游 | 客户端 Base URL |
|------|-----------------|
| CLIProxyAPI | `http://<网关IP>:18080/v1/__gw__/t/8317` |
| Sub2API | `http://<网关IP>:18080/v1/__gw__/t/8080` |
| AIClient-2-API | `http://<网关IP>:18080/v1/__gw__/t/3000` |

说明：

- **安全默认**：纯数字端口 token（1024–65535，如 `8317`）默认按**仅内网**处理。对公网暴露请改用 `/__gw__/register` 注册随机 token（推荐），或启用请求 HMAC，或显式放开 `AEGIS_ALLOW_PUBLIC_NUMERIC_TOKENS=true`。
- 端口路由需要 `AEGIS_ENABLE_LOCAL_PORT_ROUTING=true`。仓库自带 Docker Compose 默认开启；裸机部署需显式开启，并把 `AEGIS_LOCAL_PORT_ROUTING_HOST` 改为 `127.0.0.1`。
- 端口路由通过 `host.docker.internal:<PORT>` 访问宿主机，因此**上游端口必须映射到宿主机**。

### Docker 服务映射（优先级高于端口回退）

仓库自带的默认 `docker-compose.yml` **不注入** `AEGIS_DOCKER_UPSTREAMS`，也不附加外部网络。默认路径是主机端口路由：把上游端口映射到宿主机，客户端走 `/v1/__gw__/t/<PORT>`。

若网关与上游都在 Docker 中，且希望走容器服务名，使用对应 overlay，并只创建该上游的外部网络：

```bash
# CLIProxyAPI
docker network create cliproxyapi_default
docker compose -f docker-compose.yml -f docker-compose.integrations.cliproxy.yml up -d

# Sub2API
docker network create sub2api-deploy_sub2api-network
docker compose -f docker-compose.yml -f docker-compose.integrations.sub2api.yml up -d

# AIClient-2-API
docker network create aiclient2api_default
docker compose -f docker-compose.yml -f docker-compose.integrations.aiclient2api.yml up -d
```

各 overlay 默认注入的映射是：

| Overlay | 默认 `AEGIS_DOCKER_UPSTREAMS` | 生成的 upstream_base |
| --- | --- | --- |
| `docker-compose.integrations.cliproxy.yml` | `8317:cli-proxy-api` | `http://cli-proxy-api:8317/v1` |
| `docker-compose.integrations.sub2api.yml` | `8080:sub2api` | `http://sub2api:8080/v1` |
| `docker-compose.integrations.aiclient2api.yml` | `3000:aiclient2api` | `http://aiclient2api:3000/v1` |

这些映射会生成 `<PORT> -> http://<SERVICE>:<PORT>/v1` 的 token 绑定，**优先级高于同名数字端口回退**。它们只有在 AegisGate 容器与上游共享 Docker 网络、且能解析对应服务名时才生效。

- 同时叠加多个 provider overlay 时，必须显式设置包含全部映射的 `AEGIS_DOCKER_UPSTREAMS`，并确保每个被引用的外部网络都已存在。
- 如果容器无法解析或访问服务名，请优先把上游端口映射到宿主机并使用端口路由。
- `docker-compose.integrations.yml` 只是兼容 overlay，本身不附加外部网络，也不会注入不可达的 Docker 上游。

## 远程部署（网关与上游不在同一台服务器）

端口路由不可用，需注册 token 绑定远程地址：

```bash
curl -X POST http://127.0.0.1:18080/__gw__/register \
  -H "Content-Type: application/json" \
  -d '{"upstream_base":"http://远程IP:<PORT>/v1","gateway_key":"<YOUR_GATEWAY_KEY>"}'
```

其中 `gateway_key` 的值为 `cat config/aegis_gateway.key` 的输出内容。

客户端使用返回的 token：`http://<网关IP>:18080/v1/__gw__/t/<token>`

也可以直接编辑 `config/gw_tokens.json`（参考 `config/gw_tokens.json.example`）：

```json
{
  "tokens": {
    "remote-claude": {
      "upstream_base": "https://远程上游地址/v1",
      "whitelist_key": []
    }
  }
}
```

该文件在热重载 watcher 的监听范围内，保存后即时生效，**无需重启网关**。命名 token 的优先级高于数字端口回退。

## 整域名转发（baseUrl = 网关域名）

前面两节都把路由键放在 URL 路径里（`/v1/__gw__/t/...`）。如果客户端只允许改域名，可以用**按域名（Host）路由**：客户端 baseUrl 直接用网关域名，形状与上游原始地址一致。

```
客户端 → https://api.ag.example.com/v1/chat/completions → AegisGate:18080 → http://127.0.0.1:8317/v1/chat/completions
```

### 1. 启动态开关

```bash
# config/.env
AEGIS_ENABLE_GATEWAY_FORWARD=true
# 前面有 Caddy/Nginx 时必填，否则任何 X-Forwarded-For 都会被当成公网客户端
AEGIS_TRUSTED_PROXY_IPS=127.0.0.1
# 可选：允许 public 规则关闭基线脱敏（默认 false）
AEGIS_FORWARD_ALLOW_PUBLIC_BASELINE_OFF=false
```

`AEGIS_ENABLE_GATEWAY_FORWARD` 与 `AEGIS_FORWARD_ALLOW_PUBLIC_BASELINE_OFF` 在启动时固定，改完需重启。

### 2. 规则文件（或控制台面板）

`config/gw_forwards.json`（模板：`config/gw_forwards.json.example`），或直接使用控制台「网关转发」面板。`upstream_base` 填上游**根地址，不带 `/v1`**；整个域名的路径原样透传。

```json
{
  "version": 1,
  "forwards": {
    "api.ag.example.com": {
      "enabled": true,
      "upstream_base": "http://127.0.0.1:8317",
      "note": "CLIProxyAPI 同机",
      "expose": "internal",
      "filters": { "mode": "policy" }
    }
  }
}
```

该文件也在热重载监听范围内，保存即生效（无需重启）；启动开关除外。

### 3. 客户端

Base URL 改为 `https://api.ag.example.com`（前缀 `http://` 则为 `http://api.ag.example.com:18080`）。`Authorization` 仍由客户端自带并透传给上游。

### 4. 分流规则

| 请求 | 落点 |
|------|------|
| `POST /v1/chat/completions`、`/v1/responses`、`/v1/messages` | 网关 V1 管线，按规则的过滤开关处理 |
| 其余全部路径与方法（含其它 `/v1` POST、`/v2/*`、`/relay/*`、上游管理台、OAuth 回调、静态资源） | 原样转发到 `upstream_base`，不过滤 |
| `/__gw__`、`/metrics`、`/health`、`/ready`、`/`、`/robots.txt`、`/favicon.ico` | 网关自身，永不转发（上游同名路径会被遮蔽） |
| `/__ui__`（控制台） | 永不转发，且在转发域名上**不提供**：返回 403 `forward_console_blocked`，控制台请从网关自身地址访问 |

每条规则可单独开关 13 个过滤器（`filters.mode: "custom"`），能打开全局关掉的、也能关掉全局开着的。基线是 `redaction` 与 `exact_value_redaction`。

### 5. 安全前提（必读）

- **本层不鉴权，只选目的地。** 网关只是把请求送到规则指定的上游；真实凭据是客户端的 `Authorization`。`expose` 默认 `internal`（仅内网客户端）；要开放公网必须显式写 `public`。
- **隔离粒度**：同一转发域名上的所有客户端共享一个 tenant 与会话 / 工具缓存命名空间，等同于共用一个 token；需要按客户端隔离请用 token 路径。
- **`AEGIS_ENFORCE_LOOPBACK_ONLY`**：默认 `true` 时 boundary 拒绝所有非本机对端。网关只由同机 Caddy/Nginx 访问时可以保持默认；客户端直连网关时必须设为 `false`。
- **`AEGIS_ENABLE_REQUEST_HMAC_AUTH=true` 与转发互斥**：HMAC 会强制所有非 passthrough 请求带签名，浏览器无法提供；两者同开时转发表拒绝加载并在日志打 ERROR，控制台也拒绝修改转发表（409）。
- `public` 规则关闭基线脱敏需要启动态 `AEGIS_FORWARD_ALLOW_PUBLIC_BASELINE_OFF=true`，否则该条目直接判为非法（`_denied`，请求 403），并在日志打 ERROR。关闭 `redaction` 只停管线层 PII 脱敏，发往上游前的转发层 PII 清洗是强制基线、仍然生效；关闭 `exact_value_redaction` 则两层都不再替换精确值。
- 上游命中 `AEGIS_UPSTREAM_WHITELIST_URL_LIST` 时，三条 LLM 路由整管线跳过，该规则的过滤开关不生效；启动日志打 WARNING，控制台行内标「开关不生效」。
- 三条 LLM 路由的流式响应要经过安全扫描，滞后 `AEGIS_STREAM_SCAN_INTERVAL_CHUNKS × 2`（默认 8）个事件转发：受滞后的事件（chat completions / responses 上带文本的事件，messages 上全部 `message_*` / `content_block_*` 事件）要等上游再发出 8 个同类事件或回复结束才放行。首个受滞后事件要等到上游第 9 个这类事件，之后按上游节奏逐条到达，短回复基本整段到达；启动日志 `stream scan config: ... holdback_events=8` 给出当前值。其他路径上的 SSE（透传面）不缓冲。调低 `AEGIS_STREAM_SCAN_INTERVAL_CHUNKS`（1–16，需重启）可缩短等待，代价是扫描更频繁。
- 配置文件解析失败 / `version` 不是 `1` / 顶层结构非法时，**网关已知的全部 host（生效的与已被拒绝的）一律 403**（`forward_config_invalid`），连续多次保存坏文件也不会放行，不会静默回落到默认上游；单条非法只影响该 host。重启同样不会放行：每次成功加载后，网关把域名清单记在规则文件旁的 `config/.gw_forwards.json.hosts`（0600），启动时文件已坏也按这份清单拒绝；文件能解析但 `version` 不对时，文件里列出的域名同样拒绝。删除规则文件即表示不再转发，清单随之删除。文件修好（或删除）之前，控制台拒绝写入，避免覆盖正在修改的文件。
- 保留路径（`/__gw__`、`/metrics`、`/health`、`/ready`、`/`、`/robots.txt`、`/favicon.ico`）即使规则停用或非法也照常由网关响应。
- **控制台不在转发域名上提供**：转发域名承载上游自己的页面与脚本，若与控制台同源，上游脚本可以读取控制台的 CSRF token、带着会话 cookie 调用管理接口，或注册 Service Worker 截获登录表单。因此任何命中的转发域名（包括停用、非法、文件损坏时）上的 `/__ui__*` 一律 403 `forward_console_blocked`。请用网关自身地址打开控制台，例如 `http://127.0.0.1:18080/__ui__`；转发域名不能是 IP，所以用 IP 访问始终可达。
- 带 `Content-Length` 的上传流式透传；无 `Content-Length` 的上传会先缓冲。两种情况都受同一上限约束：取 `AEGIS_FORWARD_MAX_REQUEST_BODY_BYTES`（默认 64MB）、`AEGIS_V2_MAX_REQUEST_BODY_BYTES` 与 `AEGIS_MAX_REQUEST_BODY_BYTES` 中的最大值，所以调低前者不会低于后两者。超过上限返回 413，所有方法都适用。
- 只改写响应头：绝对与协议相对的 `Location`（保留客户端访问时的端口）、`Set-Cookie` 的 `Domain`（无法映射则删除该属性）、`Access-Control-Allow-Origin`。响应体不改写，上游页面里写死的自身地址会露出。上游的 `Date` / `Server` 不转发，由运行网关的服务器（uvicorn）写自己的一份，避免客户端收到两份。
- 响应体按上游的编码原样透传，因此客户端没带 `Accept-Encoding` 时，网关向上游发送 `Accept-Encoding: identity`，不替客户端声明 gzip；客户端自己带了就原样转发。不支持 WebSocket；TRACE / CONNECT 等方法返回 405。
- 转发类请求头（透传路径与三条 LLM 路由规则相同）：
  - 对端不是 `AEGIS_TRUSTED_PROXY_IPS` 中的可信代理时，客户端自带的 `X-Forwarded-For` / `X-Real-IP` / `Forwarded` / `X-Forwarded-Host` / `X-Forwarded-Proto` 会被替换为真实对端、协议与 `Host`。
  - 对端是可信代理时，`X-Forwarded-*` 保留代理写入的值；`X-Real-IP` 改为网关解析出的客户端 IP，`Forwarded` 删除，因为反代通常不接管这两个头。
  - 控制台的 `aegis_ui_*` cookie 不会转发给上游，上游下发的同名 cookie 也会被丢弃。
- 路径按客户端发送的原样（保留百分号编码）拼到 `upstream_base` 后面；字面 `.` / `..` 段在网关侧解析且不会越过根。
- 审计：
  - 三条 LLM 路由的审计记录在 `security_boundary` 里带 `forward_host` / `forward_mode` / `forward_branch`。
  - 透传请求每次写一条 `event: forward_passthrough` 记录，内容为域名、过滤模式、方法、不含 query 的路径、状态码、客户端 IP；被 boundary 在路由之前拒绝的（例如声明体积超限）也会记录。
  - 控制台修改规则的审计记录带新旧 `upstream_base`、暴露面与过滤开关。
- 转发域名上的 `/v2/*`、`/relay/*` 一律透传，**不**进入网关自己的 v2/relay 路由，也不受本面板开关控制。

### 6. Caddy 示例（泛域名）

```caddyfile
*.gw.example.com {
    # 管理面永不出网
    @gw_admin path /__gw__ /__gw__/* /__ui__ /__ui__/*
    respond @gw_admin "forbidden" 403

    reverse_proxy 127.0.0.1:18080 {
        header_up Host {host}
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-For {remote_host}
        header_up X-Real-IP {remote_host}
        header_up -Forwarded
        flush_interval -1
        transport http {
            response_header_timeout 660s
            read_timeout 660s
            write_timeout 660s
        }
    }
}
```

注意这里是**整域名转发**，所以不能像 [Caddyfile.example](Caddyfile.example) 的 token 场景那样只放行 `/v1/*` 与 `/v2/*`——上游管理台、OAuth 回调、静态资源都要能到达网关。完整的两种形态对照见 [Caddyfile.example](Caddyfile.example)。

## Caddy 对外暴露

形态：

```
客户端 → https://api.example.com/v1/__gw__/t/<token>/... → Caddy → AegisGate:18080 → localhost:<PORT>
```

参见 [Caddyfile.example](Caddyfile.example)。要点：

- `/__gw__/*` 返回 403，管理接口不暴露到公网；示例里 `/v1/*`、`/v2/*` 之外的路径一律 404，因此 `__ui__` 也不会被暴露。
- `flush_interval -1` 必须设置，否则 SSE 流式会被缓冲。
- `response_header_timeout 660s`：长时间推理不超时。
- 同时在网关侧设 `AEGIS_TRUSTED_PROXY_IPS=127.0.0.1`（或你的 Caddy 地址）。默认 `AEGIS_XFF_STRICT_INTERNAL=true` 下，可信代理列表为空时任何 `X-Forwarded-For` 都会让请求被当成公网客户端。
- 自己启动 uvicorn 时带上 `--no-proxy-headers`（`aegisgate-local.py` 与 Dockerfile 已带）。uvicorn 默认信任 127.0.0.1 的 `X-Forwarded-For` / `X-Forwarded-Proto`，会先把同机 Caddy 这个对端换成客户端地址：`AEGIS_ENFORCE_LOOPBACK_ONLY=true` 下请求全部被拒，`AEGIS_TRUSTED_PROXY_IPS=127.0.0.1` 也永远匹配不到。
- 对公网暴露时使用随机注册 token；纯数字端口 token 与 `__passthrough` 默认会被公网/非内网客户端拒绝。
- Caddy 只做 TLS + 转发，路由逻辑全在网关内部。
- 上游自己的管理后台建议用单独域名直连上游（CLIProxyAPI 8317 / Sub2API 8080 / AIClient-2-API 3000），不经网关。

## 更多

- 过滤模式（`__redact` / `__passthrough`）、协议转换、完整环境变量：[README_zh.md](README_zh.md)
- 终端与 IDE 客户端接入：[OTHER_TERMINAL_CLIENTS_USAGE.md](OTHER_TERMINAL_CLIENTS_USAGE.md)
- 本地 Web 控制台：[WEBUI-QUICKSTART.md](WEBUI-QUICKSTART.md)
