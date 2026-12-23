# AegisGate Provider 接入与 WebUI 配置优化方案（修订版）

> **DEPRECATED / 历史方案**：Provider 控制面已合入 `main`。现行操作与接口以 `WEBUI-QUICKSTART.md` §4.5 和 `WEBUI-API-CONTRACT.md` §10 为准。下文保留当时的缺口、决策与验收口径，不再作为日常开发入口。
>
> 审查基线：`main` / 当前工作树代码
>
> 目标：用户通过 WebUI 配置中转地址、上游凭据、模型映射和安全策略后，获得稳定的客户端 Gateway Base URL，并在不破坏旧客户端的前提下完成请求转发。
>
> 范围：本文件是架构、API、迁移、实施和验收方案；不包含本次代码实现。

## 0. 执行结论

当前方案**部分可执行，但不能直接进入 Provider 实现**。必须先冻结以下两个阻断项：

1. 当前代码没有 Provider、Secret、Route 抽象，也没有网关侧上游 API Key 注入能力；Token 仍以 `upstream_base` 为唯一身份。
2. 新 Provider、旧 Token/Forward、`AEGIS_UPSTREAM_BASE_URL` 和 `AEGIS_DOCKER_UPSTREAMS` 的单一真源、写入边界和失败回滚尚未定义。

可以保留的基础能力：

- WebUI Session、CSRF、Secure Cookie、`no-store` 和安全响应头；
- 配置事务的 ETag、文件锁、失败恢复和 `pending_restart` 语义；
- Token/Forward 的现有安全管线、审计和过滤策略；
- `aegisgate/storage/crypto.py` 的 Fernet 基础能力；
- OpenAI-compatible、Anthropic-compatible 现有执行器和流式测试基线。

不应采用的做法：继续增加 `AEGIS_*` 中转字段、把 API Key 写入旧 JSON、让新旧配置双写、把 Provider Secret 交给客户端，或把 `ForwardRule` 扩展成同时承担 Host 代理和 Provider 鉴权的混合对象。

---

## 1. 当前基线与已确认缺口

### 1.1 当前实际架构

```text
AEGIS_UPSTREAM_BASE_URL ───────────────┐
                                        ├── OpenAI-compatible runtime
Token → config/gw_tokens.json ─────────┤
                                        ├── Host Forward → upstream root
Host → config/gw_forwards.json ────────┘

config/model_map.json → 启动时加载的全局兼容模型映射
```

代码事实：

| 事实 | 位置 |
|---|---|
| Token entry 主要保存 `upstream_base`、`whitelist_key` 和兼容映射 | `aegisgate/core/gw_tokens.py:94-105` |
| 同一个 `upstream_base` 复用同一个 Token | `aegisgate/core/gw_tokens.py:196-242` |
| `ForwardRule` 不包含凭据、Provider 类型或模型策略 | `aegisgate/core/gw_forwards.py:100-151` |
| 出站 Header 没有 Provider Secret 注入，仅过滤网关内部 Header | `aegisgate/adapters/openai_compat/upstream.py:377-407` |
| 请求 Token 路由直接读取 `gw_tokens` | `aegisgate/core/gateway.py:706-708` |
| 默认上游仍由 `Settings.upstream_base_url` 提供 | `aegisgate/config/settings.py:53-60` |
| `model_map.json` 只在启动阶段加载，Watcher 未监听该文件 | `aegisgate/core/gateway.py:566-568`、`aegisgate/core/hot_reload.py:630-637` |
| 旧客户端 Base URL 固定为 public origin + `/v1/__gw__/t/<token>` | `aegisgate/core/gateway_auth.py:303-313` |

### 1.2 现有能力

- 配置中心已经使用 Session、CSRF、ETag、事务写入和敏感字段安全展示。
- UI 响应已设置 `Cache-Control: no-store`、`Pragma: no-cache` 和 `Referrer-Policy: no-referrer`。
- Forward/Token 请求复用现有脱敏、响应过滤、审计和限流能力。
- 客户端自带 `x-upstream-base` 的转发路径已有 DNS 解析/IP 固定逻辑；该能力必须与新的 Provider Transport 统一，不能仅复制代码。
- Docker Compose、SQLite、Redis/PostgreSQL 已有部署边界，但 Provider 控制库和多实例语义尚未实现。

### 1.3 现有缺口分级

#### P0：必须先解决

- **凭据能力缺失**：无法通过 WebUI 安全保存并注入上游 API Key。
- **控制面单一真源缺失**：新旧路由可能读取不同配置，不能安全迁移。

#### P1：进入运行时改造前必须冻结

- 旧 Base URL 和 Token path 的不可变兼容契约；
- Provider 凭据与 legacy 客户端鉴权 Header 的优先级；
- root URL、`/v1` Base 和 endpoint 的规范化规则；
- Provider 模型映射的热更新/重启语义；
- Compose 环境权威字段不得被 UI 写回；
- 探活的 DNS pinning、重定向和私网授权；
- Secret 轮换的并发、版本和恢复策略。

#### P2/P3：可在垂直切片之后处理

- Relay 独立响应/流式 Renderer；
- 多 worker/多实例的完整共享控制面；
- RBAC、审计工作台和大规模 `router.py` 重构；
- Generic HTTP Adapter 和任意协议支持。

---

## 2. 不可变设计决策

### 2.1 单一真源和写入边界

Provider 配置采用新的控制库存储。运行时只允许一个 `RouteResolver` 负责路由解析：

```text
Provider RouteBinding
        ↓
ProviderProfile + SecretRef + SecurityProfile
        ↓
AdapterRegistry
        ↓
现有 Security Pipeline
        ↓
Pinned Upstream Transport
```

Legacy fallback 只在没有新 RouteBinding 时使用：

```text
新 RouteBinding
  ↓
Legacy Token route
  ↓
Legacy Host Forward route
  ↓
AEGIS_UPSTREAM_BASE_URL default route
```

约束：

1. 新 WebUI 只写控制库，不同时写 `gw_tokens.json`、`gw_forwards.json` 或 `.env`。
2. 旧配置在兼容期只读；迁移必须是显式、可审计、可回滚的操作。
3. `AEGIS_*` 进程环境优先于 `.env`，被环境覆盖的字段在 WebUI 中只读并返回 `source_conflict`。
4. `AEGIS_DOCKER_UPSTREAMS` 是环境权威来源，禁止把其注入结果反向写入持久化 Token 文件。
5. Provider、Secret、Route 和安全策略必须在同一个控制面事务中提交。

### 2.2 旧客户端 Base URL 不变

旧 Token 的兼容契约为：

```text
<public-origin>/v1/__gw__/t/<original-token>
```

其中：

- `public-origin` 继续由当前 trusted proxy/origin 规则生成；
- Token 字符串不能因为迁移而变更；
- `/v1`、`/__gw__/t/` 和 Token path 不能改名；
- Provider 的上游地址、路径前缀和 API Key 永远不返回给客户端；
- 新 Route 如果需要客户端 URL，也使用同一 Gateway URL 形态，不直接暴露 Provider URL。

必须增加 golden tests，逐字节比较迁移前后的 `base_url` 和实际路由结果。

### 2.3 URL 规范化

Provider 内部不保存含糊的“Base URL”字符串，而保存：

```text
origin:      https://provider.example.com
path_prefix: /v1
endpoint:    由 Adapter 根据协议决定
```

规则：

- 只允许 `http`/`https`；
- 禁止 userinfo、query、fragment；
- `path_prefix` 必须以 `/` 开始且不以 `/` 结束，根路径保存为空；
- 用户输入 root、`/v1` Base 或已知 endpoint 时，必须明确规范化或拒绝；
- Token route 和 Host Forward 保持旧语义：Token 的 `/v1` 与 Forward 的 root 不能直接互换；
- 连接时禁止客户端 Header 修改 Host。

### 2.4 凭据模式

每个 Route 必须显式声明鉴权模式：

```text
provider_managed       网关剔除客户端鉴权 Header，再注入 Provider Secret
legacy_passthrough     保持旧行为，允许客户端自带上游鉴权
no_auth                明确声明上游不需要凭据
```

不得采用“全局删除所有 `Authorization`”的实现。这样会破坏旧客户端；不删除则会允许客户端覆盖 Provider Secret。

Provider-managed 模式的注入顺序：

```text
客户端 Header
  ↓
删除 Authorization / api-key / x-api-key / proxy-auth 等鉴权 Header
  ↓
删除网关控制 Header
  ↓
保留协议允许的安全 Header
  ↓
注入 Provider Secret
  ↓
发送上游
```

Secret scheme 只允许受控枚举，例如 `bearer`、`x-api-key`、`api-key`；不允许 WebUI 提交任意 Header 名称和值集合。

### 2.5 运行态语义

- Provider Registry、RouteBinding、Secret version 和模型映射属于运行态配置，成功提交后要么全部生效，要么全部回滚。
- 旧 `config/model_map.json` 仍按当前规则启动加载；修改它只能返回 `pending_restart`，不能显示 `applied`。
- 新 Provider 模型映射由控制库保存并由 RouteResolver 按版本读取；正在进行的流式请求固定使用请求开始时的配置版本。
- Provider 禁用只影响新请求；已建立的上游流由现有连接生命周期完成，不强行关闭。
- 热更新失败时返回 `degraded` 或 `rejected`，不能留下“磁盘新值、运行时旧值”而仍显示成功。

---

## 3. 目标架构

```text
WebUI
  ↓ Session + CSRF + If-Match
Typed Provider Admin API
  ↓
Provider Control Store
  ├── ProviderProfile
  ├── SecretRef / SecretVersion
  ├── RouteBinding
  ├── ModelPolicy
  ├── SecurityProfile
  └── ConfigVersion / Audit Metadata
        ↓
RouteResolver
  ├── Provider route
  └── Legacy fallback adapter
        ↓
AdapterRegistry
  ├── OpenAI Compatible Adapter
  ├── Anthropic Compatible Adapter
  └── Relay Adapter
        ↓
Existing Security Pipeline
  ├── request redaction
  ├── response filtering
  ├── audit
  └── boundary/rate limits
        ↓
Pinned Upstream Transport
```

### 3.1 Provider Registry

建议新增：

```text
aegisgate/providers/models.py
aegisgate/providers/store.py
aegisgate/providers/resolver.py
aegisgate/providers/registry.py
```

Provider Registry 只管理声明和引用，不直接暴露密文：

```python
ProviderProfile:
    id: str
    name: str
    adapter_type: Literal["openai_compatible", "anthropic_compatible", "relay_compatible"]
    origin: str
    path_prefix: str
    credential_ref: str | None
    default_model: str | None
    model_aliases: dict[str, str]
    allowed_models: list[str]
    timeout_seconds: float
    retry_policy: dict
    enabled: bool
    security_profile_id: str
    version: int
```

首期只实现 `openai_compatible` 垂直切片；Anthropic 和 Relay 只在协议测试完成后开放。

### 3.2 Route Binding

```python
RouteBinding:
    id: str
    client_token: str
    provider_id: str
    protocol: str
    auth_mode: Literal["provider_managed", "legacy_passthrough", "no_auth"]
    security_profile_id: str
    model_policy: dict
    enabled: bool
    version: int
```

同一 Provider 可以有多个 Route：

```text
Token A → Provider A → Secret A
Token B → Provider A → Secret B
Token C → Provider B → Secret C
```

不得以 `upstream_base` 作为唯一身份。现有 `gw_tokens.register()` 的“一地址一个 Token”语义只能保留在 legacy 层。

### 3.3 Secret Store

建议新增：

```text
aegisgate/storage/secret_store.py
```

首期使用持久化控制库，例如：

```text
config/aegisgate-control.db
```

建议表：

```text
provider_profiles
route_bindings
secret_versions
security_profiles
config_transactions
```

Secret 记录：

```text
secret_ref
scheme
ciphertext
key_version
created_at
revoked_at
```

要求：

- 密文使用现有 Fernet 能力加密；
- API 只返回 `configured`、`scheme`、`version`，不返回明文；
- Secret 不进入普通 JSON、URL、Cookie、localStorage、日志、Trace、审计和异常正文；
- 替换、清除、轮换均为事务操作；
- 密钥轮换必须有进程锁、跨进程锁、原子文件替换和历史 key 保留窗口；
- 恢复测试必须覆盖错误 key、部分写入和控制库备份恢复。

### 3.4 Security Profile

```python
SecurityProfile:
    id: str
    preset: Literal["strict", "balanced", "internal_service", "compatibility"]
    filter_overrides: dict[str, bool]
    request_redaction: bool
    response_filtering: bool
    max_request_bytes: int
    max_response_bytes: int
    allow_private_target: bool
    public_exposure: Literal["internal", "public"]
    audit_mode: str
```

Provider/Route 只能收紧全局安全设置，不能通过 WebUI 打开全局关闭的保护，也不能绕过公网 passthrough 和基线脱敏闸门。

---

## 4. Adapter 与上游安全边界

### 4.1 Adapter 接口

建议新增：

```text
aegisgate/providers/adapters.py
```

```python
class ProviderAdapter(Protocol):
    def validate_profile(self, profile) -> None: ...
    def build_target(self, profile, request) -> str: ...
    def build_headers(self, profile, secret, client_headers) -> dict[str, str]: ...
    def map_model(self, profile, model: str) -> str: ...
    async def health_check(self, profile, secret) -> HealthCheckResult: ...
    def render_response(self, response): ...
    def render_stream(self, stream): ...
```

`openai_compatible` 第一阶段只作为现有执行器的兼容包装，不直接重写 `aegisgate/adapters/openai_compat/router.py`。

### 4.2 探活

Provider 探活必须：

1. 使用实际 Provider Secret，但不在响应中返回 Secret；
2. 复用上游请求的 URL 校验和 DNS/IP pinning；
3. 解析后固定连接地址，并设置正确 Host Header；
4. 私网目标只有在 `SecurityProfile.allow_private_target=true` 且部署策略允许时才可用；
5. 禁止不安全重定向；若允许重定向，每一跳重新校验目标；
6. 固定连接/读取超时和响应大小；
7. 不读取、不返回响应正文；
8. 探活完成后再写审计，记录 `success/timeout/connect_error/http_error` 等结果。

当前 `gateway_ui_routes._probe_upstream()` 只拒绝少数 metadata 主机名并直接使用 `httpx.AsyncClient`；Provider 实现不得沿用该安全边界。

### 4.3 Relay 和非 OpenAI 协议

Relay 不能只把 payload 转成 Chat 后复用 Chat SSE。当前 `relay_compat/router.py:56-101` 还要求 `x-upstream-base`，并直接调用 Chat 执行器。

因此：

- `relay_compatible` 必须单独定义请求字段、鉴权、默认上游、响应 JSON 和流式事件格式；
- 在独立 Renderer 和非流式/流式测试完成前，不得在 WebUI 中显示为“通用 Provider”；
- Generic HTTP Adapter 后置，不能允许用户提交任意协议配置后宣称自动兼容。

---

## 5. WebUI/API 契约

所有 Provider 控制面 API 位于 `/__ui__/api/`，继续使用 Session、CSRF、`If-Match`、审计和 `no-store`。

### 5.1 Provider API

```text
GET    /__ui__/api/providers
POST   /__ui__/api/providers
PATCH  /__ui__/api/providers/{id}
DELETE /__ui__/api/providers/{id}

PUT    /__ui__/api/providers/{id}/credential
DELETE /__ui__/api/providers/{id}/credential
POST   /__ui__/api/providers/{id}/probe
```

列表和读取只能返回：

- id、名称、adapter 类型；
- origin/host 的安全展示值；
- enabled；
- credential configured、scheme、version；
- 模型数量和安全 Profile；
- 最近一次探活结果和时间。

不得返回：

- API Key、Bearer Token 或完整 Authorization；
- URL userinfo、完整 DSN、query secret；
- 请求/响应正文；
- 未脱敏的上游错误原文。

### 5.2 Route API

```text
GET    /__ui__/api/routes
POST   /__ui__/api/routes
PATCH  /__ui__/api/routes/{id}
DELETE /__ui__/api/routes/{id}
```

创建或更新成功后返回：

```json
{
  "id": "route-...",
  "token": "...",
  "base_url": "https://gateway.example/v1/__gw__/t/...",
  "provider_id": "provider-...",
  "status": "applied",
  "version": 3
}
```

`base_url` 只能是 Gateway URL；上游 URL 和 Secret 不下发给客户端。

### 5.3 模型映射 API

```text
GET  /__ui__/api/routes/{id}/models
PUT  /__ui__/api/routes/{id}/models
```

Provider/Route 级模型映射优先于 legacy 全局 `model_map.json`。旧全局文件修改仍返回 `pending_restart`。

### 5.4 保存语义

- `POST/PATCH/PUT/DELETE` 必须携带具体 `If-Match`；
- ETag 冲突返回 `409 etag_mismatch`；
- 进程环境覆盖字段返回 `409 source_conflict`；
- Secret 空值表示保持，显式清除使用独立 DELETE 或 `{ "clear": true }`；
- 每次变更包含 `transaction_id`、`old_etag`、`new_etag`、`commit_state` 和组件结果；
- 写盘成功但运行态失败时返回 `rejected` 或 `degraded`，不能返回普通成功；
- 控制面审计必须在实际操作完成后写入真实 result，探活不能预先记录 `ok`。

### 5.5 WebUI 页面

新增 `www/assets/providers.js` 和 Provider 面板，用户流程为：

1. 选择受支持的 Provider 类型；
2. 填写名称、origin、path prefix；
3. 写入 API Key/Bearer Token；
4. 配置模型别名和允许模型；
5. 选择受约束的 Security Profile；
6. 保存并探活；
7. 探活成功后生成 Gateway Base URL；
8. 复制客户端配置。

Secret 输入框不得写入 DOM `data-*`、URL、localStorage 或前端普通日志。

---

## 6. 兼容迁移与回滚

### 6.1 Legacy 读取顺序

```text
RouteBinding + ProviderProfile
  ↓
legacy gw_tokens.json
  ↓
legacy gw_forwards.json
  ↓
AEGIS_UPSTREAM_BASE_URL
```

Host Forward 和 Token route 仍是不同路由类型，不能把它们强行合并成一个对象。

### 6.2 旧 Token

- 保留原 Token 字符串；
- 保留原 Gateway Base URL；
- 只增加内部 `provider_id/route_id` 关系，不修改旧 Token path；
- 旧 Token 没有上游 API Key，不能自动推断凭据；
- 用户必须在 WebUI 中显式添加 Provider Secret；
- 迁移失败不得修改旧 Token 文件。

### 6.3 旧 Forward

- `upstream_base` 是上游 root，不带 `/v1`；
- 迁移到 Provider 时保存为 `origin + path_prefix`；
- 缺失 `config/gw_forwards.json` 表示没有旧 Forward，不得自动生成示例规则；
- 原始 Host、expose、enabled 和过滤覆盖必须保留；
- 迁移完成后使用 Host Forward 兼容测试验证路径没有重复或丢失 `/v1`。

### 6.4 Compose 和环境变量

- `AEGIS_UPSTREAM_BASE_URL`、`AEGIS_DOCKER_UPSTREAMS` 等进程环境字段在 WebUI 中只读；
- Compose 注入空字符串也视为环境存在；
- UI 保存其他不冲突字段仍应成功；
- `AEGIS_DOCKER_UPSTREAMS` 只在运行时提供环境路由，不回写 `gw_tokens.json`；
- Provider 控制库必须挂载到持久化目录，密钥文件与控制库需要独立备份说明。

### 6.5 灰度和回滚

新增启动开关：

```text
AEGIS_ENABLE_PROVIDER_REGISTRY=false
```

阶段行为：

1. 开关关闭：完全使用现有 Token/Forward/default 路由；
2. 只读阶段：加载 Provider 控制库并显示状态，不参与流量；
3. 单 Route 灰度：只有显式绑定的新 Route 走 Provider；
4. 稳定后：新 UI 默认创建 Provider Route，但旧配置仍保持只读兼容；
5. 任何异常：关闭开关或移除 RouteBinding，旧路径恢复服务。

回滚不能删除旧 Token、Forward 或 `.env`，也不能依赖重新生成客户端 Token。

---

## 7. 分阶段实施与 PR 顺序

### PR-0：契约冻结

涉及：

- `PROVIDER_WEBUI_OPTIMIZATION_PLAN.md`
- `WEBUI-API-CONTRACT.md`
- `config/README.md`
- Provider schema 草案

交付：

- 单一真源和写入边界；
- Base URL/Token path golden contract；
- URL/path 规范化；
- 三种 auth mode；
- Secret 不回显和 If-Match 语义；
- 单进程/多实例产品边界。

验收：只增加契约和失败测试，不改变现有流量。

### PR-1：Control Store 和 Secret Store

涉及：

- `aegisgate/providers/`
- `aegisgate/storage/secret_store.py`
- `aegisgate/storage/crypto.py`
- 数据库初始化和备份文档

交付：

- Provider/Route/SecurityProfile/SecretVersion 持久化；
- 原子事务、版本/CAS、文件/数据库锁；
- Secret 加密、轮换、恢复；
- `/ready` 中展示控制库健康状态，但不泄露 Secret。

验收：写入失败、并发冲突、错误 key、备份恢复均能明确失败或回滚。

回滚：Provider 开关保持关闭，旧配置不变。

### PR-2：RouteResolver 和 OpenAI Adapter

涉及：

- `aegisgate/providers/resolver.py`
- `aegisgate/providers/registry.py`
- `aegisgate/adapters/openai_compat/upstream.py`
- `aegisgate/core/gateway.py`

交付：

- 新 Route → Provider → Secret → Adapter 链路；
- Provider-managed/legacy passthrough Header 行为；
- URL canonicalization、DNS pinning、Host 绑定；
- Provider 级模型映射；
- 流式请求固定配置版本。

验收：同一上游两个 Secret 可以独立工作；旧 Token/Forward 请求逐一回归。

回滚：只允许显式 Provider Route 走新路径。

### PR-3：Migration 和 Compose 边界

涉及：

- `gw_tokens.py`
- `gw_forwards.py`
- migration 模块
- `docker-compose.yml`
- deployment 文档

交付：

- 只读导入和显式迁移；
- 缺失 Forward 文件处理；
- Compose 环境权威字段；
- 迁移预检、报告、失败恢复和审计。

验收：迁移前后旧 Token Base URL、Host Forward 和默认上游行为一致。

回滚：删除新 RouteBinding，不修改 legacy 文件。

### PR-4：Provider Admin API 和探活

涉及：

- `gateway_ui_routes.py`
- `ui_control_audit.py`
- API schema/序列化模块

交付：

- Provider/Secret/Route/Model/Security CRUD；
- Session、CSRF、ETag、no-store；
- Provider-aware probe；
- 探活完成后真实审计；
- 敏感字段安全展示。

验收：Secret 不出现在任何响应、日志、审计、异常或 URL 中。

### PR-5：WebUI

涉及：

- `www/index.html`
- `www/assets/providers.js`
- `www/assets/app.js`
- `www/assets/app.css`

交付：

- Provider 创建、编辑、禁用、删除；
- Secret 设置/替换/清除；
- 模型映射和安全 Profile；
- 探活结果和 Gateway Base URL；
- source、pending、blocked 和 rollback 状态展示。

验收：前端不将 Secret 写入 localStorage、URL、DOM data attribute 或普通日志。

### PR-6：协议扩展和发布

首期只发布 OpenAI-compatible。Anthropic、Relay 和 Generic HTTP 分别满足独立协议/流式测试后再开放。

交付：

- 迁移测试、部署 smoke、恢复文档；
- Fernet key 和控制库备份/恢复；
- 单进程限制或多实例共享控制面；
- Release checklist 和旧客户端兼容报告。

---

## 8. 必须补充的测试

建议新增：

```text
aegisgate/tests/test_provider_registry.py
aegisgate/tests/test_provider_routes.py
aegisgate/tests/test_provider_secret_store.py
aegisgate/tests/test_provider_adapters.py
aegisgate/tests/test_provider_migration.py
aegisgate/tests/test_provider_security.py
aegisgate/tests/test_ui_providers.py
```

### 8.1 数据和并发

- Provider/Route/SecurityProfile CRUD、禁用和删除保护；
- 同一上游多个 Secret、同一 Provider 多 Route；
- ETag 冲突和进程并发 CAS；
- 写盘成功、reload 失败、恢复失败的 `rejected/degraded` 语义；
- 多进程或明确单进程限制的验收。

### 8.2 Secret 和日志

- Secret 不出现在 GET、审计、日志、Trace、错误详情、URL、Cookie、localStorage；
- 加密文件权限、错误 key、备份恢复；
- 并发 Fernet rotation 不丢历史 key；
- Secret 替换过程中旧版本和新版本的可用性明确。

### 8.3 Header、模型和协议

- Provider-managed 模式下客户端 `Authorization/api-key/x-api-key` 不能覆盖 Provider Secret；
- legacy passthrough 模式保持旧客户端行为；
- 模型映射优先级、未知模型、allowed models 和版本一致性；
- OpenAI-compatible 非流式/流式；
- Anthropic 和 Relay 必须分别验证响应 JSON、SSE/event schema、错误和 EOF。

### 8.4 安全和探活

- URL userinfo/query/fragment 拒绝；
- DNS rebinding 模拟、解析后 IP 固定、IPv4/IPv6、重定向逐跳校验；
- metadata、私网、Docker service name 和显式私网授权；
- Provider disabled 后新请求拒绝、已有流不中断；
- passthrough、whitelist、baseline redaction 闸门不能被 Provider 绕过。

测试使用 `httpx.MockTransport`、自定义 resolver 和临时控制库，不依赖真实第三方 API Key。现有 `test_ui_console_usability.py`、`test_key_rotation.py`、`test_upstream_pinned_failover.py`、`test_streaming_router.py` 继续作为回归基线。

---

## 9. 部署、产品边界和完成定义

### 9.1 部署边界

- Provider 控制库、Secret key 和 legacy 配置必须分别说明持久化路径与备份方式；
- Docker 非 root 用户必须对控制库和 key 目录有最小写权限；
- Docker 网络、DNS、TLS CA、出网防火墙不由 WebUI 自动创建或修复；
- 首期按单进程控制面交付；若启用多实例，必须共享数据库、Session、配置通知和限流状态；
- 不能仅因为配置了 Redis 就宣称 Provider 控制面已具备完整水平扩展能力。

### 9.2 完成定义

只有全部满足以下条件，Provider WebUI 才算完成：

1. 用户可通过 WebUI 创建受支持的 Provider、填写 Secret、探活并创建 Route。
2. API Key 不进入 UI GET 响应、日志、审计、URL、Cookie、Trace 或客户端配置。
3. 同一上游可配置多个独立凭据和 Gateway Route。
4. 旧 Token、旧 Base URL、旧 Forward 和默认上游仍可用。
5. Provider 请求复用现有安全管线，且探活具备 DNS pinning、重定向校验和私网授权。
6. Provider、Secret、Route 和模型映射具备 ETag/CAS、原子提交、失败恢复和版本语义。
7. Provider 禁用、热更新、流式请求和回滚行为有专项测试。
8. Compose 环境权威字段不会被 UI 双写或静默覆盖。
9. 控制库、密钥轮换、备份、恢复和迁移文档与代码一致。
10. 未实现独立协议适配前，UI 不把该协议标记为“只填 URL 即可兼容”。

### 9.3 不建议的实现方式

1. 继续为每个中转增加 `AEGIS_*` 环境变量。
2. 把 API Key 明文写入 `gw_tokens.json`、`gw_forwards.json` 或普通配置表。
3. 把 API Key 放入 URL query、Cookie、客户端 Token 或 Base URL。
4. 允许 WebUI 提交任意 Header JSON。
5. 允许 WebUI 上传或执行任意 Python Adapter。
6. 让新 Provider UI 双写旧配置文件。
7. 没有兼容测试就直接改变 Token path、Origin 或 `/v1` 语义。
8. 在 OpenAI-compatible 垂直切片完成前同时实现所有协议和多实例控制面。
