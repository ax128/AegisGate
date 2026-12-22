# AegisGate WebUI API 契约

> 冻结基线：`main` / `71e6a754a96d6b613dd96e6f98a7c64b03e7438d`  
> 现行状态：阶段 0–4 已合入 `main`。本文继续冻结配置来源、保存事务、Token 兼容、审计事件、敏感字段和状态真值表。  
> 若实现与本文冲突，先改契约再改代码。操作说明见 `WEBUI-QUICKSTART.md`。  
> 阶段 0 冻结时本文不改变运行时行为；后续实现已按本文落地。

仓库根目录的 `docs/` 被 `.gitignore` 排除，因此契约文档放在仓库根目录，与 `WEBUI-QUICKSTART.md` 同一层。控制台文档页仍是允许名单，本文不会被 `/__ui__/api/docs` 自动发布。

---

## 0. 与方案的实施差异

对照当前代码后，执行口径相对方案稿做了这些调整。现行实现以当前代码和本文为准。

| 差异 | 原因 | 影响 |
| --- | --- | --- |
| 契约文档落在 `WEBUI-API-CONTRACT.md`，不写入 `docs/` | `docs/` 被 gitignore，提交后不会进入版本库 | 审查与回归测试读取仓库根目录文件 |
| `init_config` 继续保留两套目录解析：规则 YAML 走策略目录，`.env` 走运行时配置目录 | `paths.py` 已写明 bootstrap 规则目录与运行时密钥目录是两个问题 | PR-UI-1 只统一 `.env` / Settings / hot reload / UI 读写 / ETag 到 `config_dir()`；不把规则 bootstrap 强行并入 |
| 现有测试大量 `monkeypatch` `gateway_ui_config._ENV_PATH`，并把 `reload_settings` stub 成 `lambda: None` | 这些测试钉的是控制台保存契约，不是热更新内部实现 | PR-UI-1 保留 `_ENV_PATH` 作为可覆盖入口；测试 stub 必须返回结构化成功结果。`reload_settings()` 返回 `None` 按失败处理，避免把缺失结果当成热更新成功 |
| 阶段 0 浏览器 smoke 在本仓库没有 Playwright/Selenium，CI 也没有浏览器 | 现有 UI 测试用 `TestClient` + 前端结构断言 | PR-UI-3 用同一套登录/CSRF/保存/冲突/掩码/重启/退出的 HTTP 会话 smoke，并断言前端提交与展示钩子；不引入新的浏览器依赖 |
| 统计曾只在 v1 `openai_compat` 完成点记录 | 阶段 0 冻结时 v2 / Forward 尚未调用 `stats.record` | PR-UI-5 已在各路径的单一完成点补采集，并用请求级标记防止重复计数 |
| Token 列表在阶段 0 继续返回完整 token | 现有控制台复制流程依赖该字段 | 观察类 JSON、日志、Trace、Prometheus、审计仍不得出现 Token 原值 |

阶段 0 明确不做：

- 不引入 `token_id` 存储迁移，不改 `gw_tokens.json` 以 Token 为键的格式；
- 不引入 journal 崩溃恢复；
- 不把 Token 管理接口移出 `/__ui__/api/`；
- 不改名现有 `token_v1` / `token_v2` 观测标签。

---

## 1. 旧计划问题状态表

`PROJECT_OPTIMIZATION_PLAN.md` 的审查基线是 `b03c2ac...`。下表按现行 `main` 校准。

| 旧计划问题 | 当前状态 | 处理方式 |
| --- | --- | --- |
| F-01 / F-02 v2 资源边界 | v2 已使用 `read_request_body_limited()`，非流式响应使用 `v2_max_response_body_bytes` | 只补缺失回归，不在 WebUI PR 中重写 |
| F-03 v1 URL 日志凭据 | 主路径已使用 `safe_url_for_log()`；配置 JSON 对 URL/DSN 去掉 userinfo 并掩码 query value | 保持；掩码展示值不得回写 `.env` |
| F-04 Docker Redis/PostgreSQL extra | 镜像默认 SQLite + semantic，存储 extra 需显式构建 | 不纳入 WebUI 范围，只记录证据 |
| F-05 Redis 一次性消费 | 属存储实现，非 WebUI | 不纳入本方案 |
| F-06 热更新误报启动时资源 | `_IMMUTABLE_FIELDS` 已包含路由、后台任务、路径和流式扫描等启动时固定项；控制台已提示需重启 | 阶段 0 继续把启动项标为 pending，不报告 applied |
| F-07 / F-08 v2 扫描上限与连接池等待 | 已有独立 `v2_pool_timeout_seconds` 与响应上限 | 不纳入 WebUI 范围 |
| F-09 audit sink 轮转/健康 | 当前代码已有轮转、失败计数和 `/ready` 展示 | 从“未实现”列表移除，只校准 WebUI 语义 |
| F-10 配置非法值 fail-fast | Settings 已有 Literal / 依赖校验和 `postgresql -> postgres` 归一化；UI Boolean 未知字符串返回 `invalid_boolean` | 保持严格解析和来源解释 |
| F-11 依赖锁定 / 镜像 digest | 已有 `uv.lock` 和 `Dockerfile` 基础镜像 digest | 不在 WebUI PR 中重复实现 |
| F-12 默认 Compose 外部网络 | 默认 Compose 已是独立档案，外部联调使用 overlay | 不把已完成的网络拆分再次纳入 WebUI 范围 |
| F-13 CI 质量门禁 | 不在 WebUI 方案范围 | 不纳入 |
| 配置来源 / 配置目录统一 | Settings、hot reload、UI 读写都走 `config_dir()`；启动和热更新都是进程环境变量 > `.env` > 默认值 | 保持；Compose 注入键在控制台只读 |
| WebUI 配置真实性 | 配置保存走锁内 ETag、结构化 reload 和失败回滚 | 保持事务真值表 |
| WebUI 敏感展示 | URL/DSN 读取时安全化；掩码回写协议已落地 | 保持 |
| 控制面审计统一 | Token、Compose、清空统计及既有控制面写操作写入版本化事件 | 保持 `ui.<resource>.<operation>` |
| Token 路径日志泄露 | route label 保持 `token_v1` / `token_v2`；兼容 Token 路径写入日志和审计前脱敏 | 不得改名 label 枚举 |

---

## 2. 配置来源、目录和运行态

### 2.1 优先级

目标运行时有效值：

```text
进程环境变量 > 解析后的 env_file > Settings 默认值
```

冻结规则：

- `env_file` 路径由 `config_dir()` 解析：设置了 `AEGIS_CONFIG_DIR` 用该目录，否则 `<cwd>/config`。Settings、hot reload、UI 读写、ETag 和 `.env` 初始化必须使用同一个解析结果。
- 只要进程环境中存在对应 `AEGIS_*` 键，即视为 `process_env`，包括 Compose 插值得到的空串。
- WebUI 只写 `env_file`，不得覆盖进程环境变量。
- 热更新必须与启动使用同一优先级，禁止再用 env 文件覆盖进程环境。
- `runtime_override` 不属于持久化来源枚举，只能表示当前进程的运行态/应用结果。

默认 `docker-compose.yml` 始终注入一批 `AEGIS_*`，其中包括可为空串的 `AEGIS_UPSTREAM_BASE_URL`、`AEGIS_DOCKER_UPSTREAMS`。这些键在进程环境中存在时，控制台对应字段只读。

### 2.2 配置 API 字段

每个配置项在读取响应中区分：

| 字段 | 含义 |
| --- | --- |
| `source` | `process_env` \| `env_file` \| `default` |
| `effective_value` | 当前进程实际使用值；敏感值只返回安全摘要 |
| `pending_value` | 已写入 env 文件但尚未被当前进程采用的值 |
| `blocked_by_environment` | 被更高优先级进程环境覆盖 |
| `runtime_state` | `applied` \| `startup_snapshot` \| `unknown`；不是新的优先级来源 |

### 2.3 保存语义

- WebUI 只提交本次变更字段。
- 被进程环境覆盖的字段在 UI 中只读，并标明 `blocked_by_environment`。
- 若请求仍包含被进程环境覆盖的字段，返回 `409 source_conflict`，整笔不写盘。
- 未出现在本次 patch 中的冲突字段不影响其他字段保存。
- 默认 Compose 下，保存日志级别等未被注入的字段必须仍然成功。
- 需要改 Compose/进程环境注入值时，应改进程环境或 Compose，并重启。

---

## 3. 配置事务、错误码和状态真值表

### 3.1 接口

```http
POST /__ui__/api/config/validate
POST /__ui__/api/config/apply
POST /__ui__/api/config
```

共同要求：登录 session；写操作 CSRF；所有响应使用安全字段序列化器；配置读取保持 `Cache-Control: no-store`。

- 新 API 强制具体的 `If-Match`（不得为空、不得为 `*`）。
- 旧 `/__ui__/api/config` 暂保留，内部复用同一事务实现；继续允许缺少 `If-Match`，WebUI 始终携带。
- `validate` 不写文件。
- `apply` 的 ETag 检查、候选构造和文件替换必须在同一把排他锁内完成。
- 不允许通过 patch 写入未列入元数据的字段。
- 未知 Boolean 字符串返回 `400 invalid_boolean`，不得再静默变成 `false`。

`GET /__ui__/api/config/history` 与 `POST /__ui__/api/config/rollback` 已启用。阶段 0 若提前占位，必须返回稳定的 `feature_not_ready`，不得产生隐式历史或回滚行为；该占位约束在阶段 2 落地后结束。回滚强制具体 `If-Match`，并复用锁、来源冲突、reload 和 `degraded` 语义。

### 3.2 应用响应

```json
{
  "ok": true,
  "transaction_id": "ui-config-...",
  "status": "applied|pending_restart|rejected|degraded|source_conflict",
  "commit_state": "none|disk_committed|disk_and_runtime_committed|unknown",
  "updated": {},
  "effective": {},
  "pending": {},
  "blocked_by_environment": {},
  "validation_errors": [],
  "restart_required": [],
  "component_results": {},
  "old_etag": "...",
  "new_etag": "..."
}
```

旧接口在兼容期内继续返回 `ok` / `updated` / `restart_required` / `config`，并逐步附带上述字段。

### 3.3 真值表

| 场景 | HTTP | ok | status | commit_state | 磁盘 | 运行时 |
| --- | --- | --- | --- | --- | --- | --- |
| 校验失败 | 400 | false | `rejected` | `none` | 未写 | 不变 |
| If-Match 冲突 | 409 | false | `rejected` | `none` | 未写 | 不变 |
| 请求含进程环境覆盖字段 | 409 | false | `source_conflict` | `none` | 未写 | 不变 |
| 热更新字段全部生效，且无启动项变更 | 200 | true | `applied` | `disk_and_runtime_committed` | 已提交新文件 | 与本次热更新目标一致 |
| 磁盘已提交，启动项尚未进入当前进程 | 200 | true | `pending_restart` | `disk_committed` | 已提交新文件 | 热更新字段已应用，启动项保持旧值 |
| 应用失败，文件和运行态均已恢复 | 409 或 500 | false | `rejected` | `none` | 已恢复为提交前字节 | 已恢复为提交前运行态 |
| 应用失败，文件或运行态恢复失败/未知 | 503 | false | `degraded` | `unknown` | 不确定 | 不确定 |

补充：

- `pending_restart` 只表示启动字段尚未进入当前进程，不得报成 `applied`。
- `degraded` 不得触发普通成功提示，必须显示 `transaction_id`。
- 阶段 0 默认不把单次配置事务失败提升为全局 `/ready` 失败。
- 任何未列入上表的组合都视为契约违规。
- 阶段 0 不把 journal、目录 fsync 和启动时 last-known-good 决策作为门禁。进程在替换后、reload 完成前崩溃时，下一次启动按磁盘 `.env` 与进程环境的既有启动规则加载。

### 3.4 错误码

| 错误码 | HTTP | 含义 |
| --- | --- | --- |
| `invalid_json` | 400 | 请求体不是 JSON |
| `invalid_values` | 400 | `values` 不是对象 |
| `invalid_field` | 400 | 字段不在元数据中 |
| `invalid_field_value` | 400 | 类型、范围或枚举不合法 |
| `invalid_boolean` | 400 | Boolean 无法严格解析 |
| `etag_mismatch` | 409 | `If-Match` 与当前文件不一致 |
| `if_match_required` | 409 | 新 apply/validate 缺少具体 `If-Match` |
| `source_conflict` | 409 | patch 含进程环境覆盖字段 |
| `env_write_failed` | 500 | 写盘失败 |
| `reload_failed` | 409 或 500 | 热更新失败且已恢复 |
| `reload_degraded` | 503 | 热更新失败且恢复失败或未知 |
| `feature_not_ready` | 404 或 501 | 阶段 0 占位码；阶段 2 接口启用后不再返回 |

---

## 4. 敏感字段、掩码回写和 no-store

### 4.1 字段矩阵

| 类别 | 字段 | 读取 | 写入 |
| --- | --- | --- | --- |
| 已声明敏感 | `postgres_dsn`、`request_hmac_secret` | 不回显原值；返回 `has_value` 与掩码 | 空串表示保持；非空表示替换 |
| URL / DSN 可能含凭据 | `upstream_base_url`、`redis_url`、`semantic_service_url`、`postgres_dsn` | 去掉 userinfo，query value 掩码 | 掩码展示值不得回写；省略=保持，新值=替换，显式清除=清空 |
| Token | Token 管理专用接口 | 阶段 0 列表仍可返回完整 token，作为兼容例外 | 新更新/删除走请求体 |
| 观察数据 | bootstrap、overview、stats、Prometheus、Trace、通用错误、日志、审计 | 不得出现 Token 原值、Authorization、完整 DSN、请求/响应正文 | 不适用 |

手工写入 `.env` 的旧 URL 也必须在读取时安全化。

### 4.2 掩码回写协议

- 省略：保持磁盘上的真实值。
- 空值：对已声明敏感字段表示保持；对 URL 字段，空值只有在显式清除动作中才表示清空。
- 替换：提交未掩码的新值。
- 清除：单独的清除语义，不得靠把掩码字符串写回去实现。
- 前端保存同分区其他字段时，不得把掩码后的 URL 写回 `.env`。

### 4.3 响应头

配置、Token、审计和危险样本等会话数据响应保持现有 UI 头：

- `Cache-Control: no-store`
- `Pragma: no-cache`
- `Referrer-Policy: no-referrer`

这些头由 `/__ui__` 安全中间件统一施加。Token 兼容层不得以“仅 UI session 可访问”替代 URL 脱敏。

---

## 5. Token 管理兼容

| 端点 | 当前兼容行为 | 阶段 0 行为 |
| --- | --- | --- |
| `GET /__ui__/api/tokens` | 返回当前列表，含完整 token | 增加资源 ETag；保留专用管理接口返回完整 token 的兼容例外；`no-store` |
| `POST /__ui__/api/tokens` | 无 If-Match | 返回 ETag、审计事件和安全响应头；完整 token 只在创建响应中返回 |
| `PATCH/DELETE /__ui__/api/tokens/{token}` | 旧客户端可能使用原始 Token 路径 | 暂保留兼容层；路径不得写入应用日志、Trace、Prometheus 或审计。弃用期限：后续独立迁移完成前保留，不在阶段 0 删除 |
| 新版更新/删除 | 不存在 | `PATCH/DELETE /__ui__/api/tokens`，请求体携带目标 Token |

约束：

- 新接口必须留在 `/__ui__/api/` 下，继续走现有 UI session、CSRF 和网络限制。
- 禁止把新接口放到 `/api/v2/tokens/...` 或其他非 `/__ui__/` 前缀。
- 阶段 0 不引入持久化 `token_id`，不改 `gw_tokens.json` 键格式，不改 `AEGIS_DOCKER_UPSTREAMS` 按 Token 名注入的行为。
- 审计只记录不可逆、带服务端密钥的 token 指纹、掩码、操作类型和资源摘要。

---

## 6. 控制面审计

新事件使用 `ui.<resource>.<operation>`：

```text
ui.config.validate
ui.config.update
ui.config.rollback
ui.token.create
ui.token.update
ui.token.delete
ui.compose.update
ui.stats.clear
ui.rule.update
ui.key.read
ui.key.rotate
ui.forward.create
ui.forward.update
ui.forward.delete
ui.forward.probe
ui.upstream.probe
ui.restart.request
```

现有历史事件不强制重写。查询层提供旧事件到新事件的归一化映射：

| 旧事件 | 新事件 |
| --- | --- |
| `config_updated` | `ui.config.update` |
| `ui_key_read` | `ui.key.read` |
| `ui_key_rotated` | `ui.key.rotate` |
| `ui_forward_create` | `ui.forward.create` |
| `ui_forward_update` | `ui.forward.update` |
| `ui_forward_delete` | `ui.forward.delete` |
| `ui_forward_probe` | `ui.forward.probe` |
| `ui_upstream_probe` | `ui.upstream.probe` |
| `ui_restart_requested` | `ui.restart.request` |

新事件增加：

- `event_schema_version`
- `control_request_id`（控制面专用，不冒充业务 `request_id`）
- `session_fingerprint`（不可逆摘要，不记录 cookie）
- `actor_ip`
- `resource`、`operation`、`result`
- `old_etag`、`new_etag`（无 ETag 的资源可为 null）
- `effective` / `pending` / `restart_required`

敏感值规则：

- 新的配置密钥、DSN、Token 事件只记录字段名、是否配置和随机 transaction 版本；不得记录可离线猜测的普通 hash。
- 如需判断同一敏感值是否变化，只允许使用独立服务端密钥生成的 HMAC 指纹，且不得与历史文件、审计文件放在同一目录。

### 6.1 现有密钥指纹兼容例外

- 保留现有 `ui_key_read` / `ui_key_rotated` 的 `sha256(key)[:16]`。网关密钥为高熵随机值，且该指纹已被现有审计使用。
- 该例外不得扩展到配置 DSN、Redis URL、Token 或新建事件。
- 阶段 0 不静默改写旧指纹格式。若后续改为 HMAC，必须提供对照期和查询兼容说明。

审计失败策略继续遵守现有 `audit_failure_action`，不得因为增加 UI 展示而默认阻断所有业务请求。

---

## 7. ETag / If-Match 兼容矩阵

| 资源 | GET ETag | 写操作 If-Match | 阶段 0 |
| --- | --- | --- | --- |
| `/__ui__/api/config` | 有 | 有则校验，无则放行 | 保持；WebUI 始终携带 |
| `/__ui__/api/config/validate` `/apply` | 不适用 | 强制具体值 | 新增 |
| `/__ui__/api/config/rollback` | 不适用 | 强制具体值 | 阶段 2 启用 |
| 规则 / 动作映射 / Compose / 精确值 | 有 | 有则校验，无则放行 | 保持 |
| `/__ui__/api/request_redaction/settings` | 有 | 强制具体值 | 保持 |
| `/__ui__/api/tokens` | 阶段 0 新增 | 阶段 0 不强制，避免打断旧客户端 | 新增 ETag，不强制 If-Match |

---

## 8. Prometheus / Trace / 日志

- Token 路径观测标签保持 `token_v1` / `token_v2`，阶段 0 和阶段 1 都不改名。
- 禁止 token、完整 URL、模型名、tenant 原值、`request_id`、规则 ID 和上游原始 error text 作为 label 或高基数 attribute。
- 阶段 0.3 清除仍含原始 Token 的请求 path 日志和 UI Token 兼容路径日志。
- 访问日志、反向代理、APM 必须能对 `/v1/__gw__/t/{token}`、`/v2/__gw__/t/{token}` 和 `/__ui__/api/tokens/{token}` 做路径脱敏。本仓库提供脱敏约定与回归测试；部署方的外部采集配置按该约定执行。

建议脱敏形态：

```text
/v1/__gw__/t/{token}...     -> /v1/__gw__/t/token_v1...
/v2/__gw__/t/{token}...     -> /v2/__gw__/t/token_v2...
/__ui__/api/tokens/{token}  -> /__ui__/api/tokens/{token_compat}
```

---

## 9. 阶段 0 已知限制

- 进程在 `.env` 原子替换之后、reload 完成之前崩溃时，没有 journal 可回放；下次启动按磁盘文件和进程环境加载。
- Token 列表仍返回完整 token，供现有复制流程使用。
- 旧 `PATCH/DELETE /__ui__/api/tokens/{token}` 仍可用，依赖路径脱敏而不是立即删除。
- 密钥审计指纹继续使用 `sha256(key)[:16]` 兼容例外。

---

## 10. Provider 控制面契约（Provider WebUI PR-0）

Provider 配置是独立控制面，不复用 `KVStore` 脱敏映射表，也不双写
`gw_tokens.json`、`gw_forwards.json` 或 `.env`。Provider Route 只在
`AEGIS_ENABLE_PROVIDER_REGISTRY=true` 且存在显式绑定时参与流量；旧 Token、Host
Forward、`AEGIS_UPSTREAM_BASE_URL` 和 Gateway Base URL 保持原语义。

### 10.1 不可变兼容契约

- 客户端地址继续是 `<gateway-origin>/v1/__gw__/t/<token>`。
- Provider URL、路径、Secret 和完整上游错误永不返回给数据面客户端。已登录控制台可以读取 origin/path 以便编辑，但不得返回 Secret。
- Legacy fallback 顺序为：Provider RouteBinding → legacy Token → legacy Host Forward → 默认上游。
- Legacy Token 的 token 字符串和 `/v1/__gw__/t/` 路径不得因 Provider 迁移改变。
- `upstream_base` 的旧 Token 语义和 Forward 的 root URL 语义不可互换。

### 10.2 Provider 管理 API

```text
GET|POST             /__ui__/api/providers
GET|PATCH|DELETE     /__ui__/api/providers/{id}
PUT|DELETE           /__ui__/api/providers/{id}/credential
POST                 /__ui__/api/providers/{id}/probe
GET|POST             /__ui__/api/routes
GET|PATCH|DELETE     /__ui__/api/routes/{id}
GET|PUT              /__ui__/api/routes/{id}/models
GET                  /__ui__/api/provider-migration/check
POST                 /__ui__/api/provider-migration/apply
```

所有写入都要求 Session、CSRF 和具体 `If-Match`；冲突返回 `409 etag_mismatch`。
Secret 写入只返回 `configured`、`scheme`、`version`，不得返回密文或明文。创建
Provider 时可在同一请求提交 `secret`/`scheme`；写入失败则回滚刚创建的 Provider。
空 Secret 表示保持；清除使用独立 DELETE。迁移执行只写控制库，保留原 Token 和
Gateway Base URL。API 的响应保持 `no-store`、`Pragma: no-cache` 和
`Referrer-Policy: no-referrer`。

### 10.3 类型与鉴权

首期仅开放 `openai_compatible`。`auth_mode` 只能是：

- `provider_managed`：删除客户端鉴权 Header 后注入受控 Provider Secret；
- `legacy_passthrough`：保持旧客户端鉴权行为；
- `no_auth`：明确不注入凭据。

`scheme` 只能是 `bearer`、`x-api-key` 或 `api-key`。不接受任意 Header JSON。

### 10.4 事务与运行态

Provider、Route、ModelPolicy、SecurityProfile 和 Secret version 在独立控制库中用
CAS/事务提交。应用失败返回 `rejected` 或 `degraded`，不能伪装成普通成功；模型映射
和 legacy `model_map.json` 的启动/热更新语义必须区分。流式请求固定请求开始时的配置
版本，Provider 禁用只影响新请求。

### 10.5 探活与灰度

探活复用上游 URL 校验、DNS pinning、Host 绑定、超时、重定向禁止和私网授权；不返回
响应正文。`AEGIS_ENABLE_PROVIDER_REGISTRY=false` 时完全不读取 Provider 流量路由。

---

## 11. 后续阶段接口

阶段 0 冻结时，下列接口在对应阶段出口前不得表现为可用。现行 `main` 上它们已经落地：

- 阶段 1：`GET /__ui__/api/overview` 与运行态 generation；`/__ui__/api/observability/summary|timeseries|facets`。
- 阶段 2：配置字段体验；`GET /__ui__/api/config/history`、`POST /__ui__/api/config/rollback`。
- 阶段 3：审计 `request_id` 列表过滤、facets、timeline。
- 阶段 4：前端拆分；只读角色仅评估，见 `WEBUI-ROLE-EVALUATION.md`，不实现完整 RBAC。
