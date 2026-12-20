# AegisGate 全面审查与可执行优化方案

> 审查日期：2026-12-19
> 审查基线：`main` / `b03c2ac44fb8dd86e62cfd0b51263ab5ce3c3f57`
> 工作树：审查开始时干净；本文档记录本次审查与优化交付范围。
> 说明：下文保留审查基线问题与建议；当前实现状态以代码、`CHANGELOG.md` 和 `ROADMAP.md` 为准。
> WebUI 优化 PR #146–#155 已合入 `main`。操作口径以 `WEBUI-QUICKSTART.md` 与 `WEBUI-API-CONTRACT.md` 为准。

## 0. 结论摘要

AegisGate 已具备较完整的安全网关能力：请求/响应双向过滤、HMAC + nonce、SSRF 防护、UI 会话与 CSRF、流式协议回归、SQLite/Redis/PostgreSQL 抽象、Docker 非 root 运行和基础 CI 门禁均已存在。

当前主要问题不是“缺少功能”，而是：

1. **v2 代理存在资源边界缺口**，需要优先修复请求体、响应体和连接池等待上限。
2. **安全数据处理存在日志泄露风险**，v1 上游 URL 可能把 query 凭据写入日志。
3. **声明的部署能力与实际镜像/Compose/CI 不完全一致**，尤其是 Redis/PostgreSQL optional extra、默认 Compose 外部网络和“独立启动”之间缺少明确部署档案。
4. **热更新语义不统一**，部分启动时注册的路由、后台任务和文件路径被当作可热更新配置。
5. **核心实现耦合度高，但架构结论的依赖图证据尚未随方案交付**；`router.py`、`gateway.py` 的拆分应先以可复核的边列表和小范围试点为依据。
6. **发布工程不闭环**：无锁文件、无运行态 Docker smoke、无 tag 驱动发布；版本真源和版本可追溯链路也尚未定义。

建议先完成 P1 安全/部署修复，再进行架构拆分；不要在未建立协议回归基线前直接重写流式路由。部署部分先明确“独立 SQLite”与“外部上游联调”两种 Compose 契约，架构部分先补齐证据并以小型试点 PR 验证，不把全局依赖注入作为近期硬目标。

---

## 1. 项目结构与运行流程

### 1.1 目录职责

| 区域 | 当前职责 | 观察 |
| --- | --- | --- |
| `aegisgate/core/` | FastAPI 入口、生命周期、中间件、审计、热更新、上下文、转发域名 | `gateway.py` 仍承担过多组装与边界逻辑 |
| `aegisgate/adapters/openai_compat/` | Chat/Responses/Anthropic/generic/multipart 协议适配、映射、流式转发 | `router.py` 是最大复杂度中心 |
| `aegisgate/adapters/v2_proxy/` | 通用 HTTP 代理、请求脱敏、响应过滤、SSRF 防护 | 与 v1 有规则/边界/日志口径重复 |
| `aegisgate/filters/` | 请求/响应安全过滤器 | 通过 `Pipeline` 编排，依赖 `core.context/models` |
| `aegisgate/config/` | Settings、策略、规则、feature flags、字段模式 | 配置是全局 singleton，部分非法值静默降级 |
| `aegisgate/storage/` | SQLite/Redis/PostgreSQL、加密映射 | Redis 一次性消费存在非原子兜底 |
| `aegisgate/observability/` | 日志、指标、Tracing | 可观测能力是 optional extra，CI 未覆盖全部 extra |
| `aegisgate/policies/rules/` | 包内默认策略与规则真源 | v2 仍保留危险命令 fallback 副本 |
| `www/` | Web 控制台静态资源 | UI 配置元数据与运行时热更新契约需保持一致 |
| `aegisgate/tests/` | 79 个测试文件，约 37,233 行 | 覆盖面广，但缺少真实容器/后端/发布 smoke |
| `.github/workflows/ci.yml` | 测试、覆盖率、ruff、mypy、pip-audit、Docker build | 只有 build，没有启动验证和发布流程 |

静态统计：生产 Python 代码约 39,555 行，最大文件为 `aegisgate/adapters/openai_compat/router.py`（7,543 行）、`gateway_ui_routes.py`（2,236 行）和 `core/gateway.py`（2,061 行）。项目依赖图显示 `settings.py`、`logger.py`、`context.py` 是高扇出中心，并存在 `core ↔ adapters ↔ filters ↔ config` 跨层循环。

### 1.2 当前请求流程

1. **应用启动**：`lifespan()` 初始化配置/策略、密钥、存储、观测、token/forward 表、模型映射、后台任务和 hot-reload watcher。
2. **路由改写**：`GWTokenRewriteMiddleware` 识别 `/v1/__gw__/t/...`、`/v2/__gw__/t/...`，注入 token、上游、租户和过滤模式上下文。
3. **整域名转发**：`HostForwardMiddleware` 按 Host 分为 LLM 过滤分支或通用透传分支。
4. **安全边界**：`security_boundary_middleware()` 执行路径拒绝、网络限制、认证/HMAC、nonce、防 header 冲突、请求体上限及 public bypass 闸门。
5. **v1 请求过滤**：精确值脱敏 → PII 脱敏 → 请求净化/RAG/不可信内容等策略过滤。
6. **上游转发**：按协议和 token 配置转发；支持固定 IP、SSE、重试、协议兼容映射。
7. **v1 响应过滤**：异常/注入/RAG/权限/工具调用/还原后二次检查/输出净化；流式按窗口探测。
8. **v2 代理**：读取 `x-target-url`，allowlist + DNS 固定 IP + SSRF 检查，独立执行请求脱敏和响应过滤。
9. **审计与统计**：异步写入 `audit.jsonl`、统计文件和指标。

### 1.3 已验证的正向控制

- token 路由与非 token v1/v2 默认拒绝。
- token 路由拒绝 `.`/`..` 路径段。
- HMAC 使用常量时间比较，验签成功后才记录 nonce。
- v2 目标使用显式 allowlist、DNS 解析和内网地址拒绝。
- UI 有网络限制、会话认证、CSRF 和登录限流。
- Docker 使用非 root 用户、`cap_drop: ALL`、`no-new-privileges`。
- token、规则、密钥和部分运行文件使用原子写入或 `0600` 权限。
- 流式协议、EOF、工具调用增量、过滤超时和边界访问已有较多回归测试。

---

## 2. 独立审查发现

严重度定义：

- **P0**：可直接导致严重安全事故或服务不可用，应立即修复。
- **P1**：高概率安全/可靠性/部署阻断问题，应在下一轮合并前处理。
- **P2**：明确的工程债务或可控风险，应排入近期迭代。
- **P3**：中长期架构/流程优化。

### 2.1 P1：安全与可靠性

#### F-01 v2 非 POST 请求绕过请求体上限，可能造成内存 DoS

- **位置**：`aegisgate/core/gateway.py:1353-1378`、`aegisgate/adapters/v2_proxy/router.py:1514-1531`
- **证据**：边界只对 `POST/PUT/PATCH` 执行 `Content-Length` 和有界读取；v2 接受所有 HTTP 方法，并直接执行 `await request.body()`。
- **影响**：持有 v2 token 的请求可用 GET/DELETE 或 chunked body 绕过边界，多个大请求可耗尽进程内存。
- **方案**：在边界层和 v2 入口共用一个 bounded body reader。先处理非法/冲突的 `Content-Length`，再同时限制声明长度与实际读取字节数；不得仅依赖 `Content-Length`。对 `_ALL_METHODS` 中的 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS 明确规定：允许带 body 的方法有界读取，HEAD/OPTIONS 的非空 body 要么同样有界读取，要么显式拒绝，不能留给框架默认行为。
- **验收**：GET/DELETE 以及其他允许带 body 的方法，固定长度和 chunked 超限均返回稳定的 `413 request_body_too_large`；非法/冲突长度返回 `400 invalid_content_length`；HEAD/OPTIONS 的非空 body 行为有专门用例；任何超限请求在超过 cap 后立即停止读取，不完整缓冲 body。

#### F-02 v2 非流式响应没有硬大小上限

- **位置**：`aegisgate/adapters/v2_proxy/router.py:1051-1056`、`:1603-1659`
- **证据**：`client.request()` 后直接读取 `upstream_response.content`；没有使用 `max_response_length` 或字节级上限。
- **影响**：allowlist 上游返回超大响应时，过滤前完整驻留内存；并发场景可导致 OOM。
- **方案**：非流式请求改为 `client.stream()` + 受控 chunk 读取。先检查 `Content-Length`，超过上限时不下载正文；无长度或不可信时累计实际字节，超过上限立即关闭上游。明确限制是“网关解码后实际读取字节数”还是 wire bytes，并处理 `Content-Encoding`。建议统一返回 `502 upstream_response_too_large`，不要在请求体未超限时复用 `413`。
- **验收**：固定长度和 chunked 超限响应都不会完整读入内存；上游响应被关闭且连接回池行为明确；客户端收到稳定的错误码、状态码和 JSON 结构；正常响应仍保持原状态码、响应头和内容语义。

#### F-03 v1 上游 URL 日志可能泄露 query 凭据和 userinfo

- **位置**：`aegisgate/core/gateway.py:400-404`、`aegisgate/adapters/openai_compat/router.py:1993-1999`、`aegisgate/adapters/openai_compat/upstream.py:435-455,471-503,631-671,682-712`
- **证据**：启动日志记录完整 `AEGIS_UPSTREAM_BASE_URL`；v1 转发日志使用 `url=%s`/`connect_url=%s`，而通用路由会透传 query。
- **影响**：`api_key`、`access_token`、密码或用户数据可能进入 debug/warning 日志、日志采集系统和故障记录。
- **方案**：增加统一 `safe_url_for_log()`：移除 userinfo，query value 全部掩码，最多保留非敏感 key；所有 v1/v2/forward URL 日志复用。另行增加安全的 `safe_payload_for_log()` 或明确禁止原文输出：`AEGIS_LOG_FULL_REQUEST_BODY=true` 时也必须掩码常见凭据字段；上游异常详情不得携带完整请求 URL 或未脱敏响应体。错误响应只返回稳定错误码和安全摘要，不回显完整 URL、凭据或上游原始正文。
- **验收**：分别覆盖 URL query、userinfo、httpx 异常详情、完整请求体调试日志和上游错误正文；这些日志/错误响应中不出现密码、token、api_key、signature 等原值；增加 query-secret 与 body-secret 回归测试。

#### F-04 Docker 文档声明支持 Redis/PostgreSQL，但镜像未安装对应 extra

- **位置**：`Dockerfile:11-16,49`、`pyproject.toml:74-83`、`aegisgate/storage/redis_store.py:27-30`、`postgres_store.py:40-42`、`pipeline_runtime.py:141`
- **证据**：Docker 只安装基础依赖和 `.[semantic]`；Redis/PostgreSQL 是独立 optional extras；`pipeline_runtime` 导入时立即创建 store。
- **影响**：Docker 中设置 `AEGIS_STORAGE_BACKEND=redis|postgres` 可能在启动阶段因缺少包直接失败。
- **方案**：先定义镜像能力矩阵：默认镜像保持 SQLite 最小安装；Redis/PostgreSQL 通过明确的 build target、额外镜像或可审计的构建参数安装对应 extra，不再让镜像“文档上支持、运行时缺包”。`nonce_cache_backend=redis` 也必须纳入同一矩阵。文档、Compose、launcher 和 CI 使用同一能力声明。
- **验收**：SQLite、Redis、PostgreSQL 存储以及 Redis nonce backend 分别完成 import/startup smoke；缺少 optional extra 时启动错误明确指出安装方式；镜像配置与 README/Compose 能力矩阵一致。

#### F-05 Redis `consume_mapping()` 的重试兜底破坏一次性消费

- **位置**：`aegisgate/storage/kv.py:12-19`、`aegisgate/storage/redis_store.py:68-94`
- **证据**：WATCH/MULTI 连续冲突后退化为独立 `GET` + `DELETE`；并发消费者可能同时读到相同 mapping。
- **影响**：一次性还原映射可能被重复消费，破坏 redaction/restoration 的 one-shot 契约。
- **方案**：使用 Redis `GETDEL` 或 Lua 原子脚本；冲突达到上限时 fail-closed，不允许非原子兜底。
- **验收**：并发消费最多一个调用得到 mapping；连续 `WatchError` 时不会退化为双读。

#### F-06 热更新会误报部分启动时资源已生效

- **位置**：`aegisgate/core/gateway.py:513-515`、`aegisgate/core/hot_reload.py:135-160,222-260`
- **证据**：v2/relay router 是否注册由启动时 `include_router()` 决定；mapping prune、builtin compat token、model map、watcher 路径也在启动阶段建立，但相关设置没有全部列入 `_IMMUTABLE_FIELDS`。
- **影响**：UI/`.env` 保存后可能显示热更新成功，但实际路由、后台任务或 watcher 仍保持旧状态；例如关闭 v2 后路由仍存在，启动时关闭后再打开也不会注册。
- **方案**：短期将所有拓扑/生命周期/启动路径配置标为 restart-required；至少包含 `enable_v2_proxy`、`enable_relay_endpoint`、`enable_mapping_prune_task`、`enable_builtin_compat_tokens`、`docker_upstreams`、`compat_model_map_path`、`gw_tokens_path`、`gw_forwards_path`、`security_rules_path`。长期再实现有明确注册/注销、任务启停和 watcher 重建语义的动态管理器。
- **验收**：逐项列出 startup-only 字段；每项要么显示“需重启”并保留当前运行值，要么有真实运行时切换测试。UI 直接读取 `_IMMUTABLE_FIELDS`，并补充路径变更、路由开关、后台任务开关、模型映射和 Docker upstream 变更的契约测试。

### 2.2 P2：可靠性、配置和运维

#### F-07 v2 响应扫描上限实现失效

- **位置**：`aegisgate/adapters/v2_proxy/router.py:1632-1637`
- **证据**：代码先取 `response_body[:max_chars * 4]`，但响应超过该值时又把完整 `response_body` 传给 sanitizer；未超过时本来就是完整响应。
- **影响**：`AEGIS_V2_RESPONSE_FILTER_MAX_CHARS` 没有形成预期 CPU/扫描上界。
- **方案**：固定契约为“只扫描解码后的前 N 个 Unicode 字符，尾部不参与本次 v2 响应命令过滤”；不得用 `N * 4` 的字节近似替代字符边界，也不得在探针截断后把完整正文再次传给 sanitizer。尾部行为、UTF-8 多字节文本和 `Content-Encoding` 处理写入文档。
- **验收**：覆盖 N-1、N、N+1、4N+1、命中位于边界后、中文/emoji 多字节文本和压缩响应；证明 N 之后不会触发该过滤器，也不会因实现细节完整扫描响应。

#### F-08 v2 连接池等待可达 20 分钟

- **位置**：`aegisgate/adapters/v2_proxy/router.py:342-350`
- **证据**：`pool_timeout=max(timeout+5, timeout*2)`；默认 read timeout 600 秒时，pool timeout 为 1,200 秒。
- **影响**：长流占满连接池时，后续请求长时间挂起，形成连接堆积和级联拥塞。
- **方案**：将 pool timeout 与 read timeout 分离，新增 `v2_pool_timeout_seconds` 或等价的独立上限，默认 5–10 秒并设置最大值；不要让长流的 read timeout 决定排队时长。
- **验收**：timeout helper 测试保证 pool timeout 不随 read timeout 线性放大；池耗尽在短时间内返回稳定的 `503 v2_connection_pool_exhausted`（或明确选定的单一错误语义），不继续占用请求协程。

#### F-09 审计写入失败不会改变 readiness，且 audit 文件永不轮转

- **位置**：`aegisgate/core/audit.py:25-34,80-87`、`aegisgate/core/gateway.py:1936-2023`
- **证据**：审计 worker 捕获 `OSError` 后只记录 warning；`/ready` 没有 audit sink 检查；`audit.jsonl` 只 append，不按大小或日期轮转。
- **影响**：磁盘满/权限改变时审计会静默缺失；长期运行会无限增长并最终耗尽磁盘。当前文档还将 `storage_failure_action=block` 描述为涵盖 audit 持久化，与实际行为不完全一致。
- **方案**：先明确审计是 best-effort 还是合规必达。默认将 audit sink 失败标为 degraded，提供失败计数、队列丢弃计数、当前 sink 状态和按大小/日期轮转（保持 0600），但不因普通审计故障自动阻断全部业务；若确需合规必达，新增独立的 `audit_failure_action`，不要复用仅为 mapping 设计的 `storage_failure_action`。
- **验收**：写入失败可在指标和 `/ready` 中观测；默认 readiness 语义不因单纯审计故障变成全站不可用；合规模式下才验证 fail-closed；轮转、磁盘恢复、队列满和进程退出均有测试。

#### F-10 配置非法值会静默降级

- **位置**：`aegisgate/storage/__init__.py:12-19`、`aegisgate/core/security_boundary.py:87-93`、`aegisgate/config/security_level.py:22-27`
- **证据**：未知 `storage_backend` 默认走 SQLite，未知 `nonce_cache_backend` 默认走 memory，未知 `security_level` 默认 medium。
- **影响**：拼写错误可能改变安全/一致性语义而不阻止启动；多实例场景中 nonce backend 写错尤其危险。
- **方案**：在 `Settings` 使用枚举/校验器做 fail-fast，并保留已文档化的兼容别名 `postgresql`，内部统一归一化为 `postgres`。启动前输出非敏感的最终生效配置摘要；optional extra 缺失时给出明确安装方式，避免等到 `pipeline_runtime` 导入时才抛底层异常。UI、环境变量、Compose 和启动校验共用同一模型。
- **验收**：非法值启动失败并指出字段；`postgresql` 旧配置继续可用；Redis/PostgreSQL/Redis nonce extra 缺失时错误明确；敏感字段不会出现在配置摘要；热更新非法值保持旧快照并标为失败。

#### F-11 依赖不可复现，镜像基础版本也未固定 digest

- **位置**：`pyproject.toml:34-90`、`Dockerfile:1,11-29`、`.github/workflows/ci.yml:27,78,96,112`
- **证据**：依赖均以 `>=` 为主，Docker 明确没有 lockfile；CI/Docker 每次重新解析。
- **影响**：同一 commit 在不同时间得到不同运行环境；安全依赖升级、回归复现和供应链审计不稳定。
- **方案**：引入 `uv.lock` 或带哈希的 constraints；CI、Docker、launcher 统一使用；固定 Python 基础镜像 digest；用 Renovate/Dependabot 定期更新。
- **验收**：同一 commit 依赖解析可复现；pip-audit 覆盖所有支持的 extras；依赖更新有单独 PR 和回归结果。

#### F-12 默认 Compose 仍依赖两个外部 Docker 网络

- **位置**：`docker-compose.yml:10-18,56-62`、`README.md:124-138`
- **证据**：`cliproxy_net`、`sub2api_net` 声明为 `external: true`，新主机必须手动创建网络。
- **影响**：推荐的 Compose 部署不能在干净主机直接启动，也无法作为最小 CI smoke 环境。
- **方案**：拆成两个明确档案：基础 Compose 只使用内部默认网络，并将 `AEGIS_DOCKER_UPSTREAMS` 默认置空；三方联调使用单独的 override/profile，按启用的上游显式加入对应外部网络（包括 `cliproxy_net`、`sub2api_net` 以及 AIClient-2-API 的实际网络）并恢复服务名映射。不要让“独立启动”和“自动连接外部上游”共用一套含糊默认值。
- **验收**：默认 `docker compose config` 和最小启动成功且不会注入不可达的 Docker upstream token；联调 override/profile 对每个启用的上游都有明确网络和连通性验证；两套档案的网络、token、文档和回滚方式一致。

#### F-13 CI 质量门禁覆盖不完整

- **位置**：`.github/workflows/ci.yml:30-38,80-129`、`pyproject.toml:107-112`
- **证据**：ruff 仅启用 `E9,F63,F7,F82`；mypy 排除整个测试目录；测试发现只查 `aegisgate/tests` 直接子目录；Docker 只 build，不运行 `/health`/`/ready`；可选 extras 未进入矩阵。
- **影响**：格式/导入/常见 bug、测试类型错误、可选后端回归、镜像权限/启动失败都可能在 CI 绿灯下发生。
- **方案**：分阶段扩展 Ruff；先对测试 mypy 做非阻断报告；增加 extras smoke；修复递归测试检测或删除无效检测；增加 Docker runtime smoke、Compose config、SBOM/漏洞扫描。
- **验收**：每项支持能力都有最小 smoke；warning/skip 有预算和原因；镜像能在 CI 中健康启动。

### 2.3 P3：结构和长期维护

#### F-14 协议路由实现重复，`router.py` 是高风险维护中心

- **位置**：`aegisgate/adapters/openai_compat/router.py` 约 7,543 行，包含多个 chat/responses/messages/generic/multipart 的流式与非流式执行入口。
- **影响**：同一流式状态逻辑多份实现，容易出现“修复一个协议、漏掉另一个协议”的回归；测试成本和审查成本持续上升。
- **方案**：先以独立 spike 抽取单一流式状态机，不同时重排全部模块边界。通过现有回归和性能/内存基线后，再按 `request normalization → security pipeline → upstream transport → internal event stream → protocol renderer` 分层，最后拆 renderer/compat/transport。
- **验收**：四条流式路径保留现有回归；spike 有明确回滚开关和旧入口；只有在回归、延迟、内存和审查复杂度均不恶化后，才继续拆分；每条协议最终才收敛为薄 adapter。

#### F-15 模块层级存在循环与全局状态耦合

- **证据**：当前方案只给出依赖图结论和 importer 计数，未附图文件、生成命令或具体边列表；这些结论在补齐证据前只能作为 P3 假设，不能作为大规模重构的唯一依据。
- **影响**：导入顺序、测试 monkeypatch、生命周期和配置变更可能相互影响；但全局 DI 的收益/成本尚未以实际故障或测试隔离数据证明。
- **方案**：先保存可复核的依赖图和最小循环边列表；新增 import-linter 禁止新增反向依赖，并只选择一个边界做 DTO/port 试点。暂不承诺一次性把所有 `RequestContext`、logger、store 和 settings singleton 改成 DI。
- **验收**：有基线图、目标边界和单个试点的回归/维护收益；核心 pipeline 能脱离 FastAPI 和全局 settings 单测后，再决定是否扩大范围。

#### F-16 安全规则存在多份真源

- **位置**：`config/security_rules.py`、`aegisgate/policies/rules/security_filters.yaml`、`aegisgate/adapters/v2_proxy/router.py:_DEFAULT_DANGEROUS_COMMAND_PATTERNS`；ROADMAP R3。
- **影响**：控制台删除/修改规则不能保证 v2 行为一致；规则演进需多处同步。
- **方案**：YAML 作为唯一真源；代码 fallback 仅用于文件缺失时；统一编译器和 rule id；增加副本数量/内容一致性测试。
- **验收**：规则删除后所有执行面停止命中；规则加载失败时明确使用 last-known-good 或 fail-closed；文档与控制台展示一致。

#### F-17 进程模型边界的剩余产品化工作

- **现状**：`aegisgate/core/process_identity.py` 已在启动日志、`/health`、`/ready` 提供 pid/instance，并对多 worker 发出告警；ROADMAP R4 的第一阶段已基本完成。
- **剩余影响**：限流、stats、memory nonce、compiled-rule LRU、后台 worker 等仍是进程内状态；使用 Redis 只解决 mapping store，不能自动得到完整水平扩展能力。
- **方案**：不重复实现已有告警，只补充明确的 `deployment_mode=single_process` 展示、健康端点说明和部署兼容矩阵；长期再单独建设共享 nonce、限流、统计和配置控制面。
- **验收**：运行态能明确显示 single-process mode；文档、Compose、launcher 不暗示“Redis = 全面水平扩展”；多实例能力另立项目并逐项列出共享状态。

#### F-18 ROADMAP 与当前实现存在状态漂移

- **位置**：`ROADMAP.md:R5` 对比 `Dockerfile` 已有 `HEALTHCHECK`、依赖层缓存和 `.dockerignore` 已排除测试。
- **影响**：维护者无法判断已完成/未完成事项，执行计划会重复劳动或漏项。
- **方案**：把 R5 拆为“已完成”和“仍待办”；保留 external network 设计债务，移除已完成描述。同步 CHANGELOG 的 Unreleased 结构。
- **验收**：ROADMAP 每项都有状态、证据和下一步；CHANGELOG 使用日期/版本节。

---

## 3. 可执行实施路线图

### 阶段 0：安全与部署阻断项（建议 3–7 个工作日，可并行但先锁定契约）

| 顺序 | 任务 | 主要文件 | 验收 |
| --- | --- | --- | --- |
| 0.1 | v2 所有方法统一 bounded request body | `core/gateway.py`, `adapters/v2_proxy/router.py` | 方法矩阵、非法长度和超限错误契约明确，超限 body 不完整入内存 |
| 0.2 | v2 非流式响应硬字节上限 | `adapters/v2_proxy/router.py` | 固定长度/chunked 超限均安全关闭并返回统一错误码 |
| 0.3 | URL、payload 与错误详情安全日志 | `core/gateway.py`, `adapters/openai_compat/upstream.py`, `router.py` | 凭据不进入日志/错误响应，显式 debug 也遵守掩码 |
| 0.4 | Redis 原子 `consume_mapping` | `storage/redis_store.py` | 并发/冲突测试最多一次成功消费，旧 Redis 版本使用 Lua 兼容 |
| 0.5 | 固化 Docker/Compose 能力矩阵 | `Dockerfile`, `docker-compose.yml`, override, `README*` | SQLite 最小镜像与 Redis/Postgres/外部上游档案边界清晰 |
| 0.6 | 固化 startup-only 热更新契约 | `core/hot_reload.py`, `core/gateway_ui_config.py`, `WEBUI-QUICKSTART.md` | 相关配置显示需重启，或具备真实动态切换 |

**阶段出口条件**：上述 6 项均有针对性测试；不得以“全量测试通过”替代专项验收。

### 阶段 1：可靠性和运维（建议 3–7 个工作日）

1. 修正 `v2_response_filter_max_chars` 语义并补边界测试。
2. 将 v2 pool timeout 改为独立短超时，池耗尽快速失败。
3. 给 audit sink 增加健康状态、失败指标、队列丢弃指标和轮转/保留策略。
4. 对 `Settings` 增加枚举、范围、跨字段和 optional-extra 校验，非法配置 fail-fast。
5. 引入 lock/constraints 和基础镜像 digest；依赖更新走自动 PR。
6. 在 PR-3 的 Compose 档案基础上增加干净主机配置检查和运行态 smoke，不再重复决定网络/上游默认值。
7. 补充 `/health`/`/ready` 的版本、commit、`deployment_mode` 和关键 degraded reason；已有 pid/instance/multiprocess warning 不重复实现。

**阶段出口条件**：故障注入测试覆盖磁盘不可写、Redis 冲突、连接池耗尽、超大请求/响应和非法配置。

### 阶段 2：CI、测试和发布（建议 3–5 个工作日）

1. Ruff：先加入 `E4,E7,F,I,UP`，再按噪声逐步加入 bugbear/安全规则。
2. mypy：生产代码继续阻断；测试目录先非阻断统计，清零后转 required check。
3. extras 矩阵：默认、`observability`、`redis`、`postgres` 至少执行 import/初始化 smoke。
4. Docker：build 后运行容器，检查 `/health` 和 `/ready`；增加 `docker compose config`。
5. warning/skip：为环境依赖 skip 加 marker 和原因；设 warning 预算，不允许无解释增长。
6. 发布闭环：先选定单一版本真源（建议 `pyproject.toml`，包内 `__version__` 由其派生），再执行 tag → 版本校验 → wheel/sdist → GHCR 镜像 → SBOM/漏洞扫描 → provenance。
7. 将 commit/tag 写入健康端点和启动日志，保证生产实例可追溯；版本来源、镜像标签和回滚标签必须一致，并由 CI 阻止 `pyproject.toml`、包版本和 tag 不一致。

**阶段出口条件**：CI 能验证“可运行”，而不只是“可导入/可构建”；每个 release tag 都有可追溯包和镜像。

### 阶段 3：架构演进（建议分多个独立 PR，至少 1–2 周）

#### 3.1 先做边界守护

- 新增 architecture/import-linter 规则，禁止新增 `filters → gateway`、`config → core` 等反向依赖。
- 先定义一个最小 domain DTO/port 试点（建议流事件或过滤结果），不要一次性迁移所有请求、响应、settings/logger/store。
- 只有试点证明测试隔离和边界收益后，才逐步扩展可注入接口。

#### 3.2 先收敛规则真源

- YAML 是规则唯一真源。
- v1/v2/forward 共用规则加载和编译结果。
- 规则快照带 generation，单个请求固定使用同一 generation。
- 规则写入、热加载、失败回滚和 last-known-good 行为形成一条事务协议。

#### 3.3 再以 spike 拆 `router.py`

推荐拆分顺序：

1. `protocols/normalizers.py`：三种协议输入归一化。
2. `pipeline_execution.py`：请求/响应管道和超时。
3. `transport.py`：HTTP client、固定 IP、重试、超时、SSE 原始帧。
4. `stream_state_machine.py`：统一 holdback、probe、EOF、终止状态。
5. `renderers/`：Chat、Responses、Messages、generic 输出。
6. `router.py`：仅保留 FastAPI route handler 和依赖组装。

每一步都必须先保留旧入口，使用现有 `test_streaming_router.py` 做回归，再删除重复实现。

#### 3.4 扩大架构拆分

仅在 3.1–3.3 的边界、基线和回滚机制稳定后，才继续拆 renderer/compat/transport，并逐步减少 gateway re-export。

### 阶段 4：治理与文档

- 更新 `ROADMAP.md` 的 R5、R3、R4 状态。
- 将 `CHANGELOG.md` 收敛为版本/日期节。
- 建立“安全配置变更检查表”：绕过开关、HMAC、trusted proxy、目标 allowlist、日志原文开关、存储 backend。
- 为每个 release 生成部署兼容矩阵：Python、Docker、SQLite、Redis、PostgreSQL、Observability extras。
- 明确产品边界：当前默认是 single-process gateway；多实例是单独能力，不以“使用 Redis”作为等价声明。

---

## 4. PR 拆分与依赖关系

建议不要把所有问题放进一个大 PR：

1. **PR-1：v2 资源边界**（F-01/F-02/F-07/F-08）
2. **PR-2：敏感日志与审计可靠性**（F-03/F-09）
3. **PR-3：存储、镜像能力和 Compose 档案**（F-04/F-05/F-10/F-12）
4. **PR-4：热更新契约**（F-06）
5. **PR-5：CI、依赖和发布基础设施**（F-11/F-13、阶段 2 的版本/发布闭环）
6. **PR-6：规则单一真源**（F-16）
7. **PR-7：流式状态机 spike**（F-14 的第一步；通过后再拆 renderer/transport）
8. **PR-8：架构边界守护与单点 DI 试点**（F-15；F-17 仅补剩余文档/运行态字段）
9. **PR-9：ROADMAP/CHANGELOG 与部署文档治理**（F-18 及阶段 4）

依赖关系：PR-1/2/3 可并行，但 PR-3 必须先于 PR-5 的 Compose/运行态 smoke；PR-4 依赖配置 UI/热更新测试；PR-6 先于 PR-7；PR-7 通过旧入口回归后才允许继续架构拆分；PR-8 是长期演进，不应阻塞安全修复。每个 PR 必须声明影响文件、错误码/配置兼容性、回滚方式和专项验收，不得把未验证的架构 spike 与 P1 修复合并。

---

## 5. 本次验证记录

已执行：

- `git fetch origin`：本地 `main` 与 `origin/main` 一致，领先/落后均为 0。
- `ruff check --select E9,F63,F7,F82 .`：通过。
- `mypy . --exclude aegisgate/tests`：通过；LSP 另提示 optional `redis` 未安装，这是环境覆盖缺口，不等同于生产代码错误。
- 定向测试：
  - `test_ci_quality_gates.py`
  - `test_gateway_boundary_access.py`
  - `test_security_modules.py`
  - `test_sqlite_connection_reuse.py`
  - 结果：**116 passed，3 warnings**。
- LSP/结构检查：核心依赖图已生成；`router.py` 超过 LSP 单文件诊断上限，不能据此宣称该文件无诊断。
- 三路独立审查：架构与流程、安全与可靠性、测试/CI/文档/运营；结论集中在 v2 资源边界、敏感日志、Redis 原子性、Docker extra、CI runtime smoke 和架构耦合。
- 证据边界：依赖图文件、生成命令和具体循环边未随本方案交付；F-14/F-15 在这些材料补齐前仅作为 P3 假设，不得单独触发全量架构重构。

未执行：全量测试、全量构建、Docker/Compose 实际启动、Redis/PostgreSQL 集成测试。原因是本次目标是审查与方案落盘，且项目规范禁止默认运行全量测试/大型构建；这些内容已列入阶段验收。

---

## 6. 完成定义（Definition of Done）

一次优化只有同时满足以下条件才算完成：

1. 有明确的代码边界和变更范围。
2. 有针对性回归测试，包含失败/超限/并发场景，并固定错误码、状态码和响应结构。
3. 有配置与文档契约更新，包含旧配置兼容性和迁移方式。
4. 有运行态指标或日志证明新行为生效，且不泄露敏感值。
5. 有回滚方式，不依赖手工恢复未知状态；配置、规则、镜像和依赖均可回退到 last-known-good。
6. Docker/Compose 能力矩阵与实际安装内容一致，默认档案不隐式依赖外部服务。
7. 任务完成后重新检查 `git diff`、`git status`、敏感文件和生成文件噪声。

本文件是执行基线；后续实施应按 PR 编号逐项勾选，不建议直接把全部 P1/P2/P3 内容合并成一次大重构。
