# Roadmap

本文件只记录**尚未落地**的架构级工作与已知取舍。已经完成的改动一律记在 [CHANGELOG.md](CHANGELOG.md)，不在这里重复。带删除线的条目是完成记录，便于对照当时决策，不再作为待办。

约定：

- 这里写方向、范围与验收口径，**不写绕过方式与攻击载荷**。具体的安全问题请私下反馈给维护者，不要开公开 issue。
- 每条都标注了成本量级：S（半天内）/ M（1–3 天）/ L（1–2 周）/ XL（需专门排期）。
- 条目里的坐标是写作时的现状，动手前请以打开代码确认到的语义为准。

## 架构级

### R1 — 拆分 `router.py`，统一流式状态机（XL）

**状态（2026-12-19）**：PR-7 已完成第一步 spike。`stream_state_machine.py` 统一了有界扫描窗口、探测计数和 holdback 帧顺序，并接入 Chat 流式入口；Responses/Messages/Generic 仍保留旧入口，等待基线数据后再扩大范围。

`aegisgate/adapters/openai_compat/router.py` 目前约 6.8k 行，含 9 个 `_execute_*` 入口：chat / responses / messages / generic 各自的流式与非流式，外加 multipart。同一段逻辑在四条协议路径上各有一份实现，历史上多数流式缺陷都出在「改了一处、漏了另外三处」。

目标是把「上游事件流 → 中间事件模型 → 目标协议事件」抽成单一状态机，`_execute_*` 收敛为统一模板，差异只保留在 payload builder 与 renderer。

前置条件已具备：`aegisgate/tests/test_streaming_router.py` 已经把四条流式路径的回归基线建起来（四个 `_execute_*_stream_once` 都在其覆盖内），重构必须全程保持它绿。

### R2 — 协议映射收敛为双向查表（L–XL）

`tool_choice`、`usage`、`finish_reason` ↔ `stop_reason`、tool-call 增量等映射知识散落在 `adapters/openai_compat/mapper.py` 与 `compat_bridge.py`，两侧各自演化。收敛为双向查表函数并配 round-trip 属性测试后，「请求侧映射了、响应侧没映射」这类分歧才能从结构上消除。

### R3 — 规则与正则的单一真源（L）

**状态（2026-12-19）**：PR-6 已移除 V2 路由内置危险命令表。运行时统一从 `security_rules.py` 的默认快照 / `security_filters.yaml` 的可编辑覆盖读取，XSS 高置信度与 obvious-only 策略也进入 `v2_response_guard` 配置；热重载会清理对应缓存。

同一套危险命令规则的运行时读取面现在只有共享规则加载器：

- `aegisgate/config/security_rules.py` 提供缺失文件时的内置默认快照；
- `aegisgate/policies/rules/security_filters.yaml` 是正常部署的可编辑真源，Web 控制台改的就是它；
- `aegisgate/adapters/v2_proxy/router.py` 只编译加载器返回的 `sanitizer.command_patterns`，不再维护独立 fallback 表。

三件事：

1. ~~规则收敛到单一真源，另外两处退化为读取方，并补一条「副本数量/内容一致」的守护测试~~ **已完成**：见 PR-6 的 `test_rules_single_source.py`、ReDoS 守护和 V2 缓存热重载覆盖；
2. 统一扫描窗口口径 —— v2 响应过滤的上限（`AEGIS_V2_RESPONSE_FILTER_MAX_CHARS`）与流式探测窗口目前是两套算法，需要收敛成一条，并把最终语义明确写进部署文档；
3. 正则侧引入线性时间引擎（如 `google-re2`），或把 `aegisgate/tests/test_redos_guard.py` 的计时守护升级为静态 lint —— 计时守护能挡住已知形态，挡不住新写进来的回溯型正则。
   已用线性包装缓解；是否引入 re2 仍待决策。

### R4 — 进程模型固化（S + 视需求 XL）

stats、LRU 缓存、后台 worker、限流窗口全是**进程内单例**，只在单进程下语义正确。以 `--workers > 1` 或多实例形态部署时，这些语义会**静默破裂**而不是报错。README 与部署文档已写明「仅支持单进程」。

分两层做，顺序不能反：

1. ~~**必做（S）**：启动时把 pid 与实例标识写进日志和 `/health`；能读到 `WEB_CONCURRENCY` 或 `--workers` 时打 ERROR 级告警；README 与部署文档写明「仅支持单进程」。~~
   **已完成** —— 见 `aegisgate/core/process_identity.py`：启动日志与 `/health`、`/ready` 都带 `pid`、`instance` 和 `deployment_mode=single_process`；
   命中 `WEB_CONCURRENCY` / `UVICORN_WORKERS` / `GUNICORN_WORKERS` / `GUNICORN_CMD_ARGS` / `--workers N` 时打 ERROR 并在探针 body 里带 `multiprocess_warning`。
2. **视需求（XL）**：确有水平扩展需求时，再把进程内单例改造为跨进程安全（Redis 后端天然可用）。

不要把「检测到多进程就拒绝启动」当成唯一防线：worker 子进程通常看不到父进程的启动参数，会同时制造「检测不到 → 静默破裂」和「误检测 → 无法启动」两种反向故障。可靠的那一层是告警与文档，第 1 层就是按这个口径实现的——只告警，不阻止启动。

### R5 — 可部署性打磨（M）

**状态（2026-12-19）**：阶段 0/1 的部署边界已在 PR-3 落地，PR-5/PR-8 补齐了锁文件、运行态 smoke 和单进程可见性。

- ~~基线 Compose 硬依赖外部网络~~ **已完成**：默认 `docker-compose.yml` 使用内部网络且不注入上游；CLIProxyAPI / sub2api / AIClient-2-API 的外部联调分别位于 provider-specific `docker-compose.integrations.<provider>.yml` overlay。
- ~~Compose / Docker 缺少健康检查~~ **已完成**：镜像与 Compose 都提供 `/health` / `/ready` 检查，CI 在 build 后启动容器验证两个端点。
- ~~依赖层缓存与测试文件边界~~ **已完成**：Dockerfile 先复制 `pyproject.toml` + `uv.lock`、安装锁定依赖，再复制应用；`.dockerignore` 排除测试和构建产物。
- **仍待办**：发布后兼容矩阵、外部上游联调的真实连通性 smoke 和依赖更新自动化需按发布节奏维护，不在默认 PR smoke 中启动外部服务。

### R6 — 风险阈值与 `block` 语义的一致性（M）

1. ~~**`medium` 也参与阈值缩放**~~ **已完成**：`medium` 的阈值系数改为 `1.00`（中性档，
   原样使用策略 YAML 声明值）。此前 ×1.30 在三个自带策略上都 clamp 到 1.0，与 `low` 完全等价，
   且基于分数的拦截分支永不触发。选择改系数而非改 `default.yaml`，是因为前者一次修好三个策略
   （改 YAML 只修 `default`，`permissive` 仍会 medium≡low）。
   `count_threshold_multiplier` 与 `floor_multiplier` **未改**：两者都不受上限 clamp，
   没有造成档位坍缩，各自是独立的调节项。守护见 `aegisgate/tests/test_security_level_tiers.py`。

2. **`block` 在不同 filter 里语义仍不统一**（未解决）。`injection_detector` 与
   `rag_poison_guard` 的 `block` 直接设置 `request_disposition` / `response_disposition`，
   **任何档位都强制拦截**；`restoration` 与 `sanitizer` 的 `block` 只做
   `risk_score = max(..., 0.95)`，**仍受阈值约束**。
   第 1 点修好之后，后者在 `medium` / `high` 下会真正拦截，在 `low` + `default`/`permissive`
   下不会——差别从「永远不拦」变成「按档位」，但两类 `block` 的语义差异本身依然存在。
   控制台「动作映射」页把它们呈现为统一语义，用户无从看出差别。收敛方式有两条路：
   把后者也改为设置 disposition，或在控制台按「强制」/「按阈值」分开呈现。

### R7 — 无消费者的配置项（S）

- `AEGIS_RISK_SCORE_THRESHOLD` 此前没有任何运行时读取者；现已接为「策略 YAML 未声明
  `risk_threshold` 时的全局兜底值」。但仓库自带的三个策略都声明了该键，所以它对默认部署仍然
  不起作用。是否要让它成为真正的全局下限，取决于 R6 的决策。
  策略文件缺失时走的 `policy_engine._BUILTIN_DEFAULT_POLICY` 同样显式声明该键并固定为 `0.85`，
  那条路径也读不到该环境变量——这是刻意的（配置目录为空不应连带改变阈值），一致性已由
  `test_builtin_default_policy_pins_default_yaml_threshold` 钉在 `default.yaml` 上。
- `AEGIS_TENANT_ID_HEADER` 已删除：租户 id 由 `_trusted_scope_id()` / `x-aegis-token-hint` 推导，
  该字段从来没有读取者，却在控制台可编辑。
- `require_confirmation_on_block` 仍保留在 `Settings` 里做配置兼容（不在控制台开放）。确认没有
  部署依赖旧键之后可以删除。

### R8 — 请求侧脱敏的六执行面收敛（M–L，**部分需先决策**）

请求侧脱敏当前是**六个执行面**，不是「V1 / V2」两桶。生效面已由 `core/request_redaction_settings.py`
的 `SURFACES` 服务端算好并在控制台呈现，README / README_zh / config/README 也已按这个模型改写；
剩下的是把模型分裂本身消掉。以下四条原先只记录在本地未入库的实施规格里，现在收进这里。

1. ~~**V2 的 relaxed 集配置化**~~ **已完成**。V2 现在与 V1 读同一个 `redaction.relaxed_pii_ids`，
   `V2_RELAXED_PII_IDS` 已删除。实测两侧在 `pii_patterns` 口径上只差 `COOKIE_SESSION` 一项
   （`AUTH_BEARER` / `FIELD_SECRET` 属 `field_value_patterns` 层，两侧本就恒跑），因此把
   `COOKIE_SESSION` 并入共享默认集即可完成收敛，**两侧都不丢覆盖**。守护见
   `aegisgate/tests/test_relaxed_pii_convergence.py`。
2. ~~**转发层判据从按角色改为按路由**~~ **已完成**。原先的角色推导集合含全部真实角色，
   等价于「永远 relaxed」；multipart 因此出现「全量集打分、relaxed 集改写」的分歧。
   现在五个转发入口都接收 `route` 并内部推导，`relaxed_patterns` 改为必填参数，
   角色集合已删除。守护见 `aegisgate/tests/test_forward_redaction_route_derived.py`。
3. ~~**field 规则语义跨 V1/V2 统一**~~ **已完成**。三层共用 `config/field_patterns.py`：
   显式 YAML 替换代码 fallback；下限一律 `max(8, 配置值)`；V1 转发层不再把 field 规则送进
   `relaxed_pii_ids` 过滤。精确值覆盖面表已按 R9 叶子写回对齐（结构化内容 / 通用 JSON /
   multipart 表单字段生效；文件内容仍不扫描）。
4. **按执行层 / 规则 ID 的命中统计**。控制台现在的统计卡是去重后的唯一值数且含 field 规则，
   无法回答「哪条规则在哪一层命中了多少次」。

另有两条与 R3 重叠、不重复展开：不可变规则快照 + 请求级 generation 绑定（V2 侧目前没有等价的请求
上下文，需新建一套），以及带运行时超时保证的正则引擎。

### R9 — 请求侧脱敏 / 响应侧过滤：写回与相位对齐

~~**已完成**~~。sanitize 走嵌套 patch、allow 叶子写回、Restoration mapping 生命周期、确认门控收窄、出站匹配口径、相位文档、精确值结构化叶子均已在 `main`。

未进本项、仍开放的：E1/E3 占位符语法统一仍留在 R8；`block` 强制 vs 按阈值仍归 R6。请求相位挂 AnomalyDetector / PrivilegeGuard、以及用脱敏命中 id 灌回 leak_check，见下方单点待办。

### R10 — 整域名转发的后续面（M–L，**需先决策**）

整域名转发（Host 路由、逐规则过滤开关、`/__fwd__/` 透传、响应头回写、控制台面板）已落地；以下几项刻意没有进首版，
每项都改变安全面或回归面，须单独立项：

1. **后缀 / 通配域名匹配**：目前只有精确表，上游全部是 operator 手写常量。若由客户端 Host 派生上游，
   必须自带标签白名单与带 IP 绑定、私网拒绝的上游解析，不得复用 V1 scope 上游的免校验通路。
   验收：伪造 Host 无法构造规则表以外的目标。
2. **WebSocket 转发**：ASGI `websocket` scope 现在原样交给现有栈。上游管理台依赖 ws 时需要独立实现，
   并沿用同一套 `expose` 门与保留路径。
3. **响应体改写**：只改写 `Location` / `Set-Cookie` / `Access-Control-Allow-Origin`，上游 HTML / JS 里写死的自身地址会露出。
   是否改写、改写哪些内容类型，需要先评估对流式与二进制响应的影响。
4. **V2 逐规则开关**：转发域名上的 `/v2/*` 一律透传，不进 V2 链路；V2 自身开关与 V1 的分裂归入 R8 的执行面收敛。
5. **无 `Content-Length` 上传**：仍会被缓冲到请求体上限；流式化需要与 boundary 的体积检查一起改。

## 单点待办

- **请求相位 AnomalyDetector**：要挂必须先把请求分数从响应门控用的 `risk_score` 里隔离（独立字段或封顶到 OutputSanitizer sanitize 门以下）。共享分数会让 `should_sanitize` 给干净回答打上 sanitize、流式被掐。
- **PrivilegeGuard 请求相位**：先给请求侧接上 `action_map`（默认 review）并评估误报面，不要硬 `request_disposition=block`。编码 Agent 的 system / `instructions` 常声明「可执行 shell」。
- **typoglycemia 的 review 位**：`PromptInjectionDetector` 响应侧 benign 降级后仍用 `contextual_discussion` 决定 `requires_human_review` 和分数。若要「仅 typoglycemia 不整段混淆」，须改认 `effective_discussion` 并把分数压到 sanitize 门以下。不进 R9 当前计划。
- **messages / generic 的 EOF 恢复**：上游 EOF 且无 `[DONE]` 时，chat / responses 会补一条断开提示，messages / generic 没有该分支（见 CHANGELOG 中「EOF 无 `[DONE]`」条目，这是记录在案的当前行为）。补上属于**新增行为**而非缺陷修复，要单独评估客户端兼容性，不要混进 bug 修复 PR。
- **TF-IDF 资产去留**：`aegisgate/models/tfidf/` 目前定位是「保留的离线实验资产」。这是产品决策 —— 要么接回主链路并给出评估口径，要么整体下架，不要长期挂在中间态。
- ~~**README 与 UPSTREAM-QUICKSTART 的上游章节仍有重复**~~ **已完成**：`README_zh.md §上游接入`
  只剩上游表 + 三场景判断依据 + 两条安全默认，Docker 服务名、网络连通性排查与 Caddy 要点全部
  下沉到 `UPSTREAM-QUICKSTART.md`。
- **CHANGELOG 结构**：`## [Unreleased]` 下同名小节反复出现 —— `### Added` ×5、`### Changed` ×6、
  `### Fixed` ×3、`### Security` ×2，`### Breaking Changes` 被埋在中间；`## [Previous]` 更乱。
  文件顶部原先声明遵循 Keep a Changelog 而实际没有版本节，该声明已改成如实描述当前结构。
  真正的收敛（合并同名小节、切出带日期的版本节）是纯文本搬运，但 diff 很大，建议单独一个 PR 做。
- **低优先级项**：日志脱敏粒度、权限窗口、局部性能与一致性问题，按需单独立项，不要顺手夹带进相邻 PR。

## 横切验收口径

落到上面任一条的 PR，除常规单测外还要带一条**副本一致性守护**。

本仓库最高频的缺陷来源不是单个逻辑写错，而是同一逻辑存在多份平行实现、其中一份没跟上改动；针对性单测通常只覆盖被改的那一份，于是出现假绿。守护「副本有几份、内容是否一致」比守护单个缺陷更划算。现成的例子见 `aegisgate/tests/test_redos_guard.py`（正则副本 + ReDoS 计时）与 `test_doc_alignment.py`（文档与代码事实对齐）。
