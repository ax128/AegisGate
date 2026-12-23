# 可挂载参数目录

Docker 运行时挂载本目录。当前版本已支持对部分文件做轮询热更新；为避免旧连接/旧线程残留影响，生产环境修改后仍建议安排一次平滑重启。

## 首次启动（自动生成）

**无需手动复制**：首次 Docker 或本地启动时，若本目录（或容器内挂载的策略目录）缺少策略 YAML，应用会从内置默认自动生成，不覆盖已有文件。若缺少 `config/.env`，应用也会基于 `config/.env.example` 自动生成一份默认 `.env`。

## 目录内容

| 文件 | 用途 | 是否入库 | 热更新 | 含密 |
|------|------|:---:|:---:|:---:|
| `default.yaml` / `strict.yaml` / `permissive.yaml` | 策略（启用哪些 filter、`risk_threshold`） | 否（首启生成） | 是 | 否 |
| `security_filters.yaml` | 各 filter 规则与 `action_map` | 否（Docker 首启生成） | 是 | 否 |
| `security_filters.yaml.bak-<UTC>` | 规则文件写入前的自动备份，两个来源：升级时的定点 regex 迁移，以及**控制台每次写入**（见下方 §1） | 否 | — | 否 |
| `.env` | 运行参数（见下方「运行参数」小节） | 否（从 `.env.example` 生成） | 部分 | 是 |
| `.env.example` | 全部面向用户的可调项清单与注释（内部灰度开关不列） | 是 | — | 否 |
| `gw_tokens.json` | token → 上游映射 | 否 | 是 | 是 |
| `gw_tokens.json.example` | token 映射模板 | 是 | — | 否 |
| `gw_forwards.json` | 整域名转发规则 | 否 | 是 | 否 |
| `gw_forwards.json.example` | 转发规则模板 | 是 | — | 否 |
| `.gw_forwards.json.hosts` | 上次成功加载的转发域名清单，坏文件时按它 fail-closed，权限 `0600` | 否 | — | 否 |
| `model_map.json` | compat 模式的全局模型映射 + `allowed_models` 扩展 | 是 | **否，需重启** | 否 |
| `stats.json` | 请求统计持久化（`core/stats.py` 运行时写入） | 否 | — | 否 |
| `aegisgate-control.db` | Provider/Route/ModelPolicy/SecurityProfile/Secret 版本控制库；独立于脱敏 KVStore，权限 `0600`。相对路径跟随 `AEGIS_CONFIG_DIR` | 否 | Provider 提交后按版本读取 | **Secret 密文** |
| `ui_config_history.jsonl` | 控制台配置历史：只保存字段名、类型、来源、状态和随机版本号 | 否 | — | 否 |
| `ui_config_snapshots/` | 加密后的配置回滚快照，目录 `0700`、文件 `0600` | 否 | — | **是** |
| `.ui_keys/` | 配置历史加密密钥，与历史/审计文件分开放；目录 `0700`、`config_history.key` 为 `0600` | 否 | — | **是** |
| `aegis_gateway.key` | 网关密钥 / UI 登录密码，首启生成 `0600` | 否 | 否 | **是** |
| `aegis_fernet.key` | 脱敏映射与 Provider Secret 的 Fernet 密钥，首启生成 `0600`；写入使用同目录临时文件、fsync 和原子替换。控制台轮换会先把当前密钥写入 `aegis_fernet_prev.key`，这一步失败则中止且当前文件不变。设置了 `AEGIS_ENCRYPTION_KEY` 时拒绝轮换 | 否 | 否 | **是** |
| `aegis_proxy_token.key` | 反向代理互信凭据（见 [README_zh.md §1.7](../README_zh.md#17-自定义-http-头)），首启生成 `0600`。控制台轮换在写文件成功后对当前网关进程立即生效；Caddy 仍只在启动时读一次，重载前不会自动换成新 token。手改文件不会热加载 | 否 | 否 | **是** |

以下按四类展开说明。

### 1. 策略与规则（YAML）

宿主机 `./config` 挂载为容器内策略目录。首次启动缺失 YAML 时，程序会自动生成默认策略文件；你也可以手动维护这些文件。

| 文件 | 说明 |
|------|------|
| `default.yaml` | 默认策略（启用哪些 filter、risk_threshold） |
| `security_filters.yaml` | 各 filter 规则与 action_map（如 secret_exfiltration: review/block） |
| `strict.yaml` / `permissive.yaml` | 可选策略，请求里通过 `policy` 指定 |

当前默认策略补充：
- `default.yaml` 当前**未**包含 `untrusted_content_guard`。如需对 `retrieval/web/tool/document` 等不可信来源做边界包裹与风险抬升，需要在策略 YAML 中显式加入该 filter，并保持对应 feature flag 开启。
- 已默认启用 `tool_call_guard`：未命中白名单的工具名与危险参数都按 `review` 处理（抬高风险分并标记复核，按阈值处置）；`tool_whitelist` 默认留空，避免误伤自定义工具。如需严格白名单，可再显式配置。
  - 只读工具里属于外泄链两端的那几个（`read` / `read_file` / `glob` / `grep` / `webfetch` / `web_fetch` / `web_search` / `browser` / `search`）走 `action_map.tool_call_guard.readonly_param`，默认 `observe`——只记录。**改成 `review` 或 `block` 会立刻改写日常的读文件 / 搜索回答**，因为那两档都会设 `requires_human_review`。
  - 两端检查的模式集不同：采集侧（`read`/`read_file`/`glob`/`grep`）过全量 `dangerous_param_patterns`；出口侧（`webfetch`/`web_fetch`/`web_search`/`browser`/`search`）跳过 `sensitive_file_access` / `path_traversal` / `ssh_key_access`——它们只上网、不碰文件系统，一条「怎么读 /etc/passwd」的搜索是关于文件读的问题，不是一次文件读。
  - 挂载的旧 `security_filters.yaml` 里没有这个键时，代码按 `observe` 兜底，不会掉进 `default_action: review`。
- `security_filters.yaml` 的唯一事实来源是 `aegisgate/policies/rules/security_filters.yaml`，**不入库**——此前本目录下也有一份被版本控制的副本，导致同一条安全修复只落到其中一份，Docker 与裸机部署加载了不同的规则。改规则请改包内那份（或通过 UI 编辑运行时那份，但要清楚它只影响本部署）。
  - Docker 部署：`./config` 被挂载覆盖到包内规则目录，本目录下的同名文件由 `init_config` 首次启动时从镜像内的 `/app/bootstrap/rules` 生成。**升级时必须重建镜像**（`docker compose build aegisgate`），否则补写进来的是旧镜像里的旧规则。
  - 裸机部署：直接读包内那份，本目录下不会生成同名文件。
  - **升级时的定点迁移**：`init_config.migrate_http_smuggling_regex()` 只替换本目录 `security_filters.yaml`
    里 id 为 `http_smuggling_*` / `web_http_smuggling_*` 的 regex，其余自定义规则原样保留；改写前另存
    `security_filters.yaml.bak-<UTC>`（`config/*.yaml.bak-*` 已在 `.gitignore` 中）。回滚 = 把备份拷回并回退镜像。
  - **`redaction.pii_patterns` 的顺序不做迁移，只在加载时告警**：规则按声明顺序匹配，宽规则（PHONE /
    CARD / IPV6 / CRYPTO_SOL_ADDR）排在具体规则前面时，它只替换自己认得的那一段，剩下的原样转发。
    本目录的文件不会被升级覆盖，控制台新增规则也只能追加到末尾，因此 `load_security_rules()` 每次读盘后
    会自检一次，命中就打 `redaction.pii_patterns runs broad rules before specific ones` 并点名 id 对。
    看到这条告警时，按点名的顺序手工调整本目录的 `security_filters.yaml`，或备份后删除该文件让
    `init_config` 从镜像重新生成。打印风格（空格分组）的 IBAN 还要求**加宽后的 IBAN 正则**并且
    **把 IBAN 排到 CARD 前面**：旧文件是 `PHONE, CARD, IBAN`，升级后会出现 `IBAN:CARD` 告警。
    只对调两个 id、不换正则，空格 IBAN 仍然匹配不上，CARD 照旧吃掉中间数字、把国家码转发出去。
  - **`redaction.pii_patterns` 的可选 `validator` 字段（校验位）**：`CARD` / `CN_ID` / `IBAN` /
    `DE_VAT_ID` / `AT_SV_NR` 这些规则是按**形状**匹配的（`CARD` 是任意 13–16 位数字串），一个 15 位
    订单号照样命中。给规则加
    `validator: luhn | cn_id | iban_mod97 | de_vat | at_sv_nr` 之后，命中的值会再过一次校验位。
    - **`luhn` 是门闩，其余校验位只做观测。** `CARD` 未通过 Luhn 的 13–16 位数字**不会**标成
      `CARD`，原文保留；请求管道、转发层和 V2 共用这条规则。`CN_ID` / `IBAN` / `DE_VAT_ID` /
      `AT_SV_NR` 校验失败时**照旧脱敏**，只是在该请求的 filter report 里多记一笔
      `validator_failed: {规则 id: 个数}`（进 `audit.jsonl` 与统计，**不回给客户端**），
      并计一个 `aegisgate_pii_validator_failures_total{validator=...}` 指标。
    - **生效面**：观测失败计数目前只有 **V1 请求 pipeline**（`filters/redaction.py`）记录；
      `luhn` 门闩在 V1 请求 pipeline、转发层（`adapters/openai_compat/sanitize.py`）和 V2
      （`adapters/v2_proxy/router.py`）三处都生效。无法识别的名字等同于没写。
    - **注意路由差异**：`/v1/chat/completions`、`/v1/responses`、`/v1/messages` 使用低误报（relaxed）
      规则集，其中**不含** `CARD` / `CN_ID` / `IBAN` / `DE_VAT_ID` / `AT_SV_NR` / `DE_STEUERNR`，所以这
      几条主协议路由上校验器根本不会触发。
      计数来自使用完整规则集的其它路由。
    - **控制台不提供该字段的编辑入口**：已有规则上的 `validator` 在控制台编辑后会**保留**（写入只拷贝
      白名单里的键），但控制台**新建**的规则不会有它，要加得手改 YAML。
    - **已有部署不会自动升级**：`ensure_config_dir` 不覆盖已存在的 `config/security_filters.yaml`，
      所以老环境的那份**不会自动获得 `validator`**。缺 `luhn` 时，未过校验的 13–16 位数字仍会被标成
      `CARD`；其它校验位缺失只影响误报观测，照旧脱敏。需要的话手工补上，或备份后删除该文件让它重新生成。
  - **控制台写入也建备份**：`core/rules_write.py` 在每一次成功写入前都会存一份 `.bak-<时间戳>`，并按
    `_MAX_BACKUPS` 保留最近若干份、自动清理更旧的。文档内容未变时不写、也不轮换备份。备份落在被编辑
    的那个文件旁边——Docker 下是挂载的配置目录，裸机下是包内策略目录，因此 `.gitignore` 里的
    `*.yaml.bak-*` 规则没有做路径限定。

- **v2 的危险命令规则与 V1 共用同一份加载结果**：`aegisgate/adapters/v2_proxy/router.py` 只编译
  规则加载器返回的 `sanitizer.command_patterns`。规则文件缺失时走 `security_rules.py` 的内置默认
  快照；控制台改的就是当前部署正在用的那份 YAML。单一真源见 [ROADMAP.md](../ROADMAP.md) R3。

### 2. 运行参数（.env）

用于调节 **settings** 中的项，如日志等级、安全档位、网关 key、上游超时等。

- **唯一运行时入口**：AegisGate 只读取运行时配置目录中的 `.env` 作为文件配置来源（设置了 `AEGIS_CONFIG_DIR` 用该目录，否则 `<cwd>/config/.env`）；仓库根目录 `.env` 不再作为运行时配置入口。启动和热更新都遵守 **进程环境变量 > `.env` > 默认值**。
- **首次使用**：推荐复制 `config/.env.example` 为 `config/.env` 固化参数；若不存在，Compose 仍可启动并使用应用默认值（`env_file` 为可选）：
  ```bash
  cp config/.env.example config/.env
  ```
- 复制后可编辑 `config/.env`；更多可调项见 `config/.env.example` 内注释。
- `docker-compose.yml` 的 `environment:` 已经设置的键在 `config/.env.example` 里保持注释，复制或自动生成的 `.env` 不会给它们赋值。这些键（含可为空串的 `AEGIS_UPSTREAM_BASE_URL`、`AEGIS_DOCKER_UPSTREAMS`）只要出现在进程环境中，就视为 Compose/进程环境覆盖：控制台对应字段只读，提交它们会返回 `source_conflict`。未注入的字段仍可保存。`AEGIS_ENFORCE_LOOPBACK_ONLY` 启动后即固定，注释掉是为了不让示例里留下与 Compose 相反的赋值。裸机需要不同取值时再取消注释。要改 Compose 注入值，应改 Compose 或进程环境并重启。

常用示例：

| 变量 | 说明 | 示例 |
|------|------|------|
| `AEGIS_LOG_LEVEL` | 日志等级 | `info` / `debug` |
| `AEGIS_LOG_FULL_REQUEST_BODY` | DEBUG 下是否打印有界且凭据脱敏的 JSON 请求体；非 JSON 正文仍不输出原文 | `false` / `true` |
| `AEGIS_LOG_JSON` | 日志按行输出 JSON 对象（OTel span 活跃时带 `trace_id` / `span_id`）。作用于 `aegisgate` logger 的**全部** handler，stderr 与 `logs/aegisgate/YY/MM/DD.log` **落盘格式同时改变**；支持热更新 | `false` / `true` |
| `AEGIS_SECURITY_LEVEL` | 安全档位（`medium` 默认：中性档，按策略 YAML 声明的 `risk_threshold`；`low`：极宽松基本只脱敏；`high`：全量检测） | `low` / `medium` / `high` |
| `AEGIS_ENABLE_SEMANTIC_MODULE` | 启用语义复核（灰区门控：仅当风险评分落在 `(AEGIS_SEMANTIC_GRAY_LOW, AEGIS_SEMANTIC_GRAY_HIGH)` 才触发） | `true` / `false` |
| `AEGIS_SEMANTIC_SERVICE_URL` | 当前主链路使用的语义服务地址；留空时**仅灰区触发**会记录 `semantic_service_unconfigured` 并降级（不做语义风险抬升） | 语义服务 URL / 空 |
| `AEGIS_SEMANTIC_GRAY_LOW` | 语义复核灰区下界（0–1） | `0.25` |
| `AEGIS_SEMANTIC_GRAY_HIGH` | 语义复核灰区上界（0–1） | `0.75` |
| `AEGIS_REQUIRE_CONFIRMATION_ON_BLOCK` | **[已废弃]** 放行确认流程已移除，无论值为何均自动遮挡/分割后返回 | `false` |
| `AEGIS_STRICT_COMMAND_BLOCK_ENABLED` | 强制命令拦截开关（命中即直接拦截并自动遮挡/分割返回） | `false` / `true` |
| `AEGIS_GATEWAY_KEY` | 网关密钥（可选，Docker/CI 覆盖用）；默认从 `config/aegis_gateway.key` 加载，首次启动自动生成 | 文件加载 |
| `AEGIS_DEFAULT_POLICY` | 默认策略名 | `default` |
| `AEGIS_UPSTREAM_BASE_URL` | v1 默认上游；仅 localhost/内网客户端可直连 `/v1/...`（或由反向代理携带 `x-aegis-proxy-token`） | `http://localhost:8317/v1` |
| `AEGIS_UPSTREAM_WHITELIST_URL_LIST` | 命中的上游整体旁路请求与响应双侧过滤管道，包含 PII 脱敏（等同 `__passthrough`）；仅用于完全可信上游。公网客户端默认不旁路，见 `AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST` | 空 |
| `AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST` | 是否允许公网/非内网客户端使用上游白名单旁路（危险；默认仅内网） | `false` / `true` |
| `AEGIS_STORAGE_FAILURE_ACTION` | 存储后端故障时：`block`（安全默认）或 `forward`（仅豁免映射/审计持久化失败，不改变过滤判定） | `block` |
| `AEGIS_UPSTREAM_TIMEOUT_SECONDS` | 上游超时秒数 | `600`（10 分钟） |
| `AEGIS_ENABLE_LOCAL_PORT_ROUTING` | 允许纯数字 token 回退到本地主机端口（如 `/v1/__gw__/t/8317/...`） | `false` / `true` |
| `AEGIS_ALLOW_PUBLIC_NUMERIC_TOKENS` | 是否允许公网/非内网客户端使用纯数字端口 token（默认仅内网） | `false` / `true` |
| `AEGIS_ALLOW_PUBLIC_PASSTHROUGH_MODE` | 是否允许公网/非内网客户端使用 `token__passthrough`（危险；默认仅内网） | `false` / `true` |
| `AEGIS_DOCKER_UPSTREAMS` | 启动时仅在内存注入 `token -> Docker 服务名` 映射；同名映射覆盖数字端口回退，但**不会回写** `gw_tokens.json` | `8317:cli-proxy-api,8080:sub2api` |
| `AEGIS_ENABLE_PROVIDER_REGISTRY` | Provider Route 灰度开关；关闭时完全使用 legacy Token/Forward/default 路由 | `false` / `true` |
| `AEGIS_PROVIDER_CONTROL_DB_PATH` | Provider 独立控制库路径，需与密钥文件一起备份；不用于脱敏 KV 映射 | `config/aegisgate-control.db` |
| `AEGIS_V2_TARGET_ALLOWLIST` | v2 目标主机白名单；留空即拒绝全部外部目标（fail-closed） | `api.openai.com,.anthropic.com` |
| `AEGIS_ENABLE_RELAY_ENDPOINT` | 启用可选 `POST /relay/generate` Relay 兼容端点 | `false` / `true` |
| `AEGIS_MAX_REQUEST_BODY_BYTES` | 请求体上限 | `12000000` |
| `AEGIS_MAX_MULTIPART_BODY_BYTES` | multipart 请求体上限（OpenAI `/v1/images/edits`/`/v1/images/variations`/`/v1/files`） | `60000000` |
| `AEGIS_MAX_MESSAGES_COUNT` | Chat Completions 的 messages 条数上限 | `500` |

完整列表见项目 README 的「Configuration」章节及 `config/.env.example`。

补充：

- `AEGIS_UPSTREAM_BASE_URL` 只对 localhost / 内网来源的非 token `/v1/...` 生效；外部来源会被边界中间件拒绝并返回 `token_route_required`。
- `v2` 没有“默认上游直连”模式；必须走 `/v2/__gw__/t/<token>/...`，并且目标主机需命中 `AEGIS_V2_TARGET_ALLOWLIST`。
- Web UI 的配置页实际写入的也是 `config/.env`；当前 UI 已覆盖 `AEGIS_UPSTREAM_BASE_URL`、`AEGIS_ENABLE_LOCAL_PORT_ROUTING`、`AEGIS_ENABLE_RELAY_ENDPOINT`、`AEGIS_V2_TARGET_ALLOWLIST` 等关键项。

### 配置交互：Feature Flag / 策略 YAML / Security Level

网关过滤器的激活由三层配置共同决定：

1. **策略 YAML (`enabled_filters`)**：声明哪些过滤器是激活候选。策略文件位于 `aegisgate/policies/rules/`（如 `default.yaml`、`strict.yaml`）。

2. **Feature Flag (`enable_*` in settings.py / .env)**：与策略 YAML 构成 AND 条件——过滤器必须同时列在 YAML 中且对应 feature flag 开启才会激活。
   - 例：`system_prompt_guard` 当前既未列在 `default.yaml`，对应的 `AEGIS_ENABLE_SYSTEM_PROMPT_GUARD` 也默认为 `false`——两个条件都不满足，因此该过滤器默认不会激活。
   - 要启用 `system_prompt_guard`，必须 **同时** 在策略 YAML 中加入该条目 **并且** 在 `.env` 中设置 `AEGIS_ENABLE_SYSTEM_PROMPT_GUARD=true`。

3. **`AEGIS_SECURITY_LEVEL`**：不改变运行哪些过滤器，而是给策略引擎解析出的 `risk_threshold`
   乘一个系数（`aegisgate/config/security_level.py`），结果 clamp 到 `1.0`：

   | 级别 | 阈值系数 | 地板系数 | `default` 策略（0.85）的有效阈值 |
   |------|:---:|:---:|:---:|
   | `high` | ×0.90 | ×1.05 | 0.765 |
   | `medium`（默认） | ×1.00 | ×0.85 | **0.85**（按策略声明值） |
   | `low` | ×1.60 | ×0.70 | **1.0**（clamp） |

   `medium` 是**中性档**：原样使用策略 YAML 声明的值，另外两档围绕它调整。因此在 `default`
   策略下 `medium` 的有效阈值是 0.85，`action_map` 的 `block`（最高 0.95）能够达到阈值，
   基于分数的拦截会真正触发。`low` 缩放后 clamp 到 1.0，基于分数的拦截不触发，防护来自
   `injection_detector` / `rag_poison_guard` 的硬处置与 `AEGIS_STRICT_COMMAND_BLOCK_ENABLED`。
   `medium` 此前是 ×1.30，与 `low` 一样 clamp 到 1.0，两档完全等价——详见 README_zh §5.2。

   `AEGIS_RISK_SCORE_THRESHOLD` 是**全局兜底值**：策略 YAML 声明了 `risk_threshold` 就按策略
   覆盖它，而仓库自带的三个策略都声明了，所以它只对未声明该键的自定义策略 YAML 生效。

热更新限制：`security_level` 变更不会在热更新时生效，需重启。

注意：
- 当 `AEGIS_LOG_LEVEL=debug` 且 `AEGIS_LOG_FULL_REQUEST_BODY=true` 时，DEBUG 日志会输出有界且凭据脱敏的 JSON 请求体；非 JSON 正文仍不输出原文。生产环境建议保持 `false`。

### Observability（可选）

- 安装 `.[observability]` 后，网关会暴露 `/metrics` Prometheus 端点。
- 启动时会初始化 OpenTelemetry provider/exporter；请求处理过程中会创建 `gateway.request` spans，是否真正导出取决于 exporter 配置。
- 若未安装 OTLP exporter，span 默认会被丢弃；可通过 `AEGIS_OTEL_CONSOLE_EXPORTER=true` 临时启用 console exporter。
- OTLP exporter 使用标准 `OTEL_EXPORTER_OTLP_*` 环境变量配置。
- `/metrics` 没有单独鉴权，沿用网关普通请求的网络与鉴权控制；若关闭 loopback/HMAC 保护，端点可能被更广泛访问。
- 未安装该 extra 时，metrics 与 tracing 会自动降级为 no-op，不影响网关启动。

### 3. 全局模型映射（model_map.json）

仅在 token 配置了 `"compat": "openai_chat"` 时生效，用于把 Anthropic 模型名转换为上游 OpenAI 模型名。

- `map`：模型名映射表。优先级为 token 级 `model_map` > 本文件的 `map` > token 级 `default_model` > `gpt-5.4`。
- `allowed_models`：compat 目标模型白名单的**扩展位**，与代码内置清单取并集。内置集合是下界，配置只能增加，不能删除或清空。接入新上游模型时在这里追加即可，无需改代码。
- **该文件只在启动时读取**，不参与热更新；修改后需重启网关。

### 4. Token 映射表（gw_tokens.json）

通过 `POST /__gw__/register` 注册的 token 与上游映射会写入 `gw_tokens.json`（路径可由 `AEGIS_GW_TOKENS_PATH` 覆盖）。启动时自动加载，也在热重载 watcher 的监听范围内——**手动编辑保存后即时生效，无需重启**。**同一 upstream_base 建议只保留一条**。

- **Docker 部署（当前默认）**：Compose 设为 `AEGIS_GW_TOKENS_PATH=/app/aegisgate/policies/rules/gw_tokens.json`，并将 `./config` 挂载到该目录，因此会持久化到宿主机 `./config/gw_tokens.json`，重启后不丢失。
- 若你改为 `/tmp/...` 等临时路径，容器重启后 token 可能丢失。
- 若同时配置了 `AEGIS_DOCKER_UPSTREAMS`，启动时仅在当前进程内静默覆盖同名 token；该环境值是权威来源，但**不会写回** `gw_tokens.json`。迁移/备份时必须分别保存环境配置、legacy JSON、Provider 控制库和 Fernet key。
- Provider 控制库默认是 `config/aegisgate-control.db`，相对路径跟随 `AEGIS_CONFIG_DIR`，文件权限 `0600`。Provider UI 只写控制库，不双写 legacy JSON 或 `.env`。备份前先做 SQLite WAL checkpoint，并与 Fernet key 一起保存。首期按单进程控制面交付，多实例必须共享此数据库并自行提供会话/通知一致性。
- 已迁移的 legacy Token 在对应 Provider Route 被禁用后，会回落到原来的 `gw_tokens.json` 映射；要彻底停用该 Token，需删除 RouteBinding 或关闭 `AEGIS_ENABLE_PROVIDER_REGISTRY`。

---

热更新说明：
- watcher 默认轮询以下文件：`config/.env`、`security_filters.yaml`、策略 YAML、`gw_tokens.json`、`gw_forwards.json`。
- `security_filters.yaml` 与策略 YAML 变更后，会清缓存并在下一次请求时重建 filter pipeline。
- `.env` 仅支持**部分**参数热更新。以下 28 项安全关键参数在启动时固定，热更新不会生效（以 `aegisgate/core/hot_reload.py` 的 `_IMMUTABLE_FIELDS` 为准）：
  `gateway_key`、`security_level`、`enforce_loopback_only`、`allow_public_numeric_tokens`、`allow_public_passthrough_mode`、`allow_public_upstream_whitelist`、`enable_gateway_forward`、`forward_allow_public_baseline_off`、`enable_request_hmac_auth`、`request_hmac_secret`、`v2_block_internal_targets`、`trusted_proxy_ips`、`xff_strict_internal`、`local_ui_allow_internal_network`、`enable_v2_proxy`、`enable_relay_endpoint`、`enable_mapping_prune_task`、`enable_builtin_compat_tokens`、`docker_upstreams`、`enable_local_port_routing`、`compat_model_map_path`、`gw_tokens_path`、`gw_forwards_path`、`security_rules_path`、`v2_pool_timeout_seconds`、`stream_scan_interval_chunks`、`enable_provider_registry`、`provider_control_db_path`。
  控制台配置页开放其中 27 项（`gateway_key` 走密钥管理页），带 **需重启** 徽章，见 [WEBUI-QUICKSTART.md](../WEBUI-QUICKSTART.md) §4.1。
- **注意 Web UI 也受此限制**：配置页可以编辑 `AEGIS_SECURITY_LEVEL`、`AEGIS_ENFORCE_LOOPBACK_ONLY`、`AEGIS_TRUSTED_PROXY_IPS`，保存会写入 `config/.env` 并提示成功，但运行时取值要到**下次重启**才更新。改完这些项请用 UI 的「重启网关」或 `docker compose restart aegisgate`。`AEGIS_XFF_STRICT_INTERNAL` 同样需重启；设了 `AEGIS_TRUSTED_PROXY_IPS` 之后，仅把该开关改回 `false` **不能**撤销可信代理对 client IP 与限流键的影响，回退办法是清空该变量并重启。
- `config/model_map.json` **不在** watcher 监听范围内：修改模型映射或 `allowed_models` 后必须重启网关。
- 对于长连接、流式会话或 Compose 环境，仍建议在变更后执行一次 `docker compose restart aegisgate` 作为稳妥做法。
