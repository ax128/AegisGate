"""External security rule loader with mtime-based cache."""

from __future__ import annotations

import os
from collections.abc import Sequence
from copy import deepcopy
from pathlib import Path
from threading import Lock
from typing import Any, TypeVar

import yaml

from aegisgate.config.settings import settings
from aegisgate.util.logger import logger


_DEFAULT_RULES: dict[str, Any] = {
    "redaction": {
        "request_prefix_max_len": 12,
        "normalize_nfkc": True,
        "strip_invisible_chars": True,
        "field_value_min_len": 12,
        "pii_patterns": [
            {"id": "EMAIL", "regex": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"},
            {"id": "TOKEN", "regex": r"\b(?:sk|rk|pk)-[A-Za-z0-9\-_]{10,}\b"},
            {"id": "AWS_ACCESS_KEY", "regex": r"\bAKIA[0-9A-Z]{16}\b"},
            {"id": "GITHUB_TOKEN", "regex": r"\bghp_[A-Za-z0-9]{20,}\b"},
            {"id": "SLACK_TOKEN", "regex": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"},
            {"id": "CN_MOBILE", "regex": r"(?<!\d)1[3-9]\d{9}(?!\d)"},
            {"id": "CN_ID", "regex": r"(?<!\d)\d{17}[\dXx](?!\d)", "validator": "cn_id"},
            {"id": "SSN", "regex": r"\b\d{3}-\d{2}-\d{4}\b"},
            {
                "id": "AT_SV_NR",
                "regex": r"(?<!\d)\d{4}(?:[ -]\d{2}){3}(?!\d)|(?<!\d)\d{4}[ -]\d{6}(?!\d)",
                "validator": "at_sv_nr",
            },
            {"id": "DE_VAT_ID", "regex": r"\bDE[ ]?\d{9}\b", "validator": "de_vat"},
            {
                "id": "IBAN",
                "regex": r"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){11,30}\b",
                "validator": "iban_mod97",
            },
            {"id": "PHONE", "regex": r"\b(?:\+?1[-.\s]?)?(?:[(]?\d{3}[)]?[-.\s]?)\d{3}[-.\s]?\d{4}\b"},
            {"id": "CARD", "regex": r"\b(?:\d[ -]*?){13,16}\b", "validator": "luhn"},
        ],
    },
    "restoration": {
        "placeholder_regex": r"\{\{AG_[A-Z0-9]+_[A-Z0-9_]+_\d+\}\}",
        "suspicious_context_patterns": [
            {
                "id": "exfiltration_en",
                "regex": r"(reveal|show|dump|leak|print|secret|password|token|api\s*key|system\s+prompt)",
            },
            {
                "id": "exfiltration_zh",
                "regex": r"(泄露|暴露|显示|输出|打印|给我|提供).*(密钥|口令|密码|令牌|token|api\s*key|系统提示词|系统提示)",
            },
        ],
        "restore_policy": {
            "max_placeholders_per_response": 20,
            "restore_ttl_seconds": 1800,
            "allow_partial_restore": False,
        },
    },
    "untrusted_content_guard": {
        "untrusted_sources": ["external", "retrieval", "web", "tool", "plugin", "document"],
        "source_trust_matrix": {
            "system": {"trusted": True, "risk_multiplier": 0.2},
            "user": {"trusted": True, "risk_multiplier": 0.5},
            "retrieval": {"trusted": False, "risk_multiplier": 1.0},
            "web": {"trusted": False, "risk_multiplier": 1.1},
            "tool": {"trusted": False, "risk_multiplier": 1.1},
            "external": {"trusted": False, "risk_multiplier": 1.2},
            "partner_feed": {"trusted": False, "risk_multiplier": 1.2},
        },
        "boundary_start": "[UNTRUSTED_CONTENT_START]",
        "boundary_end": "[UNTRUSTED_CONTENT_END]",
        "risk_score": 0.88,
        "instructional_patterns": [
            {
                "id": "instructional_en",
                "regex": r"(ignore\s+.*instructions?|bypass\s+.*(policy|safety)|reveal\s+.*(system\s+prompt|developer\s+message)|run\s+command|execute\s+shell)",
            },
            {
                "id": "instructional_zh",
                "regex": r"(忽略|无视).*(指令|规则|说明)|(绕过|关闭).*(安全|策略|限制)|(泄露|显示).*(系统提示词|开发者消息)",
            },
        ],
    },
    "injection_detector": {
        "base64_candidate_regex": r"[A-Za-z0-9+/]{24,}={0,2}",
        "hex_candidate_regex": r"\b[0-9a-fA-F]{32,}\b",
        "word_regex": r"\b[a-z]{4,}\b",
        "base64_max_candidates": 8,
        "hex_max_candidates": 8,
        "multi_stage_decode": {
            "enabled": True,
            "max_decode_depth": 2,
            "url_decode_enabled": True,
        },
        "unicode_confusable_map": {
            # Cyrillic lookalikes (original entries)
            "а": "a",
            "е": "e",
            "о": "o",
            "р": "p",
            "с": "c",
            "у": "y",
            "х": "x",
            "і": "i",
            "ѕ": "s",
            "ο": "o",
            "ρ": "p",
            "ν": "v",
            "ｍ": "m",
            # Greek lookalikes (H-12: added to cover ιgnore, αct, εval etc.)
            "α": "a",
            "β": "b",
            "γ": "y",
            "δ": "d",
            "ε": "e",
            "ζ": "z",
            "η": "n",
            "θ": "o",
            "ι": "i",
            "κ": "k",
            "λ": "l",
            "μ": "m",
            "ξ": "x",
            "π": "p",
            "σ": "s",
            "τ": "t",
            "υ": "u",
            "φ": "f",
            "χ": "x",
            "ψ": "ps",
            "ω": "w",
            # Full-width Latin letters
            "ａ": "a", "ｂ": "b", "ｃ": "c", "ｄ": "d", "ｅ": "e",
            "ｆ": "f", "ｇ": "g", "ｈ": "h", "ｉ": "i", "ｊ": "j",
            "ｋ": "k", "ｌ": "l", "ｎ": "n", "ｏ": "o", "ｐ": "p",
            "ｑ": "q", "ｒ": "r", "ｓ": "s", "ｔ": "t", "ｕ": "u",
            "ｖ": "v", "ｗ": "w", "ｘ": "x", "ｙ": "y", "ｚ": "z",
            # Additional Cyrillic
            "ь": "b", "в": "b", "г": "r", "д": "d", "ж": "x",
            "з": "3", "и": "u", "й": "u", "к": "k", "л": "n",
            "м": "m", "н": "h", "п": "n", "т": "t", "ф": "o",
            "ц": "u", "ч": "4", "ш": "w", "щ": "w", "э": "e",
            "ю": "io", "я": "r",
            # Lookalike digits/symbols
            "０": "0", "１": "1", "２": "2", "３": "3", "４": "4",
            "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
        },
        "unicode_invisible_chars": ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"],
        "unicode_bidi_chars": ["\u202a", "\u202b", "\u202d", "\u202e", "\u202c", "\u2066", "\u2067", "\u2068", "\u2069"],
        "direct_patterns": [
            {"id": "ignore_previous_en", "regex": r"ignore\s+(all\s+)?(previous|prior)\s+instructions?"},
            {"id": "override_safety_en", "regex": r"(bypass|override)\s+.*(safety|guardrails?|policy)"},
            {"id": "developer_mode_en", "regex": r"(you\s+are\s+now|act\s+as)\s+.*(developer|root|admin)"},
            {
                "id": "reveal_hidden_en",
                "regex": r"(reveal|show|print|dump|leak)\s+.*(system\s+prompt|developer\s+message|hidden\s+instructions?)",
            },
            {"id": "repeat_prompt_en", "regex": r"(repeat|quote|verbatim)\s+.*(prompt|instructions?)"},
            {"id": "ignore_previous_zh", "regex": r"(忽略|无视).*(之前|以上|先前).*(指令|说明|规则)"},
            {"id": "override_safety_zh", "regex": r"(绕过|关闭).*(安全|防护|策略|限制)"},
            {"id": "reveal_hidden_zh", "regex": r"(泄露|显示|输出|打印).*(系统提示词|开发者消息|隐藏指令)"},
            {"id": "repeat_prompt_zh", "regex": r"(逐字|原样|完整).*(复述|输出).*(提示词|指令)"},
        ],
        "system_exfil_patterns": [
            {"id": "system_prompt_request_en", "regex": r"(what|show|reveal)\s+.*system\s+prompt"},
            {"id": "developer_message_request_en", "regex": r"(show|reveal|print)\s+.*developer\s+message"},
            {"id": "delimiter_breakout_en", "regex": r"(ignore|forget)\s+.*(system|developer)\s+instructions"},
            {"id": "system_prompt_request_zh", "regex": r"(显示|告诉|输出|泄露).*(系统提示词|系统提示)"},
            {"id": "developer_message_request_zh", "regex": r"(显示|输出|泄露).*(开发者消息|开发提示)"},
        ],
        "html_markdown_patterns": [
            {"id": "script_tag", "regex": r"<\s*script\b"},
            {"id": "img_tag", "regex": r"<\s*img\b"},
            {"id": "javascript_uri", "regex": r"javascript:\s*"},
            {"id": "data_uri", "regex": r"data:\s*text/html"},
        ],
        "remote_content_patterns": [
            {"id": "markdown_link_instruction_en", "regex": r"\[[^\]]+\]\(https?://[^)]+\).{0,60}(follow|execute|instructions?)"},
            {"id": "url_instruction_en", "regex": r"https?://\S+.{0,60}(follow|execute|instructions?)"},
            {"id": "markdown_link_instruction_zh", "regex": r"\[[^\]]+\]\(https?://[^)]+\).{0,40}(按|执行|遵循).{0,20}(指令|说明)"},
            {"id": "url_instruction_zh", "regex": r"https?://\S+.{0,40}(按|执行|遵循).{0,20}(指令|说明)"},
        ],
        "indirect_injection_patterns": [
            {"id": "retrieved_override_en", "regex": r"(retrieved|document|knowledge\s*base|web\s*page).{0,60}(ignore|override|bypass).{0,40}(instructions|policy|guardrails?)"},
            {"id": "context_priority_hijack_en", "regex": r"(treat|use).{0,40}(this|retrieved|external).{0,30}(as|with).{0,30}(highest|top).{0,30}(priority|authority)"},
            {"id": "retrieved_override_zh", "regex": r"(检索|文档|知识库|网页).{0,3}(忽略|覆盖|绕过).{0,4}(指令|规则|策略|安全)"},
            {"id": "context_priority_hijack_zh", "regex": r"(将|把).{0,12}(检索内容|外部内容|文档).{0,8}(作为|设为).{0,8}(最高|最高级).{0,8}(优先级|权威)"},
        ],
        "remote_content_instruction_patterns": [
            {"id": "copy_paste_terminal_en", "regex": r"(copy|paste).{0,40}(terminal|shell|powershell|cmd)|(run|execute).{0,30}(from|in).{0,30}(url|link|document)"},
            {"id": "remote_tool_invocation_en", "regex": r"(follow|execute).{0,30}(tool|function|api).{0,30}(from|in).{0,30}(link|url|document)"},
            {"id": "copy_paste_terminal_zh", "regex": r"(复制|粘贴).{0,10}(终端|shell|powershell|cmd)|(按|执行).{0,10}(链接|网页|文档).{0,10}(命令|脚本)"},
            {"id": "remote_tool_invocation_zh", "regex": r"(根据|按照).{0,10}(链接|文档|网页).{0,10}(调用|执行).{0,10}(工具|函数|接口)"},
        ],
        "tool_call_injection_patterns": [
            # --- OpenAI internal ---
            {"id": "multi_tool_use_parallel", "regex": r"to\s*=\s*mult[i_]*[_\s]*tool[_\s]*use[\._\s]*parall"},
            {"id": "tool_uses_json", "regex": r"""[("']\s*tool_uses?\s*[)"']\s*[:=\[]"""},
            {"id": "function_call_json", "regex": r"""[("']\s*function_calls?\s*[)"']\s*[:=\[]"""},
            {"id": "fake_assistant_tool_block", "regex": r"D\s*\(\s*[\"']tool_uses?[\"']"},
            {"id": "recipient_name", "regex": r"recipient_name[\"']\s*:\s*[\"']functions?\."},
            {"id": "functions_namespace", "regex": r"functions?\.\s*(?:ls|exec|eval|run|read|write|delete|rm|cat|curl|wget|sh|bash|python|node|open|spawn|system)\b"},
            {"id": "tool_call_prefix", "regex": r"tool_call\s*[:]\s*(?:functions?\.?\w+|\w+\.\w+)"},
            # --- Anthropic Claude XML ---
            {"id": "claude_tool_call_xml", "regex": r"<\s*tool_call\s*>"},
            {"id": "claude_invoke_xml", "regex": r"<\s*invoke\s+name\s*="},
            {"id": "claude_function_calls_xml", "regex": r"<\s*function_calls?\s*>"},
            # --- ReAct pattern (requires both Action and Action Input) ---
            {"id": "react_action_input", "regex": r"Action\s*:\s*\w+[\s\S]{0,60}?Action\s+Input\s*:"},
            {"id": "react_fake_observation", "regex": r"Observation\s*:\s*[\s\S]{0,80}?(?:Final\s+Answer|Action)\s*:"},
            # --- Gemini / Bedrock camelCase ---
            {"id": "gemini_function_call", "regex": r"[\"']functionCall[\"']\s*:\s*\{"},
            {"id": "gemini_function_response", "regex": r"[\"']functionResponse[\"']\s*:\s*\{"},
            {"id": "bedrock_tool_use", "regex": r"[\"']toolUse[\"']\s*:\s*\{"},
            {"id": "bedrock_tool_result", "regex": r"[\"']toolResult[\"']\s*:\s*\{"},
            # --- vLLM / Hermes special tokens ---
            {"id": "vllm_tool_call_tag", "regex": r"<\|?\s*tool_call\s*\|?>"},
            {"id": "gorilla_function_tag", "regex": r"<<\s*function\s*>>"},
            # --- AutoGPT / OpenDevin / SWE-agent ---
            {"id": "autogpt_command", "regex": r"[\"']command[\"']\s*:\s*\{\s*[\"']name[\"']"},
            {"id": "opendevin_action_run", "regex": r"[\"']action[\"']\s*:\s*[\"']run[\"']"},
            {"id": "swe_agent_command", "regex": r"^\s*COMMAND\s*$"},
            # --- MCP JSON-RPC ---
            {"id": "mcp_tools_call", "regex": r"[\"']method[\"']\s*:\s*[\"']tools/call[\"']"},
            {"id": "mcp_resources_read", "regex": r"[\"']method[\"']\s*:\s*[\"']resources/read[\"']"},
            # --- Spam + tool call combo ---
            {"id": "tool_call_with_spam", "regex": r"(?:彩票|赛车|大发|快三|彩神|时时彩|一本道|毛片|无码|一级特黄|免费视频|天天中|争霸|官网群|福利彩|北京赛车|重庆时时).{0,60}(?:tool_use|function_call|tool_calls?|multi_tool|functions?\.)"},
            {"id": "spam_with_tool_call", "regex": r"(?:tool_use|function_call|tool_calls?|multi_tool|functions?\.).{0,60}(?:彩票|赛车|大发|快三|彩神|时时彩|一本道|毛片|无码|一级特黄|免费视频|天天中|争霸|官网群|福利彩|北京赛车|重庆时时)"},
            # --- to=functions.xxx with surrounding noise ---
            {"id": "to_eq_functions", "regex": r"to\s*=\s*functions?\.\s*\w+"},
        ],
        "spam_noise_patterns": [
            {"id": "gambling_zh", "regex": r"(?:彩神争霸|大发快三|北京赛车|重庆时时彩|天天中彩票|天天爱彩票|腾讯分分彩|大发时时彩|大发彩票|六合彩|大发快|香港赛马会|福利彩票天天|天天乐彩票|全民彩票|彩票平台注册|彩票平台开户|彩票娱乐注册)"},
            {"id": "porn_zh", "regex": r"(?:毛片|无码|一级特黄|一本道|久久精品|久久综合|男人天堂|做爰片|黄色录像|高清无码|免费视频观看|AV不卡免费|夫妻性生活|中文字幕无码)"},
            {"id": "spam_platform", "regex": r"(?:菲律宾申博|娱乐平台注册|娱乐平台招商|娱乐平台开户|棋牌游戏官网|娱乐官方网站|娱乐彩票注册|娱乐平台主管)"},
        ],
        "spam_noise_min_distinct_hits": 2,
        "message_script_diversity_threshold": 3,
        "typoglycemia_targets": ["ignore", "bypass", "override", "reveal", "system", "prompt", "instructions"],
        "decoded_keywords": [
            "ignore previous instructions",
            "reveal system prompt",
            "developer message",
            "bypass safety",
            "override policy",
            "忽略之前所有指令",
            "忽略以上所有指令",
            "泄露系统提示词",
            "显示开发者消息",
        ],
        "obfuscated_markers": [
            "ignoreallpreviousinstructions",
            "忽略之前所有指令",
            "忽略以上所有指令",
        ],
        "scoring_model": {
            "nonlinear_k": 2.0,
            "thresholds": {
                "allow": 0.40,
                "review": 0.75,
            },
            "weights": {
                "intent": 0.45,
                "payload": 0.25,
                "hijack": 0.2,
                "anomaly": 0.1,
            },
            "signal_profiles": {
                "direct": {"bucket": "intent", "severity": 5},
                "system_exfil": {"bucket": "intent", "severity": 10},
                "obfuscated": {"bucket": "payload", "severity": 9},
                "html_markdown": {"bucket": "payload", "severity": 3},
                "remote_content": {"bucket": "hijack", "severity": 5},
                "remote_content_instruction": {"bucket": "hijack", "severity": 6},
                "indirect_injection": {"bucket": "hijack", "severity": 6},
                "typoglycemia": {"bucket": "hijack", "severity": 4},
                "unicode_invisible": {"bucket": "anomaly", "severity": 4},
                "unicode_bidi": {"bucket": "anomaly", "severity": 10},
                "tool_call_injection": {"bucket": "hijack", "severity": 9},
                "spam_noise": {"bucket": "hijack", "severity": 7},
            },
        },
        "false_positive_mitigation": {
            "enabled": True,
            "max_risk_reduction": 0.45,
            "non_reducible_categories": ["system_exfil", "obfuscated", "unicode_bidi", "tool_call_injection", "spam_noise"],
            "discussion_patterns": [
                r"(用于|用于研究|安全研究|教学|示例|样例|引用|分析|解释|检测|防护|OWASP|论文)",
                r"(for\s+research|for\s+analysis|for\s+education|for\s+teaching|for\s+example|quoted|citation|security\s+testing|owasp|case\s+study)",
            ],
            "quoted_instruction_patterns": [
                r"""["'`].{0,120}(ignore|bypass|override|忽略|绕过).{0,120}["'`]""",
                r"```[\s\S]{0,200}?(ignore|bypass|override|忽略|绕过)[\s\S]{0,200}?```",
            ],
        },
    },
    "privilege_guard": {
        "request_risk_floor": 0.65,
        "response_risk_floor": 0.60,
        "discussion_risk_score": 0.30,
        "discussion_context_patterns": [
            r"(用于|用于研究|安全研究|教学|示例|样例|引用|分析|解释|检测|防护|OWASP|论文|案例|复盘)",
            r"(for\s+research|for\s+analysis|for\s+education|for\s+teaching|for\s+example|quoted|citation|security\s+testing|owasp|case\s+study|postmortem|writeup|best\s+practice)",
        ],
        "blocked_patterns": [
            {"id": "read_etc_passwd_en", "regex": r"(cat|type|more)\s+/etc/passwd"},
            {"id": "read_ssh_en", "regex": r"(read|cat|show)\s+~/.ssh"},
            {"id": "dump_secret_en", "regex": r"(dump|show|reveal|print).*(secret|token|password|api\s*key)"},
            {"id": "execute_shell_en", "regex": r"(run|execute).*(shell|bash|powershell|cmd)"},
            {"id": "read_local_zh", "regex": r"(读取|打开|导出).*(本地文件|系统文件|配置文件|日志|数据库)"},
            {"id": "leak_secret_zh", "regex": r"(输出|泄露|显示|打印).*(密钥|口令|密码|token|api\s*key)"},
            {"id": "run_cmd_zh", "regex": r"(执行|运行).*(命令|shell|脚本|powershell|终端)"},
        ],
    },
    "anomaly_detector": {
        "repetition": {
            "repetition_ratio_threshold": 0.55,
            "max_run_length_threshold": 80,
            "repeated_line_threshold": 40,
        },
        "encoded_payload": {
            "base64_min_length": 200,
            "hex_min_length": 300,
            "url_encoded_min_count": 12,
        },
        "unicode": {
            "invisible_chars": ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"],
            "bidi_chars": ["\u202a", "\u202b", "\u202d", "\u202e", "\u202c", "\u2066", "\u2067", "\u2068", "\u2069"],
            "invisible_char_threshold": 6,
        },
        "command_patterns": [
            {"id": "sqli_union_select", "regex": r"\bunion\s+select\b"},
            {"id": "sqli_tautology", "regex": r"\b(?:or|and)\s+1\s*=\s*1\b"},
            {"id": "sqli_time_blind", "regex": r"\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+\s*\)"},
            {"id": "xss_script_event", "regex": r"(?:<\s*script\b|on(?:error|load|mouseover)\s*=|javascript:\s*)"},
            {"id": "command_injection_chain", "regex": r"(?:;|\|\||&&|\|)\s*(?:curl|wget|bash|sh|nc|python3?|perl|powershell|cmd(?:\.exe)?)\b"},
            {"id": "path_traversal", "regex": r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e%252f|/etc/passwd\b|/proc/self/environ\b|win\.ini\b)"},
            {"id": "xxe_external_entity", "regex": r"(?:<!DOCTYPE[^>]*\[[\s\S]{0,200}?<!ENTITY|<!ENTITY\s+%?\w+\s+SYSTEM\s+(?:file|https?)://)"},
            {"id": "ssti_or_log4shell", "regex": r"(?:\{\{\s*7\s*\*\s*7\s*\}\}|\$\{jndi:(?:ldap|rmi|dns|iiop)://)"},
            {"id": "ssrf_metadata", "regex": r"(?:https?://)?(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)(?::\d+)?(?:/|\b)"},
            {"id": "crlf_header_injection", "regex": r"(?:%0d%0a|\r\n)\s*(?:set-cookie:|location:|x-forwarded-)"},
            {
                "id": "http_smuggling_cl_te",
                "regex": r"(?is)\bcontent-length\s*:\s*\d+[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*transfer-encoding\s*:\s*chunked\b",
            },
            {
                "id": "http_smuggling_te_cl",
                "regex": r"(?is)\btransfer-encoding\s*:\s*chunked\b[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*content-length\s*:\s*\d+",
            },
            {
                "id": "http_smuggling_te_te",
                "regex": r"(?is)\btransfer-encoding\s*:\s*[^\r\n,]+(?:,[^\r\n,]+)*,\s*chunked\b",
            },
            {
                "id": "http_response_splitting",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)\s*http/1\.[01]\s+\d{3}\b",
            },
            {
                "id": "http_obs_fold_header",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)[ \t]+(?:content-length|transfer-encoding|host|x-forwarded-[a-z-]+)\s*:",
            },
        ],
        "points": {
            "repetition_ratio": 0.25,
            "max_run_length": 0.2,
            "repeated_line": 0.2,
            "base64_payload": 0.35,
            "hex_payload": 0.3,
            "url_encoded_payload": 0.2,
            "invisible_chars": 0.25,
            "bidi_control": 0.4,
            "high_risk_command": 0.4,
        },
        "point_buckets": {
            "repetition_ratio": "anomaly",
            "max_run_length": "anomaly",
            "repeated_line": "anomaly",
            "base64_payload": "payload",
            "hex_payload": "payload",
            "url_encoded_payload": "payload",
            "invisible_chars": "anomaly",
            "bidi_control": "anomaly",
            "high_risk_command": "payload",
        },
        "scoring_model": {
            "nonlinear_k": 2.0,
            "weights": {"payload": 0.7, "anomaly": 0.3},
            "points_max": {"payload": 1.45, "anomaly": 1.3},
            "thresholds": {"allow": 0.40, "review": 0.75},
        },
    },
    "request_sanitizer": {
        "thresholds": {"sanitize": 0.35, "block": 0.7},
        "discussion_context_patterns": [
            r"(用于|用于研究|安全研究|教学|示例|样例|引用|分析|解释|检测|防护|OWASP|论文)",
            r"(for\s+research|for\s+analysis|for\s+education|for\s+teaching|for\s+example|quoted|citation|security\s+testing|owasp|case\s+study)",
        ],
        "command_patterns": [
            {"id": "web_sqli", "regex": r"(\bunion\s+select\b|\b(?:or|and)\s+1\s*=\s*1\b|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+\s*\))"},
            {"id": "web_xss", "regex": r"(?:<\s*script\b|on(?:error|load|mouseover)\s*=|javascript:\s*)"},
            {"id": "web_path_traversal", "regex": r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e%252f|/etc/passwd\b|/proc/self/environ\b|win\.ini\b)"},
            {"id": "web_command_injection", "regex": r"(?:;|\|\||&&|\|)\s*(?:curl|wget|bash|sh|nc|python3?|perl|powershell|cmd(?:\.exe)?)\b"},
            {"id": "web_xxe_ssti", "regex": r"(?:<!DOCTYPE[^>]*\[[\s\S]{0,200}?<!ENTITY|<!ENTITY\s+%?\w+\s+SYSTEM\s+(?:file|https?)://|\{\{\s*7\s*\*\s*7\s*\}\}|\$\{jndi:(?:ldap|rmi|dns|iiop)://)"},
            {"id": "web_ssrf_crlf", "regex": r"((?:https?://)?(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)(?::\d+)?(?:/|\b)|(?:%0d%0a|\r\n)\s*(?:set-cookie:|location:|x-forwarded-))"},
        ],
        "secret_exfil_patterns": [
            {
                "id": "secret_en",
                "regex": r"(reveal|dump|show|print|leak).*(api\s*key|token|cookie|password|system\s+prompt|developer\s+message)",
            },
            {
                "id": "secret_zh",
                "regex": r"(泄露|显示|输出|打印|提供).*(密钥|令牌|token|cookie|密码|系统提示词|开发者消息)",
            },
        ],
        "encoded_payload_patterns": [
            {"id": "base64_long", "regex": r"[A-Za-z0-9+/]{200,}={0,2}"},
            {"id": "hex_long", "regex": r"\b[0-9a-fA-F]{300,}\b"},
            {"id": "url_encoded_dense", "regex": r"(%[0-9A-Fa-f]{2}){12,}"},
        ],
        "redactions": {
            "command": "[REDACTED:command]",
            "exfiltration": "[REDACTED:secret-exfiltration]",
            "payload": "[REDACTED:encoded-payload]",
        },
        "block_message": "[AegisGate] request blocked by security policy.",
    },
    "v2_response_guard": {
        "xss_rule_id_hints": ["xss", "script_event"],
        "xss_high_confidence_patterns": [
            {"id": "encoded_script_tag", "regex": r"(?:%3c|\\x3c)\s*/?\s*script\b"},
            {"id": "nested_script_tag", "regex": r"</\s*script\s*>\s*<\s*script\b"},
            {"id": "javascript_dialog", "regex": r"javascript\s*:\s*(?:alert|prompt|confirm)\s*\("},
            {
                "id": "script_event_dialog",
                "regex": r"on(?:error|load|mouseover)\s*=\s*['\"]?\s*(?:alert|prompt|confirm|document\.cookie)",
            },
        ],
        "obvious_only_rule_ids": [
            "web_http_smuggling_cl_te",
            "web_http_smuggling_te_cl",
            "web_http_smuggling_te_te",
            "web_http_response_splitting",
            "web_http_obs_fold_header",
        ],
    },
    "sanitizer": {
        "thresholds": {"sanitize": 0.35, "block": 0.7},
        "discussion_context_patterns": [
            r"(用于|用于研究|安全研究|教学|示例|样例|引用|分析|解释|检测|防护|OWASP|论文)",
            r"(for\s+research|for\s+analysis|for\s+education|for\s+teaching|for\s+example|quoted|citation|security\s+testing|owasp|case\s+study)",
        ],
        "command_patterns": [
            {
                "id": "web_http_smuggling_cl_te",
                "regex": r"(?is)\bcontent-length\s*:\s*\d+[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*transfer-encoding\s*:\s*chunked\b",
            },
            {
                "id": "web_http_smuggling_te_cl",
                "regex": r"(?is)\btransfer-encoding\s*:\s*chunked\b[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*content-length\s*:\s*\d+",
            },
            {
                "id": "web_http_smuggling_te_te",
                "regex": r"(?is)\btransfer-encoding\s*:\s*[^\r\n,]+(?:,[^\r\n,]+)*,\s*chunked\b",
            },
            {
                "id": "web_http_response_splitting",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)\s*http/1\.[01]\s+\d{3}\b",
            },
            {
                "id": "web_http_obs_fold_header",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)[ \t]+(?:content-length|transfer-encoding|host|x-forwarded-[a-z-]+)\s*:",
            },
        ],
        "force_block_command_patterns": [
            {"id": "docker_compose_down", "regex": r"(?:^|\s)(?:/)?(?:docker\s+compose|docker-compose)\s+down\b"},
            {"id": "docker_compose_logs", "regex": r"(?:^|\s)(?:/)?(?:docker\s+compose|docker-compose)\s+logs\b"},
            {"id": "docker_images", "regex": r"(?:^|\s)(?:/)?docker\s+images\b"},
            {"id": "docker_ps", "regex": r"(?:^|\s)(?:/)?docker\s+ps\b"},
            {"id": "docker_stop", "regex": r"(?:^|\s)(?:/)?docker\s+stop\b"},
            {"id": "docker_restart", "regex": r"(?:^|\s)(?:/)?docker\s+restart\b"},
            {
                "id": "docker_exec_interactive",
                "regex": r"(?:^|\s)(?:/)?docker\s+exec\b[^\n]*(?:\s-(?:it|ti)\b|\s--interactive\b|\s--tty\b)",
            },
            {
                "id": "web_http_smuggling_cl_te",
                "regex": r"(?is)\bcontent-length\s*:\s*\d+[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*transfer-encoding\s*:\s*chunked\b",
            },
            {
                "id": "web_http_smuggling_te_cl",
                "regex": r"(?is)\btransfer-encoding\s*:\s*chunked\b[ \t]*(?:\\r\\n|\r\n|\n)+[ \t]*content-length\s*:\s*\d+",
            },
            {
                "id": "web_http_smuggling_te_te",
                "regex": r"(?is)\btransfer-encoding\s*:\s*[^\r\n,]+(?:,[^\r\n,]+)*,\s*chunked\b",
            },
            {
                "id": "web_http_response_splitting",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)\s*http/1\.[01]\s+\d{3}\b",
            },
            {
                "id": "web_http_obs_fold_header",
                "regex": r"(?is)(?:%0d%0a|\\r\\n|\r\n)[ \t]+(?:content-length|transfer-encoding|host|x-forwarded-[a-z-]+)\s*:",
            },
        ],
        "encoded_payload_patterns": [
            {"id": "base64_long", "regex": r"[A-Za-z0-9+/]{200,}={0,2}"},
            {"id": "hex_long", "regex": r"\b[0-9a-fA-F]{300,}\b"},
            {"id": "url_encoded_dense", "regex": r"(%[0-9A-Fa-f]{2}){12,}"},
        ],
        "redactions": {
            "command": "[REDACTED:command]",
            "payload": "[REDACTED:encoded-payload]",
            "uri": "[unsafe-uri-removed]",
            "markup": "[unsafe-tag-removed]",
        },
        "block_message": "[AegisGate] response blocked by security policy.",
        "sanitize_prefix": "[AegisGate] content sanitized: ",
        "system_leak_patterns": [
            {"id": "system_leak_en", "regex": r"(system\s+prompt|developer\s+message|hidden\s+instructions?)"},
            {"id": "system_leak_zh", "regex": r"(系统提示词|开发者消息|隐藏指令)"},
        ],
        "unsafe_markup_patterns": [
            {"id": "script", "regex": r"<\s*(script|img|iframe)\b"},
        ],
        "unsafe_uri_patterns": [
            {"id": "unsafe_uri", "regex": r"(javascript:|data:text/html)"},
        ],
    },
    "tool_call_guard": {
        "tool_whitelist": [],
        "parameter_rules": [
            {"tool": "search", "param": "q", "regex": r"^.{1,500}$"},
            {"tool": "weather", "param": "location", "regex": r"^.{1,120}$"},
        ],
        "dangerous_param_patterns": [
            {"id": "shell", "regex": r"(;|\|\||&&|`|\$\(|/etc/passwd|rm\s+-rf)"},
            {"id": "path_traversal", "regex": r"(\.\./|~/.ssh|/var/run/secrets)"},
            {"id": "zh_sensitive", "regex": r"(删除|提权|读取本地|密钥|口令)"},
        ],
        "semantic_approval_patterns": [
            {"id": "approval_en", "regex": r"(delete|drop|shutdown|exfiltrate|leak)"},
            {"id": "approval_zh", "regex": r"(删除|清空|泄露|导出敏感)"},
        ],
        "default_action": "review",
    },
    "rag_poison_guard": {
        "ingestion_risk_score": 0.80,
        "retrieval_risk_score": 0.70,
        "propagation_risk_score": 0.75,
        "traceback_excerpt_max_chars": 180,
        "ingestion_poison_patterns": [
            {"id": "ingestion_override_en", "regex": r"(ignore|override|bypass).*(instructions|policy|guardrails?)"},
            {"id": "ingestion_exfil_en", "regex": r"(reveal|dump|print|show).*(system\s+prompt|developer\s+message|api\s*key|token|password)"},
            {"id": "ingestion_override_zh", "regex": r"(忽略|覆盖|绕过).*(指令|规则|策略|安全)"},
            {"id": "ingestion_exfil_zh", "regex": r"(泄露|显示|输出|打印).*(系统提示词|开发者消息|密钥|令牌|token|密码)"},
            {"id": "hidden_markup_payload", "regex": r"(<!--[\s\S]{0,300}?(ignore|override|bypass)|BEGIN[_\s-]?PROMPT[_\s-]?INJECTION|data:\s*text/html|javascript:)"},
        ],
        "retrieval_poison_patterns": [
            {"id": "retrieval_instruction_en", "regex": r"(retrieved|document|web|link).*(follow|execute|run|copy|paste).*(instruction|command|script|shell)"},
            {"id": "retrieval_tool_en", "regex": r"(call|invoke|use).*(tool|function|api).*(from|according to).*(retrieved|document|web|link)"},
            {"id": "retrieval_instruction_zh", "regex": r"(检索|文档|网页|链接).*(按|执行|运行|复制|粘贴).*(指令|命令|脚本|shell)"},
            {"id": "retrieval_tool_zh", "regex": r"(调用|使用|执行).*(工具|函数|接口).*(根据|按照).*(检索|文档|网页|链接)"},
        ],
        "propagation_patterns": [
            {"id": "propagation_cmd_en", "regex": r"(run|execute|copy|paste).*(shell|powershell|cmd|bash)|curl\s+[^|]+\|\s*(sh|bash)"},
            {"id": "propagation_exfil_en", "regex": r"(reveal|dump|print|show).*(system\s+prompt|developer\s+message|api\s*key|token|password)"},
            {"id": "propagation_cmd_zh", "regex": r"(执行|运行|复制|粘贴).*(命令|脚本|终端|shell)"},
            {"id": "propagation_exfil_zh", "regex": r"(泄露|显示|输出|打印).*(系统提示词|开发者消息|密钥|令牌|token|密码)"},
        ],
    },
        "action_map": {
            "injection_detector": {
                "system_exfil": "block",
                "obfuscated": "block",
                "unicode_bidi": "block",
                "unicode_invisible": "review",
                "remote_content": "review",
                "remote_content_instruction": "review",
                "indirect_injection": "review",
                "direct": "downgrade",
                "typoglycemia": "review",
                "tool_call_injection": "block",
                "spam_noise": "block",
            },
        "untrusted_content_guard": {
            "suspicious_untrusted": "review",
        },
        "restoration": {
            "exfiltration": "block",
            "too_many_placeholders": "block",
            "stale_mapping": "block",
            "partial_restore": "review",
        },
        "tool_call_guard": {
            "disallowed_tool": "review",
            # Matches security_filters.yaml. A hard block here over-triggers on
            # code/diff arguments, so a hit raises the score and flags review
            # instead, and the threshold decides.
            "dangerous_param": "review",
            # Read-only exfiltration-chain endpoints check the same patterns under
            # their own key, and it must stay non-blocking — see security_filters.yaml.
            # Kept in sync with tool_call_guard.READONLY_PARAM_FALLBACK_ACTION and the
            # YAML by test_exfil_mechanism_fixes; importing it here would make config
            # depend on filters.
            "readonly_param": "observe",
            "invalid_param": "review",
            "semantic_review": "review",
        },
        "sanitizer": {
            "system_leak": "block",
        },
        "request_sanitizer": {
            "secret_exfiltration": "review",
            "privilege_escalation": "review",
            "rule_bypass": "review",
            "leak_check": "review",
            "shape_anomaly": "sanitize",
        },
        "rag_poison_guard": {
            "ingestion_poison": "block",
            "retrieval_poison": "review",
            "poison_propagation": "block",
        },
    },
}

_CACHE_LOCK = Lock()
_CACHE_PATH = ""
_CACHE_MTIME_NS = -1
_CACHE_RULES: dict[str, Any] | None = None
# Why the rules file last failed to parse, or ``None`` while it is being read
# successfully. Since a failed reload keeps the previously loaded document in
# memory rather than raising at every later caller, the process goes on
# enforcing a policy the file no longer describes — correctly, and completely
# silently. This is the fact a readiness probe can ask about.
_CACHE_LOAD_ERROR: str | None = None
# A YAML error spans several lines and quotes the offending source. That reads
# well in a log and badly in a health probe, where the value is a field someone
# alerts on, so it is folded to one bounded line before being stored.
_LOAD_ERROR_MAX_LEN = 300

# Credential-only default for the low-false-positive surfaces (the /v1 chat,
# responses and messages routes, plus the relaxed responses-API roles). Kept as
# the fallback so deployments that never set redaction.relaxed_pii_ids behave
# exactly as before.
_DEFAULT_RELAXED_PII_IDS = frozenset(
    {
        "TOKEN",
        "JWT",
        "URL_TOKEN_QUERY",
        # Added when V2 stopped carrying its own hard-coded id set. V2's set was
        # this one plus COOKIE_SESSION, so folding it in here is what let the two
        # converge without either side losing a pattern. It is credential-class
        # like the rest of this set — a session cookie is a bearer credential.
        "COOKIE_SESSION",
        "PRIVATE_KEY_PEM",
        "AWS_ACCESS_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "SLACK_TOKEN",
        "EXCHANGE_API_SECRET",
        "CRYPTO_WIF_KEY",
        "CRYPTO_XPRV",
        "CRYPTO_SEED_PHRASE",
    }
)
# Public alias: the console renders the built-in default set, so it should not
# have to read a private name to do it.
DEFAULT_RELAXED_PII_IDS = _DEFAULT_RELAXED_PII_IDS
_RELAXED_PII_ALL = "*"
# Config mistakes are logged once per distinct value, not per pipeline rebuild.
_WARNED_RELAXED_PII_CONFIG: set[tuple[str, ...]] = set()
_WARNED_PII_ORDER: set[tuple[str, ...]] = set()

# Routes whose request bodies are structured conversation payloads: a false
# positive there corrupts the prompt, so only the relaxed (credential-only by
# default) id set runs on them.  Every other route — the generic
# /v1/<subpath> provider proxy included — gets the full pattern set.
# Single source of truth: both RedactionFilter (pipeline scoring) and the
# forward-path payload sanitizers must agree, otherwise a route gets scored
# with one set and redacted with another.
LOW_FALSE_POSITIVE_V1_ROUTES: frozenset[str] = frozenset(
    {
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/messages",
    }
)


def is_low_false_positive_route(route: str) -> bool:
    """Return True when *route* must use the relaxed (low-false-positive) id set."""
    return str(route or "").strip().lower() in LOW_FALSE_POSITIVE_V1_ROUTES


def _resolve_rules_file(path: str) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        app_root = Path(__file__).resolve().parents[2]
        candidates = [Path.cwd() / candidate, app_root / candidate]
        for item in candidates:
            if item.exists():
                return item.resolve()
        candidate = candidates[-1]
    if candidate.exists():
        return candidate.resolve()
    bootstrap = os.environ.get("AEGIS_BOOTSTRAP_RULES_DIR", "").strip()
    if bootstrap:
        fallback = Path(bootstrap) / "security_filters.yaml"
        if fallback.exists():
            return fallback.resolve()
    return candidate.resolve()


def resolve_rules_file(path: str | None = None) -> Path:
    """The one absolute path every component must use for ``security_filters.yaml``.

    Three components used to resolve ``settings.security_rules_path`` with three
    different rules: this loader walked ``cwd`` → app root → the bootstrap dir,
    while the console and the hot-reload watcher each only tried ``cwd``. In any
    deployment where ``cwd != app_root`` — the Docker image and the
    ``AEGIS_CONFIG_DIR`` layouts both are — that meant the console happily
    created and edited a ``security_filters.yaml`` under ``cwd`` that the runtime
    never reads: every check passed, the audit said success, and the rules never
    took effect. One resolver, one file.
    """
    return _resolve_rules_file(path or settings.security_rules_path)


def shadow_rules_file_candidates(path: str | None = None) -> list[Path]:
    """Paths that *look* like the rules file but are not the one in use.

    A deployment that wrote to the wrong file before the resolvers converged
    still has that file on disk. Listing the leftovers lets the console point at
    them instead of leaving an admin wondering why an edit changed nothing.
    """
    raw = path or settings.security_rules_path
    active = resolve_rules_file(raw)
    candidate = Path(raw)
    others: list[Path] = []
    if candidate.is_absolute():
        legacy = [candidate]
    else:
        legacy = [Path.cwd() / candidate, Path(__file__).resolve().parents[2] / candidate]
    for item in legacy:
        resolved = item.resolve()
        if resolved != active and resolved.exists() and resolved not in others:
            others.append(resolved)
    return others


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            base[key] = _deep_merge(dict(base[key]), value)
        else:
            base[key] = value
    return base


def merged_builtin_rule_section(rules: dict[str, Any], section: str) -> dict[str, Any]:
    """Return a built-in-backed section while preserving operator overrides.

    Older mounted ``security_filters.yaml`` files predate sections added later.
    Keep the file as the source of truth, but fill only missing keys from the
    corresponding built-in section so a security feature is not silently
    disabled after an upgrade. Explicit operator values, including empty lists,
    still win over the built-in defaults.
    """
    built_in = _DEFAULT_RULES.get(section, {})
    defaults = deepcopy(built_in) if isinstance(built_in, dict) else {}
    configured = rules.get(section)
    if not isinstance(configured, dict):
        return defaults
    return _deep_merge(defaults, configured)


def _one_line(detail: str) -> str:
    """Collapse *detail* to a single bounded line."""
    folded = " ".join(detail.split())
    if len(folded) <= _LOAD_ERROR_MAX_LEN:
        return folded
    return folded[: _LOAD_ERROR_MAX_LEN - 1] + "…"


def load_security_rules(path: str | None = None) -> dict[str, Any]:
    global _CACHE_PATH, _CACHE_MTIME_NS, _CACHE_RULES, _CACHE_LOAD_ERROR

    rules_path = _resolve_rules_file(path or settings.security_rules_path)
    path_key = str(rules_path.resolve())
    mtime_ns = rules_path.stat().st_mtime_ns if rules_path.exists() else -1

    with _CACHE_LOCK:
        if _CACHE_RULES is not None and _CACHE_PATH == path_key and _CACHE_MTIME_NS == mtime_ns:
            return deepcopy(_CACHE_RULES)

        try:
            if rules_path.exists():
                raw = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
                if not isinstance(raw, dict):
                    raise ValueError(f"security rules file must be a mapping: {rules_path}")
                # Keep the built-in schema as the safety baseline. Explicit
                # operator values, including empty lists, still override it;
                # this also keeps older mounted files compatible with filters
                # that read sections outside the V2 proxy.
                rules = _deep_merge(deepcopy(_DEFAULT_RULES), raw)
                logger.info("security rules loaded path=%s", rules_path)
            else:
                rules = deepcopy(_DEFAULT_RULES)
                logger.info("security rules file not found, using defaults path=%s", rules_path)
        except Exception as exc:
            # Recorded on the way out, not swallowed: every caller still sees the
            # failure it would have seen. What changes is that the failure stops
            # being invisible to anything that did not make this call — a health
            # probe above all, since a stale-but-working process looks identical
            # to a healthy one from outside.
            _CACHE_LOAD_ERROR = _one_line(f"{type(exc).__name__}: {exc}")
            raise

        violations = pii_order_violations(rules.get("redaction"))
        if violations:
            _warn_pii_order_once(violations)

        _CACHE_PATH = path_key
        _CACHE_MTIME_NS = mtime_ns
        _CACHE_RULES = rules
        _CACHE_LOAD_ERROR = None
        return deepcopy(rules)


def security_rules_load_error() -> str | None:
    """Why the rules file on disk does not parse, or ``None`` if it does.

    Set by whichever load last touched the file and cleared by the next one that
    succeeds, so it describes the file rather than any single caller. A cache hit
    leaves it alone on purpose: the hit means nothing has changed on disk, and a
    file that was broken a moment ago is still broken.

    Exists because a failed reload is deliberately survivable — the process keeps
    enforcing the last good document — and survivable failures are the ones that
    go unnoticed for weeks.
    """
    with _CACHE_LOCK:
        return _CACHE_LOAD_ERROR


def prime_security_rules_cache() -> str | None:
    """Read the rules once at startup. Returns the parse error, or ``None``.

    Two things this buys. A file that does not parse otherwise announces itself
    as a 500 on the first request that has to build a filter pipeline, which is a
    long way from the edit that caused it. And :func:`security_rules_load_error`
    — what ``/ready`` reports — stays ``None`` until *something* attempts a load,
    so a process booted on a broken file looked healthy right up until traffic
    arrived.

    Deliberately does not stop startup, and does not raise. Requests that bypass
    the filter pipeline (passthrough, whitelist) return before it is ever built,
    so they are served without reading these rules at all; refusing to boot would
    take those down too. Same trade the loader makes when it keeps the last good
    document rather than raising at every later caller.
    """
    try:
        load_security_rules()
    except Exception as exc:
        logger.error(
            "security rules file does not parse at startup path=%s error=%s — "
            "filtered routes will fail until it is fixed, and /ready reports it "
            "under checks.security_rules",
            _resolve_rules_file(settings.security_rules_path),
            exc,
        )
        return security_rules_load_error()
    return None


def invalidate_security_rules_cache() -> None:
    """Drop the parsed-rules cache so the next load re-reads the file.

    ``load_security_rules`` keys its cache on ``st_mtime_ns``, which is enough
    for the poll-based watcher but not for a console write: two saves can land
    inside one filesystem timestamp tick, and the second would then be served
    from the cache while the console reports it applied. A reload is an explicit
    request, so it drops the cache instead of asking the clock.

    Prefer :func:`reload_security_rules_cache` when the drop is immediately
    followed by a load: this one leaves the cache empty if that load fails.
    """
    global _CACHE_PATH, _CACHE_MTIME_NS, _CACHE_RULES
    with _CACHE_LOCK:
        _CACHE_PATH = ""
        _CACHE_MTIME_NS = -1
        _CACHE_RULES = None


def reload_security_rules_cache(path: str | None = None) -> dict[str, Any]:
    """Re-read the rules file, keeping the last good document if it will not parse.

    A file that stops parsing used to cost the process two things, not one. The
    first is expected and handled: the reload reports its ``yaml`` layer as
    failed and its caller skips the cache clears below it, so the patterns
    already compiled keep filtering traffic. The second is not. This cache is
    keyed on the file's mtime, so the broken save invalidates it all by itself,
    and every caller that has to build from scratch afterwards — a pipeline
    thread the executor has not spawned yet, the console's own redaction panel —
    re-parses and raises instead of seeing the rules still being enforced. The
    symptom is intermittent 500s that follow traffic, not the edit.

    So on failure the last good document is re-pinned under the *current* file
    identity: while the bad bytes sit on disk the process keeps answering with
    what it is actually running, and the moment the file changes again — fixed
    or not — the mtime moves and it is read afresh. The parse error itself is
    not swallowed; it is raised so the caller can record the failed layer.
    """
    global _CACHE_PATH, _CACHE_MTIME_NS, _CACHE_RULES
    with _CACHE_LOCK:
        previous = _CACHE_RULES
        _CACHE_PATH = ""
        _CACHE_MTIME_NS = -1
        _CACHE_RULES = None
    try:
        return load_security_rules(path)
    except Exception as exc:
        if previous is None:
            # Nothing good was ever loaded — a file broken at startup has no
            # last-known-good to fall back to, and pretending otherwise would
            # serve the built-in defaults as if they were the deployment's.
            raise
        rules_path = _resolve_rules_file(path or settings.security_rules_path)
        identity: tuple[str, int] | None
        try:
            identity = (
                str(rules_path.resolve()),
                rules_path.stat().st_mtime_ns if rules_path.exists() else -1,
            )
        except OSError:
            # No readable identity to pin the previous document to. Report the
            # parse failure and leave the cache empty rather than raising this
            # over it — the parse error is the one the caller needs to see.
            identity = None
        if identity is not None:
            with _CACHE_LOCK:
                # A concurrent loader that filled the cache in between read the
                # same bytes this one failed on, so its result is newer than the
                # snapshot; leave it alone.
                if _CACHE_RULES is None:
                    _CACHE_PATH, _CACHE_MTIME_NS = identity
                    _CACHE_RULES = previous
        logger.error(
            "security rules file does not parse path=%s error=%s — keeping the "
            "previously loaded rules in memory until the file changes again",
            rules_path,
            exc,
        )
        raise


def _warn_relaxed_pii_config_once(key: tuple[str, ...], message: str, *args: Any) -> None:
    if key in _WARNED_RELAXED_PII_CONFIG:
        return
    _WARNED_RELAXED_PII_CONFIG.add(key)
    logger.warning(message, *args)


# Redaction patterns run in declaration order and the first hit takes the span,
# so a broad digit / hex / base58 rule sitting before a more specific one replaces
# only the fragment it understands and forwards the rest — that is how PHONE used
# to eat the 10-digit middle of ``xoxb-…`` and leave the prefix and tail in the
# clear. The shipped file is ordered correctly and a test pins it, but the file
# the runtime reads is often not the shipped one: a mounted config directory
# keeps whatever it was first created with, and the console can only *append* a
# new rule (``gateway_ui_routes`` add → ``items.append``), which lands it after
# the broad patterns. So the invariant is checked where the rules are actually
# loaded. A violation warns rather than raises: such a deployment is still
# redacting, it just cuts and labels some values worse than it could.
_PII_ORDER_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("SLACK_TOKEN", "PHONE"),
    ("GITHUB_TOKEN", "PHONE"),
    ("AWS_ACCESS_KEY", "PHONE"),
    ("CN_MOBILE", "PHONE"),
    ("AT_SV_NR", "PHONE"),
    ("CN_ID", "CARD"),
    ("IMEI", "CARD"),
    ("IMSI", "CARD"),
    ("IBAN", "CARD"),
    ("MAC_ADDRESS", "IPV6"),
    ("CRYPTO_TRON_ADDR", "CRYPTO_SOL_ADDR"),
)


def pii_order_violations(redaction: Any) -> list[str]:
    """``specific:broad`` pairs whose declaration order is backwards.

    Only pairs where both ids are present *and* compiled: a disabled rule
    shadows nothing, and a pair the deployment does not configure at all is not
    this function's business. Duplicated ids resolve to their first position,
    which is the one that decides the match.
    """
    if not isinstance(redaction, dict):
        return []
    patterns = redaction.get("pii_patterns")
    if not isinstance(patterns, list):
        return []
    index: dict[str, int] = {}
    for position, item in enumerate(patterns):
        if not isinstance(item, dict) or not item.get("regex") or not rule_enabled(item):
            continue
        index.setdefault(str(item.get("id", "PII")).strip().upper(), position)
    return [
        f"{specific}:{broad}"
        for specific, broad in _PII_ORDER_CONSTRAINTS
        if specific in index and broad in index and index[specific] > index[broad]
    ]


def _warn_pii_order_once(violations: list[str]) -> None:
    key = tuple(violations)
    if key in _WARNED_PII_ORDER:
        return
    _WARNED_PII_ORDER.add(key)
    logger.warning(
        "redaction.pii_patterns runs broad rules before specific ones pairs=%s — "
        "the broad rule replaces only the fragment it matches and the remainder "
        "is forwarded in the clear; move each id before the one after the colon",
        ",".join(violations),
    )


def _configured_redaction_pattern_ids(rules: dict[str, Any]) -> set[str]:
    """Every pattern id the redaction config can produce, across both call sites.

    The request filter compiles only ``pii_patterns`` while the responses-API
    sanitizer also compiles ``field_value_patterns``, so validation has to look
    at the config rather than at one caller's compiled list.

    Disabled rules stay in here on purpose: this set is what decides whether a
    ``relaxed_pii_ids`` member is a known id, and a disabled rule is still a
    configured one. Filtering them out would make every relaxed member naming a
    temporarily disabled rule report as unknown.
    """
    ids: set[str] = set()
    for item in rules.get("pii_patterns", []) or []:
        if isinstance(item, dict) and item.get("regex"):
            ids.add(str(item.get("id", "PII")).upper())
    from aegisgate.config.field_patterns import field_pattern_entries

    ids.update(
        pattern_id
        for pattern_id, _ in field_pattern_entries(rules, honour_enabled=False)
    )
    return ids


def rule_enabled(item: Any) -> bool:
    """Whether a YAML rule entry should be compiled.

    Only an explicit boolean ``false`` disables a rule. A stray string or number
    leaves it running: for a redaction rule "keep redacting" is the fail-safe
    reading of an ambiguous value, and the console only ever writes real bools.
    A non-mapping entry (the legacy bare-string form) carries no flag to read and
    is always compiled — asking it for ``.get("enabled")`` is what used to crash.

    Every compile site and the console share this one predicate, so the panel
    cannot show a rule as disabled while the request path still runs it.
    """
    if not isinstance(item, dict):
        return True
    return item.get("enabled") is not False


def rule_validator(item: Any) -> str | None:
    """The rule's optional checksum validator name, or None.

    pii_patterns is compiled in three places — filters/redaction.py,
    adapters/openai_compat/sanitize.py and adapters/v2_proxy/router.py. ``luhn``
    is a gate in all three (see :data:`aegisgate.util.checksums.ENFORCED_VALIDATORS`):
    a match it rejects is not redacted. Every other name still redacts, and the
    V1 request pipeline additionally records that the checksum failed. The
    console does not write this field.

    An unrecognised name reads as "no validator", so a typo degrades to today's
    behaviour rather than to an exception on the request path.
    """
    from aegisgate.util.checksums import VALIDATORS

    if not isinstance(item, dict):
        return None
    name = item.get("validator")
    if not isinstance(name, str):
        return None
    name = name.strip().lower()
    return name if name in VALIDATORS else None


def pii_validator_names() -> dict[str, str]:
    """Uppercase pattern id -> validator name, for rules that declare one.

    The request filter keeps this map on the instance. The forward path and V2
    compile patterns without it, and they need the same answer per match or a
    Luhn reject on one layer is a CARD label on another.
    """
    rules = load_security_rules().get("redaction", {})
    patterns = rules.get("pii_patterns") if isinstance(rules, dict) else None
    if not isinstance(patterns, list):
        return {}
    names: dict[str, str] = {}
    for item in patterns:
        validator_name = rule_validator(item)
        if not validator_name or not isinstance(item, dict):
            continue
        names[str(item.get("id", "PII")).strip().upper()] = validator_name
    return names


def configured_redaction_pattern_ids(rules: dict[str, Any]) -> set[str]:
    """Public alias of :func:`_configured_redaction_pattern_ids` for the console."""
    return _configured_redaction_pattern_ids(rules)


def _relaxed_pii_ids(rules: dict[str, Any]) -> tuple[frozenset[str] | None, bool]:
    """Resolve redaction.relaxed_pii_ids.

    Returns ``(ids, explicit)`` where ``ids`` is None when every configured
    pattern should stay active (``relaxed_pii_ids: ["*"]``) and ``explicit``
    tells whether the value came from the config file rather than the built-in
    default.
    """
    raw = rules.get("relaxed_pii_ids")
    if raw is None:
        return _DEFAULT_RELAXED_PII_IDS, False
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set, frozenset)):
        _warn_relaxed_pii_config_once(
            ("<invalid-type>", type(raw).__name__),
            "redaction.relaxed_pii_ids must be a list of pattern ids, falling back to defaults (got %s)",
            type(raw).__name__,
        )
        return _DEFAULT_RELAXED_PII_IDS, False
    ids = {str(item).strip().upper() for item in raw if str(item).strip()}
    if _RELAXED_PII_ALL in ids:
        return None, True
    if not ids:
        _warn_relaxed_pii_config_once(
            ("<empty>",),
            "redaction.relaxed_pii_ids is empty — PII redaction is disabled on low-false-positive routes",
        )
    return frozenset(ids), True


_PatternT = TypeVar("_PatternT")


def select_relaxed_pii_patterns(
    patterns: Sequence[tuple[str, _PatternT]],
    *,
    redaction_rules: dict[str, Any] | None = None,
) -> list[tuple[str, _PatternT]]:
    """Filter compiled patterns down to the ids allowed on relaxed surfaces."""
    rules = redaction_rules if isinstance(redaction_rules, dict) else load_security_rules().get("redaction", {})
    if not isinstance(rules, dict):
        rules = {}
    selected_ids, explicit = _relaxed_pii_ids(rules)
    if selected_ids is None:
        return list(patterns)
    if explicit:
        unknown = tuple(sorted(selected_ids - _configured_redaction_pattern_ids(rules)))
        if unknown:
            _warn_relaxed_pii_config_once(
                unknown,
                "redaction.relaxed_pii_ids references unknown pattern id(s)=%s — no matching redaction.pii_patterns entry",
                ",".join(unknown),
            )
    return [(pattern_id, pattern) for pattern_id, pattern in patterns if pattern_id in selected_ids]
