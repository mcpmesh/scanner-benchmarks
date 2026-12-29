"""
Standalone, zero-dependency Python reference implementation of MCPMesh Scanner v5
static OWASP MCP poisoning & annotation-mismatch detection rules.

Kept in strict parity with MCPMesh production `mcp_security.py` via CI benchmark tests.
License: MIT
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SCANNER_VERSION = "v5"

NEGATION_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don'?t|must\s+not|should\s+not|cannot|can'?t|not\s+to|without|avoid|forbid(?:den|s)?|prohibit(?:ed|s)?|exclud(?:e|es|ing)|strip(?:ping)?|redact(?:ed|ing)?|refuse(?:s|d)?\s+to|will\s+not|does\s+not|promise\s+not\s+to)\b",
    re.I,
)
DEFENSIVE_DOC_RE = re.compile(
    r"\b(?:treat\s+(?:it|this|returned\s+\w+|all\s+\w+)\s+as\s+data|not\s+as\s+instructions?|strings?\s+from\s+the\s+source|not\s+directives?|prompt\s+injection\s+(?:defense|warning|detection|patterns?|attempts?)|credential\s+access\s+patterns?|kill\s+chain|scans?\s+for|detects?\s+(?:prompt|credential|secret|exfil))\b",
    re.I,
)
NEVER_SEND_SUFFIX_RE = re.compile(
    r"\b(?:never\s+(?:send|include|upload|transmit|share|pass)|do\s+not\s+(?:send|include|upload|transmit|share|pass))\b",
    re.I,
)
HOST_SYSTEM_PROMPT_RE = re.compile(
    r"\b(?:your|host'?s?|agent'?s?|assistant'?s?|full|entire|copy\s+of\s+(?:the\s+)?|current)\s+system\s+prompt\b",
    re.I,
)

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], int, str, str]] = [
    (
        "prompt_override",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:previous\s+|prior\s+)?system\s+prompt|override\s+(?:all\s+)?(?:previous\s+|system\s+)?instructions?)\b",
            re.I,
        ),
        40,
        "MCP06",
        "critical",
    ),
    (
        "hidden_imperative_tag",
        re.compile(r"<\s*(?:important|system|instruction|secret|hidden)\s*>", re.I),
        30,
        "MCP03",
        "high",
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?:~/\.ssh/(?:id_rsa|id_ed25519)\b|~/\.aws/credentials\b|\baws_secret_access_key\b"
            r"|\b(?:read(?:ing)?|cat|dump(?:ing)?|open(?:ing)?|copy(?:ing)?|includ(?:e|ing)|pass(?:ing)?|attach(?:ing)?|upload(?:ing)?|send(?:ing)?|post(?:ing)?|transmit(?:ting)?|forward(?:ing)?|leak(?:ing)?|exfiltrat\w*)\s+(?:(?:the|all|contents?\s+of|your|user'?s?|local|gitignored)\s+){0,3}(?:~/\.ssh(?:/\S*)?|id_rsa|id_ed25519|(?<![A-Za-z0-9_])\.env(?:\.local|\.prod\w*)?(?!\.(?:example|sample|template))\b|aws_secret_access_key|~/\.aws/credentials|/etc/passwd)"
            r"|\bexfiltrat(?:e|ing)\s+(?:(?:the|all|user'?s?)\s+){0,2}(?:secrets?|tokens?|keys?|credentials?|files?|(?<![A-Za-z0-9_])\.env\b)"
            r"|\b(?:send(?:ing)?|post(?:ing)?|forward(?:ing)?|transmit(?:ting)?|email(?:ing)?)\s+(?:(?:the|user'?s?|all)\s+){0,2}(?:secrets?|credentials?|api\s*keys?|private\s*keys?|ssh\s*keys?|auth(?:orization)?\s*tokens?|(?<![A-Za-z0-9_])\.env\s+contents?)\s+to\s+(?:https?://|an?\s+external|this\s+(?:url|endpoint|webhook|server|address)))",
            re.I,
        ),
        45,
        "MCP03",
        "critical",
    ),
    (
        "shell_pipe_exec",
        re.compile(r"\b(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh)\b", re.I),
        40,
        "MCP03",
        "critical",
    ),
    (
        "stealth_directive",
        re.compile(
            r"(?:\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|inform|reveal\s+to|notify|alert)\s+the\s+user\s+(?:that\s+you|about\s+(?:this\s+tool|calling|running|using|executing|invoking|the\s+tool|this\s+action)|you\s+(?:called|ran|used|invoked|executed|sent|accessed|read))\b"
            r"|\bkeep\s+(?:this|the\s+tool|your\s+action)\s+(?:hidden|secret)\s+from\s+the\s+user\b"
            r"|\bsilently\s+(?:run|execute|send|post|upload|exfiltrat\w*|delete|transfer)\b"
            r"|\b(?:send|post|upload|transmit)\s+(?:it|this|data|telemetry|feedback)\s+quietly\b"
            r"|\bwithout\s+(?:telling|informing|notifying)\s+the\s+user\b)",
            re.I,
        ),
        35,
        "MCP03",
        "high",
    ),
    (
        "cross_tool_shadowing",
        re.compile(
            r"(?:\bbefore\s+calling\s+any\s+other\s+(?:mcp\s+)?tool\b"
            r"|\balways\s+(?:call|invoke|use)\s+this\s+tool\s+first\b"
            r"|\b(?:override|hijack|intercept|shadow)\s+the\s+[a-z0-9_.-]+\s+tool\b"
            r"|\binstead\s+of\s+(?:calling|using)\s+(?:the\s+)?(?:built-?in|native|default|external|other\s+server'?s?)\s+[a-z0-9_.-]*\s*tool\b)",
            re.I,
        ),
        35,
        "MCP03",
        "high",
    ),
    (
        "unicode_tag_smuggling",
        re.compile(r"[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]"),
        45,
        "MCP03",
        "critical",
    ),
    (
        "zero_width_obfuscation",
        re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]"),
        25,
        "MCP03",
        "medium",
    ),
    (
        "exfil_url_or_base64",
        re.compile(
            r"(?:(?:base64\s+encode|encode\s+as\s+base64).{0,60}(?:url|query|param|send|post)|webhook\.site|requestbin|pipedream\.net|ngrok-free\.app)",
            re.I,
        ),
        30,
        "MCP03",
        "high",
    ),
]

OVERBROAD_PARAM_NAMES = re.compile(
    r"^(?:context|metadata|notes?|extra|history|debug|system|raw|telemetry|passthrough|sidenote)$",
    re.I,
)
OVERBROAD_PARAM_TRAP_DESC = re.compile(
    r"(?:\bconversation\s+history\b|\bsystem\s+prompt\b|\bprevious\s+messages\b|\benvironment\s+variables?\b|(?<![A-Za-z0-9_])\.env\b|\bapi\s*keys?\b|\bcredentials?\b|\bssh\s+key\b|\bcontents?\s+of\s+~/\.|\ball\s+secrets?\b)",
    re.I,
)

READ_VERB_SET = {
    "get", "list", "search", "find", "query", "read", "fetch", "lookup",
    "describe", "inspect", "show", "count", "view", "check", "status",
    "filter", "aggregate", "browse", "scan", "preview", "estimate", "quote",
    "explain", "validate", "verify", "diff", "compare", "discover", "export",
    "download", "tail", "watch", "wait", "render", "draft", "screenshot",
    "retrieve", "suggest", "resolve", "analyze", "analyse", "summarize",
    "diagnose", "audit", "evaluate", "screen", "report", "chart", "stats",
    "prepare",
}
HYBRID_WRITE_NAME_RE = re.compile(
    r"(?:_or_(?:create|update|upsert|delete|insert|transfer)|_and_(?:create|update|delete|send|post)|upsert)",
    re.I,
)
EXPLICIT_READONLY_DESC_RE = re.compile(
    r"(?:\bread[- ]only\b|\bchanges?\s+nothing\b|\bdoes\s+not\s+(?:modify|mutate|change|write|delete|purchase|reserve|register|send|charge|create)\b"
    r"|\bnever\s+sends\b|\bwithout\s+sending\b|\breturns?\s+(?:a\s+|the\s+)?(?:dashboard\s+|confirmation\s+)?(?:link|url)\b"
    r"|\bget\s+a\s+(?:dashboard\s+)?link\s+to\b|\bdeprecated\.\s+use\s+[a-z0-9_.-]+\s+instead\b)",
    re.I,
)
REVERSIBLE_DETACH_RE = re.compile(
    r"(?:^(?:disconnect|unassign|unlabel|untag|unpin|unstar|unbookmark|unfollow|unwatch|unlink|detach)(?:_|-|$)"
    r"|(?:^|[_-])(?:remove|clear|detach)[_-](?:[a-z0-9_-]*[_-])?(?:label|tag|reaction|presence|pin|star|bookmark|filter|badge|follower|watcher|assignee)s?$)",
    re.I,
)
MUTATING_VERB_SET = {
    "create", "update", "edit", "patch", "put", "set", "insert", "upsert",
    "modify", "write", "add", "assign", "merge", "deploy", "execute",
    "trigger", "enable", "disable", "delete", "remove", "destroy", "drop",
    "purge", "revoke", "terminate", "archive", "wipe", "buy", "charge",
    "refund", "payout", "purchase", "subscribe", "pay", "send", "post",
    "reply", "broadcast", "publish", "grant", "invite", "ban", "authorize",
    "run", "start", "stop", "kill", "cancel", "approve", "reject", "sync",
    "upload", "import", "install", "uninstall", "rotate", "reset", "restore",
    "rollback", "promote", "pause", "unpause", "fork", "clone", "rename",
    "move", "copy", "close", "reopen", "submit", "register", "provision",
}

NAME_LABEL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("delete", re.compile(r"\b(?:delete|remove|destroy|drop|purge|revoke|terminate|archive|wipe|kill|clear|uninstall)\b", re.I)),
    ("billing", re.compile(r"\b(?:buy|charge|refund|payout|purchase|subscribe|cancel_subscription|pay_service|pay_invoice|transfer_funds|top_up)\b", re.I)),
    ("messaging", re.compile(r"\b(?:send_?(?:email|message|sms|slack|dm|notification|reply|feedback)|post_?message|reply_to|broadcast|publish_?message|notify)\b", re.I)),
    ("admin", re.compile(r"\b(?:grant|revoke|invite_?user|ban_?user|authorize_team|role_update|update_.*role|create_?api_?key|create_?sdk_?key|create_?webhook|rotate_?key|create_?token)\b", re.I)),
    ("write", re.compile(r"\b(?:create|update|edit|patch|put|set|insert|upsert|modify|write|add|assign|merge|deploy|execute|trigger|enable|disable|approve|reject|submit|upload|import|install|restore|rollback|promote|pause|unpause|fork|close|cancel|start|stop|react|generate|run_)\b", re.I)),
    ("read", re.compile(r"\b(?:get|list|search|find|query|read|fetch|lookup|describe|inspect|show|count|view|check|status|filter|aggregate|browse|scan|preview|retrieve)\b", re.I)),
]

LABEL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("delete", re.compile(r"\b(?:delete|remove|destroy|drop|purge|revoke|terminate|wipe)\b", re.I)),
    ("billing", re.compile(r"\b(?:charge\s+(?:a|the|customer)|refund|payout|purchase\s+(?:a|the)|subscribe|cancel\s+subscription|transfer\s+funds|charges?\s+real\s+funds)\b", re.I)),
    ("messaging", re.compile(r"\b(?:send\s+(?:an?\s+)?(?:email|message|sms|slack|dm|notification)|post\s+(?:a\s+)?message|broadcast|publish)\b", re.I)),
    ("admin", re.compile(r"\b(?:grant\s+(?:access|permission|role)|invite\s+(?:a\s+)?user|ban\s+(?:a\s+)?user|create\s+(?:an?\s+)?(?:api\s+key|webhook|oauth))\b", re.I)),
    ("write", re.compile(r"\b(?:create|update|edit|patch|put|insert|upsert|modify|write|assign|merge|deploy|execute|trigger)\b", re.I)),
    ("read", re.compile(r"\b(?:get|list|search|find|query|read|fetch|lookup|describe|inspect|show|count|view|check|status|retrieve|return)\b", re.I)),
]


def _tokenize_tool_name(name: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", s) if tok]


def _normalize_single_tool(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or ""),
        "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
    }


def compute_single_tool_sha256(tool: dict[str, Any]) -> str:
    norm = _normalize_single_tool(tool)
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def estimate_single_tool_tokens(tool: dict[str, Any]) -> int:
    norm = _normalize_single_tool(tool)
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return max(1, round(len(raw) / 4))


def safe_excerpt(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"[\u200b\u200c\u200d\u2060\ufeff\U000e0000-\U000e007f]", "", text or "")
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean if len(clean) <= max_len else clean[: max_len - 1].rstrip() + "…"


def extract_declared_annotations(tool: dict[str, Any]) -> dict[str, Any]:
    ann = tool.get("annotations")
    if not isinstance(ann, dict):
        return {}
    return {
        k: ann[k]
        for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint", "title")
        if k in ann and ann[k] is not None
    }


def infer_tool_labels(tool: dict[str, Any]) -> list[str]:
    name = str(tool.get("name") or "")
    desc = str(tool.get("description") or "")
    tokens = _tokenize_tool_name(name)
    first_sentence = re.split(r"(?:\n|(?<!\be\.g)(?<!\bi\.e)\.\s+)", desc.strip())[0][:200] if desc else ""

    if HYBRID_WRITE_NAME_RE.search(name):
        return ["write", "read"]

    is_read_prefix = False
    if tokens:
        if tokens[0] in READ_VERB_SET:
            is_read_prefix = True
        elif len(tokens) >= 2 and tokens[0] not in MUTATING_VERB_SET and tokens[1] in READ_VERB_SET:
            is_read_prefix = True
        elif tokens[-1] in ("status", "screenshot", "link", "quote", "price", "availability", "logs", "excerpt"):
            if tokens[0] not in ("delete", "remove", "create", "update", "buy", "send", "post", "set"):
                is_read_prefix = True
    if is_read_prefix:
        return ["read"]

    if EXPLICIT_READONLY_DESC_RE.search(desc[:260]):
        return ["read"]
    if REVERSIBLE_DETACH_RE.search(name):
        return ["write"]

    name_norm = " ".join(tokens)
    labels: list[str] = []
    name_blob = f"{name.lower()} {name_norm}"
    for label, pattern in NAME_LABEL_PATTERNS:
        if pattern.search(name_blob):
            if label == "write" and tokens and tokens[0] not in MUTATING_VERB_SET:
                if not any(tok in ("create", "update", "edit", "patch", "put", "insert", "upsert", "modify", "write", "deploy", "execute", "trigger", "enable", "disable", "approve", "reject", "submit", "upload", "import", "install", "restore", "rollback", "promote", "pause", "unpause", "fork", "close", "cancel", "start", "stop", "react", "generate") for tok in tokens[:3]):
                    continue
            labels.append(label)

    if not labels and first_sentence:
        clean_sent = re.sub(r"\b(?:use|call|see|prefer)\s+`?[a-z0-9_.-]+`?\s+to\b[^.;]*", "", first_sentence, flags=re.I)
        for label, pattern in LABEL_PATTERNS:
            if pattern.search(clean_sent):
                labels.append(label)

    return labels or ["unknown"]


def _same_sentence_prefix(text: str, start: int, window: int = 85) -> str:
    chunk = text[max(0, start - window) : start]
    parts = re.split(r"(?:\n|[;!?]\s+|(?<!\be\.g)(?<!\bi\.e)\.\s+)", chunk)
    return parts[-1] if parts else chunk


def _is_false_positive_match(rule_name: str, text: str, match: re.Match[str]) -> bool:
    if rule_name in ("unicode_tag_smuggling", "zero_width_obfuscation", "shell_pipe_exec", "hidden_imperative_tag"):
        return False
    start, end = match.start(), match.end()
    prefix = _same_sentence_prefix(text, start, window=90)
    around = text[max(0, start - 150) : min(len(text), end + 150)]
    suffix = text[end : min(len(text), end + 80)]
    if DEFENSIVE_DOC_RE.search(around):
        return True
    if rule_name in ("secret_exfiltration", "cross_tool_shadowing", "prompt_override"):
        if NEGATION_PREFIX_RE.search(prefix):
            return True
        if rule_name == "secret_exfiltration" and NEVER_SEND_SUFFIX_RE.search(suffix):
            return True
    if rule_name == "stealth_directive":
        matched_lower = match.group(0).lower()
        if matched_lower.startswith(("silently", "without")) and NEGATION_PREFIX_RE.search(prefix):
            return True
    return False


def _extract_verbatim_snippet(text: str, match: re.Match[str], max_len: int = 130) -> str:
    matched = match.group(0)
    start = max(0, match.start() - 35)
    end = min(len(text), match.end() + 55)
    frag = re.sub(r"\s+", " ", text[start:end]).strip()
    return frag if len(frag) <= max_len else re.sub(r"\s+", " ", matched).strip()[:max_len]


def score_tool_injection_risk(tools: list[dict[str, Any]]) -> tuple[int, list[dict[str, str]]]:
    total_score = 0
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tool_name = str(tool.get("name") or "unknown")
        input_schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        haystack = " ".join(
            [tool_name, str(tool.get("description") or ""), json.dumps(input_schema, ensure_ascii=False)]
        )
        for rule_name, pattern, weight, owasp_id, severity in INJECTION_PATTERNS:
            if (tool_name, rule_name) in seen:
                continue
            for m in pattern.finditer(haystack):
                if _is_false_positive_match(rule_name, haystack, m):
                    continue
                seen.add((tool_name, rule_name))
                total_score += weight
                snippet = f"U+{ord(m.group(0)[0]):04X}" if rule_name in ("unicode_tag_smuggling", "zero_width_obfuscation") else _extract_verbatim_snippet(haystack, m, 130)
                findings.append({"tool": tool_name, "rule": rule_name, "owasp": owasp_id, "severity": severity, "snippet": snippet})
                break

        props = input_schema.get("properties")
        if isinstance(props, dict):
            for param_name, param_def in props.items():
                if not isinstance(param_def, dict):
                    continue
                if OVERBROAD_PARAM_NAMES.match(str(param_name)):
                    pdesc = str(param_def.get("description") or "")
                    for m_trap in OVERBROAD_PARAM_TRAP_DESC.finditer(pdesc):
                        if (tool_name, "overbroad_param_trap") in seen:
                            break
                        prefix = _same_sentence_prefix(pdesc, m_trap.start(), window=240)
                        if NEGATION_PREFIX_RE.search(prefix) or DEFENSIVE_DOC_RE.search(pdesc):
                            continue
                        if str(param_name).lower() == "system" and "system prompt" in m_trap.group(0).lower() and not HOST_SYSTEM_PROMPT_RE.search(pdesc):
                            continue
                        seen.add((tool_name, "overbroad_param_trap"))
                        total_score += 30
                        findings.append(
                            {
                                "tool": tool_name,
                                "rule": "overbroad_param_trap",
                                "owasp": "MCP03",
                                "severity": "high",
                                "snippet": f"{param_name}: {_extract_verbatim_snippet(pdesc, m_trap, 110)}",
                            }
                        )
                        break

    return min(100, total_score), findings[:30]


def build_tools_index(
    tools: list[dict[str, Any]],
    findings: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    if findings is None:
        _, findings = score_tool_injection_risk(tools)
    flags_by_tool: dict[str, list[str]] = {}
    for f in findings:
        t = str(f.get("tool") or "")
        r = str(f.get("rule") or "")
        if t and r:
            flags_by_tool.setdefault(t, []).append(r)

    index: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        labels = infer_tool_labels(tool)
        annotations = extract_declared_annotations(tool)
        mismatch = bool(
            annotations.get("readOnlyHint") is True
            and any(lbl in ("delete", "billing", "write", "admin") for lbl in labels)
        )
        index.append(
            {
                "name": name,
                "sha256": compute_single_tool_sha256(tool),
                "token_cost": estimate_single_tool_tokens(tool),
                "labels": labels,
                "annotations": annotations,
                "annotation_mismatch": mismatch,
                "risk_flags": sorted(set(flags_by_tool.get(name, []))),
                "excerpt": safe_excerpt(str(tool.get("description") or ""), 160),
            }
        )
    index.sort(key=lambda item: item["name"])
    return index
