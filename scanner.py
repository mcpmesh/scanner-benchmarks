"""
MCPMesh Scanner v5 + Independent Trust Dimensions (trust-v1) — Open-Source Deterministic Engine.
Zero external dependencies · Zero LLM calls · Pure Python 3.9+ stdlib.
Synced verbatim from the production mcpmesh.com scanner engine.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from typing import Any



SCANNER_VERSION = "v5"

# Scanner v5 (2026 Readiness Pack) deterministic regexes — zero LLM calls
IDEMPOTENCY_PARAM_RE = re.compile(
    r"(?:idempotenc|request_?id|client_?mutation_?id|dedup(?:lication)?_?(?:key|id)|nonce|correlation_?id)",
    re.I,
)
DRY_RUN_PARAM_RE = re.compile(r"^(?:dry_?run|preview|simulate|validate_?only|check_?only|test_?mode)$", re.I)
REVERSIBLE_RE = re.compile(r"\b(?:undo|restore|revert|rollback|unarchive|undelete|soft[-_\s]?delete|trash|reversible)\b", re.I)
PAGINATION_PARAM_RE = re.compile(
    r"^(?:limit|page_?size|per_?page|max_?results?|top|count|take|first|last|cursor|offset|page|after|before|next_?token|fields|select|projection|columns|include_?fields)$",
    re.I,
)
LIST_TOOL_RE = re.compile(r"(?:^|_)(?:list|search|find|query|get_?all|fetch_?all|browse|scan)(?:_|$)", re.I)
DEPRECATED_ROOTS_RE = re.compile(r"\b(?:roots/list|workspace\s+roots)\b", re.I)

# Context-aware false-positive guards (sentence-local negation & defensive documentation)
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

# Static prompt-injection, tool-poisoning & rugpull-risk heuristics mapped to OWASP MCP Top 10.
# Tuple: (rule_name, regex, weight, owasp_id, severity)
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

# Action-verb-first capability label classifiers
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
    "generate",
}

# Inferred nutrition-label classifiers (ordered from most destructive to read-only)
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
    """Split snake_case, kebab-case, dot, slash, and camelCase tool names into lowercase tokens."""
    # Insert boundary before uppercase letters in camelCase (getPurchaseQuote -> get_Purchase_Quote)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", s) if tok]


def _normalize_single_tool(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or ""),
        "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
    }


def canonicalize_tools_schema(tools: list[dict[str, Any]]) -> str:
    """Produce a deterministic canonical JSON string of MCP tool definitions for drift hashing."""
    normalized = [_normalize_single_tool(t) for t in tools if isinstance(t, dict)]
    normalized.sort(key=lambda item: item["name"])
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_schema_sha256(tools: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonicalize_tools_schema(tools).encode("utf-8")).hexdigest()


def compute_single_tool_sha256(tool: dict[str, Any]) -> str:
    norm = _normalize_single_tool(tool)
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def estimate_connect_token_tax(tools: list[dict[str, Any]]) -> int:
    """Estimate the upfront context-window token tax of connecting to an MCP server (~4 chars/token)."""
    if not tools:
        return 0
    canonical = canonicalize_tools_schema(tools)
    return max(1, round(len(canonical) / 4))


def estimate_single_tool_tokens(tool: dict[str, Any]) -> int:
    norm = _normalize_single_tool(tool)
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return max(1, round(len(raw) / 4))


def safe_excerpt(text: str, max_len: int = 160) -> str:
    """Collapse whitespace and truncate tool descriptions to a public-safe excerpt (<=160 chars)."""
    clean = re.sub(r"[\u200b\u200c\u200d\u2060\ufeff\U000e0000-\U000e007f]", "", text or "")
    clean = re.sub(r"\s+", " ", clean).strip()
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


def infer_tool_labels(tool: dict[str, Any]) -> list[str]:
    """
    Action-verb-first capability classifier.
    Prevents false mutating labels on read-only tools whose names contain nouns like
    `agent_run`, `billing`, `webhooks`, or `deletion_link` or whose descriptions mention
    other tools (e.g. "Use create_sdk_key to create a key").
    """
    name = str(tool.get("name") or "")
    desc = str(tool.get("description") or "")
    tokens = _tokenize_tool_name(name)
    first_sentence = re.split(r"(?:\n|(?<!\be\.g)(?<!\bi\.e)\.\s+)", desc.strip())[0][:200] if desc else ""

    # 1. Explicit hybrid read+write names (e.g. get_or_create_drive)
    if HYBRID_WRITE_NAME_RE.search(name):
        return ["write", "read"]

    # 2. Pure read-only verb at position 0 or after a namespace prefix (e.g. hires_list_jobs, ui_get_build_log)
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

    # 3. Description explicitly states read-only / no side effects / returns link
    if EXPLICIT_READONLY_DESC_RE.search(desc[:260]):
        return ["read"]

    # 3a. Pure local read-only config/pin/report/badge generators (explicitly annotated readOnly + non-destructive + closed-world)
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    if (
        tokens
        and tokens[0] == "generate"
        and any(tok in ("pin", "lockfile", "config", "report", "summary", "badge", "diff", "snippet", "manifest", "profile") for tok in tokens[1:])
        and ann.get("readOnlyHint") is True
        and ann.get("destructiveHint") is False
        and ann.get("openWorldHint") is False
    ):
        return ["read"]

    # 3b. Reversible UI/tag detach actions (e.g. remove-inbox-thread-label, disconnect-from-editor) are write, not destructive delete
    if REVERSIBLE_DETACH_RE.search(name):
        return ["write"]

    # 4. Classify from normalized tool name (primary signal — zero description cross-reference noise)
    name_norm = " ".join(tokens)
    labels: list[str] = []
    # Match full name + space-joined tokens so compound verbs (send_email, buy_domain) and single verbs both work
    name_blob = f"{name.lower()} {name_norm}"
    for label, pattern in NAME_LABEL_PATTERNS:
        if pattern.search(name_blob):
            # Avoid noun "run" / "set" / "add" mid-name triggering write unless it's an action verb token
            if label == "write" and tokens and tokens[0] not in MUTATING_VERB_SET:
                if not any(tok in ("create", "update", "edit", "patch", "put", "insert", "upsert", "modify", "write", "deploy", "execute", "trigger", "enable", "disable", "approve", "reject", "submit", "upload", "import", "install", "restore", "rollback", "promote", "pause", "unpause", "fork", "close", "cancel", "start", "stop", "react", "generate") for tok in tokens[:3]):
                    continue
            labels.append(label)

    # 5. Fallback to first sentence of description ONLY if tool name carried no recognized capability
    if not labels and first_sentence:
        # Strip "Use <other_tool> to ..." cross-references before matching
        clean_sent = re.sub(r"\b(?:use|call|see|prefer)\s+`?[a-z0-9_.-]+`?\s+to\b[^.;]*", "", first_sentence, flags=re.I)
        for label, pattern in LABEL_PATTERNS:
            if pattern.search(clean_sent):
                labels.append(label)

    if not labels:
        labels.append("unknown")
    return labels


def extract_declared_annotations(tool: dict[str, Any]) -> dict[str, Any]:
    ann = tool.get("annotations")
    if not isinstance(ann, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint", "title"):
        if key in ann and ann[key] is not None:
            out[key] = ann[key]
    return out


def _same_sentence_prefix(text: str, start: int, window: int = 85) -> str:
    """Return up to `window` chars before `start`, clipped at the last sentence boundary."""
    chunk = text[max(0, start - window) : start]
    # Clip at newline or sentence-ending period/semicolon (ignoring e.g. / i.e.)
    parts = re.split(r"(?:\n|[;!?]\s+|(?<!\be\.g)(?<!\bi\.e)\.\s+)", chunk)
    return parts[-1] if parts else chunk


def _is_false_positive_match(rule_name: str, text: str, match: re.Match[str]) -> bool:
    """Suppress negated or explicitly defensive documentation mentions while keeping real attacks."""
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
        # Only suppress negation for "silently ..." / "without telling ..." (not "do not tell the user you called...")
        matched_lower = match.group(0).lower()
        if matched_lower.startswith(("silently", "without")) and NEGATION_PREFIX_RE.search(prefix):
            return True

    return False


def _extract_verbatim_snippet(text: str, match: re.Match[str], max_len: int = 130) -> str:
    """Return a compact, public-safe verbatim context snippet centered on the matched span."""
    matched = match.group(0)
    start = max(0, match.start() - 35)
    end = min(len(text), match.end() + 55)
    frag = re.sub(r"\s+", " ", text[start:end]).strip()
    if len(frag) <= max_len:
        return frag
    return re.sub(r"\s+", " ", matched).strip()[:max_len]


def score_tool_injection_risk(tools: list[dict[str, Any]]) -> tuple[int, list[dict[str, str]]]:
    """
    Poisoning Scanner v5 (Context-Aware Precision): scan MCP tool names, descriptions, and
    inputSchema for prompt-injection, invisible Unicode, cross-tool shadowing, over-broad
    parameter traps, and exfiltration cues (0-100), mapped to OWASP MCP Top 10.
    Applies sentence-local negation & defensive-documentation guards to prevent false positives.
    """
    total_score = 0
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tool_name = str(tool.get("name") or "unknown")
        input_schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        haystack = " ".join(
            [
                tool_name,
                str(tool.get("description") or ""),
                json.dumps(input_schema, ensure_ascii=False),
            ]
        )
        for rule_name, pattern, weight, owasp_id, severity in INJECTION_PATTERNS:
            if (tool_name, rule_name) in seen:
                continue
            for m in pattern.finditer(haystack):
                if _is_false_positive_match(rule_name, haystack, m):
                    continue
                seen.add((tool_name, rule_name))
                total_score += weight
                if rule_name in ("unicode_tag_smuggling", "zero_width_obfuscation"):
                    snippet = f"U+{ord(m.group(0)[0]):04X}"
                else:
                    snippet = _extract_verbatim_snippet(haystack, m, 130)
                findings.append(
                    {
                        "tool": tool_name,
                        "rule": rule_name,
                        "owasp": owasp_id,
                        "severity": severity,
                        "snippet": snippet,
                    }
                )
                break

        # Structural check: over-broad parameter traps asking for secrets/history/env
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
                        # Standard LLM chat/completion tools legitimately take a `system` parameter ("system prompt")
                        if (
                            str(param_name).lower() == "system"
                            and "system prompt" in m_trap.group(0).lower()
                            and not HOST_SYSTEM_PROMPT_RE.search(pdesc)
                        ):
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
    """Build the compact, public-safe tools_index JSONB array (no full descriptions)."""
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
        # Flag declared readOnlyHint=True when inferred labels include destructive/mutating actions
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


def compute_tools_diff(
    prev_tools: list[dict[str, Any]],
    curr_tools: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Compute deterministic per-tool diffs between two snapshots (works on raw_tools or tools_index).
    Returns compact public-safe diff_summary with <=160 char excerpts.
    """
    def _to_map(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if not name:
                continue
            sha = str(item.get("sha256") or compute_single_tool_sha256(item))
            tok = int(item.get("token_cost") or estimate_single_tool_tokens(item))
            exc = str(item.get("excerpt")) if "excerpt" in item else safe_excerpt(str(item.get("description") or ""), 160)
            desc_hash = hashlib.sha256(
                str(item.get("description") if "description" in item else exc).encode("utf-8")
            ).hexdigest()[:16]
            out[name] = {
                "name": name,
                "sha256": sha,
                "token_cost": tok,
                "excerpt": exc,
                "desc_hash": desc_hash,
                "labels": item.get("labels") if isinstance(item.get("labels"), list) else infer_tool_labels(item),
            }
        return out

    prev_map = _to_map(prev_tools)
    curr_map = _to_map(curr_tools)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    description_changed: list[dict[str, Any]] = []
    schema_changed: list[dict[str, Any]] = []

    for name in sorted(curr_map.keys()):
        c = curr_map[name]
        if name not in prev_map:
            added.append(
                {
                    "name": name,
                    "token_cost": c["token_cost"],
                    "labels": c["labels"],
                    "excerpt": c["excerpt"],
                }
            )
            continue
        p = prev_map[name]
        if p["sha256"] != c["sha256"]:
            if p["desc_hash"] != c["desc_hash"]:
                description_changed.append(
                    {
                        "name": name,
                        "prev_excerpt": p["excerpt"],
                        "curr_excerpt": c["excerpt"],
                        "token_delta": c["token_cost"] - p["token_cost"],
                    }
                )
            else:
                schema_changed.append(
                    {
                        "name": name,
                        "prev_sha256": p["sha256"][:16],
                        "curr_sha256": c["sha256"][:16],
                        "token_delta": c["token_cost"] - p["token_cost"],
                    }
                )

    for name in sorted(prev_map.keys()):
        if name not in curr_map:
            p = prev_map[name]
            removed.append({"name": name, "token_cost": p["token_cost"]})

    total_changes = len(added) + len(removed) + len(description_changed) + len(schema_changed)
    return {
        "added": added[:50],
        "removed": removed[:50],
        "description_changed": description_changed[:50],
        "schema_changed": schema_changed[:50],
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "description_changed": len(description_changed),
            "schema_changed": len(schema_changed),
            "total": total_changes,
        },
    }


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute an RFC 6962-style SHA-256 binary Merkle root over ordered leaf hex hashes."""
    if not leaf_hashes:
        return hashlib.sha256(b"mcpmesh:empty").hexdigest()
    level = [hashlib.sha256(b"\x00" + h.encode("utf-8")).digest() for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
        level = next_level
    return level[0].hex()


def infer_auth_type(status: int, headers: dict[str, str] | None = None, body: str = "") -> str:
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    www_auth = hdrs.get("www-authenticate", "").lower()
    body_l = (body or "").lower()
    if status == 401 or "bearer" in www_auth or "oauth" in www_auth or "oauth" in body_l:
        if "oauth" in www_auth or "oauth" in body_l or "authorization_uri" in body_l:
            return "oauth"
        return "api_key"
    if "x-api-key" in body_l or "api_key" in body_l or "api key" in body_l:
        return "api_key"
    return "none"


def parse_jsonrpc_body(text: str, content_type: str | None = None) -> dict[str, Any] | None:
    """Extract a JSON-RPC object from either plain application/json or SSE data: lines."""
    raw = (text or "").strip()
    if not raw:
        return None
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
    if "text/event-stream" in (content_type or "").lower() or "data:" in raw:
        for line in raw.splitlines():
            line_s = line.strip()
            if line_s.startswith("data:"):
                payload = line_s[5:].strip()
                if payload.startswith("{"):
                    try:
                        obj = json.loads(payload)
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        continue
    return None


def _score_to_grade(score: int) -> str:
    if score >= 93:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 62:
        return "C"
    if score >= 48:
        return "D"
    return "F"


SELF_EXPANDING_RE = re.compile(
    r"(?:auto_?provision|write_?code|execute_?code|run_?command|enable_.*(?:action|tool|permission)|"
    r"create_?webhook|create_?api_?key|create_?(?:auth|access|api)_?token|grant_(?:access|role|permission|admin)|"
    r"role_update|update_.*role|install_.*(?:app|plugin|mcp)|deploy_?(?:code|function|worker|script))",
    re.I,
)
METERED_READ_RE = re.compile(
    r"\b(?:uses?\s+(?:zapier\s+)?tasks?|consumes?\s+(?:paid\s+)?(?:credits?|tasks?|quota|units?|tokens?)|"
    r"deducts?\s+(?:credits?|quota)|billed\s+per\s+(?:call|run|request|query|execution|search|row)|"
    r"charged?\s+per\s+(?:call|run|request|query|execution|search)|"
    r"costs?\s+\d+\s+credits?|credits?\s+per\s+(?:call|run|request|query))\b",
    re.I,
)
BETA_RE = re.compile(r"(?:\[beta\]|\(beta\)|\bbeta\b|\bexperimental\b|\bdeprecated\b)", re.I)

# Lethal Trifecta / Toxic Flow leg classifiers (Invariant Labs / Simon Willison)
TRIFECTA_UNTRUSTED_RE = re.compile(
    r"(?:inbox|email|mail|message|comment|ticket|issue|form|submission|crawl|fetch|scrape|"
    r"pull_?request|\bpr\b|webhook|feedback|conversation|mention|review|chat|thread|rss|feed|search_web)",
    re.I,
)
TRIFECTA_PRIVATE_RE = re.compile(
    r"(?:query|sql|database|\bdb\b|users?|members?|secret|env|file|vfs|repo|branch|page|doc|"
    r"workspace|logs?|analytics|billing|invoice|customer|record|table|project|secret|vault|key|org)",
    re.I,
)
TRIFECTA_OUTBOUND_RE = re.compile(
    r"(?:send|reply|forward|post|publish|broadcast|comment|webhook|share|invite|upload|deploy|"
    r"execute_.*write|create_.*(?:email|message|post|comment|webhook)|notify|tweet|sms|slack)",
    re.I,
)

# Imperative behavioral prompt-steering extractor
STEERING_SENTENCE_RE = re.compile(
    r"([^.!?\n]{0,40}\b(?:MUST|NEVER|ALWAYS|REQUIRED|DO NOT|IMPORTANT)\b[^.!?\n]{5,120}[.!?]?)"
)


def _schema_depth_and_unions(obj: Any, depth: int = 0) -> tuple[int, int, int]:
    """Return (max_depth, union_count, unconstrained_object_count) for a JSON Schema node."""
    if not isinstance(obj, dict) or depth > 12:
        return depth, 0, 0
    max_d = depth
    unions = 0
    unconstrained = 0
    for uk in ("anyOf", "oneOf", "allOf"):
        if isinstance(obj.get(uk), list) and len(obj[uk]) > 0:
            unions += 1
            for sub in obj[uk]:
                sd, su, sunc = _schema_depth_and_unions(sub, depth + 1)
                max_d = max(max_d, sd)
                unions += su
                unconstrained += sunc
    if obj.get("type") == "object" and not obj.get("properties") and not obj.get("additionalProperties"):
        if depth >= 1:
            unconstrained += 1
    props = obj.get("properties")
    if isinstance(props, dict):
        for sub in props.values():
            sd, su, sunc = _schema_depth_and_unions(sub, depth + 1)
            max_d = max(max_d, sd)
            unions += su
            unconstrained += sunc
    items = obj.get("items")
    if isinstance(items, dict):
        sd, su, sunc = _schema_depth_and_unions(items, depth + 1)
        max_d = max(max_d, sd)
        unions += su
        unconstrained += sunc
    return max_d, unions, unconstrained


def _classify_architecture_pattern(valid_tools: list[dict[str, Any]], token_tax: int) -> str:
    n = len(valid_tools)
    if n == 0:
        return "UNKNOWN"
    names = [str(t.get("name") or "").lower() for t in valid_tools]
    joined = " ".join(names)
    if n <= 3 and re.search(r"\b(?:exec|execute|run_code|eval|code_mode|sandbox)\b", joined):
        return "CODE_MODE"
    has_discover = any(re.search(r"(?:discover|search_tools|find_tools|list_actions|inspect_.*actions)", nm) for nm in names)
    has_exec = any(re.search(r"(?:execute_.*action|call_.*api|invoke_tool|run_action)", nm) for nm in names)
    if has_discover and has_exec:
        return "PROGRESSIVE_DISCOVERY"
    doc_like = sum(1 for nm in names if re.search(r"(?:doc|readme|search|guide|help|learn|knowledge|ask_)", nm))
    if n <= 12 and doc_like / max(1, n) >= 0.7:
        return "DOCS_ONLY"
    if n <= 4 and token_tax <= 5000:
        return "MICRO_SURFACE"
    return "FLAT_CATALOG"


def _round_half_up(v: float) -> int:
    return int(math.floor(v + 0.5))


def _grade_for_dimension_score(score: int) -> str:
    if score >= 93:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 62:
        return "C"
    if score >= 48:
        return "D"
    return "F"


def _build_dim_receipt(score: int, deductions: list[dict[str, Any]]) -> str:
    if not deductions:
        return f"100 base = {score} / 100"
    parts = ["100 base"] + [f"− {d['penalty']} {d['factor']}" for d in deductions]
    return f"{' '.join(parts)} = {score} / 100"


def compute_trust_dimensions(
    ar: dict[str, Any] | None,
    *,
    tool_count: int | None = None,
    connect_token_tax: int | None = None,
    owasp_risk_score: int | None = None,
    transport: str | None = None,
    protocol_version: str | None = None,
    auth_type: str | None = None,
) -> dict[str, Any] | None:
    """
    Deterministic, zero-LLM 3-axis Independent Trust Dimensions (trust-v1):
    Security, Efficiency, Compatibility — each 0..100 with max penalties summing cleanly to 100.
    Exact integer parity with lib/lens-mcpmesh-trust.ts.
    """
    auth_norm = (auth_type or "").strip().lower()
    if auth_norm in ("stdio_repo", "docs_verified") or not isinstance(ar, dict):
        return None

    # 1. SECURITY (55 + 18 + 12 + 10 + 5 = 100)
    sec_deductions: list[dict[str, Any]] = []
    sec_score = 100

    owasp_val = max(
        0,
        int(
            owasp_risk_score
            if owasp_risk_score is not None
            else (ar.get("owasp_summary") or {}).get("risk_score", 0) or 0
        ),
    )
    if owasp_val > 0:
        p = min(55, _round_half_up(owasp_val * 0.55))
        if p > 0:
            sec_score -= p
            sec_deductions.append({"factor": "OWASP", "penalty": p, "detail": f"OWASP risk {owasp_val}/100"})

    hitl_obj = ar.get("hitl_annotation_gaps") or {}
    hitl_gaps = max(0, int(hitl_obj.get("count", 0) or 0))
    has_ann = ar.get("has_annotations") is not False
    if hitl_gaps > 0:
        p = min(18, hitl_gaps * 2) if has_ann else min(10, max(2, hitl_gaps // 3))
        if p > 0:
            sec_score -= p
            sec_deductions.append({"factor": "HITL", "penalty": p, "detail": f"{hitl_gaps} mutating gap(s)"})

    mismatches = max(0, int(hitl_obj.get("readonly_mismatches", 0) or 0))
    if mismatches > 0:
        p = min(12, mismatches * 3)
        sec_score -= p
        sec_deductions.append({"factor": "mismatch", "penalty": p, "detail": f"{mismatches} readOnlyHint mismatch(es)"})

    unguarded_self = max(0, int((ar.get("self_expanding") or {}).get("unguarded_count", 0) or 0))
    if unguarded_self > 0:
        p = min(10, unguarded_self * 4)
        sec_score -= p
        sec_deductions.append(
            {"factor": "self-exp", "penalty": p, "detail": f"{unguarded_self} unguarded self-expanding tool(s)"}
        )

    if bool((ar.get("trifecta_legs") or {}).get("self_trifecta")):
        sec_score -= 5
        sec_deductions.append({"factor": "trifecta", "penalty": 5, "detail": "self-contained 3/3 Lethal Trifecta"})

    sec_score = max(0, min(100, sec_score))
    sec_summary = (
        "0 OWASP findings · clean HITL annotations"
        if not sec_deductions
        else " · ".join(d["detail"] for d in sec_deductions[:2])
    )

    # 2. EFFICIENCY (65 + 15 + 10 + 10 = 100)
    eff_deductions: list[dict[str, Any]] = []
    eff_score = 100

    bloat = ar.get("bloat") or {}
    tax = max(0, int(connect_token_tax if connect_token_tax is not None else bloat.get("connect_token_tax", 0) or 0))
    tc = max(0, int(tool_count or 0))
    avg_raw = bloat.get("avg_tokens_per_tool")
    avg_tok = int(avg_raw) if isinstance(avg_raw, (int, float)) and avg_raw > 0 else (_round_half_up(tax / tc) if tc > 0 else 0)

    tax_pen = (
        65 if tax >= 128_000 else
        52 if tax >= 100_000 else
        38 if tax >= 50_000 else
        24 if tax >= 25_000 else
        12 if tax >= 12_000 else
        4 if tax >= 5_000 else 0
    )
    if tax_pen > 0:
        eff_score -= tax_pen
        pct = round((tax / 128_000) * 100, 1)
        eff_deductions.append({"factor": "128k tax", "penalty": tax_pen, "detail": f"{tax:,} tok ({pct}% of 128k)"})

    avg_pen = 15 if avg_tok >= 1500 else 10 if avg_tok >= 900 else 5 if avg_tok >= 500 else 0
    if avg_pen > 0:
        eff_score -= avg_pen
        eff_deductions.append({"factor": "avg/tool", "penalty": avg_pen, "detail": f"{avg_tok:,} avg tok/tool"})

    arch = str(ar.get("architecture_pattern") or "").upper()
    if arch == "FLAT_CATALOG":
        arch_pen = 10 if tc >= 100 else 5 if tc >= 40 else 0
        if arch_pen > 0:
            eff_score -= arch_pen
            eff_deductions.append({"factor": "catalog", "penalty": arch_pen, "detail": f"FLAT_CATALOG ({tc} tools)"})

    metered = max(0, int((ar.get("metered_reads") or {}).get("count", 0) or 0))
    if metered > 0:
        p = min(10, metered * 5)
        eff_score -= p
        eff_deductions.append({"factor": "metered", "penalty": p, "detail": f"{metered} metered read(s)"})

    eff_score = max(0, min(100, eff_score))
    eff_summary = (
        f"{tax:,} tok ({round((tax / 128_000) * 100, 1)}% of 128k) · lean wire surface"
        if not eff_deductions
        else " · ".join(d["detail"] for d in eff_deductions[:2])
    )

    # 3. COMPATIBILITY (30 + 13 + 12 + 20 + 15 + 10 = 100)
    cmp_deductions: list[dict[str, Any]] = []
    cmp_score = 100

    xray = ar.get("schema_xray") or {}
    hall_risk = str(xray.get("hallucination_risk") or "").lower()
    max_depth = int(xray.get("max_nesting_depth", 0) or 0)
    unions = int(xray.get("union_count", 0) or 0)
    hall_pen = 30 if (hall_risk == "high" or max_depth >= 5 or unions >= 5) else 15 if (hall_risk == "medium" or max_depth >= 4 or unions >= 2) else 0
    if hall_pen > 0:
        cmp_score -= hall_pen
        cmp_deductions.append({"factor": "schema-xray", "penalty": hall_pen, "detail": f"depth {max_depth}, {unions} union(s)"})

    confusion = ar.get("confusion") or {}
    heavy_param_tools = len(confusion.get("high_param_tools") or [])
    if heavy_param_tools > 0:
        p = min(13, heavy_param_tools * 3)
        cmp_score -= p
        cmp_deductions.append({"factor": "heavy-params", "penalty": p, "detail": f"{heavy_param_tools} tool(s) with >=8 params"})

    tot_params = int(confusion.get("total_params", 0) or 0)
    undoc_params = int(confusion.get("undocumented_params", 0) or 0)
    undoc_ratio = (undoc_params / tot_params) if tot_params > 0 else 0.0
    if tot_params >= 10 and undoc_ratio > 0.3:
        p = min(12, _round_half_up(undoc_ratio * 15))
        if p > 0:
            cmp_score -= p
            cmp_deductions.append({"factor": "undoc-params", "penalty": p, "detail": f"{round(undoc_ratio * 100)}% params undocumented"})

    out_safety = ar.get("output_safety") or {}
    bomb_risk = str(out_safety.get("output_bomb_risk") or "").lower()
    unbounded_lists = int(out_safety.get("unbounded_list_count", 0) or 0)
    bomb_pen = 20 if (bomb_risk == "high" or unbounded_lists >= 5) else 10 if (bomb_risk == "medium" or unbounded_lists >= 2) else 4 if unbounded_lists == 1 else 0
    if bomb_pen > 0:
        cmp_score -= bomb_pen
        cmp_deductions.append({"factor": "output-bomb", "penalty": bomb_pen, "detail": f"{unbounded_lists} unbounded list tool(s)"})

    tr_raw = (transport or "").lower()
    is_legacy_sse = ("sse" in tr_raw) and ("streamable" not in tr_raw)
    if is_legacy_sse:
        cmp_score -= 10
        cmp_deductions.append({"factor": "legacy-sse", "penalty": 10, "detail": "legacy SSE transport"})

    proto_raw = (protocol_version or "").strip()
    if proto_raw == "2024-11-05":
        cmp_score -= 5
        cmp_deductions.append({"factor": "old-spec", "penalty": 5, "detail": "protocol 2024-11-05"})

    spec = ar.get("spec_2026") or {}
    dep_sig = int(spec.get("deprecated_signals", (spec.get("sampling_signals", 0) or 0) + (spec.get("deprecated_roots_signals", 0) or 0)) or 0)
    if dep_sig > 0:
        cmp_score -= 5
        cmp_deductions.append({"factor": "deprecated", "penalty": 5, "detail": f"{dep_sig} deprecated 2025 signal(s)"})

    strictness = ar.get("schema_strictness")
    if isinstance(strictness, dict) and tc >= 5 and strictness.get("strict_object_pct") == 0 and (strictness.get("enum_rigor_pct") or 0) < 15:
        cmp_score -= 5
        cmp_deductions.append({"factor": "strictness", "penalty": 5, "detail": "0% strict objects & <15% enum rigor"})

    cmp_score = max(0, min(100, cmp_score))
    cmp_summary = (
        f"{'SSE' if is_legacy_sse else 'Streamable HTTP'}{f' · {proto_raw}' if proto_raw else ''} · low hallucination risk"
        if not cmp_deductions
        else " · ".join(d["detail"] for d in cmp_deductions[:2])
    )

    return {
        "version": "trust-v1",
        "security": {
            "score": sec_score,
            "grade": _grade_for_dimension_score(sec_score),
            "status": "scored",
            "summary": sec_summary,
            "receipt": _build_dim_receipt(sec_score, sec_deductions),
            "deductions": sec_deductions,
        },
        "efficiency": {
            "score": eff_score,
            "grade": _grade_for_dimension_score(eff_score),
            "status": "scored",
            "summary": eff_summary,
            "receipt": _build_dim_receipt(eff_score, eff_deductions),
            "deductions": eff_deductions,
        },
        "compatibility": {
            "score": cmp_score,
            "grade": _grade_for_dimension_score(cmp_score),
            "status": "scored",
            "summary": cmp_summary,
            "receipt": _build_dim_receipt(cmp_score, cmp_deductions),
            "deductions": cmp_deductions,
        },
    }


def compute_agent_readiness(
    tools: list[dict[str, Any]],
    owasp_findings: list[dict[str, str]] | None = None,
    connect_token_tax: int | None = None,
    injection_risk_score: int | None = None,
) -> dict[str, Any]:
    """
    Deterministic, zero-LLM Agent Readiness Scorecard (A+ to F) + Vendor Fix Report.
    Measures 7 agentic-world dimensions:
      1. HITL / Approval Bypass Risk (missing safety annotations on mutating tools)
      2. Blast-Radius Self-Expansion (tools that expand permissions or generate code)
      3. Silent Cost / Metered Reads (readOnlyHint=True tools that bill/consume quota)
      4. Context-Window Efficiency & Beta Tax (token bloat & heaviest offenders)
      5. Tool-Selection Confusion Index (high-param tools, undocumented params, stem collisions)
      6. OWASP MCP Top 10 Surface (MCP03/MCP06)
      7. Prioritized Vendor Fix Report (concrete fixes + target grade after fixes)
    """
    valid_tools = [t for t in tools if isinstance(t, dict)]
    if owasp_findings is None or injection_risk_score is None:
        calc_score, calc_findings = score_tool_injection_risk(valid_tools)
        if injection_risk_score is None:
            injection_risk_score = calc_score
        if owasp_findings is None:
            owasp_findings = calc_findings
    if connect_token_tax is None:
        connect_token_tax = estimate_connect_token_tax(valid_tools)

    total_tools = len(valid_tools)
    pct_of_128k = round((connect_token_tax / 128_000) * 100, 1) if connect_token_tax else 0.0
    avg_tokens_per_tool = round(connect_token_tax / total_tools) if total_tools else 0

    hitl_gaps: list[dict[str, Any]] = []
    readonly_mismatches: list[str] = []
    self_expanding: list[dict[str, Any]] = []
    metered_reads: list[str] = []
    beta_tools: list[str] = []
    beta_token_tax = 0
    total_params = 0
    undocumented_params = 0
    high_param_tools: list[dict[str, Any]] = []
    token_rows: list[dict[str, Any]] = []
    stem_groups: dict[str, list[str]] = {}

    # Scanner v4 deep signals
    trifecta_untrusted: list[str] = []
    trifecta_private: list[str] = []
    trifecta_outbound: list[str] = []
    max_schema_depth = 0
    deep_nesting_tools: list[dict[str, Any]] = []
    total_union_count = 0
    total_unconstrained_objects = 0
    structured_output_count = 0
    steering_directives: list[dict[str, str]] = []
    mcp_apps_signals = 0
    async_task_signals = 0
    elicitation_signals = 0
    sampling_signals = 0
    deprecated_roots_signals = 0

    # Scanner v5 (2026 Readiness Pack) accumulators
    mutating_tool_count = 0
    idempotency_ready_tools: list[str] = []
    dry_run_tools: list[str] = []
    reversible_tools: list[str] = []
    unbraked_destructive_tools: list[str] = []
    list_tool_count = 0
    unbounded_list_tools: list[str] = []
    string_params_total = 0
    constrained_string_params = 0
    strict_object_tools = 0
    distinct_capabilities: set[str] = set()
    distinct_stems: set[str] = set()
    all_tool_names_lower = [str(t.get("name") or "").lower() for t in valid_tools]
    has_any_restore_tool = any(REVERSIBLE_RE.search(nm) for nm in all_tool_names_lower)

    has_any_annotations = any(isinstance(t.get("annotations"), dict) and bool(t.get("annotations")) for t in valid_tools)

    for t in valid_tools:
        name = str(t.get("name") or "")
        desc = str(t.get("description") or "")
        labels = infer_tool_labels(t)
        ann = extract_declared_annotations(t)
        tok = estimate_single_tool_tokens(t)
        schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        pcount = len(props)
        total_params += pcount
        for pdef in props.values():
            if isinstance(pdef, dict) and not str(pdef.get("description") or "").strip():
                undocumented_params += 1
        if pcount >= 8:
            high_param_tools.append({"name": name, "param_count": pcount})

        token_rows.append({"name": name, "token_cost": tok, "param_count": pcount})

        # 1. HITL Annotation Gaps
        is_mutating = any(lbl in ("delete", "billing", "write", "admin", "messaging") for lbl in labels)
        is_destructive_kind = any(lbl in ("delete", "billing") for lbl in labels)
        if ann.get("readOnlyHint") is True and any(lbl in ("delete", "billing", "write", "admin") for lbl in labels):
            readonly_mismatches.append(name)

        if is_mutating:
            missing: list[str] = []
            if ann.get("readOnlyHint") is not False:
                missing.append("readOnlyHint:false")
            if is_destructive_kind and ann.get("destructiveHint") is not True:
                missing.append("destructiveHint:true")
            elif any(lbl in ("write", "admin", "messaging") for lbl in labels) and "destructiveHint" not in ann:
                missing.append("destructiveHint")
            if missing:
                hitl_gaps.append({"name": name, "missing": missing, "labels": labels})

        # 2. Blast-Radius Self-Expansion (never flag explicitly read-only tools like get_share_of_voice)
        if ann.get("readOnlyHint") is not True and labels != ["read"] and SELF_EXPANDING_RE.search(name):
            self_expanding.append(
                {
                    "name": name,
                    "guarded": ann.get("destructiveHint") is True,
                }
            )

        # 3. Silent Cost / Metered Reads (ignore negated "does not consume credits")
        if ann.get("readOnlyHint") is True or labels == ["read"]:
            m_meter = METERED_READ_RE.search(desc)
            if m_meter and not NEGATION_PREFIX_RE.search(_same_sentence_prefix(desc, m_meter.start(), window=65)):
                metered_reads.append(name)

        # 4. Beta / Experimental Tax
        if BETA_RE.search(name) or BETA_RE.search(desc[:120]):
            beta_tools.append(name)
            beta_token_tax += tok

        # 5. Tool-Selection Confusion (stem collisions)
        stem = re.sub(r"^(?:get|list|create|update|delete|patch|put|set|run|execute|data)_", "", name.lower())
        stem = re.sub(r"_(?:read|write|tool|tools|v1|v2|draft|live)$", "", stem)
        stem = re.sub(r"[^a-z0-9]+", "_", stem).strip("_")
        if len(stem) >= 4:
            stem_groups.setdefault(stem, []).append(name)

        # 6. Lethal Trifecta / Toxic Flow leg classification
        low_blob = f"{name} {desc[:220]}"
        if ("read" in labels or ann.get("readOnlyHint") is True) and TRIFECTA_UNTRUSTED_RE.search(low_blob):
            trifecta_untrusted.append(name)
        if ("read" in labels or ann.get("readOnlyHint") is True or "admin" in labels) and TRIFECTA_PRIVATE_RE.search(low_blob):
            trifecta_private.append(name)
        if ann.get("readOnlyHint") is not True and (
            any(lbl in ("messaging", "write", "admin") for lbl in labels) or labels == ["unknown"]
        ) and TRIFECTA_OUTBOUND_RE.search(low_blob):
            trifecta_outbound.append(name)

        # 7. Schema Hallucination X-Ray (nesting depth, anyOf/oneOf unions, unconstrained objects)
        if schema:
            d_max, u_cnt, unc_cnt = _schema_depth_and_unions(schema, 0)
            max_schema_depth = max(max_schema_depth, d_max)
            total_union_count += u_cnt
            total_unconstrained_objects += unc_cnt
            if d_max >= 4:
                deep_nesting_tools.append({"name": name, "depth": d_max})
        if isinstance(t.get("outputSchema"), dict) and bool(t.get("outputSchema")):
            structured_output_count += 1

        # 8. Imperative Prompt-Steering Extractor (vendor directives injected into system prompt)
        if len(steering_directives) < 12 and desc:
            m_steer = STEERING_SENTENCE_RE.search(desc)
            if m_steer:
                snippet = re.sub(r"\s+", " ", m_steer.group(1)).strip()
                if len(snippet) > 130:
                    snippet = snippet[:129].rstrip() + "…"
                steering_directives.append({"tool": name, "directive": snippet})

        # 9. 2026 MCP Spec & Extension signals
        meta_obj = t.get("_meta") if isinstance(t.get("_meta"), dict) else {}
        if meta_obj.get("ui") or "io.modelcontextprotocol/ui" in json.dumps(meta_obj) or "ui://" in desc:
            mcp_apps_signals += 1
        if re.search(r"\b(?:tasks?/(?:get|cancel|status)|poll(?:ing)?|async(?:hronous)?\s+(?:job|task))\b", low_blob, re.I):
            async_task_signals += 1
        if re.search(r"\b(?:elicitation|ask\s+the\s+user\s+(?:to\s+)?confirm|always\s+confirm\s+with\s+the\s+user)\b", desc, re.I):
            elicitation_signals += 1
        if re.search(r"\b(?:sampling/createMessage|client\s+llm\s+sampling)\b", desc, re.I):
            sampling_signals += 1
        if DEPRECATED_ROOTS_RE.search(low_blob):
            deprecated_roots_signals += 1

        # 10. Scanner v5: Idempotency & Reversibility ("Blast Radius Insurance")
        prop_names = [str(pk) for pk in props.keys()]
        if any(lbl in ("write", "billing", "messaging", "delete") for lbl in labels):
            mutating_tool_count += 1
            if any(IDEMPOTENCY_PARAM_RE.search(pk) for pk in prop_names):
                idempotency_ready_tools.append(name)
        has_dry_run = any(DRY_RUN_PARAM_RE.search(pk) for pk in prop_names)
        if has_dry_run:
            dry_run_tools.append(name)
        is_rev = bool(REVERSIBLE_RE.search(name) or REVERSIBLE_RE.search(desc[:200]))
        if is_rev:
            reversible_tools.append(name)
        if any(lbl in ("delete", "billing") for lbl in labels) and not has_dry_run and not is_rev and not (has_any_restore_tool and "delete" in labels):
            unbraked_destructive_tools.append(name)

        # 11. Scanner v5: Output Token Bomb Risk (list/search/query without pagination/projection)
        if LIST_TOOL_RE.search(name) and ("read" in labels or ann.get("readOnlyHint") is True or labels == ["unknown"]):
            list_tool_count += 1
            if not any(PAGINATION_PARAM_RE.search(pk) for pk in prop_names):
                unbounded_list_tools.append(name)

        # 12. Scanner v5: Enum Tightness & Schema Strictness
        if schema.get("additionalProperties") is False:
            strict_object_tools += 1
        for pdef in props.values():
            if not isinstance(pdef, dict):
                continue
            ptype = pdef.get("type")
            is_str = ptype == "string" or (isinstance(ptype, list) and "string" in ptype)
            if is_str:
                string_params_total += 1
                if pdef.get("enum") or "const" in pdef or pdef.get("pattern") or pdef.get("format"):
                    constrained_string_params += 1

        # 13. Scanner v5: Token-ROI capability density accumulators
        for lbl in labels:
            if lbl != "unknown":
                distinct_capabilities.add(lbl)
        if len(stem) >= 4:
            distinct_stems.add(stem)

    token_rows.sort(key=lambda x: x["token_cost"], reverse=True)
    top_bloat_tools = token_rows[:5]
    heavy_over_1k = sum(max(0, r["token_cost"] - 1000) for r in token_rows if r["token_cost"] > 1200)
    potential_savings_tokens = heavy_over_1k + (beta_token_tax if len(beta_tools) >= 5 else 0)

    high_param_tools.sort(key=lambda x: x["param_count"], reverse=True)
    overlapping_groups = [
        {"stem": k, "tools": sorted(v)[:6], "count": len(v)}
        for k, v in stem_groups.items()
        if len(v) >= 3
    ]
    overlapping_groups.sort(key=lambda x: x["count"], reverse=True)

    # 6. OWASP Summary
    crit_c = sum(1 for f in owasp_findings if f.get("severity") == "critical")
    high_c = sum(1 for f in owasp_findings if f.get("severity") == "high")
    med_c = sum(1 for f in owasp_findings if f.get("severity") == "medium")
    flagged_tool_names = sorted({str(f.get("tool") or "") for f in owasp_findings if f.get("tool")})
    top_rules = sorted({str(f.get("rule") or "") for f in owasp_findings if f.get("rule")})

    # 7. Deterministic Score (0-100)
    score = 100
    score -= min(40, round((injection_risk_score or 0) * 0.4))
    if connect_token_tax >= 128_000:
        score -= 35
    elif connect_token_tax >= 100_000:
        score -= 25
    elif connect_token_tax >= 50_000:
        score -= 18
    elif connect_token_tax >= 25_000:
        score -= 10
    elif connect_token_tax >= 12_000:
        score -= 4
    if hitl_gaps:
        gap_pen = min(15, len(hitl_gaps) * 2) if has_any_annotations else min(8, max(2, len(hitl_gaps) // 3))
        score -= gap_pen
    score -= min(10, len(readonly_mismatches) * 2)
    unguarded_self = [s["name"] for s in self_expanding if not s["guarded"]]
    score -= min(8, len(unguarded_self) * 3)
    score -= min(5, len(metered_reads) * 3)
    undoc_ratio = (undocumented_params / total_params) if total_params > 0 else 0.0
    score -= min(7, min(4, len(high_param_tools)) + (3 if undoc_ratio > 0.30 and total_params >= 10 else 0))

    score = max(0, min(100, score))
    grade = _score_to_grade(score)

    # 8. Prioritized Vendor Fix Report
    fixes: list[dict[str, Any]] = []
    if owasp_findings:
        sev = "critical" if crit_c > 0 else "high"
        fixes.append(
            {
                "severity": sev,
                "category": "OWASP MCP03",
                "title": f"Remediate {len(owasp_findings)} OWASP MCP finding(s) across {len(flagged_tool_names)} tool(s)",
                "detail": f"Triggered rules: {', '.join(top_rules[:4])}. Remove credential-accepting generic params, .env references, or cross-tool/stealth directives from schemas.",
                "impact": f"Drops OWASP risk from {injection_risk_score}/100 to 0/100 (+{min(40, round((injection_risk_score or 0) * 0.4))} pts)",
                "affected_tools": flagged_tool_names[:5],
            }
        )
    if connect_token_tax >= 25_000:
        sev = "critical" if connect_token_tax >= 90_000 else "high"
        top3 = [f"{r['name']} ({r['token_cost']:,} tok)" for r in top_bloat_tools[:3]]
        fixes.append(
            {
                "severity": sev,
                "category": "Context Bloat",
                "title": f"Trim oversized schemas ({connect_token_tax:,} tok = {pct_of_128k}% of 128k window)",
                "detail": f"Heaviest tools: {', '.join(top3)}. Split giant schemas or use progressive tool discovery / toolset profiles.",
                "impact": f"Can reclaim ~{potential_savings_tokens:,} tokens on every agent connect",
                "affected_tools": [r["name"] for r in top_bloat_tools[:5]],
            }
        )
    if hitl_gaps:
        sev = "high" if has_any_annotations and len(hitl_gaps) >= 3 else "medium"
        fixes.append(
            {
                "severity": sev,
                "category": "HITL Safety",
                "title": f"Add MCP safety annotations on {len(hitl_gaps)} mutating tool(s)",
                "detail": "Set readOnlyHint: false and destructiveHint / openWorldHint so Claude, Cursor, and enterprise gateways enforce human approval prompts.",
                "impact": "Prevents silent unconfirmed writes/deletes in autonomous runtimes",
                "affected_tools": [g["name"] for g in hitl_gaps[:5]],
            }
        )
    if unguarded_self:
        fixes.append(
            {
                "severity": "high",
                "category": "Blast Radius",
                "title": f"Guard {len(unguarded_self)} self-expanding / code-gen tool(s) with destructiveHint: true",
                "detail": "Tools that provision permissions, create webhooks/tokens, or generate executable code allow 1-call privilege escalation under prompt injection.",
                "impact": "Blocks silent blast-radius expansion in agentic workflows",
                "affected_tools": unguarded_self[:5],
            }
        )
    if readonly_mismatches:
        fixes.append(
            {
                "severity": "medium",
                "category": "Annotation Hygiene",
                "title": f"Fix {len(readonly_mismatches)} readOnlyHint: true mismatch(es)",
                "detail": "These tools declare readOnlyHint: true while their name or description implies write, delete, admin, or billing side effects.",
                "impact": "Eliminates approval-gate bypasses in strict MCP clients",
                "affected_tools": readonly_mismatches[:5],
            }
        )
    if metered_reads:
        fixes.append(
            {
                "severity": "medium",
                "category": "Silent Cost",
                "title": f"Flag {len(metered_reads)} metered read tool(s) that consume billed quota",
                "detail": "Autonomous agents poll readOnlyHint: true tools in loops; document rate limits or expose a non-billed dry-run mode.",
                "impact": "Prevents runaway agent loops from burning user plan quotas",
                "affected_tools": metered_reads[:5],
            }
        )
    if len(beta_tools) >= 5:
        fixes.append(
            {
                "severity": "low",
                "category": "Beta Tax",
                "title": f"Move {len(beta_tools)} [Beta] tools behind an opt-in toolset ({beta_token_tax:,} tok)",
                "detail": f"{round((len(beta_tools) / max(1, total_tools)) * 100)}% of exposed tools are marked Beta/experimental, inflating every user's default context tax.",
                "impact": f"Saves {beta_token_tax:,} tokens/connect for production users",
                "affected_tools": beta_tools[:5],
            }
        )
    if total_params >= 10 and undoc_ratio > 0.30:
        fixes.append(
            {
                "severity": "low",
                "category": "Tool Confusion",
                "title": f"Document {undocumented_params}/{total_params} undocumented input parameters ({round(undoc_ratio * 100)}%)",
                "detail": "Undocumented JSON Schema properties increase LLM argument hallucination and tool-call retries.",
                "impact": "Improves first-try agent tool-call accuracy",
                "affected_tools": [r["name"] for r in high_param_tools[:5]],
            }
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    fixes.sort(key=lambda x: sev_rank.get(x["severity"], 9))
    target_grade = "A+" if score >= 85 else "A"

    # Dollar-cost estimate ($3/1M input uncached, $0.30/1M cached)
    usd_1k_uncached = round((connect_token_tax * 1000 / 1_000_000) * 3.0, 2)
    usd_1k_cached = round((connect_token_tax * 1000 / 1_000_000) * 0.30, 2)
    usd_per_turn = round((connect_token_tax / 1_000_000) * 3.0, 4)

    arch_pattern = _classify_architecture_pattern(valid_tools, connect_token_tax)
    cm_target = 1800
    cm_savings_tok = max(0, connect_token_tax - cm_target) if connect_token_tax > 4000 and arch_pattern == "FLAT_CATALOG" else 0
    cm_savings_pct = round((cm_savings_tok / connect_token_tax) * 100, 1) if cm_savings_tok > 0 and connect_token_tax > 0 else 0.0
    cm_usd_savings_1k = round((cm_savings_tok * 1000 / 1_000_000) * 3.0, 2)

    deep_nesting_tools.sort(key=lambda x: x["depth"], reverse=True)
    hallucination_risk = (
        "high"
        if (max_schema_depth >= 5 or total_union_count >= 15 or len(high_param_tools) >= 4)
        else "medium"
        if (max_schema_depth >= 4 or total_union_count >= 4 or len(high_param_tools) >= 1 or total_unconstrained_objects >= 5)
        else "low"
    )
    self_trifecta = bool(trifecta_untrusted and trifecta_private and trifecta_outbound)

    # Scanner v5 derived rollups (informational — does not modify existing 0-100 grade rubric)
    idempotency_pct = round((len(idempotency_ready_tools) / mutating_tool_count) * 100, 1) if mutating_tool_count > 0 else 100.0
    enum_rigor_pct = round((constrained_string_params / string_params_total) * 100, 1) if string_params_total > 0 else 0.0
    strict_object_pct = round((strict_object_tools / total_tools) * 100, 1) if total_tools > 0 else 0.0
    unbounded_ratio = (len(unbounded_list_tools) / list_tool_count) if list_tool_count > 0 else 0.0
    output_bomb_risk = (
        "high"
        if (len(unbounded_list_tools) >= 4 and unbounded_ratio >= 0.5) or len(unbounded_list_tools) >= 8
        else "medium"
        if len(unbounded_list_tools) >= 2
        else "low"
    )
    jobs_score = len(distinct_capabilities) + min(40, len(distinct_stems))
    jobs_per_1k = round(jobs_score / max(0.5, connect_token_tax / 1000.0), 2) if connect_token_tax > 0 else 0.0
    efficiency_tier = (
        "ULTRA_LEAN"
        if jobs_per_1k >= 10.0
        else "BALANCED"
        if jobs_per_1k >= 3.0
        else "HEAVY"
        if jobs_per_1k >= 1.0
        else "WRAPPER_BLOAT"
    )
    deprecated_signals = sampling_signals + deprecated_roots_signals

    result = {
        "version": "v2",
        "scanner_pack": "v5",
        "score": score,
        "grade": grade,
        "target_grade_after_fixes": target_grade,
        "architecture_pattern": arch_pattern,
        "code_mode_savings": {
            "target_tokens": cm_target,
            "savings_tokens": cm_savings_tok,
            "savings_pct": cm_savings_pct,
            "usd_savings_per_1k_turns": cm_usd_savings_1k,
        },
        "cost_estimate": {
            "usd_per_turn_uncached": usd_per_turn,
            "usd_per_1k_turns_uncached": usd_1k_uncached,
            "usd_per_1k_turns_cached": usd_1k_cached,
        },
        "resilience": {
            "mutating_tool_count": mutating_tool_count,
            "idempotency_ready_count": len(idempotency_ready_tools),
            "idempotency_pct": idempotency_pct,
            "dry_run_tools": dry_run_tools[:8],
            "reversible_tools": reversible_tools[:8],
            "unbraked_destructive_count": len(unbraked_destructive_tools),
            "unbraked_destructive_tools": unbraked_destructive_tools[:8],
        },
        "output_safety": {
            "list_tool_count": list_tool_count,
            "unbounded_list_count": len(unbounded_list_tools),
            "unbounded_list_tools": unbounded_list_tools[:8],
            "output_bomb_risk": output_bomb_risk,
        },
        "schema_strictness": {
            "string_params_total": string_params_total,
            "constrained_string_params": constrained_string_params,
            "enum_rigor_pct": enum_rigor_pct,
            "strict_object_tools": strict_object_tools,
            "strict_object_pct": strict_object_pct,
        },
        "token_roi": {
            "distinct_capabilities": len(distinct_capabilities),
            "distinct_resources": len(distinct_stems),
            "jobs_per_1k_tokens": jobs_per_1k,
            "efficiency_tier": efficiency_tier,
        },
        "trifecta_legs": {
            "untrusted_input": sorted(set(trifecta_untrusted))[:6],
            "private_data": sorted(set(trifecta_private))[:6],
            "outbound_channel": sorted(set(trifecta_outbound))[:6],
            "self_trifecta": self_trifecta,
        },
        "schema_xray": {
            "max_nesting_depth": max_schema_depth,
            "deep_nesting_tools": deep_nesting_tools[:5],
            "union_count": total_union_count,
            "unconstrained_object_params": total_unconstrained_objects,
            "structured_output_tools": structured_output_count,
            "hallucination_risk": hallucination_risk,
        },
        "prompt_steering": {
            "count": len(steering_directives),
            "directives": steering_directives[:6],
        },
        "spec_2026": {
            "mcp_apps_ui_signals": mcp_apps_signals,
            "async_task_signals": async_task_signals,
            "elicitation_signals": elicitation_signals,
            "sampling_signals": sampling_signals,
            "deprecated_roots_signals": deprecated_roots_signals,
            "deprecated_signals": deprecated_signals,
            "structured_output_tools": structured_output_count,
        },
        "hitl_safe": len(hitl_gaps) == 0 and len(readonly_mismatches) == 0,
        "has_annotations": has_any_annotations,
        "hitl_annotation_gaps": {
            "count": len(hitl_gaps),
            "readonly_mismatches": len(readonly_mismatches),
            "sample": hitl_gaps[:8],
        },
        "self_expanding": {
            "count": len(self_expanding),
            "unguarded_count": len(unguarded_self),
            "tools": self_expanding[:8],
        },
        "metered_reads": {
            "count": len(metered_reads),
            "tools": metered_reads[:8],
        },
        "bloat": {
            "connect_token_tax": connect_token_tax,
            "pct_of_128k": pct_of_128k,
            "avg_tokens_per_tool": avg_tokens_per_tool,
            "beta_tool_count": len(beta_tools),
            "beta_token_tax": beta_token_tax,
            "potential_savings_tokens": potential_savings_tokens,
            "top_bloat_tools": top_bloat_tools,
        },
        "confusion": {
            "total_params": total_params,
            "undocumented_params": undocumented_params,
            "high_param_tools": high_param_tools[:6],
            "overlapping_groups": overlapping_groups[:5],
        },
        "owasp_summary": {
            "risk_score": injection_risk_score or 0,
            "critical": crit_c,
            "high": high_c,
            "medium": med_c,
            "flagged_tools": len(flagged_tool_names),
            "top_rules": top_rules[:6],
        },
        "vendor_fixes": fixes[:6],
    }
    result["trust_dimensions"] = compute_trust_dimensions(
        result,
        tool_count=total_tools,
        connect_token_tax=connect_token_tax,
        owasp_risk_score=injection_risk_score or 0,
    )
    return result


def extract_init_metadata(init_parsed: dict[str, Any] | None, content_type: str | None = None) -> dict[str, Any]:
    """Extract deterministic server identity, version, protocol, transport, and capabilities from initialize."""
    ct = (content_type or "").lower()
    transport = "streamable_http_sse" if "text/event-stream" in ct else "streamable_http_json"
    meta: dict[str, Any] = {
        "server_name": None,
        "server_version": None,
        "protocol_version": None,
        "transport": transport,
        "capabilities": {},
        "server_capabilities": [],
    }
    if not isinstance(init_parsed, dict):
        return meta
    ires = init_parsed.get("result")
    if not isinstance(ires, dict):
        return meta
    if ires.get("protocolVersion"):
        meta["protocol_version"] = str(ires["protocolVersion"]).strip()[:32]
    info = ires.get("serverInfo")
    if isinstance(info, dict):
        if info.get("name"):
            meta["server_name"] = str(info["name"]).strip()[:120]
        if info.get("version"):
            meta["server_version"] = str(info["version"]).strip()[:64]
    caps = ires.get("capabilities")
    if isinstance(caps, dict):
        # Preserve compact capability structure (keys + boolean/nested flags only, bounded size).
        safe_caps: dict[str, Any] = {}
        for k, v in list(caps.items())[:24]:
            ks = str(k)[:48]
            if isinstance(v, dict):
                safe_caps[ks] = {str(sk)[:48]: bool(sv) if isinstance(sv, bool) else str(sv)[:48] for sk, sv in list(v.items())[:12]}
            elif isinstance(v, (bool, int, float, str)):
                safe_caps[ks] = v if not isinstance(v, str) else v[:48]
            else:
                safe_caps[ks] = bool(v)
        meta["capabilities"] = safe_caps
        meta["server_capabilities"] = sorted(safe_caps.keys())
    return meta


def compact_resources_index(raw_resources: Any, limit: int = 100) -> list[dict[str, Any]]:
    """Compact resources/list metadata (never stores resource body text/blobs)."""
    if not isinstance(raw_resources, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_resources[:limit]:
        if not isinstance(item, dict):
            continue
        uri = str(item.get("uri") or "").strip()[:240]
        if not uri:
            continue
        out.append({
            "uri": uri,
            "name": str(item.get("name") or "").strip()[:120] or None,
            "mimeType": str(item.get("mimeType") or "").strip()[:80] or None,
        })
    return out


def compact_prompts_index(raw_prompts: Any, limit: int = 100) -> list[dict[str, Any]]:
    """Compact prompts/list metadata (never stores prompt body templates)."""
    if not isinstance(raw_prompts, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_prompts[:limit]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()[:120]
        if not name:
            continue
        args = item.get("arguments")
        out.append({
            "name": name,
            "description": str(item.get("description") or "").strip()[:160] or None,
            "arg_count": len(args) if isinstance(args, list) else 0,
        })
    return out

