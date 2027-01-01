#!/usr/bin/env python3
"""
Standalone zero-dependency MCPMesh Scanner v5 & Trust Dimensions (trust-v1) grade rebuilder.

Independently reproduces canonical `schema_sha256`, upfront 128k `connect_token_tax`,
OWASP MCP03/06 findings, legacy Agent Readiness Grade (`A+`–`F`), and 3 Independent
Trust Dimensions (`Security`, `Efficiency`, `Compatibility`) directly from raw `tools/list`
JSON or a live read-only Streamable HTTP MCP handshake (`initialize` + `tools/list`).

Examples:
  python3 verify_grade.py --url https://mcpmesh.com/api/mcp
  python3 verify_grade.py --url https://mcpmesh.com/api/mcp --compare-mcpmesh mcpmesh
  python3 verify_grade.py --tools-json ./my-tools-list.json --json
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanner import (
    SCANNER_VERSION,
    build_tools_index,
    compute_agent_readiness,
    compute_schema_sha256,
    compute_trust_dimensions,
    estimate_connect_token_tax,
    extract_init_metadata,
    parse_jsonrpc_body,
    score_tool_injection_risk,
)


def extract_tools_list(raw: Any) -> List[Dict[str, Any]]:
    """Accepts a bare tools array, {tools: [...]}, or JSON-RPC {result: {tools: [...]}}."""
    if isinstance(raw, list):
        return [t for t in raw if isinstance(t, dict)]
    if isinstance(raw, dict):
        if isinstance(raw.get("tools"), list):
            return [t for t in raw["tools"] if isinstance(t, dict)]
        res = raw.get("result")
        if isinstance(res, dict) and isinstance(res.get("tools"), list):
            return [t for t in res["tools"] if isinstance(t, dict)]
    raise ValueError("Input JSON must be a list of tools, {tools: [...]}, or JSON-RPC {result: {tools: [...]}}.")


def _post_jsonrpc(url: str, payload: Dict[str, Any], session_id: Optional[str] = None, timeout: float = 15.0) -> Tuple[int, Dict[str, str], str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "mcpmesh-verify-grade/1.0",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
        body = err.read().decode("utf-8", errors="replace") if err.fp else ""
        return err.code, hdrs, body


def fetch_live_tools_list(url: str, timeout: float = 15.0) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Performs a read-only Streamable HTTP MCP initialize + tools/list handshake (never calls tools)."""
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "mcpmesh-verify-grade", "version": "1.0.0"},
        },
    }
    st_i, hdrs_i, body_i = _post_jsonrpc(url, init_payload, timeout=timeout)
    if st_i in (401, 403):
        raise RuntimeError(f"Endpoint requires authentication (HTTP {st_i}); pass --tools-json to audit offline.")
    if st_i >= 400:
        raise RuntimeError(f"MCP initialize failed with HTTP {st_i}: {body_i[:200]}")
    init_parsed = parse_jsonrpc_body(body_i, hdrs_i.get("content-type"))
    init_meta = extract_init_metadata(init_parsed, hdrs_i.get("content-type"))
    session_id = hdrs_i.get("mcp-session-id")

    # Best-effort initialized notification per MCP Streamable HTTP spec
    try:
        _post_jsonrpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session_id=session_id, timeout=5.0)
    except Exception:
        pass

    st_t, hdrs_t, body_t = _post_jsonrpc(
        url,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        session_id=session_id,
        timeout=timeout,
    )
    if st_t >= 400:
        raise RuntimeError(f"MCP tools/list failed with HTTP {st_t}: {body_t[:200]}")
    tools_parsed = parse_jsonrpc_body(body_t, hdrs_t.get("content-type"))
    tools = extract_tools_list(tools_parsed)
    return tools, init_meta


def rebuild_grade_report(
    tools: List[Dict[str, Any]],
    *,
    transport: Optional[str] = "streamable-http",
    protocol_version: Optional[str] = None,
    server_name: Optional[str] = None,
    server_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministically rebuilds schema_sha256, token tax, OWASP risk, Grade, and trust-v1 dimensions."""
    schema_sha256 = compute_schema_sha256(tools)
    connect_token_tax = estimate_connect_token_tax(tools)
    owasp_risk_score, owasp_findings = score_tool_injection_risk(tools)
    tools_index = build_tools_index(tools, owasp_findings)
    readiness = compute_agent_readiness(
        tools,
        owasp_findings,
        connect_token_tax,
        owasp_risk_score,
    )
    trust_dimensions = compute_trust_dimensions(
        readiness,
        tool_count=len(tools),
        connect_token_tax=connect_token_tax,
        owasp_risk_score=owasp_risk_score,
        transport=transport,
        protocol_version=protocol_version,
    )
    pct_of_128k = round((connect_token_tax / 128000.0) * 100.0, 1)
    usd_1k_uncached = round(((connect_token_tax * 1000.0) / 1_000_000.0) * 3.0, 2)
    usd_1k_cached = round(((connect_token_tax * 1000.0) / 1_000_000.0) * 0.3, 2)

    return {
        "scanner_version": SCANNER_VERSION,
        "uses_llms": False,
        "server_name": server_name,
        "server_version": server_version,
        "protocol_version": protocol_version,
        "transport": transport,
        "tool_count": len(tools),
        "schema_sha256": schema_sha256,
        "connect_token_tax": connect_token_tax,
        "pct_of_128k": pct_of_128k,
        "usd_per_1k_turns_uncached": usd_1k_uncached,
        "usd_per_1k_turns_cached": usd_1k_cached,
        "cost_baseline": "Claude Sonnet 4 @ $3.00/1M uncached, $0.30/1M cached",
        "owasp_risk_score": owasp_risk_score,
        "owasp_findings_count": len(owasp_findings),
        "owasp_findings": owasp_findings,
        "annotation_mismatches": sum(1 for t in tools_index if t.get("annotation_mismatch")),
        "readiness_grade": readiness.get("grade"),
        "readiness_score": readiness.get("score"),
        "trust_dimensions": trust_dimensions,
    }


def compare_with_mcpmesh(report: Dict[str, Any], slug: str, api_base: str = "https://mcpmesh.com") -> Tuple[bool, List[str]]:
    url = f"{api_base.rstrip('/')}/v1/server?vendor={slug}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mcpmesh-verify-grade/1.0"})
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        published = json.loads(resp.read().decode("utf-8"))
    if not published.get("found"):
        return False, [f"Vendor '{slug}' not found on {api_base}."]

    snap = published.get("latest_snapshot") or {}
    ar = published.get("agent_readiness") or {}
    td = published.get("trust_dimensions") or {}

    mismatches: List[str] = []
    checks = [
        ("schema_sha256", report["schema_sha256"], snap.get("schema_sha256")),
        ("tool_count", report["tool_count"], snap.get("tool_count")),
        ("connect_token_tax", report["connect_token_tax"], snap.get("connect_token_tax")),
        ("readiness_grade", report["readiness_grade"], ar.get("grade")),
        ("readiness_score", report["readiness_score"], ar.get("score")),
        ("trust.security", report["trust_dimensions"]["security"]["score"], (td.get("security") or {}).get("score")),
        ("trust.efficiency", report["trust_dimensions"]["efficiency"]["score"], (td.get("efficiency") or {}).get("score")),
        ("trust.compatibility", report["trust_dimensions"]["compatibility"]["score"], (td.get("compatibility") or {}).get("score")),
    ]
    for label, local_val, pub_val in checks:
        if pub_val is not None and local_val != pub_val:
            mismatches.append(f"{label}: local={local_val!r} vs published={pub_val!r}")
    return len(mismatches) == 0, mismatches


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independently rebuild MCPMesh Scanner v5 Grade & trust-v1 dimensions from tools/list.")
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--tools-json", help="Path to JSON file containing tools array or JSON-RPC tools/list response.")
    src_group.add_argument("--url", help="Live public HTTPS Streamable HTTP MCP endpoint URL (read-only handshake).")
    parser.add_argument("--transport", default="streamable-http", help="Transport label when using --tools-json (default: streamable-http).")
    parser.add_argument("--protocol-version", default=None, help="MCP protocol version override (e.g. 2025-03-26).")
    parser.add_argument("--compare-mcpmesh", default=None, help="Optional mcpmesh.com vendor slug to cross-check against published dossier.")
    parser.add_argument("--api-base", default="https://mcpmesh.com", help="MCPMesh API base URL for --compare-mcpmesh.")
    parser.add_argument("--json", action="store_true", help="Emit full machine-readable JSON output.")
    args = parser.parse_args(argv)

    init_meta: Dict[str, Any] = {}
    if args.tools_json:
        raw = json.loads(Path(args.tools_json).read_text(encoding="utf-8"))
        tools = extract_tools_list(raw)
        transport = args.transport
        proto = args.protocol_version
    else:
        tools, init_meta = fetch_live_tools_list(args.url)
        transport = init_meta.get("transport") or args.transport
        proto = args.protocol_version or init_meta.get("protocol_version")

    report = rebuild_grade_report(
        tools,
        transport=transport,
        protocol_version=proto,
        server_name=init_meta.get("server_name"),
        server_version=init_meta.get("server_version"),
    )

    exit_code = 0
    if args.compare_mcpmesh:
        matched, mismatches = compare_with_mcpmesh(report, args.compare_mcpmesh, api_base=args.api_base)
        report["mcpmesh_comparison"] = {
            "slug": args.compare_mcpmesh,
            "matched": matched,
            "mismatches": mismatches,
        }
        if not matched:
            exit_code = 1

    if args.json:
        print(json.dumps(report, indent=2))
        return exit_code

    td = report["trust_dimensions"]
    print(f"MCPMesh Scanner {report['scanner_version']} — Independent Grade Rebuilder (Zero LLMs)")
    if report.get("server_name"):
        print(f"  Server          : {report['server_name']} v{report.get('server_version') or '?'} ({report.get('protocol_version') or '?'})")
    print(f"  Tools           : {report['tool_count']}")
    print(f"  Schema SHA-256  : {report['schema_sha256']}")
    print(f"  128k Token Tax  : {report['connect_token_tax']:,} tok ({report['pct_of_128k']}% of 128k)")
    print(f"  Cost / 1k Turns : ${report['usd_per_1k_turns_uncached']:.2f} uncached / ${report['usd_per_1k_turns_cached']:.2f} cached ({report['cost_baseline']})")
    print(f"  OWASP Risk      : {report['owasp_risk_score']}/100 ({report['owasp_findings_count']} finding(s), {report['annotation_mismatches']} annotation mismatch(es))")
    print(f"  Readiness Grade : {report['readiness_grade']} ({report['readiness_score']}/100)")
    print(
        f"  Trust (trust-v1): SEC {td['security']['score']}/100 ({td['security']['grade']}) · "
        f"EFF {td['efficiency']['score']}/100 ({td['efficiency']['grade']}) · "
        f"CMP {td['compatibility']['score']}/100 ({td['compatibility']['grade']})"
    )
    if args.compare_mcpmesh:
        cmp_res = report["mcpmesh_comparison"]
        if cmp_res["matched"]:
            print(f"  PARITY CHECK    : MATCHED mcpmesh.com/server/{args.compare_mcpmesh} 100%")
        else:
            print(f"  PARITY CHECK    : MISMATCH vs mcpmesh.com/server/{args.compare_mcpmesh}:")
            for m in cmp_res["mismatches"]:
                print(f"    - {m}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
