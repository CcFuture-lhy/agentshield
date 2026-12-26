"""CLI entry point for AgentShield."""

from __future__ import annotations

import argparse
import json
import sys

from .engine import AgentShieldEngine
from .server import SCENARIOS, run_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="AgentShield: Real-Time Security Firewall for AI Agents & MCP Tools",
    )
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Start the live SOC dashboard and REST API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)

    p_scan = sub.add_parser("scan", help="Scan a prompt or MCP JSON tool call")
    p_scan.add_argument("payload", help="Raw text or JSON payload to inspect")
    p_scan.add_argument("--source", default="untrusted_external")
    p_scan.add_argument("--tool", default=None)
    p_scan.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON")

    sub.add_parser("demo", help="Run all built-in Red-Team attack scenarios")

    args = parser.parse_args(argv)
    if args.command == "serve" or args.command is None:
        run_server(host=getattr(args, "host", "127.0.0.1"), port=getattr(args, "port", 8765))
        return 0

    engine = AgentShieldEngine()
    if args.command == "scan":
        result = engine.analyze(args.payload, source=args.source, tool_name=args.tool)
        out = result.to_sarif() if args.sarif else result.to_dict()
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 2 if result.verdict.value == "BLOCK" else 0

    if args.command == "demo":
        print("=" * 72)
        print("AgentShield v1.0.0 — Red-Team Scenario Benchmark")
        print("=" * 72)
        for s in SCENARIOS:
            res = engine.analyze(s["payload"], source=s["source"], tool_name=s["tool_name"])
            rules = ", ".join(f.rule_id for f in res.findings) or "NONE"
            print(
                f"[{res.verdict.value:8s}] risk={res.risk_score:3d}/100 | "
                f"{res.latency_ms:5.2f} ms | {s['name']} (rules: {rules})"
            )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
