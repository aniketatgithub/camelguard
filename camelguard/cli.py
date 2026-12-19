"""Command-line entry point: python -m camelguard <command>.

Commands:
    demo                     run the labelled simulated poisoned-inbox demo
    check-policy <path>      validate a policy config (.toml or .json) and
                             print the effective rules (defaults + config)
    validate-plan <path>     validate a plan JSON file's structure

Exit codes:
    0  success (demo ran, or policy is valid and does not weaken defaults)
    1  the policy file could not be read
    2  invalid policy config, or a config `allow` rule overlaps a default
       block/ask rule (a weakening attempt), or bad command-line usage
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .planner import parse_plan
from .policy import (
    DEFAULT_RULES,
    PolicyConfigError,
    find_weakening_allow_rules,
    load_policy_dict,
    load_policy_toml,
)


def _rule_dict(rule, source: str) -> dict:
    return {
        "id": rule.id,
        "decision": rule.decision,
        "source": source,
        "when": {
            "tool_class": list(rule.tool_classes),
            "arg": list(rule.args),
            "trust": rule.trust or "any",
            "confidentiality": rule.confidentiality or "any",
        },
    }


def _format_rule(rule, source: str) -> str:
    when = []
    if rule.tool_classes:
        when.append("tool_class=" + "|".join(rule.tool_classes))
    if rule.args:
        when.append("arg=" + "|".join(rule.args))
    if rule.trust:
        when.append(f"trust={rule.trust}")
    if rule.confidentiality:
        when.append(f"confidentiality={rule.confidentiality}")
    return f"{rule.decision:5} {rule.id} [{source}] when {', '.join(when) or 'any'}"


def check_policy(path: str, as_json: bool = False) -> int:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        if path.endswith(".json"):
            try:
                config = json.loads(text)
            except json.JSONDecodeError as exc:
                raise PolicyConfigError(f"invalid JSON: {exc}") from exc
            policy = load_policy_dict(config)
        else:
            policy = load_policy_toml(text)
    except PolicyConfigError as exc:
        print(f"invalid policy: {exc}", file=sys.stderr)
        return 2

    extra = policy.rules[len(DEFAULT_RULES):]
    weakening = find_weakening_allow_rules(extra)
    if weakening:
        for allow_rule, default_rule in weakening:
            print(
                f"weakening policy: allow rule {allow_rule.id!r} overlaps "
                f"default {default_rule.decision} rule {default_rule.id!r}; "
                "config cannot weaken defaults",
                file=sys.stderr,
            )
        return 2

    rules = [_rule_dict(r, "default") for r in DEFAULT_RULES] + [
        _rule_dict(r, "config") for r in extra
    ]
    if as_json:
        print(json.dumps({"valid": True, "rules": rules}, indent=2))
    else:
        print(f"valid policy: {len(DEFAULT_RULES)} default + {len(extra)} config rules")
        for rule, source in [(r, "default") for r in DEFAULT_RULES] + [
            (r, "config") for r in extra
        ]:
            print("  " + _format_rule(rule, source))
    return 0


def validate_plan_file(path: str, as_json: bool = False) -> int:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        steps = parse_plan(json.loads(text))
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"invalid plan: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps({"valid": True, "steps": len(steps)}, indent=2))
    else:
        print(f"valid plan: {len(steps)} step(s)")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="camelguard",
        description=(
            "Plan-then-execute runtime for tool-using agents. "
            "Exit codes: 0 ok, 1 unreadable policy file, "
            "2 invalid/weakening policy or bad usage."
        ),
    )
    parser.add_argument("--version", action="version", version=f"camelguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="run the labelled simulated poisoned-inbox demo")
    check = sub.add_parser(
        "check-policy",
        help="validate a policy config (.toml or .json) and print effective rules",
    )
    check.add_argument("path", help="policy config path (.toml, or .json on Python 3.10)")
    check.add_argument("--json", action="store_true", help="print effective rules as JSON")
    val = sub.add_parser("validate-plan", help="validate a plan JSON file")
    val.add_argument("path", help="plan JSON file path")
    val.add_argument("--json", action="store_true", help="print validation result as JSON")
    args = parser.parse_args(argv)

    if args.command == "demo":
        from .demo import main as demo_main

        demo_main()
        return 0
    if args.command == "validate-plan":
        return validate_plan_file(args.path, as_json=args.json)
    return check_policy(args.path, as_json=args.json)


if __name__ == "__main__":
    sys.exit(main())
