"""Command-line entry point: python -m camelguard <command>.

Commands:
    demo [--json]            run the labelled simulated poisoned-inbox demo;
                             --json prints one structured JSON object
    check-policy <path>      validate a policy config (.toml or .json) and
                             print the effective rules (defaults + config);
                             "-" reads stdin (--format toml|json, default json)
    validate-plan <plan>     validate a plan JSON file against a tool set
        --tools <tools>      (zero tool calls; the plan is never executed);
                             "-" reads the plan (or tools) from stdin

Exit codes:
    0  success (demo ran, policy is valid and does not weaken defaults,
       or plan is valid)
    1  an input file could not be read
    2  invalid policy config, a config `allow` rule overlaps a default
       block/ask rule (a weakening attempt), an invalid plan or tool
       set, or bad command-line usage
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import BranchStep, CallStep, PlanError, validate_plan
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


def _fail(as_json: bool, message: str) -> int:
    """Report an invalid-input failure (exit 2).

    With --json the failure is one JSON object on stdout, so a CI
    step piping input in can parse why validation failed instead
    of scraping stderr. Without it, the message goes to stderr
    exactly as before.
    """
    if as_json:
        print(json.dumps({"valid": False, "error": message}, indent=2))
    else:
        print(message, file=sys.stderr)
    return 2


def _read_text(path: str):
    """Return (text, exit_code); exit_code is None on success.

    "-" reads stdin, so planner/policy output can be piped in
    without a temp file.
    """
    if path == "-":
        try:
            return sys.stdin.read(), None
        except OSError as exc:
            print(f"error: cannot read stdin: {exc.strerror or exc}", file=sys.stderr)
            return None, 1
    try:
        return Path(path).read_text(encoding="utf-8"), None
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
        return None, 1


def check_policy(path: str, as_json: bool = False, fmt: str = None) -> int:
    text, code = _read_text(path)
    if code is not None:
        return code
    # stdin has no extension to sniff, so it defaults to JSON;
    # --format overrides the extension either way.
    if fmt is None:
        fmt = "json" if path == "-" or path.endswith(".json") else "toml"
    try:
        if fmt == "json":
            try:
                config = json.loads(
                    text,
                    object_pairs_hook=lambda pairs: (
                        _object_without_duplicate_keys(pairs, PolicyConfigError)
                    ),
                )
            except json.JSONDecodeError as exc:
                raise PolicyConfigError(f"invalid JSON: {exc}") from exc
            policy = load_policy_dict(config)
        else:
            policy = load_policy_toml(text)
    except PolicyConfigError as exc:
        return _fail(as_json, f"invalid policy: {exc}")

    extra = policy.rules[len(DEFAULT_RULES):]
    weakening = find_weakening_allow_rules(extra)
    if weakening:
        messages = [
            f"weakening policy: allow rule {allow_rule.id!r} overlaps "
            f"default {default_rule.decision} rule {default_rule.id!r}; "
            "config cannot weaken defaults"
            for allow_rule, default_rule in weakening
        ]
        if as_json:
            return _fail(as_json, "; ".join(messages))
        for message in messages:
            print(message, file=sys.stderr)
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


def _object_without_duplicate_keys(pairs, error=PlanError):
    """Build a JSON object, rejecting repeated keys.

    ``json.loads`` otherwise keeps only the last value, so a tools
    map naming the same tool twice (or a plan step repeating a
    field, or a policy config repeating ``rule``) would silently
    drop the earlier entry -- the same ambiguity duplicate tool
    names in a list are rejected for.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise error(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _read_json(path: str, label: str, as_json: bool = False):
    """Return (data, exit_code); exit_code is None on success."""
    text, code = _read_text(path)
    if code is not None:
        return None, code
    try:
        return json.loads(text, object_pairs_hook=_object_without_duplicate_keys), None
    except PlanError as exc:
        return None, _fail(as_json, f"invalid {label}: {exc}")
    except json.JSONDecodeError as exc:
        return None, _fail(as_json, f"invalid {label}: invalid JSON: {exc}")


def _tool_names(data) -> set:
    """Tool names from a tools JSON file.

    Accepted shapes: a list of names, a list of MCP-style
    {"name": ...} objects, {"tools": [...]} wrapping either list,
    or an object mapping tool name -> schema (values ignored --
    validation only needs the names a plan may call).
    """
    if isinstance(data, dict) and set(data) == {"tools"}:
        data = data["tools"]
    if isinstance(data, dict):
        names = set(data)
    elif isinstance(data, list):
        names = set()
        for entry in data:
            if isinstance(entry, str):
                name = entry
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                name = entry["name"]
            else:
                raise PlanError(
                    "tools list entries must be names or {\"name\": ...} objects"
                )
            # A repeated name is ambiguous (which schema/handler
            # wins?), so reject it like duplicate policy rule ids
            # instead of silently deduping.
            if name in names:
                raise PlanError(f"duplicate tool name: {name}")
            names.add(name)
    else:
        raise PlanError(
            "tools must be a list of names, {\"tools\": [...]}, "
            "or an object mapping tool name -> schema"
        )
    for name in sorted(names):
        if not isinstance(name, str) or not name.strip():
            raise PlanError("tool names must be non-empty strings")
        # Matching is exact, so a padded name can never match a plan
        # step; reject it here instead of failing later as unknown.
        if name != name.strip():
            raise PlanError(
                f"tool name {name!r} must not have surrounding whitespace"
            )
    return names


def _plan_stats(steps) -> tuple:
    """(total step count including branch arms, sorted tools called)."""
    count, tools = 0, set()
    for step in steps:
        count += 1
        if isinstance(step, CallStep):
            tools.add(step.tool)
        elif isinstance(step, BranchStep):
            for arm in (step.then_steps, step.else_steps):
                arm_count, arm_tools = _plan_stats(arm)
                count += arm_count
                tools.update(arm_tools)
    return count, sorted(tools)


def validate_plan_file(plan_path: str, tools_path: str, as_json: bool = False) -> int:
    if plan_path == "-" and tools_path == "-":
        return _fail(
            as_json, "error: plan and tools cannot both be read from stdin"
        )
    plan_data, code = _read_json(plan_path, "plan", as_json)
    if code is not None:
        return code
    tools_data, code = _read_json(tools_path, "tools", as_json)
    if code is not None:
        return code
    try:
        steps = parse_plan(plan_data)
        # validate_plan only checks membership in the tool set, so a
        # name -> None mapping is the whole contract here. Nothing in
        # this path can execute a step: no handlers exist to call.
        validate_plan(steps, {name: None for name in _tool_names(tools_data)})
    except PlanError as exc:
        return _fail(as_json, f"invalid plan: {exc}")
    count, tools = _plan_stats(steps)
    if as_json:
        print(json.dumps({"valid": True, "steps": count, "tools": tools}, indent=2))
    else:
        noun = "step" if count == 1 else "steps"
        print(f"valid plan: {count} {noun}, tools: {', '.join(tools) or '(none)'}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="camelguard",
        description=(
            "Plan-then-execute runtime for tool-using agents. "
            "Exit codes: 0 ok, 1 unreadable input file, "
            "2 invalid/weakening policy, invalid plan, or bad usage."
        ),
    )
    parser.add_argument("--version", action="version", version=f"camelguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser(
        "demo", help="run the labelled simulated poisoned-inbox demo"
    )
    demo.add_argument("--json", action="store_true", help="print result as JSON")
    demo.add_argument(
        "--approve",
        action="store_true",
        help="approve at the ask step, showing the approved path",
    )
    check = sub.add_parser(
        "check-policy",
        help="validate a policy config (.toml or .json) and print effective rules",
    )
    check.add_argument(
        "path",
        help="policy config path (.toml, or .json on Python 3.10); - reads stdin",
    )
    check.add_argument(
        "--format",
        choices=["toml", "json"],
        default=None,
        help="policy format (default: from extension; json for stdin)",
    )
    check.add_argument("--json", action="store_true", help="print effective rules as JSON")
    validate = sub.add_parser(
        "validate-plan",
        help="validate a plan JSON file against a tool set (never executes it)",
    )
    validate.add_argument(
        "plan",
        help="plan JSON path (list of steps or {\"steps\": [...]}); - reads stdin",
    )
    validate.add_argument(
        "--tools",
        required=True,
        help="tools JSON path (list of names, {\"tools\": [...]}, or name -> schema); - reads stdin",
    )
    validate.add_argument("--json", action="store_true", help="print result as JSON")
    args = parser.parse_args(argv)

    if args.command == "demo":
        from .demo import main as demo_main

        demo_main(as_json=args.json, approve=args.approve)
        return 0
    if args.command == "validate-plan":
        return validate_plan_file(args.plan, args.tools, as_json=args.json)
    return check_policy(args.path, as_json=args.json, fmt=args.format)


if __name__ == "__main__":
    sys.exit(main())
