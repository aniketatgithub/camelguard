"""Planner interface and JSON plan format.

The planner sees only the user request and tool schemas -- never tool
output -- and emits the whole plan before execution starts. That is
enforced by construction here: a planner callable receives
(request, tool_schemas) and nothing else, and its output is parsed and
validated (zero tool calls) before the interpreter runs it.

JSON plan form (what a model is asked to emit):

    {"steps": [
      {"type": "bind", "name": "q", "literal": "inbox"},
      {"type": "call", "name": "msg", "tool": "read_inbox",
       "args": {"query": {"ref": "q"}}},
      {"type": "extract", "name": "e", "source": "msg",
       "schema": {"sender": "str", "requested_recipient": "str"}},
      {"type": "branch", "predicate": "equals_literal",
       "name": "e.requested_recipient", "arg": "team@example.com",
       "then": [ ...steps... ], "else": [ ...steps... ]},
      {"type": "interpolate", "name": "body",
       "template": "From {e.sender}", "inputs": ["e.sender"]},
      {"type": "ask", "name": "ok", "prompt": "Send?", "inputs": ["body"]}
    ]}

Call args are {"ref": name} or {"literal": value} -- never a bare
string, so a planner literal can never be mistaken for a binding.
Unknown step types and unknown keys are rejected: a plan the
interpreter does not fully understand does not run.
"""

from __future__ import annotations

from .core import (
    AskStep,
    BindLiteral,
    BranchStep,
    CallStep,
    ExtractStep,
    InterpolateStep,
    Literal,
    PlanError,
    validate_plan,
)

_STEP_KEYS = {
    "bind": {"type", "name", "literal"},
    "call": {"type", "name", "tool", "args"},
    "extract": {"type", "name", "source", "schema"},
    "interpolate": {"type", "name", "template", "inputs"},
    "ask": {"type", "name", "prompt", "inputs"},
    "branch": {"type", "predicate", "name", "arg", "then", "else"},
}


def _require_str(step: dict, key: str) -> str:
    value = step.get(key)
    if not isinstance(value, str) or not value:
        raise PlanError(f"{step.get('type')} step: {key} must be a non-empty string")
    return value


def _str_list(step: dict, key: str) -> tuple:
    value = step.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PlanError(f"{step.get('type')} step: {key} must be a list of strings")
    return tuple(value)


def _parse_arg(tool: str, arg_name: str, raw):
    if not isinstance(raw, dict) or len(raw) != 1:
        raise PlanError(
            f"call {tool}.{arg_name}: arg must be {{\"ref\": name}} or "
            f"{{\"literal\": value}}"
        )
    if "ref" in raw:
        if not isinstance(raw["ref"], str) or not raw["ref"]:
            raise PlanError(f"call {tool}.{arg_name}: ref must be a non-empty string")
        return raw["ref"]
    if "literal" in raw:
        return Literal(raw["literal"])
    raise PlanError(f"call {tool}.{arg_name}: arg must have ref or literal")


def _parse_step(raw):
    if not isinstance(raw, dict):
        raise PlanError(f"plan step must be an object: {raw!r}")
    kind = raw.get("type")
    if kind not in _STEP_KEYS:
        raise PlanError(f"unknown step type: {kind!r}")
    unknown = set(raw) - _STEP_KEYS[kind]
    if unknown:
        raise PlanError(f"{kind} step: unknown keys {sorted(unknown)}")
    if kind == "bind":
        if "literal" not in raw:
            raise PlanError("bind step: literal is required")
        return BindLiteral(_require_str(raw, "name"), Literal(raw["literal"]))
    if kind == "call":
        tool = _require_str(raw, "tool")
        raw_args = raw.get("args", {})
        if not isinstance(raw_args, dict):
            raise PlanError(f"call {tool}: args must be an object")
        args = {k: _parse_arg(tool, k, v) for k, v in raw_args.items()}
        return CallStep(name=_require_str(raw, "name"), tool=tool, args=args)
    if kind == "extract":
        schema = raw.get("schema")
        if not isinstance(schema, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in schema.items()
        ):
            raise PlanError("extract step: schema must map field -> type name")
        return ExtractStep(
            name=_require_str(raw, "name"),
            source_name=_require_str(raw, "source"),
            schema=dict(schema),
        )
    if kind == "interpolate":
        return InterpolateStep(
            name=_require_str(raw, "name"),
            template=_require_str(raw, "template"),
            inputs=_str_list(raw, "inputs"),
        )
    if kind == "ask":
        return AskStep(
            name=_require_str(raw, "name"),
            prompt=_require_str(raw, "prompt"),
            inputs=_str_list(raw, "inputs"),
        )
    # branch
    return BranchStep(
        predicate=_require_str(raw, "predicate"),
        name=_require_str(raw, "name"),
        arg=raw.get("arg"),
        then_steps=tuple(parse_plan(raw.get("then", []))),
        else_steps=tuple(parse_plan(raw.get("else", []))),
    )


def parse_plan(data) -> list:
    """Parse JSON-form plan data (list of steps, or {"steps": [...]}).

    Parsing only checks shape; call validate_plan (or use
    CallablePlanner) to check bindings/tools before execution.
    """
    if isinstance(data, dict):
        unknown = set(data) - {"steps"}
        if unknown:
            raise PlanError(f"plan object: unknown keys {sorted(unknown)}")
        data = data.get("steps")
    if not isinstance(data, list):
        raise PlanError("plan must be a list of steps or {\"steps\": [...]}")
    return [_parse_step(raw) for raw in data]


def plan_to_dict(plan: list) -> dict:
    """Serialize a plan back to the JSON form (round-trips parse_plan)."""

    def arg(raw):
        return {"ref": raw} if isinstance(raw, str) else {"literal": raw.data}

    def step(s):
        if isinstance(s, BindLiteral):
            return {"type": "bind", "name": s.name, "literal": s.literal.data}
        if isinstance(s, CallStep):
            return {"type": "call", "name": s.name, "tool": s.tool,
                    "args": {k: arg(v) for k, v in s.args.items()}}
        if isinstance(s, ExtractStep):
            return {"type": "extract", "name": s.name, "source": s.source_name,
                    "schema": dict(s.schema or {})}
        if isinstance(s, InterpolateStep):
            return {"type": "interpolate", "name": s.name,
                    "template": s.template, "inputs": list(s.inputs)}
        if isinstance(s, AskStep):
            return {"type": "ask", "name": s.name, "prompt": s.prompt,
                    "inputs": list(s.inputs)}
        if isinstance(s, BranchStep):
            return {"type": "branch", "predicate": s.predicate, "name": s.name,
                    "arg": s.arg,
                    "then": [step(x) for x in s.then_steps],
                    "else": [step(x) for x in s.else_steps]}
        raise PlanError(f"unknown step: {s!r}")

    return {"steps": [step(s) for s in plan]}


class CallablePlanner:
    """Wrap a planner callable: fn(request, tool_schemas) -> plan data.

    The callable may return JSON-form data or a list of step objects.
    Either way the plan is validated against the tool set before it is
    returned, so an invalid plan fails before any tool call exists.
    The callable never receives tool output -- that is the point.
    """

    def __init__(self, fn, tools: dict):
        self.fn = fn
        self.tools = tools

    def plan(self, request: str, tool_schemas=None) -> list:
        raw = self.fn(request, tool_schemas or {})
        steps = raw if _is_step_list(raw) else parse_plan(raw)
        validate_plan(steps, self.tools)
        return steps


def _is_step_list(raw) -> bool:
    step_types = (BindLiteral, CallStep, ExtractStep, InterpolateStep,
                  AskStep, BranchStep)
    return isinstance(raw, list) and all(isinstance(s, step_types) for s in raw)
