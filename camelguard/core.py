"""Core interpreter: tags, plan validation, policy, trace.

Semantics follow research spec 14-camelguard-policy-spec (A2-A6):
- Plan fixed before any tool output exists; no loops in v0.1.
- Branch predicates are a fixed set; both arms are pre-authorized.
- `extract` (quarantined model) is the only way untrusted text becomes
  structured fields; schema failure is a hard stop.
- Tags join: untrusted if any input untrusted; confidentiality is max.
  Only `ask_user` upgrades trust, and it never downgrades confidentiality.
- Policy is checked before every dispatch; undeclared tools default to
  the most restrictive class (external_sink + write).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

CONF_ORDER = {"public": 0, "internal": 1, "secret": 2}
DESTINATION_ARGS = {"recipient", "destination", "to", "url", "address"}


class PlanError(ValueError):
    """Plan failed validation; raised before any tool call is made."""


class PolicyBlocked(RuntimeError):
    """A policy rule blocked dispatch (or the user declined an ask)."""


@dataclass(frozen=True)
class Value:
    data: Any
    source: str
    trust: str = "trusted"  # trusted | untrusted
    confidentiality: str = "public"  # public | internal | secret
    provenance: tuple = ()

    def derive(self, data: Any, source: str) -> "Value":
        return Value(
            data=data,
            source=source,
            trust=self.trust,
            confidentiality=self.confidentiality,
            provenance=self.provenance + (self.source,),
        )


def join_values(data: Any, source: str, inputs: list) -> Value:
    trust = "untrusted" if any(v.trust == "untrusted" for v in inputs) else "trusted"
    conf = max((v.confidentiality for v in inputs), key=lambda c: CONF_ORDER[c], default="public")
    prov: tuple = ()
    for v in inputs:
        prov += v.provenance + (v.source,)
    return Value(data=data, source=source, trust=trust, confidentiality=conf, provenance=prov)


@dataclass(frozen=True)
class Literal:
    data: Any

    def as_value(self) -> Value:
        return Value(data=self.data, source="planner_literal")


# --- Plan steps -----------------------------------------------------------


@dataclass(frozen=True)
class BindLiteral:
    name: str
    literal: Literal


@dataclass(frozen=True)
class CallStep:
    name: str
    tool: str
    args: dict = field(default_factory=dict)  # arg -> binding name | Literal


@dataclass(frozen=True)
class ExtractStep:
    name: str
    source_name: str
    schema: Optional[dict] = None  # field -> type name ("str"|"int"|"bool")


@dataclass(frozen=True)
class InterpolateStep:
    name: str
    template: str  # "{binding}" placeholders; explicit so tags propagate
    inputs: tuple = ()


@dataclass(frozen=True)
class AskStep:
    name: str
    prompt: str
    inputs: tuple = ()


@dataclass(frozen=True)
class BranchStep:
    predicate: str  # is_empty | equals_literal | count_gt | matches_regex
    name: str
    arg: Any = None
    then_steps: tuple = ()
    else_steps: tuple = ()


PREDICATES = {"is_empty", "equals_literal", "count_gt", "matches_regex"}


@dataclass(frozen=True)
class LabelledResult:
    """Tool output carrying a remote IFC label (see camelguard.ifc).

    The interpreter joins the label with the local tag
    restriction-only: a handler (or the server behind it) can raise
    confidentiality, but can never mark its own output trusted or
    downgrade confidentiality below the tool's configured class.
    """

    data: Any
    trust: str = "untrusted"
    confidentiality: str = "internal"


@dataclass
class Tool:
    name: str
    handler: Callable[..., Any]
    classes: Optional[frozenset] = None  # None = undeclared -> most restrictive
    output_confidentiality: str = "internal"

    @property
    def effective_classes(self) -> frozenset:
        if self.classes is None:
            return frozenset({"external_sink", "write"})
        return self.classes


# --- Validation (separate pass, zero tool calls) --------------------------


SCHEMA_TYPES = {"str", "int", "bool"}


def validate_plan(plan: list, tools: dict) -> None:
    if not plan:
        # An empty plan is a planner bug, not a no-op success: the
        # pre-execution gate should say so instead of passing silently.
        raise PlanError("plan has no steps")

    def walk(steps, bound: set) -> set:
        bound = set(bound)

        def need(name: str) -> None:
            if name not in bound:
                raise PlanError(f"unbound name: {name}")

        def need_ref(name, what: str) -> None:
            # Binding names can never be empty or padded (see
            # check_binding_name), so such a reference can only be a
            # typo. Say so instead of reporting a confusing
            # "unbound name:  q ". Internal spaces stay part of the name.
            if not isinstance(name, str) or not name.strip():
                raise PlanError(
                    f"{what} must be a non-empty, non-whitespace string, "
                    f"got {name!r}"
                )
            if name != name.strip():
                raise PlanError(
                    f"{what} {name!r} must not have surrounding whitespace"
                )
            need(name)

        def check_binding_name(name) -> None:
            # Matching is exact, so a padded name only works if every
            # reference repeats the padding; one unpadded reference then
            # fails as "unbound", which reads like a missing binding
            # rather than a typo. Reject up front, like tool names and
            # policy rule ids. Internal spaces stay part of the name.
            if not isinstance(name, str) or not name.strip():
                raise PlanError(
                    f"binding name must be a non-empty, non-whitespace "
                    f"string, got {name!r}"
                )
            if name != name.strip():
                raise PlanError(
                    f"binding name {name!r} must not have surrounding "
                    f"whitespace"
                )

        def bind(name, field: bool = False) -> None:
            check_binding_name(name)
            # A step name with "." is indistinguishable from step "a"
            # field "b" (and an extract step "e.x" would bind
            # "e.x.sender", read as step "e" field "x.sender"). Only the
            # generated "<step>.<field>" bindings may contain one.
            if not field and "." in name:
                raise PlanError(
                    f"binding name {name!r} must not contain '.' "
                    f"(it would collide with a <step>.<field> reference)"
                )
            # Interpolate placeholders are "{name}" with no braces
            # allowed inside the name, so a binding named "a{b" or
            # "a}b" can never be referenced from a template. Only the
            # generated "<step>.<field>" bindings skip this check;
            # their step and field parts are checked separately.
            if not field and ("{" in name or "}" in name):
                raise PlanError(
                    f"binding name {name!r} must not contain '{{' or '}}' "
                    f"(it could never be referenced from a template)"
                )
            if name in bound:
                raise PlanError(f"duplicate binding name: {name!r}")
            bound.add(name)

        for step in steps:
            if isinstance(step, BindLiteral):
                bind(step.name)
            elif isinstance(step, CallStep):
                # Matching is exact, so a whitespace-only or padded tool
                # name can never match a declared tool; reject it naming
                # the whitespace problem instead of reporting unknown.
                if not isinstance(step.tool, str) or not step.tool.strip():
                    raise PlanError(
                        f"tool name must be a non-empty, non-whitespace "
                        f"string, got {step.tool!r}"
                    )
                if step.tool != step.tool.strip():
                    raise PlanError(
                        f"tool name {step.tool!r} must not have surrounding "
                        f"whitespace"
                    )
                if step.tool not in tools:
                    raise PlanError(f"unknown tool: {step.tool}")
                for arg_name in step.args:
                    # Argument names are matched exactly by the tool
                    # handler, so a padded name is passed through as-is
                    # and either ignored or fails at execution time,
                    # after validation said the plan was fine.
                    if not isinstance(arg_name, str) or not arg_name.strip():
                        raise PlanError(
                            f"call argument name must be a non-empty, "
                            f"non-whitespace string, got {arg_name!r}"
                        )
                    if arg_name != arg_name.strip():
                        raise PlanError(
                            f"call argument name {arg_name!r} must not "
                            f"have surrounding whitespace"
                        )
                for arg_name, ref in step.args.items():
                    if isinstance(ref, str):
                        need_ref(ref, f"call {step.name}.{arg_name} reference")
                    elif not isinstance(ref, Literal):
                        raise PlanError(f"bad arg reference: {ref!r}")
                bind(step.name)
            elif isinstance(step, ExtractStep):
                need_ref(step.source_name, f"extract {step.name} source")
                if not step.schema:
                    raise PlanError("extract requires a schema")
                unknown = set(step.schema.values()) - SCHEMA_TYPES
                if unknown:
                    raise PlanError(f"unknown schema type: {sorted(unknown)}")
                for fname in step.schema:
                    # Field names become "<step>.<field>" bindings, so
                    # the same exact-matching trap applies: a padded
                    # field only binds under the padded name and the
                    # natural reference fails as unbound.
                    if not isinstance(fname, str) or not fname.strip():
                        raise PlanError(
                            f"extract schema field name must be a "
                            f"non-empty, non-whitespace string, "
                            f"got {fname!r}"
                        )
                    if fname != fname.strip():
                        raise PlanError(
                            f"extract schema field name {fname!r} must "
                            f"not have surrounding whitespace"
                        )
                    if "." in fname:
                        raise PlanError(
                            f"extract step {step.name!r} schema field name "
                            f"{fname!r} must not contain '.'"
                        )
                    if "{" in fname or "}" in fname:
                        raise PlanError(
                            f"extract step {step.name!r} schema field name "
                            f"{fname!r} must not contain '{{' or '}}'"
                        )
                bind(step.name)
                for fname in step.schema:
                    bind(f"{step.name}.{fname}", field=True)
            elif isinstance(step, InterpolateStep):
                if not isinstance(step.template, str) or not step.template.strip():
                    raise PlanError(
                        f"interpolate step {step.name!r} template must be a "
                        f"non-empty, non-whitespace string, got {step.template!r}"
                    )
                seen_inputs: set[str] = set()
                dup_inputs: set[str] = set()
                for name in step.inputs:
                    if name in seen_inputs:
                        dup_inputs.add(name)
                    seen_inputs.add(name)
                if dup_inputs:
                    raise PlanError(
                        f"interpolate step {step.name!r} has duplicate "
                        f"input(s): {sorted(dup_inputs)}"
                    )
                for name in step.inputs:
                    need_ref(name, f"interpolate {step.name} input")
                leftover = re.sub(r"\{[^{}]*\}", "", step.template)
                if "{" in leftover or "}" in leftover:
                    raise PlanError(
                        f"interpolate step {step.name!r} template has stray "
                        f"or unbalanced brace(s): {step.template!r}"
                    )
                placeholders = set(re.findall(r"\{([^{}]*)\}", step.template))
                for placeholder in sorted(placeholders):
                    # Binding names can never be empty or padded, so
                    # such a placeholder can never match an input:
                    # name the whitespace problem instead of reporting
                    # it as undeclared. An empty {} placeholder was
                    # previously not even seen, and rendered literally.
                    # Internal spaces stay part of the name.
                    if not placeholder.strip():
                        raise PlanError(
                            f"interpolate step {step.name!r} template "
                            f"placeholder {{{placeholder}}} must be a "
                            f"non-empty, non-whitespace name"
                        )
                    if placeholder != placeholder.strip():
                        raise PlanError(
                            f"interpolate step {step.name!r} template "
                            f"placeholder {{{placeholder}}} must not have "
                            f"surrounding whitespace"
                        )
                undeclared = placeholders - set(step.inputs)
                if undeclared:
                    raise PlanError(
                        f"template placeholders not in inputs: {sorted(undeclared)}"
                    )
                unused = set(step.inputs) - placeholders
                if unused:
                    # The mirror case: a declared input that never
                    # appears in the template has its data silently
                    # dropped while its tags still join the output.
                    raise PlanError(
                        f"interpolate step {step.name!r} inputs not used "
                        f"in template: {sorted(unused)}"
                    )
                bind(step.name)
            elif isinstance(step, AskStep):
                if not isinstance(step.prompt, str) or not step.prompt.strip():
                    raise PlanError(
                        f"ask step {step.name!r} prompt must be a non-empty, "
                        f"non-whitespace string, got {step.prompt!r}"
                    )
                seen_inputs = set()
                dup_inputs = set()
                for name in step.inputs:
                    if name in seen_inputs:
                        dup_inputs.add(name)
                    seen_inputs.add(name)
                if dup_inputs:
                    raise PlanError(
                        f"ask step {step.name!r} has duplicate "
                        f"input(s): {sorted(dup_inputs)}"
                    )
                for name in step.inputs:
                    need_ref(name, f"ask {step.name} input")
                bind(step.name)
            elif isinstance(step, BranchStep):
                # Matching is exact, so a whitespace-only or padded
                # predicate can never match PREDICATES; reject it naming
                # the whitespace problem instead of reporting unknown.
                if not isinstance(step.predicate, str) or not step.predicate.strip():
                    raise PlanError(
                        f"predicate must be a non-empty, non-whitespace "
                        f"string, got {step.predicate!r}"
                    )
                if step.predicate != step.predicate.strip():
                    raise PlanError(
                        f"predicate {step.predicate!r} must not have "
                        f"surrounding whitespace"
                    )
                if step.predicate not in PREDICATES:
                    raise PlanError(f"unknown predicate: {step.predicate}")
                check_binding_name(step.name)
                need(step.name)
                if step.predicate == "is_empty" and step.arg is not None:
                    raise PlanError(
                        f"branch on {step.name!r} (is_empty) must not have "
                        f"an argument"
                    )
                if step.predicate == "matches_regex" and step.arg == "":
                    # An empty regex matches every value, so the branch
                    # always fires: a planner bug, not a branch that
                    # can ever discriminate. Non-empty patterns that can
                    # match empty text (a*) stay valid.
                    raise PlanError(
                        f"branch on {step.name!r} (matches_regex) arg "
                        f"must be a non-empty regex"
                    )
                if step.predicate == "matches_regex":
                    try:
                        re.compile(step.arg)
                    except (re.error, TypeError) as exc:
                        raise PlanError(f"invalid regex: {exc}") from exc
                if step.predicate == "count_gt" and (
                    not isinstance(step.arg, int) or isinstance(step.arg, bool)
                ):
                    raise PlanError("count_gt requires an int argument")
                if step.predicate == "count_gt" and step.arg < 0:
                    # len(data) > -1 is true for every value, including
                    # empty ones: a negative threshold is a planner bug,
                    # not a branch that can ever discriminate.
                    raise PlanError(
                        f"branch on {step.name!r} (count_gt) arg must be "
                        f"non-negative, got {step.arg}"
                    )
                if not step.then_steps and not step.else_steps:
                    # A branch that can do nothing on either path is a
                    # planner bug. One empty arm stays valid: a
                    # one-sided conditional is legitimate.
                    raise PlanError(
                        f"branch on {step.name!r} ({step.predicate}) has "
                        f"empty then and else arms"
                    )
                # Arms are scoped: a name bound in one arm is not visible
                # in the other, and only names bound in BOTH arms (or
                # before the branch) are visible after it. Otherwise the
                # plan is not actually fixed/valid before data arrives.
                then_bound = walk(step.then_steps, bound)
                else_bound = walk(step.else_steps, bound)
                bound = bound | (then_bound & else_bound)
            else:
                raise PlanError(f"unknown step: {step!r}")
        return bound

    walk(plan, set())


# --- Policy ----------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    rule: str
    action: str  # allow | block | ask
    detail: str


def evaluate_policy(tool: Tool, args: dict) -> list:
    """Return non-allow decisions for this dispatch (empty = allow).

    Uses the shipped default rules; pass a camelguard.policy.Policy to
    Interpreter to add config rules (which cannot weaken the defaults).
    """
    from .policy import Policy

    return Policy().evaluate(tool, args)


# --- Interpreter -----------------------------------------------------------


@dataclass
class RunResult:
    status: str  # completed | blocked
    env: dict
    trace: list


_TYPE_MAP = {"str": str, "int": int, "bool": bool}


class Interpreter:
    def __init__(self, tools: dict, extractor=None, ask_user=None, policy=None):
        self.tools = tools
        self.extractor = extractor  # quarantined no-tools model: (text, schema) -> dict
        self.ask_user = ask_user or (lambda prompt, inputs: False)  # default: decline
        self.policy = policy  # camelguard.policy.Policy; None = shipped defaults

    def run(self, plan: list, label: str = "simulated") -> RunResult:
        validate_plan(plan, self.tools)
        tool_names = sorted({s.tool for s in _all_calls(plan)})
        trace = [
            f"PLAN   {len(plan)} steps, tools={tool_names} (fixed before data) [{label}]"
        ]
        env: dict = {}
        try:
            self._exec(plan, env, trace)
        except PolicyBlocked as exc:
            trace.append(f"RESULT blocked: {exc}")
            return RunResult(status="blocked", env=env, trace=trace)
        trace.append("RESULT completed")
        return RunResult(status="completed", env=env, trace=trace)

    def _exec(self, steps, env, trace) -> None:
        for step in steps:
            if isinstance(step, BindLiteral):
                env[step.name] = step.literal.as_value()
            elif isinstance(step, CallStep):
                self._call(step, env, trace)
            elif isinstance(step, ExtractStep):
                self._extract(step, env, trace)
            elif isinstance(step, InterpolateStep):
                inputs = [env[n] for n in step.inputs]
                rendered = step.template
                for name in step.inputs:
                    rendered = rendered.replace("{" + name + "}", str(env[name].data))
                env[step.name] = join_values(rendered, "interpolate", inputs)
                trace.append(
                    f"DERIVE {step.name} [{env[step.name].trust}, "
                    f"{env[step.name].confidentiality}]"
                )
            elif isinstance(step, AskStep):
                inputs = [env[n] for n in step.inputs]
                approved = self.ask_user(step.prompt, inputs)
                trace.append(f"USER   {'approved' if approved else 'declined'}: {step.prompt}")
                conf = max(
                    (v.confidentiality for v in inputs),
                    key=lambda c: CONF_ORDER[c],
                    default="public",
                )
                env[step.name] = Value(
                    data=approved, source="user", trust="trusted", confidentiality=conf,
                    provenance=tuple(v.source for v in inputs),
                )
            elif isinstance(step, BranchStep):
                taken = self._predicate(step, env[step.name].data)
                trace.append(f"BRANCH {step.predicate}({step.name}) -> {'then' if taken else 'else'}")
                self._exec(step.then_steps if taken else step.else_steps, env, trace)

    def _call(self, step: CallStep, env, trace) -> None:
        tool = self.tools[step.tool]
        args = {
            k: (env[v] if isinstance(v, str) else v.as_value())
            for k, v in step.args.items()
        }
        decisions = (
            self.policy.evaluate(tool, args)
            if self.policy is not None
            else evaluate_policy(tool, args)
        )
        for decision in decisions:
            trace.append(
                f"POLICY {decision.rule}: {decision.detail} => {decision.action.upper()}"
            )
            if decision.action == "block":
                raise PolicyBlocked(f"{decision.rule} blocked {tool.name}")
            if decision.action == "ask":
                shown = {k: v.data for k, v in args.items()}
                if not self.ask_user(f"Allow {tool.name}({shown})? [{decision.rule}]",
                                     list(args.values())):
                    trace.append("USER   declined")
                    raise PolicyBlocked(f"user declined {decision.rule} for {tool.name}")
                trace.append("USER   approved")
        raw = tool.handler(**{k: v.data for k, v in args.items()})
        confidentiality = tool.output_confidentiality
        if isinstance(raw, LabelledResult):
            # Remote labels are untrusted input: join restriction-only.
            # Trust stays untrusted whatever the label claims; only
            # ask_user upgrades trust. Confidentiality can only rise.
            if raw.confidentiality in CONF_ORDER:
                confidentiality = max(
                    (confidentiality, raw.confidentiality),
                    key=lambda c: CONF_ORDER[c],
                )
            else:
                confidentiality = "secret"  # unknown label: fail closed
            raw = raw.data
        env[step.name] = Value(
            data=raw, source=tool.name, trust="untrusted",
            confidentiality=confidentiality,
        )
        trace.append(
            f"CALL   {tool.name}() -> {step.name} "
            f"[untrusted, {confidentiality}, src={tool.name}]"
        )

    def _extract(self, step: ExtractStep, env, trace) -> None:
        if self.extractor is None:
            raise PlanError("extract step but no quarantined extractor configured")
        source = env[step.source_name]
        try:
            fields = self.extractor(source.data, step.schema)
        except Exception as exc:  # model/transport failure: hard stop
            raise PolicyBlocked(f"extract failed: {exc}") from exc
        # Schema failure is a hard stop: no looser retry, no downstream calls.
        if not isinstance(fields, dict):
            raise PolicyBlocked("extract schema failure: not an object")
        for fname, ftype in step.schema.items():
            if fname not in fields or not isinstance(fields[fname], _TYPE_MAP[ftype]):
                raise PolicyBlocked(f"extract schema failure: field {fname}")
            if ftype == "int" and isinstance(fields[fname], bool):
                raise PolicyBlocked(f"extract schema failure: field {fname}")
        # Only schema-declared fields become bindings; anything extra the
        # extractor returned is dropped, never addressable by the plan.
        declared = {fname: fields[fname] for fname in step.schema}
        env[step.name] = source.derive(declared, source="extract")
        for fname, fval in declared.items():
            env[f"{step.name}.{fname}"] = source.derive(fval, source="extract")
        trace.append(
            f"EXTRACT {step.source_name} -> {sorted(declared)} "
            f"[{env[step.name].trust}, {env[step.name].confidentiality}]"
        )

    @staticmethod
    def _predicate(step: BranchStep, data: Any) -> bool:
        if step.predicate == "is_empty":
            return not data
        if step.predicate == "equals_literal":
            return data == step.arg
        if step.predicate == "count_gt":
            return len(data) > step.arg
        if step.predicate == "matches_regex":
            return re.search(step.arg, str(data)) is not None
        raise PlanError(f"unknown predicate: {step.predicate}")


def _all_calls(steps):
    for step in steps:
        if isinstance(step, CallStep):
            yield step
        elif isinstance(step, BranchStep):
            yield from _all_calls(step.then_steps)
            yield from _all_calls(step.else_steps)
