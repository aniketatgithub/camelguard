"""Declarative policy rules (research spec 14, section A4).

Rules are checked before every tool dispatch. The four shipped defaults
can be extended from TOML config, but config cannot weaken them: when
several rules match, the most restrictive decision wins
(block > ask > allow), and `allow` rules never cancel a default.
Loosening a default needs a code change and a test, not a config flag.

TOML form (Python 3.11+, stdlib tomllib; use load_policy_dict on 3.10):

    [[rule]]
    id = "no-untrusted-attachment"
    decision = "block"          # block | ask | allow
    [rule.when]
    tool_class = "send"         # or a list: any-of
    arg = "attachment"          # or a list: any-of; omit = any arg
    trust = "untrusted"         # trusted | untrusted
    confidentiality = "secret"  # public | internal | secret
"""

from __future__ import annotations

from dataclasses import dataclass

from .core import CONF_ORDER, DESTINATION_ARGS, Decision

DECISIONS = {"allow", "ask", "block"}
_SEVERITY = {"block": 0, "ask": 1, "allow": 2}
_WHEN_KEYS = {"tool_class", "arg", "trust", "confidentiality"}


class PolicyConfigError(ValueError):
    """Policy config failed validation; raised before any tool call."""


@dataclass(frozen=True)
class Rule:
    id: str
    decision: str  # allow | ask | block
    tool_classes: tuple = ()  # any-of; empty = any tool
    args: tuple = ()  # any-of arg names; empty = any arg
    trust: str = ""  # "" = any
    confidentiality: str = ""  # "" = any

    def matches(self, tool, arg_name: str, value) -> bool:
        if self.tool_classes and not (set(self.tool_classes) & tool.effective_classes):
            return False
        if self.args and arg_name not in self.args:
            return False
        if self.trust and value.trust != self.trust:
            return False
        if self.confidentiality and value.confidentiality != self.confidentiality:
            return False
        return True

    def detail(self, tool, arg_name: str, value) -> str:
        return (
            f"{tool.name}.{arg_name} <- {value.source} "
            f"[{value.trust}, {value.confidentiality}]"
        )


DEFAULT_RULES = (
    Rule("no-secret-exfiltration", "block",
         tool_classes=("external_sink",), confidentiality="secret"),
    Rule("no-untrusted-exec", "block",
         tool_classes=("shell", "exec"), trust="untrusted"),
    Rule("no-untrusted-recipient", "ask",
         args=tuple(sorted(DESTINATION_ARGS)), trust="untrusted"),
    Rule("internal-to-external", "ask",
         tool_classes=("external_sink",), confidentiality="internal"),
)


class Policy:
    """Default rules plus optional config rules; most restrictive wins."""

    def __init__(self, extra_rules=()):
        ids = [r.id for r in DEFAULT_RULES]
        for rule in extra_rules:
            if rule.id in ids:
                raise PolicyConfigError(f"duplicate rule id: {rule.id}")
            ids.append(rule.id)
        self.rules = DEFAULT_RULES + tuple(extra_rules)

    def evaluate(self, tool, args: dict) -> list:
        """Return non-allow decisions for this dispatch (empty = allow)."""
        decisions = []
        for arg_name, value in args.items():
            for rule in self.rules:
                if rule.decision != "allow" and rule.matches(tool, arg_name, value):
                    decisions.append(
                        Decision(rule.id, rule.decision,
                                 rule.detail(tool, arg_name, value))
                    )
        decisions.sort(key=lambda d: _SEVERITY[d.action])
        return decisions


def _as_tuple(value, field_name: str) -> tuple:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise PolicyConfigError(f"{field_name} must be a string or list of strings")


def _reject_padded_entries(field_name: str, values: tuple, rule_id: str) -> None:
    """Reject entries with surrounding whitespace.

    Matching is exact set intersection, so " send " can never match: a
    block rule written that way is silently dead. Reject instead of
    trimming, since the author's intent is unclear.
    """
    for value in values:
        if value != value.strip():
            raise PolicyConfigError(
                f"rule {rule_id}: {field_name} entry {value!r} must not "
                "have surrounding whitespace"
            )


def _reject_duplicate_entries(field_name: str, values: tuple, rule_id: str) -> None:
    """Reject repeated entries in a when list.

    Matching is exact, so a repeated entry adds nothing; it usually means
    a copy-paste edit where the second entry was meant to be something
    else, and the rule silently covers less than the author thinks.
    """
    seen = set()
    for value in values:
        if value in seen:
            raise PolicyConfigError(
                f"rule {rule_id}: {field_name} contains duplicate entry {value!r}"
            )
        seen.add(value)


def _parse_rule(raw, index: int) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyConfigError(f"rule {index}: must be a table")
    unknown = set(raw) - {"id", "decision", "when"}
    if unknown:
        raise PolicyConfigError(f"rule {index}: unknown keys {sorted(unknown)}")
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise PolicyConfigError(
            f"rule {index}: id must be a non-empty, non-whitespace string"
        )
    if rule_id != rule_id.strip():
        raise PolicyConfigError(
            f"rule {index}: id {rule_id!r} must not have surrounding whitespace"
        )
    decision = raw.get("decision")
    if decision not in DECISIONS:
        raise PolicyConfigError(
            f"rule {rule_id}: decision must be one of {sorted(DECISIONS)}"
        )
    when = raw.get("when")
    if not isinstance(when, dict) or not when:
        # An unconditional rule matches every dispatch; that is almost
        # certainly a config mistake, and a block-everything rule would
        # be a denial of service on the user's own agent.
        raise PolicyConfigError(f"rule {rule_id}: when must be a non-empty table")
    unknown = set(when) - _WHEN_KEYS
    if unknown:
        raise PolicyConfigError(f"rule {rule_id}: unknown when keys {sorted(unknown)}")
    trust = when.get("trust", "")
    if trust and trust not in {"trusted", "untrusted"}:
        raise PolicyConfigError(f"rule {rule_id}: bad trust {trust!r}")
    conf = when.get("confidentiality", "")
    if conf and conf not in CONF_ORDER:
        raise PolicyConfigError(f"rule {rule_id}: bad confidentiality {conf!r}")
    # A present-but-empty or whitespace-only value is a constraint matching
    # nothing ("", " ") or everything ([]); omit the field to mean "any".
    tool_classes = ()
    if "tool_class" in when:
        tool_classes = _as_tuple(when["tool_class"], "tool_class")
        if not tool_classes or any(not v.strip() for v in tool_classes):
            raise PolicyConfigError(
                f"rule {rule_id}: tool_class must not be empty "
                "or contain an empty or whitespace-only string"
            )
        _reject_padded_entries("tool_class", tool_classes, rule_id)
        _reject_duplicate_entries("tool_class", tool_classes, rule_id)
    args = ()
    if "arg" in when:
        args = _as_tuple(when["arg"], "arg")
        if not args or any(not v.strip() for v in args):
            raise PolicyConfigError(
                f"rule {rule_id}: arg must not be empty "
                "or contain an empty or whitespace-only string"
            )
        _reject_padded_entries("arg", args, rule_id)
        _reject_duplicate_entries("arg", args, rule_id)
    return Rule(
        id=rule_id,
        decision=decision,
        tool_classes=tool_classes,
        args=args,
        trust=trust,
        confidentiality=conf,
    )


def _rules_overlap(a: Rule, b: Rule) -> bool:
    """True if some dispatch could match both rules.

    A dimension left empty matches anything; otherwise the two rules
    must share a value (tool class / arg) or agree (trust /
    confidentiality) for a common match to exist.
    """
    if a.tool_classes and b.tool_classes and not (
        set(a.tool_classes) & set(b.tool_classes)
    ):
        return False
    if a.args and b.args and not (set(a.args) & set(b.args)):
        return False
    if a.trust and b.trust and a.trust != b.trust:
        return False
    if a.confidentiality and b.confidentiality and (
        a.confidentiality != b.confidentiality
    ):
        return False
    return True


def find_weakening_allow_rules(extra_rules) -> list:
    """Config `allow` rules that overlap a default block/ask rule.

    Such a rule never takes effect at runtime (most restrictive wins),
    but it records an intent to loosen a default, so `check-policy`
    rejects it instead of silently ignoring it. Returns a list of
    (allow_rule, default_rule) pairs.
    """
    return [
        (rule, default)
        for rule in extra_rules
        if rule.decision == "allow"
        for default in DEFAULT_RULES
        if _rules_overlap(rule, default)
    ]


def load_policy_dict(config: dict) -> Policy:
    """Build a Policy from a parsed config dict: {"rule": [ {...}, ... ]}."""
    if not isinstance(config, dict):
        raise PolicyConfigError("policy config must be a table")
    unknown = set(config) - {"rule"}
    if unknown:
        raise PolicyConfigError(f"unknown top-level keys {sorted(unknown)}")
    raw_rules = config.get("rule", [])
    if not isinstance(raw_rules, list):
        raise PolicyConfigError("rule must be a list of tables ([[rule]] in TOML)")
    return Policy([_parse_rule(r, i) for i, r in enumerate(raw_rules)])


def load_policy_toml(text: str) -> Policy:
    """Build a Policy from TOML text. Requires Python 3.11+ (tomllib)."""
    try:
        import tomllib
    except ModuleNotFoundError as exc:
        raise PolicyConfigError(
            "TOML policy config needs Python 3.11+ (tomllib); "
            "on 3.10 pass a parsed dict to load_policy_dict"
        ) from exc
    try:
        config = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyConfigError(f"invalid TOML: {exc}") from exc
    return load_policy_dict(config)
