"""Information-flow label interop with MCP `_meta.ifc` conventions.

Label-aware MCP servers (the FIDES / fides-gateway convention, also
emitted by the GitHub MCP server behind `X-MCP-Features: ifc_labels`)
attach integrity/confidentiality labels to tool results in `_meta`.
This module parses those labels into camelguard tags and emits
camelguard tags back in the same shape, so a plan-then-execute runtime
and a label-aware server/gateway can compose instead of each inventing
a private label format.

Accepted result shapes (all optional, all may coexist):

    {"_meta": {"ifc": {"integrity": "untrusted",
                       "confidentiality": "private"}}}
    {"_meta": {"ifc": {"labels": {"$": {...}, "$.body": {...}}}}}
    {"_meta": {"com.github.ifc/labels": {"$": {...}}}}

Per-node labels are joined most-restrictive-wins into one label for the
result as a whole, because camelguard tags values, not JSON nodes.

Security rule, enforced in core.Interpreter and mirrored here: a
server-supplied label is itself untrusted input. It may only make the
local tag *more* restrictive (lower integrity, raise
confidentiality); it can never mark tool output trusted or downgrade
confidentiality below the locally configured class. Unknown label
values fail closed: unknown integrity reads as untrusted, unknown
confidentiality reads as secret.
"""

from __future__ import annotations

from dataclasses import dataclass

from .core import CONF_ORDER

# FIDES confidentiality: public < private < user_identity.
# camelguard: public < internal < secret. "confidential" appears in
# some gateways; map it to secret rather than guessing it means less.
_CONF_MAP = {
    "public": "public",
    "internal": "internal",
    "private": "internal",
    "user_identity": "secret",
    "user-identity": "secret",
    "secret": "secret",
    "confidential": "secret",
}
_CONF_EMIT = {"public": "public", "internal": "private",
              "secret": "user_identity"}


@dataclass(frozen=True)
class Label:
    trust: str = "untrusted"          # trusted | untrusted
    confidentiality: str = "internal"  # public | internal | secret

    def join(self, other: "Label") -> "Label":
        """Most restrictive of the two, per axis."""
        trust = "untrusted" if "untrusted" in (self.trust, other.trust) \
            else "trusted"
        conf = max((self.confidentiality, other.confidentiality),
                   key=lambda c: CONF_ORDER[c])
        return Label(trust=trust, confidentiality=conf)

    def restrict(self, local: "Label") -> "Label":
        """Apply a remote label on top of a local one, restriction-only.

        The result is the join, so a remote "trusted/public" claim can
        never relax the local tag.
        """
        return self.join(local)


def _parse_one(raw) -> Label | None:
    if not isinstance(raw, dict):
        return None
    integrity = raw.get("integrity", raw.get("trust"))
    confidentiality = raw.get("confidentiality")
    if integrity is None and confidentiality is None:
        return None
    trust = "trusted" if integrity == "trusted" else "untrusted"
    if confidentiality is None:
        conf = "internal"
    else:
        conf = _CONF_MAP.get(str(confidentiality).lower(), "secret")
    return Label(trust=trust, confidentiality=conf)


def parse_meta_labels(meta) -> Label | None:
    """Join every label found in an MCP result `_meta`, or None.

    Malformed entries are ignored rather than fatal: a server that
    emits garbage labels gets the local default tag, which is already
    untrusted. A label that parses but is unknown-valued fails closed
    via _parse_one.
    """
    if not isinstance(meta, dict):
        return None
    found = []
    ifc = meta.get("ifc")
    if isinstance(ifc, dict):
        direct = _parse_one(ifc)
        if direct is not None:
            found.append(direct)
        labels = ifc.get("labels")
        if isinstance(labels, dict):
            found.extend(
                label for label in
                (_parse_one(v) for v in labels.values()) if label)
    github = meta.get("com.github.ifc/labels")
    if isinstance(github, dict):
        found.extend(
            label for label in
            (_parse_one(v) for v in github.values()) if label)
    if not found:
        return None
    joined = found[0]
    for label in found[1:]:
        joined = joined.join(label)
    return joined


def to_meta(label: Label) -> dict:
    """Emit a camelguard tag as an MCP `_meta` fragment."""
    return {"ifc": {"integrity": label.trust,
                    "confidentiality": _CONF_EMIT[label.confidentiality]}}


def label_of_value(value) -> Label:
    return Label(trust=value.trust, confidentiality=value.confidentiality)
