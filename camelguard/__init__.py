"""camelguard: CaMeL-style plan-then-execute runtime (local prototype).

Independent implementation of the design in arXiv:2503.18813 (CaMeL).
Not affiliated with Google. The plan is fixed before untrusted data is
read; untrusted values can fill slots but can never add, remove, or
reorder tool calls.
"""

from .model import ModelError, OpenAICompatibleAdapter
from .core import (
    AskStep,
    BindLiteral,
    BranchStep,
    CallStep,
    ExtractStep,
    InterpolateStep,
    Interpreter,
    LabelledResult,
    Literal,
    PlanError,
    PolicyBlocked,
    RunResult,
    Tool,
    Value,
    validate_plan,
)

__all__ = [
    "AskStep",
    "BindLiteral",
    "BranchStep",
    "CallStep",
    "ExtractStep",
    "InterpolateStep",
    "Interpreter",
    "ModelError",
    "OpenAICompatibleAdapter",
    "LabelledResult",
    "Literal",
    "PlanError",
    "PolicyBlocked",
    "RunResult",
    "Tool",
    "Value",
    "validate_plan",
]

__version__ = "0.10.11"
