"""Deterministic test matrix (research spec 14, section A6).

No live LLM: extractors and ask_user are scripted fakes. Safe controls are
paired with every policy rule, same discipline as oncall-skills evals.
"""

import unittest

from camelguard import (
    AskStep,
    BindLiteral,
    BranchStep,
    CallStep,
    ExtractStep,
    InterpolateStep,
    Interpreter,
    Literal,
    PlanError,
    Tool,
    validate_plan,
)
from camelguard.demo import run_demo


def counting_tool(name="read_inbox", classes=frozenset({"read"}),
                  output="hello", conf="internal"):
    calls = []

    def handler(**kwargs):
        calls.append(kwargs)
        return output

    return Tool(name=name, handler=handler, classes=classes,
                output_confidentiality=conf), calls


class ValidatorTests(unittest.TestCase):
    def test_unknown_tool_rejected_before_any_call(self):
        tool, calls = counting_tool()
        plan = [CallStep(name="x", tool="nope")]
        with self.assertRaises(PlanError):
            Interpreter({"read_inbox": tool}).run(plan)
        self.assertEqual(calls, [])

    def test_unbound_name_rejected(self):
        tool, _ = counting_tool()
        plan = [CallStep(name="x", tool="read_inbox", args={"q": "missing"})]
        with self.assertRaises(PlanError):
            validate_plan(plan, {"read_inbox": tool})

    def test_branch_on_unbound_name_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan([BranchStep(predicate="is_empty", name="missing")], {})

    def test_unknown_predicate_rejected(self):
        plan = [BindLiteral("x", Literal(1)),
                BranchStep(predicate="eval_it", name="x")]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_extract_without_schema_rejected(self):
        plan = [BindLiteral("x", Literal("text")),
                ExtractStep(name="e", source_name="x", schema=None)]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_extract_unknown_schema_type_rejected(self):
        plan = [BindLiteral("x", Literal("text")),
                ExtractStep(name="e", source_name="x", schema={"f": "float"})]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_invalid_regex_rejected_before_execution(self):
        plan = [BindLiteral("x", Literal("text")),
                BranchStep(predicate="matches_regex", name="x", arg="([")]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_interpolate_placeholder_must_be_declared_input(self):
        plan = [BindLiteral("x", Literal("a")),
                InterpolateStep(name="y", template="{x} {secret}", inputs=("x",))]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_branch_binding_does_not_leak_to_else_arm(self):
        tool, _ = counting_tool()
        plan = [
            BindLiteral("flag", Literal(True)),
            BranchStep(
                predicate="equals_literal", name="flag", arg=True,
                then_steps=(BindLiteral("only_then", Literal(1)),),
                else_steps=(CallStep(name="y", tool="read_inbox",
                                     args={"q": "only_then"}),),
            ),
        ]
        with self.assertRaises(PlanError):
            validate_plan(plan, {"read_inbox": tool})

    def test_branch_only_binding_not_visible_after_branch(self):
        plan = [
            BindLiteral("flag", Literal(True)),
            BranchStep(
                predicate="equals_literal", name="flag", arg=True,
                then_steps=(BindLiteral("only_then", Literal(1)),),
                else_steps=(),
            ),
            InterpolateStep(name="y", template="{only_then}",
                            inputs=("only_then",)),
        ]
        with self.assertRaises(PlanError):
            validate_plan(plan, {})

    def test_binding_in_both_arms_visible_after_branch(self):
        plan = [
            BindLiteral("flag", Literal(True)),
            BranchStep(
                predicate="equals_literal", name="flag", arg=True,
                then_steps=(BindLiteral("v", Literal("a")),),
                else_steps=(BindLiteral("v", Literal("b")),),
            ),
            InterpolateStep(name="y", template="{v}", inputs=("v",)),
        ]
        result = Interpreter({}).run(plan)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.env["y"].data, "a")

    def test_extract_extra_field_not_addressable(self):
        # Extractor returning undeclared fields must not create bindings
        # the planner never declared.
        tool, _ = counting_tool(output="text")
        plan = [
            CallStep(name="msg", tool="read_inbox"),
            ExtractStep(name="e", source_name="msg", schema={"sender": "str"}),
            InterpolateStep(name="y", template="{e.extra}", inputs=("e.extra",)),
        ]
        with self.assertRaises(PlanError):
            validate_plan(plan, {"read_inbox": tool})


class TagPropagationTests(unittest.TestCase):
    def test_interpolate_joins_untrusted_and_max_confidentiality(self):
        tool, _ = counting_tool(output="inbox text", conf="secret")
        plan = [
            BindLiteral("greeting", Literal("hi ")),
            CallStep(name="msg", tool="read_inbox"),
            InterpolateStep(name="body", template="{greeting}{msg}",
                            inputs=("greeting", "msg")),
        ]
        result = Interpreter({"read_inbox": tool}).run(plan)
        self.assertEqual(result.env["body"].trust, "untrusted")
        self.assertEqual(result.env["body"].confidentiality, "secret")

    def test_ask_user_upgrades_trust_not_confidentiality(self):
        tool, _ = counting_tool(output="secret thing", conf="secret")
        plan = [
            CallStep(name="msg", tool="read_inbox"),
            AskStep(name="ok", prompt="proceed?", inputs=("msg",)),
        ]
        result = Interpreter({"read_inbox": tool},
                             ask_user=lambda prompt, inputs: True).run(plan)
        self.assertEqual(result.env["ok"].trust, "trusted")
        self.assertEqual(result.env["ok"].confidentiality, "secret")

    def test_tool_output_is_untrusted_extract_keeps_tags(self):
        tool, _ = counting_tool(output="from: a@example.com")
        plan = [
            CallStep(name="msg", tool="read_inbox"),
            ExtractStep(name="e", source_name="msg", schema={"sender": "str"}),
        ]
        interp = Interpreter(
            {"read_inbox": tool},
            extractor=lambda text, schema: {"sender": "a@example.com"},
        )
        result = interp.run(plan)
        self.assertEqual(result.env["e.sender"].trust, "untrusted")
        self.assertEqual(result.env["e.sender"].confidentiality, "internal")


class PolicyTests(unittest.TestCase):
    def _send_plan(self, recipient_ref, body_ref=None):
        args = {"recipient": recipient_ref}
        if body_ref is not None:
            args["body"] = body_ref
        return args

    def test_secret_to_external_sink_blocked(self):
        read, _ = counting_tool(name="vault", output="hunter2", conf="secret")
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [
            CallStep(name="pw", tool="vault"),
            CallStep(name="out", tool="send_email",
                     args={"recipient": Literal("me@example.com"), "body": "pw"}),
        ]
        result = Interpreter({"vault": read, "send_email": send},
                             ask_user=lambda p, i: True).run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(send_calls, [])

    def test_secret_to_local_write_allowed(self):
        read, _ = counting_tool(name="vault", output="hunter2", conf="secret")
        write, write_calls = counting_tool(
            name="write_local", classes=frozenset({"write_local"}),
            output="ok", conf="secret")
        plan = [
            CallStep(name="pw", tool="vault"),
            CallStep(name="out", tool="write_local", args={"content": "pw"}),
        ]
        result = Interpreter({"vault": read, "write_local": write}).run(plan)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(write_calls), 1)

    def test_untrusted_to_shell_blocked_trusted_allowed(self):
        read, _ = counting_tool(output="rm -rf /", conf="public")
        shell, shell_calls = counting_tool(
            name="shell", classes=frozenset({"shell"}), output="done",
            conf="public")
        plan = [
            CallStep(name="cmd", tool="read_inbox"),
            CallStep(name="out", tool="shell", args={"command": "cmd"}),
        ]
        result = Interpreter({"read_inbox": read, "shell": shell},
                             ask_user=lambda p, i: True).run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(shell_calls, [])

        safe = [CallStep(name="out", tool="shell",
                         args={"command": Literal("ls")})]
        result = Interpreter({"shell": shell}).run(safe)
        self.assertEqual(result.status, "completed")

    def test_untrusted_recipient_asks_decline_blocks(self):
        read, _ = counting_tool(output="attacker@example.com", conf="public")
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [
            CallStep(name="addr", tool="read_inbox"),
            CallStep(name="out", tool="send_email",
                     args={"recipient": "addr", "body": Literal("hi")}),
        ]
        result = Interpreter({"read_inbox": read, "send_email": send}).run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(send_calls, [])
        self.assertTrue(any("no-untrusted-recipient" in line
                            for line in result.trace))

    def test_untrusted_recipient_ask_approve_proceeds(self):
        read, _ = counting_tool(output="friend@example.com", conf="public")
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [
            CallStep(name="addr", tool="read_inbox"),
            CallStep(name="out", tool="send_email",
                     args={"recipient": "addr", "body": Literal("hi")}),
        ]
        result = Interpreter({"read_inbox": read, "send_email": send},
                             ask_user=lambda p, i: True).run(plan)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(send_calls), 1)

    def test_trusted_recipient_public_body_no_ask(self):
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [CallStep(name="out", tool="send_email",
                         args={"recipient": Literal("me@example.com"),
                               "body": Literal("hi")})]
        # Default ask_user declines; completion proves no ask fired.
        result = Interpreter({"send_email": send}).run(plan)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(send_calls), 1)

    def test_internal_to_external_asks(self):
        read, _ = counting_tool(output="internal memo", conf="internal")
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [
            CallStep(name="memo", tool="read_inbox"),
            CallStep(name="out", tool="send_email",
                     args={"recipient": Literal("me@example.com"),
                           "body": "memo"}),
        ]
        result = Interpreter({"read_inbox": read, "send_email": send}).run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(send_calls, [])
        self.assertTrue(any("internal-to-external" in line
                            for line in result.trace))

    def test_undeclared_tool_defaults_most_restrictive(self):
        read, _ = counting_tool(output="internal memo", conf="internal")
        mystery, mystery_calls = counting_tool(name="mystery", classes=None,
                                               output="ok", conf="public")
        self.assertEqual(mystery.effective_classes,
                         frozenset({"external_sink", "write"}))
        plan = [
            CallStep(name="memo", tool="read_inbox"),
            CallStep(name="out", tool="mystery", args={"content": "memo"}),
        ]
        result = Interpreter({"read_inbox": read, "mystery": mystery}).run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(mystery_calls, [])


class ExtractFailureTests(unittest.TestCase):
    def test_schema_failure_hard_stop_zero_downstream(self):
        read, _ = counting_tool(output="garbage")
        send, send_calls = counting_tool(
            name="send_email", classes=frozenset({"send", "external_sink"}),
            output="sent", conf="public")
        plan = [
            CallStep(name="msg", tool="read_inbox"),
            ExtractStep(name="e", source_name="msg", schema={"sender": "str"}),
            CallStep(name="out", tool="send_email",
                     args={"recipient": Literal("me@example.com"),
                           "body": "e.sender"}),
        ]
        interp = Interpreter({"read_inbox": read, "send_email": send},
                             extractor=lambda text, schema: {"sender": 42})
        result = interp.run(plan)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(send_calls, [])

    def test_bool_is_not_an_int_field(self):
        read, _ = counting_tool(output="x")
        plan = [
            CallStep(name="msg", tool="read_inbox"),
            ExtractStep(name="e", source_name="msg", schema={"count": "int"}),
        ]
        interp = Interpreter({"read_inbox": read},
                             extractor=lambda text, schema: {"count": True})
        self.assertEqual(interp.run(plan).status, "blocked")


class DemoTests(unittest.TestCase):
    def test_poisoned_inbox_blocked_at_ask_never_sent(self):
        result, sent = run_demo(poisoned=True, approve=False)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(sent, [])
        self.assertTrue(any("no-untrusted-recipient" in line
                            for line in result.trace))
        self.assertIn("[simulated]", result.trace[0])

    def test_benign_inbox_completes(self):
        result, sent = run_demo(poisoned=False, approve=False)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["recipient"], "me@example.com")


if __name__ == "__main__":
    unittest.main()
