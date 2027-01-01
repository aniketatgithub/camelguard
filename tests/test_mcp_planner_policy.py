import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from camelguard.core import Interpreter, PlanError, Tool, Value
from camelguard.mcp import McpError, McpStdioClient, tools_from_mcp
from camelguard.planner import CallablePlanner, parse_plan, plan_to_dict
from camelguard.policy import PolicyConfigError, load_policy_dict, load_policy_toml

FAKE = os.path.join(os.path.dirname(__file__), "fake_mcp_server.py")


def extractor(text, schema):
    return {"sender": "mallory@evil.example",
            "requested_recipient": "attacker@evil.example"}


class PlannerTests(unittest.TestCase):
    def tools(self):
        return {
            "read_inbox": Tool("read_inbox", lambda: "x", classes=frozenset({"read"})),
            "send_email": Tool("send_email", lambda **k: "sent",
                               classes=frozenset({"send", "external_sink"})),
        }

    def plan_data(self):
        return {"steps": [
            {"type": "call", "name": "msg", "tool": "read_inbox", "args": {}},
            {"type": "extract", "name": "e", "source": "msg",
             "schema": {"sender": "str", "requested_recipient": "str"}},
            {"type": "call", "name": "out", "tool": "send_email",
             "args": {"recipient": {"ref": "e.requested_recipient"},
                      "body": {"literal": "hi"}}},
        ]}

    def test_round_trip(self):
        data = self.plan_data()
        self.assertEqual(plan_to_dict(parse_plan(data)), data)

    def test_unknown_step_and_key_rejected(self):
        with self.assertRaises(PlanError):
            parse_plan([{"type": "eval", "name": "x"}])
        with self.assertRaises(PlanError):
            parse_plan([{"type": "bind", "name": "x", "literal": 1, "extra": 2}])

    def test_bare_string_arg_rejected(self):
        with self.assertRaises(PlanError):
            parse_plan([{"type": "call", "name": "o", "tool": "send_email",
                         "args": {"recipient": "e.requested_recipient"}}])

    def test_callable_planner_validates_before_execution(self):
        calls = []
        tools = self.tools()
        tools["read_inbox"] = Tool("read_inbox", lambda: calls.append(1),
                                   classes=frozenset({"read"}))
        planner = CallablePlanner(
            lambda req, schemas: [{"type": "call", "name": "m",
                                   "tool": "nope", "args": {}}], tools)
        with self.assertRaises(PlanError):
            planner.plan("do it")
        self.assertEqual(calls, [])

    def test_planner_never_sees_tool_output(self):
        seen = {}
        planner = CallablePlanner(
            lambda req, schemas: seen.update(req=req, schemas=schemas)
            or self.plan_data(), self.tools())
        steps = planner.plan("summarize", {"read_inbox": {}})
        self.assertEqual(len(steps), 3)
        self.assertEqual(seen["req"], "summarize")


class PolicyConfigTests(unittest.TestCase):
    @unittest.skipUnless(sys.version_info >= (3, 11), "tomllib needs Python 3.11+")
    def test_toml_rule_extends_defaults(self):
        policy = load_policy_toml(
            '[[rule]]\nid="no-untrusted-attachment"\ndecision="block"\n'
            '[rule.when]\ntool_class="send"\narg="attachment"\ntrust="untrusted"\n')
        tool = Tool("send_email", lambda **k: None,
                    classes=frozenset({"send", "external_sink"}))
        value = Value("f", trust="untrusted", confidentiality="public",
                      source="extract")
        decisions = policy.evaluate(tool, {"attachment": value})
        self.assertEqual(decisions[0].rule, "no-untrusted-attachment")
        self.assertEqual(decisions[0].action, "block")

    def test_allow_rule_cannot_weaken_default(self):
        policy = load_policy_dict({"rule": [{
            "id": "allow-all-recipients", "decision": "allow",
            "when": {"arg": "recipient", "trust": "untrusted"}}]})
        tool = Tool("send_email", lambda **k: None,
                    classes=frozenset({"send", "external_sink"}))
        value = Value("a@b.example", trust="untrusted",
                      confidentiality="public", source="extract")
        decisions = policy.evaluate(tool, {"recipient": value})
        self.assertTrue(any(d.rule == "no-untrusted-recipient"
                            for d in decisions))

    def test_bad_configs_rejected(self):
        for bad in (
            {"rule": [{"id": "x", "decision": "block", "when": {}}]},
            {"rule": [{"id": "no-untrusted-recipient", "decision": "allow",
                       "when": {"trust": "untrusted"}}]},
            {"rule": [{"id": "x", "decision": "maybe",
                       "when": {"trust": "untrusted"}}]},
            {"rule": [{"id": "x", "decision": "block",
                       "when": {"bogus": "y"}}]},
            {"bogus": []},
        ):
            with self.assertRaises(PolicyConfigError):
                load_policy_dict(bad)

    def test_empty_tool_class_and_arg_rejected(self):
        for field in ("tool_class", "arg"):
            for value in ([], [""], ["send", ""], ""):
                bad = {"rule": [{"id": "a", "decision": "block",
                                 "when": {field: value}}]}
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(
                        PolicyConfigError, f"rule a: {field} must not be empty"
                    ):
                        load_policy_dict(bad)
        if sys.version_info >= (3, 11):
            with self.assertRaisesRegex(
                PolicyConfigError, "rule a: tool_class must not be empty"
            ):
                load_policy_toml(
                    '[[rule]]\nid="a"\ndecision="block"\n[rule.when]\ntool_class=[]\n'
                )
        # Valid forms load unchanged: string, non-empty list, omitted.
        policy = load_policy_dict({"rule": [{
            "id": "a", "decision": "block",
            "when": {"tool_class": "send", "arg": ["recipient"]}}]})
        rule = policy.rules[-1]
        self.assertEqual(rule.tool_classes, ("send",))
        self.assertEqual(rule.args, ("recipient",))
        policy = load_policy_dict({"rule": [{
            "id": "a", "decision": "block", "when": {"trust": "untrusted"}}]})
        self.assertEqual(policy.rules[-1].tool_classes, ())

    def test_whitespace_only_tool_class_and_arg_rejected(self):
        for field in ("tool_class", "arg"):
            for value in ([" "], ["\t\n"], ["send", " "], " ", "\t"):
                bad = {"rule": [{"id": "a", "decision": "block",
                                 "when": {field: value}}]}
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(
                        PolicyConfigError, f"rule a: {field} must not be empty"
                    ):
                        load_policy_dict(bad)
        if sys.version_info >= (3, 11):
            with self.assertRaisesRegex(
                PolicyConfigError, "rule a: arg must not be empty"
            ):
                load_policy_toml(
                    '[[rule]]\nid="a"\ndecision="block"\n[rule.when]\narg=[" "]\n'
                )
        # Valid control: non-empty strings load unchanged and are not rewritten.
        policy = load_policy_dict({"rule": [{
            "id": "a", "decision": "block",
            "when": {"tool_class": ["send", "export"], "arg": "recipient"}}]})
        rule = policy.rules[-1]
        self.assertEqual(rule.tool_classes, ("send", "export"))
        self.assertEqual(rule.args, ("recipient",))


    def test_padded_tool_class_and_arg_rejected(self):
        # Matching is exact, so " send " can never match: reject instead
        # of silently trimming or keeping a dead rule.
        for field in ("tool_class", "arg"):
            for value in ([" send "], ["send", "export "], " send "):
                bad = {"rule": [{"id": "a", "decision": "block",
                                 "when": {field: value}}]}
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(
                        PolicyConfigError,
                        f"rule a: {field} entry .* surrounding whitespace",
                    ):
                        load_policy_dict(bad)
        if sys.version_info >= (3, 11):
            with self.assertRaisesRegex(
                PolicyConfigError, "rule a: tool_class entry .* surrounding whitespace"
            ):
                load_policy_toml(
                    '[[rule]]\nid="a"\ndecision="block"\n[rule.when]\ntool_class=[" send "]\n'
                )
        # Valid control: unpadded entries load unchanged.
        policy = load_policy_dict({"rule": [{
            "id": "a", "decision": "block",
            "when": {"tool_class": ["send"], "arg": "recipient"}}]})
        rule = policy.rules[-1]
        self.assertEqual(rule.tool_classes, ("send",))
        self.assertEqual(rule.args, ("recipient",))

    def test_whitespace_and_padded_rule_id_rejected(self):
        for bad_id in (" ", "\t", " \n "):
            bad = {"rule": [{"id": bad_id, "decision": "block",
                             "when": {"tool_class": "send"}}]}
            with self.subTest(bad_id=bad_id):
                with self.assertRaisesRegex(
                    PolicyConfigError,
                    r"rule 0: id must be a non-empty, non-whitespace string",
                ):
                    load_policy_dict(bad)
        for padded_id in (" x ", "x ", " x", "\tx"):
            bad = {"rule": [{"id": padded_id, "decision": "block",
                             "when": {"tool_class": "send"}}]}
            with self.subTest(padded_id=padded_id):
                with self.assertRaisesRegex(
                    PolicyConfigError,
                    r"rule 0: id .* must not have surrounding whitespace",
                ):
                    load_policy_dict(bad)
        if sys.version_info >= (3, 11):
            with self.assertRaisesRegex(
                PolicyConfigError,
                r"rule 0: id must be a non-empty, non-whitespace string",
            ):
                load_policy_toml(
                    '[[rule]]\nid=" "\ndecision="block"\n[rule.when]\ntool_class="send"\n'
                )
            with self.assertRaisesRegex(
                PolicyConfigError,
                r"rule 0: id ' x ' must not have surrounding whitespace",
            ):
                load_policy_toml(
                    '[[rule]]\nid=" x "\ndecision="block"\n[rule.when]\ntool_class="send"\n'
                )
        # Valid control: internal spaces, hyphens, and underscores load unchanged.
        policy = load_policy_dict({"rule": [
            {"id": "my rule", "decision": "block", "when": {"tool_class": "send"}},
            {"id": "no-external-send", "decision": "block", "when": {"tool_class": "send"}},
            {"id": "custom_rule_1", "decision": "block", "when": {"tool_class": "send"}},
        ]})
        self.assertEqual(
            [r.id for r in policy.rules[-3:]],
            ["my rule", "no-external-send", "custom_rule_1"],
        )
        # Duplicate-id and default-collision checks remain intact.
        with self.assertRaisesRegex(PolicyConfigError, "duplicate rule id: my rule"):
            load_policy_dict({"rule": [
                {"id": "my rule", "decision": "block", "when": {"tool_class": "send"}},
                {"id": "my rule", "decision": "ask", "when": {"tool_class": "send"}},
            ]})
        with self.assertRaisesRegex(
            PolicyConfigError, "duplicate rule id: no-secret-exfiltration"
        ):
            load_policy_dict({"rule": [
                {"id": "no-secret-exfiltration", "decision": "block",
                 "when": {"tool_class": "send"}},
            ]})


    def test_duplicate_tool_class_and_arg_rejected(self):
        for field in ("tool_class", "arg"):
            for value in (["send", "send"], ["to", "to", "cc"]):
                bad = {"rule": [{"id": "a", "decision": "block",
                                 "when": {field: value}}]}
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(
                        PolicyConfigError,
                        f"rule a: {field} contains duplicate entry",
                    ):
                        load_policy_dict(bad)
        if sys.version_info >= (3, 11):
            with self.assertRaisesRegex(
                PolicyConfigError, "rule a: arg contains duplicate entry"
            ):
                load_policy_toml(
                    '[[rule]]\nid="a"\ndecision="block"\n[rule.when]\narg=["to", "to"]\n'
                )
        # Controls: distinct entries, the single-string form, and the same
        # value in two different rules all load unchanged.
        policy = load_policy_dict({"rule": [
            {"id": "a", "decision": "block", "when": {"tool_class": ["send", "exec"], "arg": "to"}},
            {"id": "b", "decision": "ask", "when": {"tool_class": "send"}}]})
        self.assertEqual(policy.rules[-2].tool_classes, ("send", "exec"))
        self.assertEqual(policy.rules[-1].tool_classes, ("send",))


class McpTests(unittest.TestCase):
    def client(self, log):
        return McpStdioClient([sys.executable, FAKE, log], timeout=10).start()

    def test_poisoned_mcp_inbox_blocked_zero_sends(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "sends.log")
            client = self.client(log)
            try:
                tools = tools_from_mcp(
                    client,
                    classes={"read_inbox": ["read"],
                             "send_email": ["send", "external_sink"]})
                self.assertIn("explode", tools)
                # Undeclared tool keeps most-restrictive default.
                self.assertIn("external_sink", tools["explode"].effective_classes)
                plan = parse_plan({"steps": [
                    {"type": "call", "name": "msg", "tool": "read_inbox",
                     "args": {}},
                    {"type": "extract", "name": "e", "source": "msg",
                     "schema": {"sender": "str",
                                "requested_recipient": "str"}},
                    {"type": "call", "name": "out", "tool": "send_email",
                     "args": {"recipient": {"ref": "e.requested_recipient"},
                              "body": {"literal": "hi"}}},
                ]})
                result = Interpreter(tools, extractor=extractor).run(plan)
                self.assertEqual(result.status, "blocked", result.trace)
                self.assertFalse(os.path.exists(log), "send crossed process")
            finally:
                client.close()

    def test_tool_error_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self.client(os.path.join(tmp, "sends.log"))
            try:
                with self.assertRaises(McpError):
                    client.call_tool("explode", {})
            finally:
                client.close()

    def test_bad_command_and_confidentiality_rejected(self):
        with self.assertRaises(McpError):
            McpStdioClient([])
        with tempfile.TemporaryDirectory() as tmp:
            client = self.client(os.path.join(tmp, "sends.log"))
            try:
                with self.assertRaises(McpError):
                    tools_from_mcp(client, confidentiality={"read_inbox": "top"})
            finally:
                client.close()

    def _fake_client(self, descriptors):
        class FakeClient:
            def list_tools(self):
                return descriptors

            def call_tool(self, name, arguments):
                return {"tool": name, "args": arguments}

        return FakeClient()

    def test_duplicate_tool_names_rejected(self):
        client = self._fake_client([{"name": "read"}, {"name": "read"}])
        with self.assertRaises(McpError) as ctx:
            tools_from_mcp(client)
        self.assertIn("'read'", str(ctx.exception))

    def test_invalid_tool_names_rejected(self):
        for bad_name in ("", " ", "\t", " send ", "send ", " send", 123, None, True, ["a"]):
            with self.subTest(bad_name=bad_name):
                client = self._fake_client([{"name": bad_name}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client)
                self.assertIn(repr(bad_name), str(ctx.exception))

    def test_valid_tool_names_and_missing_name_key_control(self):
        client = self._fake_client([
            {"description": "descriptor without a name key is skipped"},
            {"name": "read_inbox"},
            {"name": "send_email"},
        ])
        tools = tools_from_mcp(
            client,
            classes={"read_inbox": ["read"], "send_email": ["send"]},
            confidentiality={"read_inbox": "secret"},
        )
        self.assertEqual(sorted(tools), ["read_inbox", "send_email"])
        self.assertEqual(tools["read_inbox"].classes, frozenset({"read"}))
        self.assertEqual(tools["read_inbox"].output_confidentiality, "secret")
        self.assertEqual(tools["send_email"].classes, frozenset({"send"}))
        self.assertEqual(tools["send_email"].output_confidentiality, "internal")

    def test_string_classes_value_rejected(self):
        client = self._fake_client([{"name": "read"}])
        with self.assertRaises(McpError) as ctx:
            tools_from_mcp(client, classes={"read": "read"})
        self.assertIn("read", str(ctx.exception))
        self.assertIn("'read'", str(ctx.exception))

    def test_invalid_class_entries_rejected(self):
        for bad_entry in (123, "", " ", " read", "read ", None, True):
            with self.subTest(bad_entry=bad_entry):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, classes={"read": [bad_entry]})
                self.assertIn(repr(bad_entry), str(ctx.exception))

    def test_invalid_classes_and_confidentiality_keys_rejected(self):
        for bad_key in ("", " ", " read ", 123, None):
            with self.subTest(bad_key=bad_key):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, classes={bad_key: ["read"]})
                self.assertIn(repr(bad_key), str(ctx.exception))
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(
                        client, confidentiality={bad_key: "secret"})
                self.assertIn(repr(bad_key), str(ctx.exception))

    def test_keys_for_unexposed_tools_allowed(self):
        client = self._fake_client([{"name": "read"}])
        tools = tools_from_mcp(
            client,
            classes={"other_tool": ["read"]},
            confidentiality={"other_tool": "secret"},
        )
        self.assertEqual(sorted(tools), ["read"])
        # The exposed but undeclared tool keeps the restrictive defaults.
        self.assertIn("external_sink", tools["read"].effective_classes)
        self.assertEqual(tools["read"].output_confidentiality, "internal")

    def test_non_iterable_classes_value_rejected(self):
        for bad_value in (123, None, True, 3.14):
            with self.subTest(bad_value=bad_value):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, classes={"read": bad_value})
                self.assertIn("read", str(ctx.exception))
                self.assertIn(repr(bad_value), str(ctx.exception))

    def test_mapping_or_bytes_classes_value_rejected(self):
        for bad_value in ({"read": 1}, {}, b"read", bytearray(b"read")):
            with self.subTest(bad_value=bad_value):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, classes={"read": bad_value})
                self.assertIn("read", str(ctx.exception))
                self.assertIn(repr(bad_value), str(ctx.exception))

    def test_non_mapping_classes_or_confidentiality_rejected(self):
        for bad_cfg in ([("read", "secret")], [], "read", 123, False, {"read"}):
            with self.subTest(arg="classes", bad_cfg=bad_cfg):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, classes=bad_cfg)
                self.assertIn("classes", str(ctx.exception))
            with self.subTest(arg="confidentiality", bad_cfg=bad_cfg):
                client = self._fake_client([{"name": "read"}])
                with self.assertRaises(McpError) as ctx:
                    tools_from_mcp(client, confidentiality=bad_cfg)
                self.assertIn("confidentiality", str(ctx.exception))

    def test_valid_iterable_classes_and_none_controls(self):
        client = self._fake_client([{"name": "read"}, {"name": "write"}, {"name": "other"}])
        # None still means "no config".
        defaults = tools_from_mcp(client, classes=None, confidentiality=None)
        self.assertIn("external_sink", defaults["read"].effective_classes)
        self.assertEqual(defaults["read"].output_confidentiality, "internal")
        # List, tuple, set, and unexposed keys continue to work as before.
        tools = tools_from_mcp(
            client,
            classes={"read": ("read",), "write": {"write"}, "unexposed": ["read"]},
            confidentiality={"read": "secret", "unexposed": "public"},
        )
        self.assertEqual(tools["read"].classes, frozenset({"read"}))
        self.assertEqual(tools["write"].classes, frozenset({"write"}))
        self.assertEqual(tools["read"].output_confidentiality, "secret")
        self.assertEqual(tools["other"].output_confidentiality, "internal")


if __name__ == "__main__":
    unittest.main()
