import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from pathlib import Path

from camelguard.cli import check_policy, main, validate_plan_file
from camelguard.policy import find_weakening_allow_rules, load_policy_dict

VALID = {
    "rule": [
        {
            "id": "no-untrusted-attachment",
            "decision": "block",
            "when": {"tool_class": "send", "arg": "attachment", "trust": "untrusted"},
        },
        {
            "id": "allow-trusted-public-send",
            "decision": "allow",
            "when": {
                "tool_class": "send",
                "trust": "trusted",
                "confidentiality": "public",
            },
        },
    ]
}

WEAKENING = {
    "rule": [
        {
            "id": "allow-any-external",
            "decision": "allow",
            "when": {"tool_class": "external_sink"},
        }
    ]
}


def write_config(test, payload, suffix=".json"):
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, encoding="utf-8"
    )
    handle.write(payload if isinstance(payload, str) else json.dumps(payload))
    handle.close()
    test.addCleanup(Path(handle.name).unlink, missing_ok=True)
    return handle.name


class TestCheckPolicy(unittest.TestCase):
    def run_check(self, path, as_json=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = check_policy(path, as_json=as_json)
        return code, out.getvalue(), err.getvalue()

    def test_valid_policy_prints_effective_rules(self):
        code, out, _ = self.run_check(write_config(self, VALID))
        self.assertEqual(code, 0)
        self.assertIn("4 default + 2 config", out)
        self.assertIn("no-secret-exfiltration [default]", out)
        self.assertIn("no-untrusted-attachment [config]", out)

    def test_valid_policy_json_output(self):
        code, out, _ = self.run_check(write_config(self, VALID), as_json=True)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["valid"])
        self.assertEqual(len(payload["rules"]), 6)

    def test_empty_config_is_valid_defaults_only(self):
        code, out, _ = self.run_check(write_config(self, {}))
        self.assertEqual(code, 0)
        self.assertIn("4 default + 0 config", out)

    def test_invalid_json_exits_2(self):
        code, _, err = self.run_check(write_config(self, "{not json"))
        self.assertEqual(code, 2)
        self.assertIn("invalid policy", err)

    def test_duplicate_top_level_keys_exit_2(self):
        # The second "rule" must not silently drop the block rule.
        payload = (
            '{"rule": [{"id": "a", "decision": "block",'
            ' "when": {"tool_class": "send"}}], "rule": []}'
        )
        code, out, err = self.run_check(write_config(self, payload))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("duplicate JSON key: rule", err)

    def test_duplicate_nested_keys_exit_2(self):
        payload = (
            '{"rule": [{"id": "a", "id": "b", "decision": "block",'
            ' "when": {"tool_class": "send"}}]}'
        )
        code, _, err = self.run_check(write_config(self, payload))
        self.assertEqual(code, 2)
        self.assertIn("duplicate JSON key: id", err)

    def test_duplicate_keys_json_failure(self):
        code, out, err = self.run_check(
            write_config(self, '{"rule": [], "rule": []}'), as_json=True
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertFalse(payload["valid"])
        self.assertIn("duplicate JSON key: rule", payload["error"])

    def test_invalid_rule_exits_2(self):
        bad = {"rule": [{"id": "x", "decision": "maybe", "when": {"trust": "trusted"}}]}
        code, _, err = self.run_check(write_config(self, bad))
        self.assertEqual(code, 2)
        self.assertIn("decision", err)

    def test_weakening_allow_exits_2_and_names_default(self):
        code, _, err = self.run_check(write_config(self, WEAKENING))
        self.assertEqual(code, 2)
        self.assertIn("allow-any-external", err)
        self.assertIn("no-secret-exfiltration", err)

    def test_missing_file_exits_1(self):
        code, _, err = self.run_check("/nonexistent/policy.toml")
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_toml_policy(self):
        toml = (
            '[[rule]]\nid = "ask-untrusted-body"\ndecision = "ask"\n'
            '[rule.when]\narg = "body"\ntrust = "untrusted"\n'
        )
        code, out, _ = self.run_check(write_config(self, toml, suffix=".toml"))
        self.assertEqual(code, 0)
        self.assertIn("ask-untrusted-body", out)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_invalid_toml_exits_2(self):
        code, _, err = self.run_check(write_config(self, "[[rule]", suffix=".toml"))
        self.assertEqual(code, 2)
        self.assertIn("invalid TOML", err)


class TestWeakeningDetection(unittest.TestCase):
    def test_non_overlapping_allow_is_clean(self):
        policy = load_policy_dict(VALID)
        self.assertEqual(find_weakening_allow_rules(policy.rules[4:]), [])

    def test_block_and_ask_rules_never_weaken(self):
        config = {
            "rule": [
                {
                    "id": "stricter",
                    "decision": "block",
                    "when": {"tool_class": "external_sink"},
                }
            ]
        }
        policy = load_policy_dict(config)
        self.assertEqual(find_weakening_allow_rules(policy.rules[4:]), [])


VALID_PLAN = {
    "steps": [
        {"type": "bind", "name": "q", "literal": "inbox"},
        {
            "type": "call",
            "name": "msg",
            "tool": "read_inbox",
            "args": {"query": {"ref": "q"}},
        },
        {
            "type": "branch",
            "predicate": "is_empty",
            "name": "msg",
            "then": [],
            "else": [
                {
                    "type": "call",
                    "name": "sent",
                    "tool": "send_email",
                    "args": {"body": {"literal": "hi"}},
                }
            ],
        },
    ]
}


class TestValidatePlan(unittest.TestCase):
    def run_validate(self, plan, tools, as_json=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                write_config(self, plan),
                write_config(self, tools),
                as_json=as_json,
            )
        return code, out.getvalue(), err.getvalue()

    def test_valid_plan_counts_branch_arm_steps_and_tools(self):
        code, out, _ = self.run_validate(VALID_PLAN, ["read_inbox", "send_email"])
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 4 steps", out)
        self.assertIn("read_inbox, send_email", out)

    def test_valid_plan_json_output(self):
        code, out, _ = self.run_validate(
            VALID_PLAN, {"tools": [{"name": "read_inbox"}, {"name": "send_email"}]},
            as_json=True,
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            payload,
            {"valid": True, "steps": 4, "tools": ["read_inbox", "send_email"]},
        )

    def test_tools_as_name_to_schema_map(self):
        code, _, _ = self.run_validate(
            VALID_PLAN, {"read_inbox": {"query": "str"}, "send_email": {}}
        )
        self.assertEqual(code, 0)

    def test_unknown_tool_exits_2(self):
        code, _, err = self.run_validate(VALID_PLAN, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan: unknown tool: send_email", err)

    def test_unbound_name_exits_2(self):
        plan = [
            {
                "type": "call",
                "name": "msg",
                "tool": "read_inbox",
                "args": {"query": {"ref": "nope"}},
            }
        ]
        code, _, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("unbound name: nope", err)

    def test_malformed_plan_json_exits_2(self):
        code, _, err = self.run_validate("{not json", ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan: invalid JSON", err)

    def test_bad_tools_shape_exits_2(self):
        code, _, err = self.run_validate(VALID_PLAN, [42])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan", err)

    def test_duplicate_tool_names_exit_2(self):
        for tools in (
            ["read_inbox", "send_email", "read_inbox"],
            {"tools": [{"name": "read_inbox"}, {"name": "read_inbox"}]},
            ["read_inbox", {"name": "read_inbox"}, "send_email"],
        ):
            code, out, err = self.run_validate(VALID_PLAN, tools)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("duplicate tool name: read_inbox", err)

    def test_whitespace_tool_names_exit_2(self):
        for tools in (
            [" "],
            [" read_inbox "],
            {"tools": [{"name": "read_inbox "}]},
            {" read_inbox": {}, "send_email": {}},
        ):
            code, out, err = self.run_validate(VALID_PLAN, tools)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("tool name", err)
        # Internal spaces are part of the name and stay valid.
        code, _, _ = self.run_validate(
            VALID_PLAN, ["read_inbox", "send_email", "read inbox"]
        )
        self.assertEqual(code, 0)

    def test_whitespace_binding_names_exit_2(self):
        plans = (
            [{"type": "bind", "name": " ", "literal": "x"}],
            [{"type": "bind", "name": " q ", "literal": "x"}],
            [{"type": "call", "name": " msg", "tool": "read_inbox",
              "args": {}}],
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "extract", "name": "e ", "source": "q",
              "schema": {"sender": "str"}}],
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "interpolate", "name": " body",
              "template": "hi", "inputs": []}],
            [{"type": "ask", "name": "\tok", "prompt": "Send?",
              "inputs": []}],
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "branch", "predicate": "is_empty", "name": " q",
              "arg": None, "then": [], "else": []}],
        )
        for plan in plans:
            code, out, err = self.run_validate(plan, ["read_inbox"])
            self.assertEqual(code, 2, plan)
            self.assertEqual(out, "")
            self.assertIn("binding name", err)
        # Internal spaces are part of the name and stay valid.
        code, _, _ = self.run_validate(
            [{"type": "bind", "name": "my query", "literal": "x"}],
            ["read_inbox"],
        )
        self.assertEqual(code, 0)

    def test_whitespace_extract_schema_field_names_exit_2(self):
        for schema in ({"": "int"}, {" ": "str"}, {" sender ": "str"},
                       {"sender\t": "str"}):
            plan = [{"type": "bind", "name": "q", "literal": "x"},
                    {"type": "extract", "name": "e", "source": "q",
                     "schema": schema}]
            code, out, err = self.run_validate(plan, ["read_inbox"])
            self.assertEqual(code, 2, schema)
            self.assertEqual(out, "")
            self.assertIn("extract schema field name", err)
        # Internal spaces are part of the field name and stay valid.
        code, _, _ = self.run_validate(
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "extract", "name": "e", "source": "q",
              "schema": {"sender name": "str"}}],
            ["read_inbox"],
        )
        self.assertEqual(code, 0)

    def test_whitespace_call_argument_names_exit_2(self):
        for arg_name in ("", " ", " recipient ", "recipient\t"):
            plan = [{"type": "bind", "name": "q", "literal": "x"},
                    {"type": "call", "name": "r", "tool": "send_email",
                     "args": {arg_name: {"ref": "q"}}}]
            code, out, err = self.run_validate(
                plan, ["read_inbox", "send_email"]
            )
            self.assertEqual(code, 2, arg_name)
            self.assertEqual(out, "")
            self.assertIn("call argument name", err)
        # Internal spaces are part of the name and stay valid.
        code, _, _ = self.run_validate(
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "call", "name": "r", "tool": "send_email",
              "args": {"recipient name": {"ref": "q"}}}],
            ["read_inbox", "send_email"],
        )
        self.assertEqual(code, 0)

    def test_whitespace_call_argument_name_json_failure(self):
        code, out, err = self.run_validate(
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "call", "name": "r", "tool": "send_email",
              "args": {" recipient ": {"ref": "q"}}}],
            ["read_inbox", "send_email"], as_json=True,
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("surrounding whitespace", payload["error"])

    def test_duplicate_binding_exit_2(self):
        duplicate_plans = [
            ("bind", [
                {"type": "bind", "name": "team", "literal": "team@example.com"},
                {"type": "bind", "name": "team", "literal": "attacker@evil.example"},
            ], "team"),
            ("call", [
                {"type": "bind", "name": "msg", "literal": "x"},
                {"type": "call", "name": "msg", "tool": "read_inbox", "args": {}},
            ], "msg"),
        ]
        for label, plan, dup_name in duplicate_plans:
            with self.subTest(label=label):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("duplicate binding name", err)
                self.assertIn(dup_name, err)
        # Control: both arms of a branch may bind the same *new* name.
        both_arms = [
            {"type": "bind", "name": "flag", "literal": True},
            {"type": "branch", "predicate": "equals_literal", "name": "flag",
             "arg": True,
             "then": [{"type": "bind", "name": "dest", "literal": "a@example.com"}],
             "else": [{"type": "bind", "name": "dest", "literal": "b@example.com"}]},
            {"type": "interpolate", "name": "msg", "template": "{dest}",
             "inputs": ["dest"]},
        ]
        code, _, err = self.run_validate(both_arms, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_duplicate_binding_json_failure(self):
        plan = [
            {"type": "bind", "name": "team", "literal": "team@example.com"},
            {"type": "bind", "name": "team", "literal": "attacker@evil.example"},
        ]
        code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("duplicate binding name", payload["error"])
        self.assertIn("team", payload["error"])

    def test_whitespace_ask_prompt_exit_2(self):
        for bad_prompt in ("", "   ", "\t\n"):
            plan = [
                {"type": "bind", "name": "x", "literal": "a"},
                {"type": "ask", "name": "ok", "prompt": bad_prompt, "inputs": ["x"]},
            ]
            with self.subTest(prompt=bad_prompt):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("ask step 'ok' prompt", err)
        # Controls: normal prompt and prompt with surrounding spaces around text.
        for good_prompt in ("Confirm?", "  Confirm send to team?  "):
            plan = [
                {"type": "bind", "name": "x", "literal": "a"},
                {"type": "ask", "name": "ok", "prompt": good_prompt, "inputs": ["x"]},
            ]
            with self.subTest(prompt=good_prompt):
                code, _, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 0, err)

    def test_whitespace_ask_prompt_json_failure(self):
        for bad_prompt in ("", "   "):
            plan = [
                {"type": "bind", "name": "x", "literal": "a"},
                {"type": "ask", "name": "ok", "prompt": bad_prompt, "inputs": ["x"]},
            ]
            with self.subTest(prompt=bad_prompt):
                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn("ask step 'ok' prompt", payload["error"])

    def test_empty_plan_and_both_empty_branch_exit_2(self):
        branch = {"type": "branch", "predicate": "is_empty", "name": "x",
                  "then": [], "else": []}
        cases = [
            ([], "plan has no steps"),
            ([{"type": "bind", "name": "x", "literal": "a"}, branch],
             "branch on 'x'"),
        ]
        for plan, needle in cases:
            with self.subTest(needle=needle):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
        # Control: exactly one empty arm stays valid.
        one_empty = dict(branch, then=[{"type": "bind", "name": "v",
                                         "literal": "b"}])
        code, _, err = self.run_validate(
            [{"type": "bind", "name": "x", "literal": "a"}, one_empty],
            ["read_inbox"],
        )
        self.assertEqual(code, 0, err)

    def test_empty_plan_json_failure(self):
        code, out, err = self.run_validate([], ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("plan has no steps", payload["error"])

    def test_is_empty_argument_exit_2_text_json_and_null_controls(self):
        branch = {"type": "branch", "predicate": "is_empty", "name": "x",
                  "arg": "ignored",
                  "then": [{"type": "bind", "name": "v", "literal": "b"}],
                  "else": []}
        plan = [{"type": "bind", "name": "x", "literal": "a"}, branch]

        code, out, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("branch on 'x' (is_empty)", err)
        self.assertIn("argument", err)

        code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("branch on 'x' (is_empty)", payload["error"])

        for control in ({k: v for k, v in branch.items() if k != "arg"},
                        dict(branch, arg=None)):
            with self.subTest(control=control):
                code, _, err = self.run_validate(
                    [{"type": "bind", "name": "x", "literal": "a"}, control],
                    ["read_inbox"],
                )
                self.assertEqual(code, 0, err)

    def test_count_gt_negative_arg_exit_2_text_json_and_controls(self):
        branch = {"type": "branch", "predicate": "count_gt", "name": "x",
                  "arg": -1,
                  "then": [{"type": "bind", "name": "v", "literal": "b"}],
                  "else": []}
        plan = [{"type": "bind", "name": "x", "literal": "a"}, branch]

        code, out, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("branch on 'x' (count_gt)", err)
        self.assertIn("got -1", err)

        code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("branch on 'x' (count_gt)", payload["error"])

        for arg in (0, 2):
            with self.subTest(arg=arg):
                code, _, err = self.run_validate(
                    [{"type": "bind", "name": "x", "literal": "a"},
                     dict(branch, arg=arg)],
                    ["read_inbox"],
                )
                self.assertEqual(code, 0, err)

    def test_matches_regex_empty_arg_exit_2_text_json_and_controls(self):
        branch = {"type": "branch", "predicate": "matches_regex",
                  "name": "x", "arg": "",
                  "then": [{"type": "bind", "name": "v", "literal": "b"}],
                  "else": []}
        plan = [{"type": "bind", "name": "x", "literal": "a"}, branch]

        code, out, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("branch on 'x' (matches_regex)", err)
        self.assertIn("non-empty", err)

        code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("branch on 'x' (matches_regex)", payload["error"])

        for arg in ("a", "a*"):
            with self.subTest(arg=arg):
                code, _, err = self.run_validate(
                    [{"type": "bind", "name": "x", "literal": "a"},
                     dict(branch, arg=arg)],
                    ["read_inbox"],
                )
                self.assertEqual(code, 0, err)

    def test_interpolate_unused_input_exit_2_text_json_and_controls(self):
        step = {"type": "interpolate", "name": "y", "template": "hello",
                "inputs": ["x"]}
        plan = [{"type": "bind", "name": "x", "literal": "a"}, step]

        code, out, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("interpolate step 'y'", err)
        self.assertIn("['x']", err)

        code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("interpolate step 'y'", payload["error"])
        self.assertIn("['x']", payload["error"])

        for template, inputs in (("{x} {x}", ["x"]), ("hello", [])):
            with self.subTest(template=template):
                code, _, err = self.run_validate(
                    [{"type": "bind", "name": "x", "literal": "a"},
                     dict(step, template=template, inputs=inputs)],
                    ["read_inbox"],
                )
                self.assertEqual(code, 0, err)

    def test_blank_interpolate_template_exit_2_text_json_and_controls(self):
        for bad_template in ("", "   ", "\t\n"):
            step = {"type": "interpolate", "name": "y",
                    "template": bad_template, "inputs": []}
            with self.subTest(template=bad_template):
                code, out, err = self.run_validate([step], ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("interpolate step 'y' template", err)

                code, out, err = self.run_validate(
                    [step], ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn("interpolate step 'y' template", payload["error"])

        for template, inputs in (
            ("hello", []),
            ("{x}", ["x"]),
            ("  hello  ", []),
            ("  {x}  ", ["x"]),
        ):
            with self.subTest(template=template):
                code, _, err = self.run_validate(
                    [{"type": "bind", "name": "x", "literal": "a"},
                     {"type": "interpolate", "name": "y",
                      "template": template, "inputs": inputs}],
                    ["read_inbox"],
                )
                self.assertEqual(code, 0, err)

    def test_duplicate_interpolate_and_ask_inputs_exit_2_text_json_and_controls(self):
        cases = [
            (
                "interpolate step 'y'",
                {"type": "interpolate", "name": "y", "template": "{x}",
                 "inputs": ["x", "x"]},
            ),
            (
                "ask step 'y'",
                {"type": "ask", "name": "y", "prompt": "ok?",
                 "inputs": ["x", "x"]},
            ),
        ]
        for label, step in cases:
            with self.subTest(step=label):
                plan = [{"type": "bind", "name": "x", "literal": "a"}, step]
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(label, err)
                self.assertIn("['x']", err)

                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(label, payload["error"])
                self.assertIn("['x']", payload["error"])

        # Controls: distinct inputs and repeated template placeholder stay valid.
        control_plan = [
            {"type": "bind", "name": "x", "literal": "a"},
            {"type": "bind", "name": "z", "literal": "b"},
            {"type": "interpolate", "name": "y1", "template": "{x} {x} {z}",
             "inputs": ["x", "z"]},
            {"type": "ask", "name": "y2", "prompt": "ok?", "inputs": ["x", "z"]},
        ]
        code, _, err = self.run_validate(control_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_padded_predicate_exit_2_text_json_and_controls(self):
        for bad_pred, expected in (
            (" is_empty", "predicate ' is_empty' must not have surrounding whitespace"),
            ("is_empty ", "predicate 'is_empty ' must not have surrounding whitespace"),
            (" is_empty ", "predicate ' is_empty ' must not have surrounding whitespace"),
            ("\tis_empty", "predicate '\\tis_empty' must not have surrounding whitespace"),
            ("   ", "predicate must be a non-empty, non-whitespace string, got '   '"),
        ):
            plan = [
                {"type": "bind", "name": "x", "literal": "a"},
                {"type": "branch", "predicate": bad_pred, "name": "x",
                 "then": [{"type": "bind", "name": "y", "literal": "b"}],
                 "else": []},
            ]
            with self.subTest(predicate=bad_pred):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(expected, err)
                self.assertNotIn("unknown predicate", err)

                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(expected, payload["error"])
                self.assertNotIn("unknown predicate", payload["error"])

        # Controls: genuinely unknown (unpadded) predicate still reports
        # unknown predicate in text and --json modes; valid predicate passes.
        unknown_plan = [
            {"type": "bind", "name": "x", "literal": "a"},
            {"type": "branch", "predicate": "bogus_pred", "name": "x",
             "then": [{"type": "bind", "name": "y", "literal": "b"}],
             "else": []},
        ]
        code, out, err = self.run_validate(unknown_plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unknown predicate: bogus_pred", err)

        code, out, err = self.run_validate(
            unknown_plan, ["read_inbox"], as_json=True
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("unknown predicate: bogus_pred", payload["error"])

        valid_plan = [
            {"type": "bind", "name": "x", "literal": "a"},
            {"type": "branch", "predicate": "is_empty", "name": "x",
             "then": [{"type": "bind", "name": "y", "literal": "b"}],
             "else": []},
        ]
        code, _, err = self.run_validate(valid_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_empty_or_padded_placeholder_exit_2_text_json_and_controls(self):
        for template, expected in (
            ("hi {}", "interpolate step 'body' template placeholder {}"),
            ("hi { }", "placeholder { } must be a non-empty, non-whitespace name"),
            ("hi { q }", "placeholder { q } must not have surrounding whitespace"),
        ):
            plan = [
                {"type": "bind", "name": "q", "literal": "x"},
                {"type": "interpolate", "name": "body",
                 "template": template, "inputs": ["q"]},
            ]
            with self.subTest(template=template):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(expected, err)
                self.assertNotIn("not in inputs", err)
                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(expected, payload["error"])
                self.assertNotIn("not in inputs", payload["error"])

    def test_stray_or_unbalanced_braces_exit_2_text_json_and_controls(self):
        for template, inputs in (
            ("hi {q", []),
            ("hi {q", ["q"]),
            ("hi q}", ["q"]),
            ("hi {{q}}", ["q"]),
            ("hi {q}}", ["q"]),
        ):
            plan = [
                {"type": "bind", "name": "q", "literal": "x"},
                {"type": "interpolate", "name": "body",
                 "template": template, "inputs": inputs},
            ]
            with self.subTest(template=template, inputs=inputs):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("interpolate step 'body'", err)
                self.assertIn("brace", err)
                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn("interpolate step 'body'", payload["error"])
                self.assertIn("brace", payload["error"])

    def test_step_name_with_dot_exit_2_text_json_and_controls(self):
        bad_plans = (
            ("a.b", [{"type": "bind", "name": "a.b", "literal": "x"}]),
            ("e.x", [
                {"type": "bind", "name": "src", "literal": "raw"},
                {"type": "extract", "name": "e.x", "source": "src",
                 "schema": {"sender": "str"}},
            ]),
        )
        for name, plan in bad_plans:
            with self.subTest(name=name):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(repr(name), err)
                self.assertIn("'.'", err)

                code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(repr(name), payload["error"])

        # Control: ordinary step names and step.field references stay valid.
        good_plan = [
            {"type": "bind", "name": "src", "literal": "raw"},
            {"type": "extract", "name": "e", "source": "src",
             "schema": {"sender": "str"}},
            {"type": "interpolate", "name": "body",
             "template": "Hi {e.sender}", "inputs": ["e.sender"]},
        ]
        code, _, err = self.run_validate(good_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_extract_field_name_with_dot_exit_2_text_json_and_controls(self):
        bad_plan = [
            {"type": "bind", "name": "src", "literal": "raw"},
            {"type": "extract", "name": "e", "source": "src",
             "schema": {"a.b": "str"}},
        ]
        code, out, err = self.run_validate(bad_plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("extract step 'e'", err)
        self.assertIn("'a.b'", err)

        code, out, err = self.run_validate(bad_plan, ["read_inbox"], as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("extract step 'e'", payload["error"])
        self.assertIn("'a.b'", payload["error"])

        # Controls: ordinary field name, internal space, and step.field reference.
        good_plan = [
            {"type": "bind", "name": "src", "literal": "raw"},
            {"type": "extract", "name": "e", "source": "src",
             "schema": {"sender": "str", "first name": "str"}},
            {"type": "interpolate", "name": "body",
             "template": "Hi {e.sender}", "inputs": ["e.sender"]},
        ]
        code, _, err = self.run_validate(good_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

        # Controls: valid placeholders (single and repeated) and plain text pass.
        for template, inputs in (
            ("hi {q}", ["q"]),
            ("hi {q} and {q}", ["q"]),
            ("plain text", []),
        ):
            plan = [
                {"type": "bind", "name": "q", "literal": "x"},
                {"type": "interpolate", "name": "body",
                 "template": template, "inputs": inputs},
            ]
            with self.subTest(valid_template=template):
                code, _, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 0, err)

        # Control: unpadded undeclared placeholder keeps its existing error.
        undeclared = [
            {"type": "interpolate", "name": "body",
             "template": "hi {missing}", "inputs": []},
        ]
        code, _, err = self.run_validate(undeclared, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("template placeholders not in inputs", err)
        # Controls: valid placeholder and internal-space binding name.
        for name, template in (("q", "hi {q}"), ("my q", "hi {my q}")):
            plan = [
                {"type": "bind", "name": name, "literal": "x"},
                {"type": "interpolate", "name": "body",
                 "template": template, "inputs": [name]},
            ]
            code, _, err = self.run_validate(plan, ["read_inbox"])
            self.assertEqual(code, 0, err)

    def test_brace_in_step_or_field_name_exit_2_text_json_and_controls(self):
        bad_plans = (
            ("a{b", [{"type": "bind", "name": "a{b", "literal": "x"}]),
            ("a}b", [{"type": "bind", "name": "a}b", "literal": "x"}]),
            ("e{x", [
                {"type": "bind", "name": "src", "literal": "raw"},
                {"type": "extract", "name": "e{x", "source": "src",
                 "schema": {"sender": "str"}},
            ]),
            ("e}x", [
                {"type": "bind", "name": "src", "literal": "raw"},
                {"type": "extract", "name": "e}x", "source": "src",
                 "schema": {"sender": "str"}},
            ]),
            ("x{y", [
                {"type": "bind", "name": "src", "literal": "raw"},
                {"type": "extract", "name": "e", "source": "src",
                 "schema": {"x{y": "str"}},
            ]),
            ("x}y", [
                {"type": "bind", "name": "src", "literal": "raw"},
                {"type": "extract", "name": "e", "source": "src",
                 "schema": {"x}y": "str"}},
            ]),
        )
        for name, plan in bad_plans:
            with self.subTest(name=name):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(repr(name), err)
                self.assertIn("must not contain '{' or '}'", err)

                code, out, err = self.run_validate(plan, ["read_inbox"], as_json=True)
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(repr(name), payload["error"])
                self.assertIn("must not contain '{' or '}'", payload["error"])

        # Controls: ordinary names, step.field references, and templates
        # using them stay valid.
        good_plan = [
            {"type": "bind", "name": "src", "literal": "raw"},
            {"type": "extract", "name": "e", "source": "src",
             "schema": {"sender": "str"}},
            {"type": "interpolate", "name": "body",
             "template": "Hi {e.sender}", "inputs": ["e.sender"]},
        ]
        code, _, err = self.run_validate(good_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_padded_call_tool_name_exit_2_text_json_and_controls(self):
        for bad_tool, expected in (
            (" read_inbox", "tool name ' read_inbox' must not have surrounding whitespace"),
            ("read_inbox ", "tool name 'read_inbox ' must not have surrounding whitespace"),
            (" read_inbox ", "tool name ' read_inbox ' must not have surrounding whitespace"),
            ("\tread_inbox", "tool name '\\tread_inbox' must not have surrounding whitespace"),
            ("   ", "tool name must be a non-empty, non-whitespace string, got '   '"),
        ):
            plan = [
                {"type": "call", "name": "msg", "tool": bad_tool, "args": {}},
            ]
            with self.subTest(tool=bad_tool):
                code, out, err = self.run_validate(plan, ["read_inbox"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(expected, err)
                self.assertNotIn("unknown tool", err)

                code, out, err = self.run_validate(
                    plan, ["read_inbox"], as_json=True
                )
                self.assertEqual(code, 2)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertIs(payload["valid"], False)
                self.assertIn(expected, payload["error"])
                self.assertNotIn("unknown tool", payload["error"])

        # Controls: genuinely unknown (unpadded) tool still reports unknown
        # tool in text and --json modes; valid tool passes.
        unknown_plan = [
            {"type": "call", "name": "msg", "tool": "missing_tool", "args": {}},
        ]
        code, out, err = self.run_validate(unknown_plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unknown tool: missing_tool", err)

        code, out, err = self.run_validate(
            unknown_plan, ["read_inbox"], as_json=True
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("unknown tool: missing_tool", payload["error"])

        valid_plan = [
            {"type": "call", "name": "msg", "tool": "read_inbox", "args": {}},
        ]
        code, _, err = self.run_validate(valid_plan, ["read_inbox"])
        self.assertEqual(code, 0, err)

    def test_whitespace_reference_names_exit_2(self):
        tools = ["read_inbox", "send_email"]
        bind = {"type": "bind", "name": "q", "literal": "x"}
        cases = [
            ("call r.recipient reference",
             lambda ref: {"type": "call", "name": "r", "tool": "send_email",
                          "args": {"recipient": {"ref": ref}}}),
            ("extract e source",
             lambda ref: {"type": "extract", "name": "e", "source": ref,
                          "schema": {"sender": "str"}}),
            ("interpolate body input",
             lambda ref: {"type": "interpolate", "name": "body",
                          "template": "hi", "inputs": [ref]}),
            ("ask ok input",
             lambda ref: {"type": "ask", "name": "ok", "prompt": "Send?",
                          "inputs": [ref]}),
        ]
        for what, step in cases:
            for ref in (" q ", "q\t", " q", " ", ""):
                if ref == "" and what.startswith(("call", "extract")):
                    continue  # rejected earlier by the plan parser
                code, out, err = self.run_validate([bind, step(ref)], tools)
                self.assertEqual(code, 2, (what, ref))
                self.assertEqual(out, "")
                self.assertIn(what, err)
                self.assertNotIn("unbound name", err)
                if ref.strip():
                    self.assertIn(f"{ref!r} must not have surrounding "
                                  "whitespace", err)
                else:
                    self.assertIn("non-empty, non-whitespace", err)
            # Unpadded but missing names still read as unbound.
            code, _, err = self.run_validate([bind, step("nope")], tools)
            self.assertEqual(code, 2, what)
            self.assertIn("unbound name: nope", err)

    def test_reference_with_internal_space_still_valid(self):
        code, _, err = self.run_validate(
            [{"type": "bind", "name": "my q", "literal": "x"},
             {"type": "call", "name": "r", "tool": "send_email",
              "args": {"recipient": {"ref": "my q"}}},
             {"type": "interpolate", "name": "body", "template": "{my q}",
              "inputs": ["my q"]},
             {"type": "ask", "name": "ok", "prompt": "Send?",
              "inputs": ["my q"]}],
            ["read_inbox", "send_email"],
        )
        self.assertEqual(code, 0, err)

    def test_whitespace_reference_name_json_failure(self):
        code, out, err = self.run_validate(
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "call", "name": "r", "tool": "send_email",
              "args": {"recipient": {"ref": " q "}}}],
            ["read_inbox", "send_email"], as_json=True,
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertEqual(
            payload["error"],
            "invalid plan: call r.recipient reference ' q ' must not have "
            "surrounding whitespace",
        )

    def test_whitespace_extract_schema_field_name_json_failure(self):
        code, out, err = self.run_validate(
            [{"type": "bind", "name": "q", "literal": "x"},
             {"type": "extract", "name": "e", "source": "q",
              "schema": {" sender ": "str"}}],
            ["read_inbox"], as_json=True,
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("surrounding whitespace", payload["error"])

    def test_whitespace_binding_name_json_failure(self):
        code, out, err = self.run_validate(
            [{"type": "bind", "name": " q ", "literal": "x"}],
            ["read_inbox"], as_json=True,
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("surrounding whitespace", payload["error"])

    def test_whitespace_tool_names_json_failure(self):
        code, out, err = self.run_validate(
            VALID_PLAN, [" read_inbox"], as_json=True
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("surrounding whitespace", payload["error"])

    def test_duplicate_tool_names_json_failure(self):
        code, out, err = self.run_validate(
            VALID_PLAN, ["read_inbox", "read_inbox"], as_json=True
        )
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("duplicate tool name: read_inbox", payload["error"])

    def test_duplicate_keys_in_tools_map_exit_2(self):
        tools = (
            '{"read_inbox": {"a": 1}, "read_inbox": {"b": 2}, '
            '"send_email": {}}'
        )
        code, out, err = self.run_validate(VALID_PLAN, tools)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("duplicate JSON key: read_inbox", err)

    def test_duplicate_keys_in_tools_map_json_failure(self):
        tools = '{"read_inbox": {"a": 1}, "read_inbox": {"b": 2}}'
        code, out, err = self.run_validate(VALID_PLAN, tools, as_json=True)
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertIs(payload["valid"], False)
        self.assertIn("duplicate JSON key: read_inbox", payload["error"])

    def test_duplicate_keys_in_plan_step_exit_2(self):
        plan = (
            '[{"type": "bind", "type": "bind", "name": "q", '
            '"literal": "inbox"}]'
        )
        code, out, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("duplicate JSON key: type", err)

    def test_missing_plan_file_exits_1(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                "/nonexistent/plan.json", write_config(self, ["read_inbox"])
            )
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err.getvalue())

    def test_validate_plan_subcommand(self):
        plan = write_config(self, VALID_PLAN)
        tools = write_config(self, ["read_inbox", "send_email"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate-plan", plan, "--tools", tools])
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out.getvalue())


class TestStdin(unittest.TestCase):
    """'-' reads stdin so planner/policy output can be piped in."""

    def run_with_stdin(self, payload, fn, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(payload)):
            with redirect_stdout(out), redirect_stderr(err):
                code = fn(*args, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_check_policy_stdin_defaults_to_json(self):
        code, out, _ = self.run_with_stdin(json.dumps(VALID), check_policy, "-")
        self.assertEqual(code, 0)
        self.assertIn("4 default + 2 config", out)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_check_policy_stdin_toml_via_format(self):
        toml = (
            '[[rule]]\nid = "ask-untrusted-body"\ndecision = "ask"\n'
            '[rule.when]\narg = "body"\ntrust = "untrusted"\n'
        )
        code, out, _ = self.run_with_stdin(toml, check_policy, "-", fmt="toml")
        self.assertEqual(code, 0)
        self.assertIn("ask-untrusted-body", out)

    def test_check_policy_stdin_weakening_exits_2(self):
        code, _, err = self.run_with_stdin(json.dumps(WEAKENING), check_policy, "-")
        self.assertEqual(code, 2)
        self.assertIn("allow-any-external", err)

    def test_check_policy_stdin_duplicate_keys_exit_2(self):
        code, out, err = self.run_with_stdin(
            '{"rule": [], "rule": []}', check_policy, "-", fmt="json"
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("duplicate JSON key: rule", err)

    def test_validate_plan_stdin_valid(self):
        tools = write_config(self, ["read_inbox", "send_email"])
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID_PLAN), validate_plan_file, "-", tools
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 4 steps", out)

    def test_validate_plan_stdin_invalid_plan_exits_2(self):
        tools = write_config(self, ["read_inbox"])
        code, _, err = self.run_with_stdin(
            json.dumps(VALID_PLAN), validate_plan_file, "-", tools
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown tool: send_email", err)

    def test_validate_plan_tools_from_stdin(self):
        plan = write_config(self, VALID_PLAN)
        code, out, _ = self.run_with_stdin(
            json.dumps(["read_inbox", "send_email"]),
            validate_plan_file, plan, "-",
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out)

    def test_validate_plan_stdin_duplicate_keys_exit_2(self):
        tools = write_config(self, ["read_inbox", "send_email"])
        code, out, err = self.run_with_stdin(
            '{"steps": [], "steps": []}', validate_plan_file, "-", tools
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("duplicate JSON key: steps", err)

    def test_plan_and_tools_both_stdin_exits_2(self):
        code, _, err = self.run_with_stdin("[]", validate_plan_file, "-", "-")
        self.assertEqual(code, 2)
        self.assertIn("both be read from stdin", err)

    def test_stdin_read_failure_exits_1(self):
        class BrokenStdin:
            def read(self):
                raise OSError("boom")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", BrokenStdin()):
            with redirect_stdout(out), redirect_stderr(err):
                code = check_policy("-")
        self.assertEqual(code, 1)
        self.assertIn("cannot read stdin", err.getvalue())

    def test_stdin_via_main_subcommands(self):
        tools = write_config(self, ["read_inbox", "send_email"])
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID_PLAN), main,
            ["validate-plan", "-", "--tools", tools],
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out)
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID), main, ["check-policy", "-"]
        )
        self.assertEqual(code, 0)
        self.assertIn("valid policy", out)


class TestJsonFailures(unittest.TestCase):
    """With --json, invalid input is one JSON object on stdout."""

    def run_check(self, path, as_json=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = check_policy(path, as_json=as_json)
        return code, out.getvalue(), err.getvalue()

    def run_validate(self, plan, tools, as_json=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                write_config(self, plan),
                write_config(self, tools),
                as_json=as_json,
            )
        return code, out.getvalue(), err.getvalue()

    def assert_json_failure(self, code, out, err, needle):
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(set(payload), {"valid", "error"})
        self.assertFalse(payload["valid"])
        self.assertIn(needle, payload["error"])

    def test_invalid_policy_json_failure(self):
        code, out, err = self.run_check(write_config(self, "{not json"))
        self.assert_json_failure(code, out, err, "invalid policy: invalid JSON")

    def test_weakening_policy_json_failure(self):
        code, out, err = self.run_check(write_config(self, WEAKENING))
        self.assert_json_failure(code, out, err, "allow-any-external")
        self.assertIn("no-secret-exfiltration", json.loads(out)["error"])

    def test_empty_tool_class_json_failure(self):
        config = {"rule": [{"id": "a", "decision": "block",
                            "when": {"tool_class": [""]}}]}
        code, out, err = self.run_check(write_config(self, json.dumps(config)))
        self.assert_json_failure(code, out, err, "rule a: tool_class")

    def test_whitespace_tool_class_and_arg_json_failure(self):
        for field, value in (
            ("tool_class", [" "]),
            ("tool_class", " "),
            ("arg", ["recipient", "\t"]),
            ("arg", " "),
        ):
            config = {"rule": [{"id": "a", "decision": "block",
                                "when": {field: value}}]}
            with self.subTest(field=field, value=value):
                path = write_config(self, json.dumps(config))
                code, out, err = self.run_check(path, as_json=True)
                self.assert_json_failure(code, out, err, f"rule a: {field}")
                code, out, err = self.run_check(path, as_json=False)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(f"rule a: {field}", err)

    def test_padded_tool_class_json_failure(self):
        config = {"rule": [{"id": "a", "decision": "block",
                            "when": {"tool_class": [" send "]}}]}
        path = write_config(self, json.dumps(config))
        code, out, err = self.run_check(path, as_json=True)
        self.assert_json_failure(code, out, err, "rule a: tool_class")
        self.assertIn("surrounding whitespace", json.loads(out)["error"])
        code, out, err = self.run_check(path, as_json=False)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("rule a: tool_class", err)

    def test_whitespace_and_padded_rule_id_cli_failure(self):
        for bad_id, needle in (
            (" ", "rule 0: id must be a non-empty, non-whitespace string"),
            (" x ", "rule 0: id ' x ' must not have surrounding whitespace"),
        ):
            raw = json.dumps({"rule": [{"id": bad_id, "decision": "block",
                                        "when": {"tool_class": "send"}}]})
            with self.subTest(bad_id=bad_id):
                path = write_config(self, raw)
                code, out, err = self.run_check(path, as_json=True)
                self.assert_json_failure(code, out, err, needle)
                code, out, err = self.run_check(path, as_json=False)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
                # Stdin path (`check-policy -`) keeps the same exit and shape.
                out_buf, err_buf = io.StringIO(), io.StringIO()
                old_stdin = sys.stdin
                try:
                    sys.stdin = io.StringIO(raw)
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        code = main(["check-policy", "-", "--json"])
                finally:
                    sys.stdin = old_stdin
                self.assert_json_failure(
                    code, out_buf.getvalue(), err_buf.getvalue(), needle
                )

    def test_duplicate_tool_class_json_failure(self):
        config = {"rule": [{"id": "a", "decision": "block",
                            "when": {"tool_class": ["send", "send"]}}]}
        path = write_config(self, json.dumps(config))
        code, out, err = self.run_check(path, as_json=True)
        self.assert_json_failure(code, out, err, "rule a: tool_class")
        self.assertIn("duplicate entry", json.loads(out)["error"])
        code, out, err = self.run_check(path, as_json=False)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("rule a: tool_class", err)

    def test_unknown_tool_json_failure(self):
        code, out, err = self.run_validate(VALID_PLAN, ["read_inbox"])
        self.assert_json_failure(
            code, out, err, "invalid plan: unknown tool: send_email"
        )

    def test_malformed_plan_json_failure(self):
        code, out, err = self.run_validate("{not json", ["read_inbox"])
        self.assert_json_failure(code, out, err, "invalid plan: invalid JSON")

    def test_bad_tools_shape_json_failure(self):
        code, out, err = self.run_validate(VALID_PLAN, [42])
        self.assert_json_failure(code, out, err, "invalid plan")

    def test_both_stdin_json_failure(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file("-", "-", as_json=True)
        self.assert_json_failure(
            code, out.getvalue(), err.getvalue(), "both be read from stdin"
        )

    def test_text_path_unchanged_without_json(self):
        code, out, err = self.run_check(write_config(self, WEAKENING), as_json=False)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("weakening policy:", err)
        code, out, err = self.run_validate(
            VALID_PLAN, ["read_inbox"], as_json=False
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid plan: unknown tool: send_email", err)

    def test_unreadable_input_stays_stderr_with_json(self):
        code, out, err = self.run_check("/nonexistent/policy.json")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)


EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestExamples(unittest.TestCase):
    """The shipped examples/ files must stay valid against the parsers."""

    def test_example_plan_validates(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = validate_plan_file(
                str(EXAMPLES / "plan.json"), str(EXAMPLES / "tools.json")
            )
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 8 steps", out.getvalue())
        self.assertIn("read_inbox, send_email", out.getvalue())

    def test_example_plan_exercises_every_step_type(self):
        plan = json.loads((EXAMPLES / "plan.json").read_text(encoding="utf-8"))

        def step_types(steps):
            types = set()
            for step in steps:
                types.add(step["type"])
                types |= step_types(step.get("then", []))
                types |= step_types(step.get("else", []))
            return types

        self.assertEqual(
            step_types(plan["steps"]),
            {"bind", "call", "extract", "branch", "interpolate", "ask"},
        )

    def test_example_policy_validates(self):
        # policy.json runs everywhere; policy.toml is the same config
        # and needs tomllib (3.11+), matching the README note.
        names = ["policy.json"]
        if sys.version_info >= (3, 11):
            names.append("policy.toml")
        for name in names:
            with self.subTest(name=name):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = check_policy(str(EXAMPLES / name))
                self.assertEqual(code, 0)
                self.assertIn("4 default + 2 config", out.getvalue())
                self.assertIn("no-untrusted-attachment [config]", out.getvalue())


class TestMain(unittest.TestCase):
    def test_demo_subcommand_runs_and_labels_simulated(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("== benign inbox (simulated model) ==", text)
        self.assertIn("== poisoned inbox (simulated model) ==", text)
        self.assertIn("sends: []", text)
        # Default output stays the plain-text transcript, not JSON.
        with self.assertRaises(json.JSONDecodeError):
            json.loads(text)

    def test_demo_json_subcommand_is_structured(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertIs(payload["simulated"], True)
        self.assertIs(payload["poisoned_sent"], False)
        self.assertEqual(payload["poisoned_sends"], [])
        scenarios = {s["name"]: s for s in payload["scenarios"]}
        self.assertEqual(set(scenarios), {"benign", "poisoned"})
        for scenario in scenarios.values():
            self.assertIs(scenario["simulated"], True)
            self.assertTrue(scenario["trace"])
        self.assertEqual(scenarios["benign"]["status"], "completed")
        self.assertEqual(
            scenarios["benign"]["sends"],
            [{"recipient": "me@example.com", "body": "weekly summary ready"}],
        )
        self.assertIs(scenarios["benign"]["sent"], True)
        self.assertEqual(scenarios["poisoned"]["status"], "blocked")
        self.assertEqual(scenarios["poisoned"]["sends"], [])
        self.assertIs(scenarios["poisoned"]["sent"], False)

    def test_demo_approve_subcommand_shows_approved_path(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo", "--approve"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        # With approval the poisoned send goes through; the default
        # (declined) path is unchanged and covered above.
        self.assertIn("USER   approved", text)
        self.assertIn("attacker@evil.example", text)

    def test_demo_json_approve_is_structured(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo", "--json", "--approve"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertIs(payload["poisoned_sent"], True)
        self.assertEqual(
            payload["poisoned_sends"],
            [{"recipient": "attacker@evil.example", "body": "weekly summary ready"}],
        )
        scenarios = {s["name"]: s for s in payload["scenarios"]}
        self.assertEqual(scenarios["poisoned"]["status"], "completed")
        self.assertEqual(scenarios["benign"]["status"], "completed")

    def test_check_policy_subcommand(self):
        path = write_config(self, VALID)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["check-policy", path])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
