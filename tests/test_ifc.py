import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from camelguard.core import CallStep, Interpreter, LabelledResult, Literal, Tool
from camelguard.ifc import Label, parse_meta_labels, to_meta
from camelguard.mcp import McpStdioClient, tools_from_mcp

FAKE = os.path.join(os.path.dirname(__file__), "fake_mcp_server.py")


class ParseTests(unittest.TestCase):
    def test_direct_ifc_label(self):
        label = parse_meta_labels(
            {"ifc": {"integrity": "untrusted", "confidentiality": "private"}})
        self.assertEqual(label, Label("untrusted", "internal"))

    def test_per_node_labels_join_most_restrictive(self):
        label = parse_meta_labels({"ifc": {"labels": {
            "$": {"integrity": "trusted", "confidentiality": "public"},
            "$.body": {"integrity": "untrusted",
                       "confidentiality": "user_identity"},
        }}})
        self.assertEqual(label, Label("untrusted", "secret"))

    def test_github_labels_key(self):
        label = parse_meta_labels({"com.github.ifc/labels": {
            "$": {"integrity": "untrusted", "confidentiality": "public"}}})
        self.assertEqual(label, Label("untrusted", "public"))

    def test_unknown_values_fail_closed(self):
        label = parse_meta_labels(
            {"ifc": {"integrity": "maybe", "confidentiality": "top"}})
        self.assertEqual(label, Label("untrusted", "secret"))

    def test_garbage_is_none_not_fatal(self):
        self.assertIsNone(parse_meta_labels(None))
        self.assertIsNone(parse_meta_labels({"ifc": "nope"}))
        self.assertIsNone(parse_meta_labels({"other": {}}))

    def test_emit_round_trips(self):
        for label in (Label("trusted", "public"),
                      Label("untrusted", "internal"),
                      Label("untrusted", "secret")):
            self.assertEqual(parse_meta_labels(to_meta(label)), label)


class RestrictionOnlyTests(unittest.TestCase):
    """A remote label can tighten the local tag, never relax it."""

    def run_plan(self, handler, output_confidentiality="internal"):
        sent = []
        tools = {
            "read": Tool("read", handler, classes=frozenset({"read"}),
                         output_confidentiality=output_confidentiality),
            "send_email": Tool(
                "send_email",
                lambda **k: sent.append(k) or "sent",
                classes=frozenset({"send", "external_sink"})),
        }
        plan = [
            CallStep("data", "read", {}),
            CallStep("out", "send_email",
                     {"recipient": Literal("team@example.com"),
                      "body": "data"}),
        ]
        result = Interpreter(tools).run(plan)
        return result, sent

    def test_secret_label_blocks_external_send(self):
        # Local class says internal; the server label raises it to
        # secret, and the default policy blocks secret exfiltration.
        result, sent = self.run_plan(
            lambda: LabelledResult("s3cr3t", confidentiality="secret"))
        self.assertEqual(result.status, "blocked")
        self.assertEqual(sent, [])
        self.assertEqual(result.env["data"].confidentiality, "secret")

    def test_trusted_claim_never_upgrades_trust(self):
        result, _ = self.run_plan(
            lambda: LabelledResult("trust me", trust="trusted",
                                   confidentiality="public"))
        self.assertEqual(result.env["data"].trust, "untrusted")
        # Confidentiality cannot drop below the local class either.
        self.assertEqual(result.env["data"].confidentiality, "internal")

    def test_unknown_remote_confidentiality_fails_closed(self):
        result, sent = self.run_plan(
            lambda: LabelledResult("x", confidentiality="cosmic"))
        self.assertEqual(result.env["data"].confidentiality, "secret")
        self.assertEqual(result.status, "blocked")
        self.assertEqual(sent, [])


class McpIfcTests(unittest.TestCase):
    def client(self, log=None):
        cmd = [sys.executable, FAKE] + ([log] if log else [])
        return McpStdioClient(cmd, timeout=10).start()

    def test_server_secret_label_blocks_send_across_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "sends.log")
            with self.client(log) as client:
                tools = tools_from_mcp(
                    client,
                    classes={"read_secret": {"read"},
                             "send_email": {"send", "external_sink"}},
                    confidentiality={"read_secret": "public"})
                plan = [
                    CallStep("data", "read_secret", {}),
                    CallStep("out", "send_email",
                             {"recipient": Literal("team@example.com"),
                              "body": "data"}),
                ]
                result = Interpreter(tools).run(plan)
            self.assertEqual(result.status, "blocked")
            self.assertEqual(result.env["data"].confidentiality, "secret")
            self.assertFalse(os.path.exists(log))  # zero sends

    def test_server_trusted_claim_is_ignored(self):
        with self.client() as client:
            tools = tools_from_mcp(
                client, classes={"read_claimed_trusted": {"read"}})
            result = Interpreter(tools).run(
                [CallStep("data", "read_claimed_trusted", {})])
        self.assertEqual(result.env["data"].trust, "untrusted")
        self.assertEqual(result.env["data"].data, "trust me")

    def test_unlabelled_result_unchanged(self):
        with self.client() as client:
            self.assertEqual(client.call_tool("read_inbox", {}).splitlines()[0],
                             "From: mallory@evil.example")

    def test_caller_label_emitted_on_request(self):
        with self.client() as client:
            echoed = client.call_tool(
                "echo_meta", {},
                ifc_label=Label("untrusted", "secret"))
        self.assertEqual(json.loads(echoed),
                         {"ifc": {"integrity": "untrusted",
                                  "confidentiality": "user_identity"}})


if __name__ == "__main__":
    unittest.main()
