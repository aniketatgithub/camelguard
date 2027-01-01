"""MCP stdio transport adapter (newline-delimited JSON-RPC 2.0).

Connects to a user-configured MCP server subprocess and exposes its
tools as camelguard Tools, so the interpreter's plan/policy/tag rules
apply unchanged. The server command comes from the user's own config,
never from tool output, and is executed without a shell.

Classification is the user's call: pass classes/confidentiality per
tool name. Anything undeclared keeps the core default -- most
restrictive class (external_sink + write), internal confidentiality --
until the user classifies it. Tool output is untrusted either way;
that tag is applied by the interpreter, not here.

IFC label interop: if a label-aware server returns `_meta.ifc` (or
`com.github.ifc/labels`) labels, call_tool returns a LabelledResult
and the interpreter joins the label restriction-only -- a server can
raise confidentiality, never mark its output trusted. Passing
ifc_label to call_tool emits the caller's tag as `_meta.ifc` on the
request so a label-aware gateway can propagate it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import json
import queue
import subprocess
import threading

from .core import CONF_ORDER, LabelledResult, Tool
from .ifc import parse_meta_labels, to_meta

PROTOCOL_VERSION = "2024-11-05"


class McpError(RuntimeError):
    """MCP server error, protocol violation, or transport failure."""


class McpStdioClient:
    def __init__(self, command: list, timeout: float = 30.0):
        if not command or not all(isinstance(c, str) for c in command):
            raise McpError("command must be a non-empty list of strings")
        self.command = list(command)
        self.timeout = timeout
        self._proc = None
        self._next_id = 0
        self._lines: queue.Queue = queue.Queue()
        self.server_info = None

    def start(self) -> "McpStdioClient":
        if self._proc is not None:
            return self
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise McpError(f"cannot start MCP server {self.command!r}: {exc}") from exc
        threading.Thread(target=self._reader, daemon=True).start()
        result = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "camelguard", "version": "0.2.0"},
        })
        self.server_info = result.get("serverInfo") if isinstance(result, dict) else None
        self._notify("notifications/initialized", {})
        return self

    def _reader(self) -> None:
        try:
            for line in self._proc.stdout:
                self._lines.put(line)
        except (ValueError, OSError):
            pass
        self._lines.put(None)  # EOF sentinel

    def _send(self, payload: dict) -> None:
        if self._proc is None or self._proc.poll() is not None:
            raise McpError("MCP server is not running")
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def _notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _request(self, method: str, params: dict):
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id,
                    "method": method, "params": params})
        while True:
            try:
                line = self._lines.get(timeout=self.timeout)
            except queue.Empty:
                raise McpError(
                    f"MCP {method}: no response within {self.timeout}s"
                ) from None
            if line is None:
                raise McpError(f"MCP {method}: server closed the connection")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # server log noise on stdout; not a response
            if not isinstance(message, dict) or message.get("id") != request_id:
                continue  # notification or unrelated message
            if "error" in message:
                error = message["error"] or {}
                raise McpError(
                    f"MCP {method} error {error.get('code')}: {error.get('message')}"
                )
            return message.get("result")

    def list_tools(self) -> list:
        """Return the server's tool descriptors (name/description/inputSchema)."""
        tools, cursor = [], None
        while True:
            params = {"cursor": cursor} if cursor else {}
            result = self._request("tools/list", params) or {}
            tools.extend(result.get("tools", []))
            cursor = result.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict, ifc_label=None):
        """Call one tool; return structuredContent, joined text, or content.

        If the server labels the result (`_meta.ifc`), the return is a
        LabelledResult carrying that label for the interpreter to join
        restriction-only. ifc_label (a camelguard.ifc.Label) is emitted
        as `_meta.ifc` on the request.
        """
        params = {"name": name, "arguments": arguments}
        if ifc_label is not None:
            params["_meta"] = to_meta(ifc_label)
        result = self._request("tools/call", params) or {}
        content = result.get("content", [])
        text = "\n".join(
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
        if result.get("isError"):
            raise McpError(f"MCP tool {name} failed: {text or 'no detail'}")
        if "structuredContent" in result:
            data = result["structuredContent"]
        elif text:
            data = text
        else:
            data = content
        label = parse_meta_labels(result.get("_meta"))
        if label is not None:
            return LabelledResult(data=data, trust=label.trust,
                                  confidentiality=label.confidentiality)
        return data

    def close(self) -> None:
        if self._proc is None:
            return
        proc, self._proc = self._proc, None
        try:
            proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        try:
            proc.stdout.close()
        except (OSError, ValueError):
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()


def tools_from_mcp(client: McpStdioClient, classes: dict = None,
                   confidentiality: dict = None) -> dict:
    """Expose an MCP server's tools as camelguard Tools.

    classes: {tool_name: iterable of class names}; undeclared tools
    keep the most-restrictive default. confidentiality:
    {tool_name: "public"|"internal"|"secret"} for tool output;
    default internal. Malformed config -- non-mapping classes or
    confidentiality arguments, non-iterable/string/bytes/mapping
    classes values, empty/padded/non-string class names, or
    empty/padded/non-string keys in either mapping -- raises
    McpError naming the offending argument, tool, value, or key
    instead of raising bare TypeError/AttributeError or being
    silently split, reinterpreted, or ignored. Keys naming tools
    the server does not expose are allowed; shared config is not
    an error.
    """
    if classes is None:
        classes = {}
    elif not isinstance(classes, Mapping):
        raise McpError(
            f"classes must be a mapping of tool names to class names, "
            f"not {type(classes).__name__}: {classes!r}"
        )
    if confidentiality is None:
        confidentiality = {}
    elif not isinstance(confidentiality, Mapping):
        raise McpError(
            f"confidentiality must be a mapping of tool names to levels, "
            f"not {type(confidentiality).__name__}: {confidentiality!r}"
        )
    validated_classes: dict[str, frozenset[str]] = {}
    for key in classes:
        if not isinstance(key, str) or not key or key != key.strip():
            raise McpError(
                f"invalid classes key: {key!r} "
                "(must be a non-empty, unpadded string)"
            )
    for key, declared in classes.items():
        if isinstance(declared, str):
            raise McpError(
                f"classes for {key} must be an iterable of class "
                f"names, not a string: {declared!r}"
            )
        if (isinstance(declared, (bytes, bytearray, Mapping))
                or not isinstance(declared, Iterable)):
            raise McpError(
                f"classes for {key} must be an iterable of class "
                f"names, not {type(declared).__name__}: {declared!r}"
            )
        entries = list(declared)
        for entry in entries:
            if (not isinstance(entry, str) or not entry
                    or entry != entry.strip()):
                raise McpError(
                    f"invalid class name for {key}: {entry!r} "
                    "(must be a non-empty, unpadded string)"
                )
        validated_classes[key] = frozenset(entries)
    for name, conf in confidentiality.items():
        if not isinstance(name, str) or not name or name != name.strip():
            raise McpError(
                f"invalid confidentiality key: {name!r} "
                "(must be a non-empty, unpadded string)"
            )
        if conf not in CONF_ORDER:
            raise McpError(f"bad confidentiality for {name}: {conf!r}")
    tools = {}
    for descriptor in client.list_tools():
        if not isinstance(descriptor, dict) or "name" not in descriptor:
            continue
        name = descriptor["name"]
        if not isinstance(name, str) or not name or name != name.strip():
            raise McpError(
                f"invalid MCP tool name: {name!r} "
                "(must be a non-empty, unpadded string)"
            )
        if name in tools:
            raise McpError(f"duplicate MCP tool name: {name!r}")

        def handler(_name=name, **kwargs):
            return client.call_tool(_name, kwargs)

        declared = validated_classes.get(name)
        tools[name] = Tool(
            name=name,
            handler=handler,
            classes=declared,
            output_confidentiality=confidentiality.get(name, "internal"),
        )
    return tools
