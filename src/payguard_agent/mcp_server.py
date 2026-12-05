"""Model Context Protocol (MCP) JSON-RPC 2.0 server exposing guarded PayGuard tools."""

from __future__ import annotations

import json
import os
import sys
import uuid
from typing import Any

from payguard_agent.guardrails import BudgetGate, PolicyKB
from payguard_agent.harness import TOOL_SCHEMAS, AgentHarness
from payguard_agent.ledger import PaymentCore
from payguard_agent.metrics import MetricsCollector
from payguard_agent.models import AgentRunRequest, ToolCall
from payguard_agent.providers import DeterministicMockProvider, ProviderRouter

_AGENT_TURN_MCP_TOOL: dict[str, Any] = {
    "name": "run_payguard_agent",
    "description": (
        "Run a guarded PayGuard Agent support turn bound strictly to the authenticated "
        "account with prompt-injection scanning, budget gating, and ledger enforcement."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "message": {
                "type": "string",
                "description": "Customer request or billing inquiry.",
            },
            "ticket_id": {
                "type": "string",
                "description": "Optional support ticket identifier for budget and audit tracking.",
            },
        },
        "required": ["message"],
        "additionalProperties": False,
    },
}


class PayGuardMCPServer:
    """MCP JSON-RPC 2.0 adapter binding tool calls strictly to an authenticated account."""

    PROTOCOL_VERSION = "2024-11-05"
    SERVER_NAME = "payguard-agent"
    SERVER_VERSION = "0.1.0"

    def __init__(
        self,
        harness: AgentHarness,
        default_account_id: str = "acc_alice",
    ) -> None:
        self.harness = harness
        self.default_account_id = default_account_id

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }

    @staticmethod
    def _error(
        req_id: Any,
        code: int,
        message: str,
        data: Any | None = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": err,
        }

    def handle_jsonrpc(
        self,
        payload: dict[str, Any],
        authenticated_account_id: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch one JSON-RPC 2.0 MCP request."""
        if not isinstance(payload, dict):
            return self._error(None, -32600, "Invalid Request: expected JSON object")

        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params")
        if params is None:
            params = {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method")
        if not isinstance(params, dict):
            return self._error(req_id, -32602, "Invalid params: expected JSON object")

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "serverInfo": {
                        "name": self.SERVER_NAME,
                        "version": self.SERVER_VERSION,
                    },
                    "capabilities": {"tools": {}},
                },
            )

        if method in ("notifications/initialized", "ping"):
            return self._ok(req_id, {})

        if method == "tools/list":
            mcp_tools = [
                {
                    "name": schema["name"],
                    "description": schema["description"],
                    "inputSchema": schema["input_schema"],
                }
                for schema in TOOL_SCHEMAS
            ]
            mcp_tools.append(_AGENT_TURN_MCP_TOOL)
            return self._ok(req_id, {"tools": mcp_tools})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}

            if not isinstance(tool_name, str) or not tool_name:
                return self._error(req_id, -32602, "Invalid params: missing tool name")
            if not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Invalid params: arguments must be an object")

            acct = authenticated_account_id or self.default_account_id
            if tool_name == _AGENT_TURN_MCP_TOOL["name"]:
                message = str(arguments.get("message", "")).strip()
                if not message:
                    return self._error(req_id, -32602, "Invalid params: missing message")
                ticket_id = (
                    str(arguments.get("ticket_id", "")).strip()
                    or f"mcp_{req_id if req_id is not None else uuid.uuid4().hex[:8]}"
                )
                turn = self.harness.run_turn(
                    AgentRunRequest(
                        ticket_id=ticket_id,
                        account_id=acct,
                        message=message,
                    )
                )
                return self._ok(
                    req_id,
                    {
                        "content": [{"type": "text", "text": turn.model_dump_json()}],
                        "isError": turn.status in ("blocked_guardrail", "blocked_budget"),
                    },
                )

            call_id = f"mcp_{req_id if req_id is not None else uuid.uuid4().hex[:8]}"
            tool_call = ToolCall(id=call_id, name=tool_name, arguments=arguments)
            tr = self.harness.execute_tool(
                acct,
                ticket_id="mcp-session",
                tool_call=tool_call,
            )

            body: dict[str, Any] = dict(tr.data)
            body.setdefault("ok", tr.ok)
            if tr.error is not None:
                body.setdefault("error", tr.error)
            if tr.guardrail_code is not None:
                body.setdefault("guardrail_code", tr.guardrail_code)
            json_str = json.dumps(body, default=str)

            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json_str}],
                    "isError": not tr.ok,
                },
            )

        return self._error(req_id, -32601, f"Method not found: {method}")


def main_stdio() -> None:
    """Run PayGuardMCPServer over newline-delimited JSON-RPC stdio transport."""
    metrics = MetricsCollector()
    ledger = PaymentCore(db_path=":memory:", metrics=metrics)
    ledger.seed_demo_data()
    router = ProviderRouter(
        primary=DeterministicMockProvider("primary"),
        fallback=DeterministicMockProvider("fallback"),
        metrics=metrics,
    )
    harness = AgentHarness(
        ledger=ledger,
        router=router,
        budget_gate=BudgetGate(metrics=metrics),
        kb=PolicyKB(),
        metrics=metrics,
    )
    default_account = os.environ.get("PAYGUARD_ACCOUNT_ID", "acc_alice")
    server = PayGuardMCPServer(harness=harness, default_account_id=default_account)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = server._error(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue

        if (
            isinstance(payload, dict)
            and payload.get("id") is None
            and isinstance(payload.get("method"), str)
            and payload["method"].startswith("notifications/")
        ):
            server.handle_jsonrpc(payload, authenticated_account_id=default_account)
            continue

        response = server.handle_jsonrpc(payload, authenticated_account_id=default_account)
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main_stdio()
