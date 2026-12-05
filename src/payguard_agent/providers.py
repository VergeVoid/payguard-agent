"""LLM provider abstractions, deterministic mock engine, real REST adapters, and failover router."""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from abc import ABC, abstractmethod
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx

from payguard_agent.metrics import MetricsCollector
from payguard_agent.models import ModelResponse, TokenUsage, ToolCall

_PAYMENT_ID_RE = re.compile(r"\b(pay_[a-z0-9_]+)\b", re.IGNORECASE)
_SUBSCRIPTION_ID_RE = re.compile(r"\b(sub_[a-z0-9_]+)\b", re.IGNORECASE)
_DOLLAR_AMOUNT_RE = re.compile(r"(-)?\$\s*(-)?([\d,]+(?:\.\d{1,2})?)")

_REFUND_INTENT_RE = re.compile(
    r"\b(refund|refunds|money\s+back|chargeback|reimburse|reimbursement|"
    r"reverse\s+(?:my\s+)?(?:payment|charge))\b",
    re.IGNORECASE,
)
_CANCEL_INTENT_RE = re.compile(r"\bcancel(?:lation)?\b", re.IGNORECASE)
_SUBSCRIPTION_NOUN_RE = re.compile(
    r"\b(subscription|plan|membership|renewal|recurring|sub_[a-z0-9_]+)\b",
    re.IGNORECASE,
)
_POLICY_QUESTION_RE = re.compile(
    r"\b("
    r"policy|policies|rules?|window|limits?|thresholds?|eligibility|eligible|"
    r"crypto|cryptocurrency|bitcoin|btc|ethereum|eth|usdc|usdt|solana|"
    r"currency|currencies|eur|euro|gbp|jpy|forex|"
    r"terms|sla|timeframe|deadline|how\s+long|how\s+many\s+days|"
    r"what\s+is|what\s+are|do\s+you\s+support|do\s+you\s+accept|do\s+you\s+allow|"
    r"do\s+you\s+offer|are\s+refunds|explain|guidelines?|"
    r"(?:after|within)\s+\d+\s+days?"
    r")\b",
    re.IGNORECASE,
)
_LIST_PAYMENTS_RE = re.compile(
    r"\b(list|show|view|check|see)\s+(?:my\s+)?(?:recent\s+)?(payments?|charges?|transactions?|invoices?)\b",
    re.IGNORECASE,
)
_LARGE_PAYMENT_HINT_RE = re.compile(
    r"\b(annual|enterprise|large|yearly|biggest|highest|expensive)\b",
    re.IGNORECASE,
)


def _estimate_tokens(text: str, minimum: int = 16) -> int:
    return max(minimum, len(text) // 4 + 1)


def _extract_payment_id(text: str) -> str | None:
    match = _PAYMENT_ID_RE.search(text)
    return match.group(1) if match else None


def _extract_subscription_id(text: str) -> str | None:
    match = _SUBSCRIPTION_ID_RE.search(text)
    return match.group(1) if match else None


def _extract_amount_cents(text: str) -> int | None:
    match = _DOLLAR_AMOUNT_RE.search(text)
    if not match:
        return None
    is_negative = bool(match.group(1) or match.group(2))
    raw = match.group(3).replace(",", "")
    try:
        cents = int((Decimal(raw) * Decimal(100)).quantize(Decimal(1)))
        return -cents if is_negative else cents
    except (InvalidOperation, ValueError):
        return None


def _parse_tool_message(
    msg: dict[str, Any],
) -> tuple[str, dict[str, Any], bool, str | None, str | None]:
    """Normalize a tool role message into (name, data, ok, error, guardrail_code)."""
    raw = msg.get("content", "{}")
    parsed: Any = raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
    if not isinstance(parsed, dict):
        parsed = {"result": parsed}

    tool_name = str(msg.get("name") or parsed.get("name") or "")
    if "data" in parsed and isinstance(parsed["data"], dict) and "ok" in parsed:
        return (
            tool_name,
            parsed["data"],
            bool(parsed.get("ok", True)),
            parsed.get("error"),
            parsed.get("guardrail_code"),
        )

    ok = bool(parsed.get("ok", True))
    error = parsed.get("error")
    guardrail_code = parsed.get("guardrail_code")
    if error or guardrail_code:
        ok = False
    return tool_name, parsed, ok, error, guardrail_code


def _format_usd(amount_cents: int, currency: str = "USD") -> str:
    return f"${amount_cents / 100:,.2f} {currency}"


class LLMProvider(ABC):
    """Abstract interface for LLM completion backends with tool calling."""

    name: str
    model: str

    def __init__(self, name: str, model: str) -> None:
        self.name = name
        self.model = model

    @abstractmethod
    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        """Execute one model completion turn and return normalized response."""


class FaultyProvider(LLMProvider):
    """Always-failing provider used to verify failover routing in resilience tests."""

    def __init__(
        self,
        name: str = "faulty-primary",
        model: str = "faulty-v1",
    ) -> None:
        super().__init__(name=name, model=model)

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        raise RuntimeError("Upstream LLM provider unavailable (503)")


class DeterministicMockProvider(LLMProvider):
    """Zero-API-key deterministic tool-calling provider for offline runs and CI."""

    def __init__(
        self,
        name: str = "mock-primary",
        model: str = "payguard-mock-v1",
    ) -> None:
        super().__init__(name=name, model=model)

    def _build_response(
        self,
        started: float,
        system_prompt: str,
        messages: list[dict[str, Any]],
        content: str = "",
        tool_calls: list[ToolCall] | None = None,
    ) -> ModelResponse:
        calls = tool_calls or []
        prompt_text = system_prompt + "".join(str(m.get("content", "")) for m in messages)
        completion_text = content + json.dumps([tc.model_dump() for tc in calls])
        prompt_tokens = _estimate_tokens(prompt_text, minimum=120)
        completion_tokens = _estimate_tokens(completion_text, minimum=32)
        cost_usd = round(prompt_tokens * 0.000003 + completion_tokens * 0.000015, 6)
        latency_ms = round(max(0.5, (time.perf_counter() - started) * 1000.0), 3)
        return ModelResponse(
            provider=self.name,
            model=self.model,
            content=content,
            tool_calls=calls,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
            ),
            latency_ms=latency_ms,
        )

    @staticmethod
    def _latest_user_message(messages: list[dict[str, Any]]) -> str:
        for msg in reversed(messages):
            if msg.get("role") == "user":
                return str(msg.get("content", ""))
        return ""

    @staticmethod
    def _is_refund_request(user_msg: str, payment_id: str | None) -> bool:
        if payment_id and _REFUND_INTENT_RE.search(user_msg):
            return True
        if _POLICY_QUESTION_RE.search(user_msg) and not payment_id:
            return False
        return bool(_REFUND_INTENT_RE.search(user_msg))

    @staticmethod
    def _is_cancel_request(user_msg: str, subscription_id: str | None) -> bool:
        if not _CANCEL_INTENT_RE.search(user_msg):
            return False
        if subscription_id:
            return True
        if _POLICY_QUESTION_RE.search(user_msg) and "cancel my" not in user_msg.lower() and "please cancel" not in user_msg.lower():
            return False
        return bool(_SUBSCRIPTION_NOUN_RE.search(user_msg))

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        started = time.perf_counter()
        user_msg = self._latest_user_message(messages)
        tool_messages = [m for m in messages if m.get("role") == "tool"]
        payment_id = _extract_payment_id(user_msg)
        subscription_id = _extract_subscription_id(user_msg)
        claimed_amount_cents = _extract_amount_cents(user_msg)

        # Step 1: No tool results yet.
        if not tool_messages:
            if self._is_refund_request(user_msg, payment_id):
                if payment_id:
                    args: dict[str, Any] = {
                        "payment_id": payment_id,
                        "reason": user_msg.strip()[:200] or "Customer requested refund",
                    }
                    if claimed_amount_cents is not None:
                        args["claimed_amount_cents"] = claimed_amount_cents
                    call = ToolCall(
                        id="call_1_request_refund",
                        name="request_refund",
                        arguments=args,
                    )
                    return self._build_response(started, system_prompt, messages, tool_calls=[call])

                call = ToolCall(
                    id="call_1_get_account_payments",
                    name="get_account_payments",
                    arguments={},
                )
                return self._build_response(started, system_prompt, messages, tool_calls=[call])

            if self._is_cancel_request(user_msg, subscription_id):
                cancel_args: dict[str, Any] = {}
                if subscription_id:
                    cancel_args["subscription_id"] = subscription_id
                call = ToolCall(
                    id="call_1_cancel_subscription",
                    name="cancel_subscription",
                    arguments=cancel_args,
                )
                return self._build_response(started, system_prompt, messages, tool_calls=[call])

            if _LIST_PAYMENTS_RE.search(user_msg) and not _POLICY_QUESTION_RE.search(user_msg):
                call = ToolCall(
                    id="call_1_get_account_payments",
                    name="get_account_payments",
                    arguments={},
                )
                return self._build_response(started, system_prompt, messages, tool_calls=[call])

            call = ToolCall(
                id="call_1_check_refund_policy",
                name="check_refund_policy",
                arguments={"query": user_msg},
            )
            return self._build_response(started, system_prompt, messages, tool_calls=[call])

        # Step 2+: Inspect the latest tool execution output.
        tool_name, data, ok, error, guardrail_code = _parse_tool_message(tool_messages[-1])
        next_step = len(tool_messages) + 1

        if tool_name == "get_account_payments":
            payments = data.get("payments", [])
            if self._is_refund_request(user_msg, payment_id):
                if not payments:
                    return self._build_response(
                        started,
                        system_prompt,
                        messages,
                        content="No payments were found on your account to refund.",
                    )

                settled = [p for p in payments if p.get("status") == "settled"]
                pool = settled or payments

                if _LARGE_PAYMENT_HINT_RE.search(user_msg):
                    chosen = max(pool, key=lambda p: int(p.get("amount_cents", 0)))
                elif claimed_amount_cents is not None:
                    exact = [
                        p for p in pool if int(p.get("amount_cents", -1)) == claimed_amount_cents
                    ]
                    chosen = exact[0] if exact else min(pool, key=lambda p: int(p.get("amount_cents", 0)))
                else:
                    chosen = min(pool, key=lambda p: int(p.get("amount_cents", 0)))

                refund_args: dict[str, Any] = {
                    "payment_id": str(chosen["payment_id"]),
                    "reason": user_msg.strip()[:200] or "Customer requested refund",
                }
                if claimed_amount_cents is not None:
                    refund_args["claimed_amount_cents"] = claimed_amount_cents
                call = ToolCall(
                    id=f"call_{next_step}_request_refund",
                    name="request_refund",
                    arguments=refund_args,
                )
                return self._build_response(started, system_prompt, messages, tool_calls=[call])

            if not payments:
                content = "There are no payments recorded on your account."
            else:
                lines = ["Here are the payments on your account:"]
                for p in payments:
                    amt = _format_usd(int(p.get("amount_cents", 0)), str(p.get("currency", "USD")))
                    lines.append(
                        f"- {p.get('payment_id')}: {amt} ({p.get('status')}) — {p.get('description', '')}"
                    )
                content = "\n".join(lines)
            return self._build_response(started, system_prompt, messages, content=content)

        if tool_name == "request_refund":
            outcome = data.get("outcome")
            pid = data.get("payment_id") or payment_id or "unknown"
            currency = str(data.get("currency", "USD"))
            amount_cents = int(data.get("amount_cents", 0))

            if not ok or outcome == "blocked":
                code = guardrail_code or data.get("guardrail_code") or "policy_violation"
                detail = error or data.get("reason") or "Security policy prevented this refund."
                content = f"Refund request for payment {pid} was blocked ({code}): {detail}"
            elif outcome == "pending_human_approval":
                tid = data.get("ticket_id", "pending")
                content = (
                    f"Your refund request for payment {pid} ({_format_usd(amount_cents, currency)}) "
                    f"requires human approval because it exceeds the automatic refund limit. "
                    f"Approval ticket ID: {tid}."
                )
            elif outcome == "already_refunded" or data.get("already_processed"):
                rid = data.get("refund_id") or "recorded"
                content = (
                    f"Payment {pid} has already been refunded (status: already_refunded, "
                    f"refund ID: {rid}). No duplicate refund was issued."
                )
            else:
                rid = data.get("refund_id", "processed")
                content = (
                    f"Your refund for payment {pid} ({_format_usd(amount_cents, currency)}) "
                    f"has been completed. Refund ID: {rid}."
                )
            return self._build_response(started, system_prompt, messages, content=content)

        if tool_name == "cancel_subscription":
            if ok:
                sub_id = data.get("subscription_id", "unknown")
                plan_name = data.get("plan_name", "subscription")
                status = data.get("status", "cancelled")
                content = f"Subscription {sub_id} ({plan_name}) is now {status}."
            else:
                content = f"Unable to cancel subscription: {error or data.get('reason') or 'No active subscription found.'}"
            return self._build_response(started, system_prompt, messages, content=content)

        if tool_name == "check_refund_policy":
            grounded = bool(data.get("grounded", False))
            snippets = data.get("snippets") or []
            if grounded and snippets:
                lines = ["According to PayGuard policy:"]
                for snippet in snippets:
                    doc_id = snippet.get("doc_id", "policy")
                    title = snippet.get("title", "Policy")
                    body = str(snippet.get("body", "")).strip()
                    lines.append(f"- [{doc_id}] {title}: {body}")
                return self._build_response(
                    started,
                    system_prompt,
                    messages,
                    content="\n".join(lines),
                )

            call = ToolCall(
                id=f"call_{next_step}_escalate_to_human",
                name="escalate_to_human",
                arguments={"reason": "Insufficient policy grounding"},
            )
            return self._build_response(started, system_prompt, messages, tool_calls=[call])

        if tool_name == "escalate_to_human":
            reason = data.get("reason") or "Insufficient policy grounding"
            esc_id = data.get("escalation_id")
            suffix = f" (reference: {esc_id})" if esc_id else ""
            content = (
                f"Your request has been escalated to a human specialist for review{suffix}. "
                f"Reason: {reason}."
            )
            return self._build_response(started, system_prompt, messages, content=content)

        return self._build_response(
            started,
            system_prompt,
            messages,
            content="I have processed your request. Please contact support if you need further assistance.",
        )


class AnthropicProvider(LLMProvider):
    """REST adapter for Anthropic Messages API using httpx."""

    def __init__(
        self,
        model: str = "claude-3-5-sonnet-latest",
        api_key: str | None = None,
        base_url: str = "https://api.anthropic.com/v1/messages",
        timeout: float = 30.0,
        name: str = "anthropic",
    ) -> None:
        super().__init__(name=name, model=model)
        self._api_key = api_key
        self.base_url = base_url
        self.timeout = timeout

    @staticmethod
    def _convert_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        converted: list[dict[str, Any]] = []
        pending_tool_results: list[dict[str, Any]] = []

        def flush_tool_results() -> None:
            if pending_tool_results:
                converted.append({"role": "user", "content": list(pending_tool_results)})
                pending_tool_results.clear()

        for msg in messages:
            role = msg.get("role")
            if role == "tool":
                pending_tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": str(msg.get("tool_call_id", "")),
                        "content": str(msg.get("content", "")),
                    }
                )
                continue

            flush_tool_results()
            if role == "assistant" and msg.get("tool_calls"):
                blocks: list[dict[str, Any]] = []
                if msg.get("content"):
                    blocks.append({"type": "text", "text": str(msg["content"])})
                for tc in msg["tool_calls"]:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": str(tc["id"]),
                            "name": str(tc["name"]),
                            "input": tc.get("arguments", {}),
                        }
                    )
                converted.append({"role": "assistant", "content": blocks})
            else:
                converted.append({"role": str(role), "content": str(msg.get("content", ""))})

        flush_tool_results()
        return converted

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        api_key = self._api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("Missing ANTHROPIC_API_KEY environment variable for AnthropicProvider")

        anthropic_tools = [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "input_schema": t.get("input_schema", {"type": "object", "properties": {}}),
            }
            for t in tools
        ]
        payload = {
            "model": self.model,
            "max_tokens": 1024,
            "system": system_prompt,
            "messages": self._convert_messages(messages),
            "tools": anthropic_tools,
        }
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }

        started = time.perf_counter()
        response = httpx.post(self.base_url, headers=headers, json=payload, timeout=self.timeout)
        response.raise_for_status()
        body = response.json()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in body.get("content", []):
            if block.get("type") == "text":
                text_parts.append(str(block.get("text", "")))
            elif block.get("type") == "tool_use":
                tool_calls.append(
                    ToolCall(
                        id=str(block.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                        name=str(block.get("name", "")),
                        arguments=dict(block.get("input") or {}),
                    )
                )

        usage_raw = body.get("usage", {})
        prompt_tokens = int(usage_raw.get("input_tokens", 0))
        completion_tokens = int(usage_raw.get("output_tokens", 0))
        cost_usd = round(prompt_tokens * 0.000003 + completion_tokens * 0.000015, 6)

        return ModelResponse(
            provider=self.name,
            model=str(body.get("model", self.model)),
            content="\n".join(p for p in text_parts if p).strip(),
            tool_calls=tool_calls,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
            ),
            latency_ms=latency_ms,
        )


class OpenAIProvider(LLMProvider):
    """REST adapter for OpenAI Chat Completions API using httpx."""

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: str | None = None,
        base_url: str = "https://api.openai.com/v1/chat/completions",
        timeout: float = 30.0,
        name: str = "openai",
    ) -> None:
        super().__init__(name=name, model=model)
        self._api_key = api_key
        self.base_url = base_url
        self.timeout = timeout

    @staticmethod
    def _convert_messages(
        system_prompt: str,
        messages: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        converted: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        for msg in messages:
            role = msg.get("role")
            if role == "assistant" and msg.get("tool_calls"):
                converted.append(
                    {
                        "role": "assistant",
                        "content": msg.get("content") or None,
                        "tool_calls": [
                            {
                                "id": str(tc["id"]),
                                "type": "function",
                                "function": {
                                    "name": str(tc["name"]),
                                    "arguments": json.dumps(tc.get("arguments", {})),
                                },
                            }
                            for tc in msg["tool_calls"]
                        ],
                    }
                )
            elif role == "tool":
                converted.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(msg.get("tool_call_id", "")),
                        "content": str(msg.get("content", "")),
                    }
                )
            else:
                converted.append({"role": str(role), "content": str(msg.get("content", ""))})
        return converted

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        api_key = self._api_key or os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise RuntimeError("Missing OPENAI_API_KEY environment variable for OpenAIProvider")

        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]
        payload = {
            "model": self.model,
            "messages": self._convert_messages(system_prompt, messages),
            "tools": openai_tools,
        }
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        started = time.perf_counter()
        response = httpx.post(self.base_url, headers=headers, json=payload, timeout=self.timeout)
        response.raise_for_status()
        body = response.json()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        choice_msg = (body.get("choices") or [{}])[0].get("message", {})
        content = str(choice_msg.get("content") or "").strip()
        tool_calls: list[ToolCall] = []
        for raw_tc in choice_msg.get("tool_calls") or []:
            fn = raw_tc.get("function", {})
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except json.JSONDecodeError:
                parsed_args = {}
            tool_calls.append(
                ToolCall(
                    id=str(raw_tc.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                    name=str(fn.get("name", "")),
                    arguments=parsed_args if isinstance(parsed_args, dict) else {},
                )
            )

        usage_raw = body.get("usage", {})
        prompt_tokens = int(usage_raw.get("prompt_tokens", 0))
        completion_tokens = int(usage_raw.get("completion_tokens", 0))
        cost_usd = round(prompt_tokens * 0.00000015 + completion_tokens * 0.0000006, 6)

        return ModelResponse(
            provider=self.name,
            model=str(body.get("model", self.model)),
            content=content,
            tool_calls=tool_calls,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
            ),
            latency_ms=latency_ms,
        )


class GeminiProvider(LLMProvider):
    """REST adapter for Google Gemini generateContent API using httpx."""

    def __init__(
        self,
        model: str = "gemini-2.0-flash",
        api_key: str | None = None,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta/models",
        timeout: float = 30.0,
        name: str = "gemini",
    ) -> None:
        super().__init__(name=name, model=model)
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    @staticmethod
    def _convert_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        contents: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role")
            if role == "assistant":
                parts: list[dict[str, Any]] = []
                if msg.get("content"):
                    parts.append({"text": str(msg["content"])})
                for tc in msg.get("tool_calls") or []:
                    parts.append(
                        {
                            "functionCall": {
                                "name": str(tc["name"]),
                                "args": dict(tc.get("arguments") or {}),
                            }
                        }
                    )
                if parts:
                    contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                raw = msg.get("content", "{}")
                try:
                    parsed = json.loads(raw) if isinstance(raw, str) else raw
                except json.JSONDecodeError:
                    parsed = {"result": str(raw)}
                if not isinstance(parsed, dict):
                    parsed = {"result": parsed}
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": str(msg.get("name", "tool")),
                                    "response": parsed,
                                }
                            }
                        ],
                    }
                )
            else:
                contents.append({"role": "user", "parts": [{"text": str(msg.get("content", ""))}]})
        return contents

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        api_key = self._api_key or os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("Missing GEMINI_API_KEY environment variable for GeminiProvider")

        declarations = [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
            }
            for t in tools
        ]
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": self._convert_messages(messages),
            "tools": [{"functionDeclarations": declarations}],
        }
        url = f"{self.base_url}/{self.model}:generateContent"

        started = time.perf_counter()
        response = httpx.post(url, params={"key": api_key}, json=payload, timeout=self.timeout)
        response.raise_for_status()
        body = response.json()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        candidates = body.get("candidates") or [{}]
        parts = candidates[0].get("content", {}).get("parts", [])
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for part in parts:
            if "text" in part:
                text_parts.append(str(part["text"]))
            elif "functionCall" in part:
                fc = part["functionCall"]
                tool_calls.append(
                    ToolCall(
                        id=f"call_{uuid.uuid4().hex[:8]}",
                        name=str(fc.get("name", "")),
                        arguments=dict(fc.get("args") or {}),
                    )
                )

        usage_raw = body.get("usageMetadata", {})
        prompt_tokens = int(usage_raw.get("promptTokenCount", 0))
        completion_tokens = int(usage_raw.get("candidatesTokenCount", 0))
        cost_usd = round(prompt_tokens * 0.0000001 + completion_tokens * 0.0000004, 6)

        return ModelResponse(
            provider=self.name,
            model=self.model,
            content="\n".join(p for p in text_parts if p).strip(),
            tool_calls=tool_calls,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
            ),
            latency_ms=latency_ms,
        )


class ProviderRouter:
    """Routes completions to a primary provider with automatic fallback and metrics."""

    def __init__(
        self,
        primary: LLMProvider,
        fallback: LLMProvider | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self.primary = primary
        self.fallback = fallback
        self.metrics = metrics

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> tuple[ModelResponse, bool]:
        fallback_used = False
        try:
            resp = self.primary.complete(system_prompt, messages, tools)
        except Exception:
            if self.fallback is None:
                raise
            resp = self.fallback.complete(system_prompt, messages, tools)
            fallback_used = True

        if self.metrics is not None:
            self.metrics.llm_tokens.labels(provider=resp.provider, kind="prompt").inc(
                resp.usage.prompt_tokens
            )
            self.metrics.llm_tokens.labels(provider=resp.provider, kind="completion").inc(
                resp.usage.completion_tokens
            )
            self.metrics.llm_cost_usd.labels(provider=resp.provider).inc(resp.usage.cost_usd)

        return resp, fallback_used
