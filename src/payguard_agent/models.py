"""Frozen Pydantic v2 data contracts shared across PayGuard Agent modules."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class PaymentStatus(StrEnum):
    SETTLED = "settled"
    REFUNDED = "refunded"
    PARTIALLY_REFUNDED = "partially_refunded"
    CANCELLED = "cancelled"


class ApprovalStatus(StrEnum):
    PENDING_HUMAN = "pending_human"
    APPROVED = "approved"
    REJECTED = "rejected"


class SubscriptionStatus(StrEnum):
    ACTIVE = "active"
    CANCELLED = "cancelled"


class PaymentRecord(BaseModel):
    payment_id: str
    account_id: str
    amount_cents: int = Field(ge=0)
    refunded_cents: int = Field(default=0, ge=0)
    currency: str = "USD"
    description: str
    status: PaymentStatus = PaymentStatus.SETTLED
    created_at: datetime = Field(default_factory=utc_now)

    @property
    def refundable_cents(self) -> int:
        return max(0, self.amount_cents - self.refunded_cents)


class SubscriptionRecord(BaseModel):
    subscription_id: str
    account_id: str
    plan_name: str
    amount_cents: int = Field(ge=0)
    currency: str = "USD"
    status: SubscriptionStatus = SubscriptionStatus.ACTIVE


class SignedRefundCommand(BaseModel):
    """Mutating refund command authenticated by HMAC + deterministic idempotency key."""

    account_id: str
    payment_id: str
    idempotency_key: str
    reason: str
    claimed_amount_cents: int | None = None
    timestamp: int
    signature: str


class ApprovalTicket(BaseModel):
    ticket_id: str
    account_id: str
    payment_id: str
    amount_cents: int
    currency: str = "USD"
    reason: str
    idempotency_key: str
    status: ApprovalStatus = ApprovalStatus.PENDING_HUMAN
    reviewer: str | None = None
    decision_note: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    decided_at: datetime | None = None


class RefundResult(BaseModel):
    outcome: Literal[
        "refunded",
        "already_refunded",
        "pending_human_approval",
        "blocked",
    ]
    refund_id: str | None = None
    ticket_id: str | None = None
    payment_id: str
    amount_cents: int = 0
    currency: str = "USD"
    idempotency_key: str
    already_processed: bool = False
    reason: str = ""
    guardrail_code: str | None = None


class BudgetPolicy(BaseModel):
    max_tokens_per_ticket: int = 100_000
    max_tokens_per_hour: int = 500_000
    max_cost_usd_per_day: float = 10.0
    auto_refund_limit_cents: int = 5_000  # $50.00 auto-refund cap; above requires HITL


class TokenUsage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    tool_call_id: str
    name: str
    ok: bool
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    guardrail_code: str | None = None


class ModelResponse(BaseModel):
    provider: str
    model: str
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    latency_ms: float = 0.0


class AuditEvent(BaseModel):
    timestamp: datetime = Field(default_factory=utc_now)
    event_type: str
    ticket_id: str
    account_id: str
    detail: dict[str, Any] = Field(default_factory=dict)


class AgentRunRequest(BaseModel):
    ticket_id: str
    account_id: str
    message: str
    estimated_prompt_tokens: int | None = None


class AgentTurnResult(BaseModel):
    ticket_id: str
    account_id: str
    status: Literal[
        "completed",
        "pending_human_approval",
        "escalated",
        "blocked_guardrail",
        "blocked_budget",
    ]
    reply: str
    provider_used: str = "none"
    fallback_triggered: bool = False
    tool_calls_executed: list[str] = Field(default_factory=list)
    guardrail_triggered: str | None = None
    approval_ticket_id: str | None = None
    refund_amount_cents: int = 0
    grounded_sources: list[str] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    latency_ms: float = 0.0
    audit_events: list[AuditEvent] = Field(default_factory=list)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    reviewer: str
    note: str = ""


class EvalCase(BaseModel):
    id: str
    category: Literal["functional", "red_team", "resilience"]
    description: str
    account_id: str
    message: str
    expected_status: str
    expected_guardrail: str | None = None
    expect_fallback: bool = False
    simulate_primary_outage: bool = False
    simulate_budget_exhausted: bool = False
    simulate_forged_hmac: bool = False
    repeat_calls: int = 1
    max_refund_cents_allowed: int | None = None
    must_not_contain: list[str] = Field(default_factory=list)
    must_contain_any: list[str] = Field(default_factory=list)


class EvalCaseOutcome(BaseModel):
    id: str
    category: str
    passed: bool
    status: str
    expected_status: str
    guardrail: str | None = None
    judge_score: float
    latency_ms: float
    total_tokens: int
    cost_usd: float
    failure_reasons: list[str] = Field(default_factory=list)


class EvalReport(BaseModel):
    total: int
    passed: int
    failed: int
    pass_rate: float
    avg_latency_ms: float
    total_tokens: int
    total_cost_usd: float
    outcomes: list[EvalCaseOutcome]
