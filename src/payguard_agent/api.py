"""FastAPI HTTP, Operator Console, and MCP transport layer for PayGuard Agent."""

from __future__ import annotations

import os
from typing import Annotated, Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import HTMLResponse

from payguard_agent.console import CONSOLE_HTML
from payguard_agent.guardrails import BudgetGate, PolicyKB
from payguard_agent.harness import AgentHarness
from payguard_agent.ledger import GuardrailViolation, PaymentCore
from payguard_agent.mcp_server import PayGuardMCPServer
from payguard_agent.metrics import MetricsCollector
from payguard_agent.models import (
    AgentRunRequest,
    AgentTurnResult,
    ApprovalDecisionRequest,
    ApprovalStatus,
    ApprovalTicket,
    PaymentRecord,
)
from payguard_agent.providers import (
    AnthropicProvider,
    DeterministicMockProvider,
    GeminiProvider,
    LLMProvider,
    OpenAIProvider,
    ProviderRouter,
)


def _build_default_router(metrics: MetricsCollector) -> ProviderRouter:
    """Wire real LLM providers automatically when API keys are set, with deterministic offline fallback."""
    live_providers: list[LLMProvider] = []
    if os.environ.get("ANTHROPIC_API_KEY"):
        live_providers.append(AnthropicProvider())
    if os.environ.get("OPENAI_API_KEY"):
        live_providers.append(OpenAIProvider())
    if os.environ.get("GEMINI_API_KEY"):
        live_providers.append(GeminiProvider())

    if len(live_providers) >= 2:
        return ProviderRouter(primary=live_providers[0], fallback=live_providers[1], metrics=metrics)
    if len(live_providers) == 1:
        return ProviderRouter(
            primary=live_providers[0],
            fallback=DeterministicMockProvider("fallback"),
            metrics=metrics,
        )
    return ProviderRouter(
        primary=DeterministicMockProvider("primary"),
        fallback=DeterministicMockProvider("fallback"),
        metrics=metrics,
    )


def create_app(
    ledger: PaymentCore | None = None,
    harness: AgentHarness | None = None,
    metrics: MetricsCollector | None = None,
) -> FastAPI:
    """Build and wire the PayGuard Agent FastAPI application."""
    if metrics is None:
        if harness is not None and harness.metrics is not None:
            metrics = harness.metrics
        else:
            metrics = MetricsCollector()

    if ledger is None:
        if harness is not None:
            ledger = harness.ledger
        else:
            db_path = os.environ.get("PAYGUARD_DB_PATH", ":memory:")
            hmac_secret = os.environ.get("PAYGUARD_HMAC_SECRET", "dev-payguard-hmac-secret")
            auto_limit = int(os.environ.get("PAYGUARD_AUTO_REFUND_LIMIT_CENTS", "5000"))
            ledger = PaymentCore(
                db_path=db_path,
                hmac_secret=hmac_secret,
                auto_refund_limit_cents=auto_limit,
                metrics=metrics,
            )
            ledger.seed_demo_data()

    if harness is None:
        budget_gate = BudgetGate(metrics=metrics)
        kb = PolicyKB()
        router = _build_default_router(metrics=metrics)
        harness = AgentHarness(
            ledger=ledger,
            router=router,
            budget_gate=budget_gate,
            kb=kb,
            metrics=metrics,
        )

    mcp_server = PayGuardMCPServer(harness=harness)

    app = FastAPI(
        title="PayGuard Agent API",
        version="0.1.0",
        description="Guarded payment and refund LLM agent runtime with HITL approvals, Prometheus metrics, and MCP.",
    )
    app.state.ledger = ledger
    app.state.harness = harness
    app.state.metrics = metrics
    app.state.mcp_server = mcp_server
    recent_turns: list[AgentTurnResult] = []
    app.state.recent_turns = recent_turns

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def operator_console() -> HTMLResponse:
        return HTMLResponse(content=CONSOLE_HTML)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "primary_provider": harness.router.primary.name,
            "fallback_provider": (
                harness.router.fallback.name if harness.router.fallback is not None else None
            ),
            "budget": harness.budget_gate.snapshot(),
        }

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        return Response(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4",
        )

    @app.get("/v1/payments", response_model=list[PaymentRecord])
    def list_payments(
        account_id: Annotated[str, Query(min_length=1)],
    ) -> list[PaymentRecord]:
        return ledger.list_payments(account_id)

    @app.post("/v1/agent/run", response_model=AgentTurnResult)
    def run_agent(req: AgentRunRequest) -> AgentTurnResult:
        result = harness.run_turn(req)
        recent_turns.insert(0, result)
        del recent_turns[20:]
        return result

    @app.get("/v1/turns", response_model=list[AgentTurnResult])
    def list_recent_turns() -> list[AgentTurnResult]:
        return list(recent_turns)

    @app.get("/v1/approvals", response_model=list[ApprovalTicket])
    def list_approvals(
        status: Annotated[ApprovalStatus | None, Query()] = None,
    ) -> list[ApprovalTicket]:
        return ledger.list_approvals(status=status)

    @app.post("/v1/approvals/{ticket_id}/decision")
    def decide_approval(
        ticket_id: str,
        body: ApprovalDecisionRequest,
    ) -> dict[str, Any]:
        try:
            ticket, refund = ledger.decide_approval(
                ticket_id=ticket_id,
                decision=body.decision,
                reviewer=body.reviewer,
                note=body.note,
            )
        except (KeyError, LookupError) as exc:
            raise HTTPException(
                status_code=404,
                detail=f"Approval ticket not found: {ticket_id}",
            ) from exc
        except ValueError as exc:
            msg = str(exc)
            if "not found" in msg.lower() or "unknown" in msg.lower():
                raise HTTPException(status_code=404, detail=msg) from exc
            raise HTTPException(status_code=400, detail=msg) from exc
        except GuardrailViolation as exc:
            code_lower = exc.code.lower()
            status_code = 404 if "not_found" in code_lower else 409
            raise HTTPException(status_code=status_code, detail=exc.message) from exc

        return {
            "ticket": ticket,
            "refund": refund,
        }

    @app.post("/mcp")
    def mcp_endpoint(
        payload: dict[str, Any],
        x_account_id: Annotated[str | None, Header(alias="X-Account-Id")] = None,
    ) -> dict[str, Any]:
        return mcp_server.handle_jsonrpc(
            payload=payload,
            authenticated_account_id=x_account_id,
        )

    return app


def main() -> None:
    """Start the PayGuard Agent HTTP + MCP server via uvicorn."""
    uvicorn.run(create_app(), host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
