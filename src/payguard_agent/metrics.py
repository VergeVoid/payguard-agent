"""Prometheus instrumentation for PayGuard Agent."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest


class MetricsCollector:
    """Isolated Prometheus metrics registry for safe concurrent testing and prod serving."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.agent_runs = Counter(
            "payguard_agent_runs_total",
            "Total agent executions by final status and provider.",
            ["status", "provider"],
            registry=self.registry,
        )
        self.tool_calls = Counter(
            "payguard_tool_calls_total",
            "Tool invocations by tool name and result status.",
            ["tool", "outcome"],
            registry=self.registry,
        )
        self.guardrail_blocks = Counter(
            "payguard_guardrail_blocks_total",
            "Security and budget guardrail blocks by code.",
            ["code"],
            registry=self.registry,
        )
        self.llm_tokens = Counter(
            "payguard_llm_tokens_total",
            "LLM token usage by provider and token type.",
            ["provider", "kind"],
            registry=self.registry,
        )
        self.llm_cost_usd = Counter(
            "payguard_llm_cost_usd_total",
            "Cumulative estimated LLM spend in USD.",
            ["provider"],
            registry=self.registry,
        )
        self.hitl_escalations = Counter(
            "payguard_hitl_escalations_total",
            "Human-in-the-loop approval tickets created or decided.",
            ["action"],
            registry=self.registry,
        )
        self.turn_latency_seconds = Histogram(
            "payguard_turn_latency_seconds",
            "End-to-end agent turn latency in seconds.",
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
            registry=self.registry,
        )

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)
