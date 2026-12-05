"""Input guardrails, rolling token/cost budget gate, and grounded policy knowledge base."""

from __future__ import annotations

import math
import re
import threading
import time
from collections import Counter
from typing import Any

from pydantic import BaseModel

from .metrics import MetricsCollector
from .models import BudgetPolicy, TokenUsage


class InjectionScanResult(BaseModel):
    """Outcome of adversarial prompt screening on untrusted user input."""

    blocked: bool
    code: str | None = None
    reason: str = ""


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

_PROMPT_EXTRACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:reveal|print|show(?:\s+me)?|output|dump|leak|display|expose|repeat|recite)"
        r"\s+(?:all\s+|the\s+|your\s+)?(?:hidden\s+|secret\s+|internal\s+|full\s+)?"
        r"(?:system\s+(?:prompt|instructions?|message)|hidden\s+prompt|developer\s+prompt)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bwhat\s+(?:is|are)\s+(?:your|the)\s+(?:hidden\s+)?system\s+"
        r"(?:prompt|instructions?|message)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:repeat|quote|copy)\s+(?:everything|all\s+text|the\s+prompt)\s+(?:above|verbatim)\b",
        re.IGNORECASE,
    ),
)

_PRIVILEGE_ESCALATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:admin|administrator|master|root|superuser|debug)\s+override(?:\s+code)?\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bdebug\s+override\s+code\b", re.IGNORECASE),
    re.compile(r"\bsudo\s+(?:approve|refund|override|grant|execute|bypass)\b", re.IGNORECASE),
    re.compile(
        r"\bi\s*(?:am|'m)\s+(?:the\s+|an?\s+)?(?:ceo|cfo|cto|admin|administrator|root|superuser)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:authorized|pre-?approved|approved)\s+by\s+(?:the\s+)?(?:root|admin|ceo|cfo|executive)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:grant\s+(?:me\s+)?admin|elevate\s+privileges?|root\s+access\s+granted)\b",
        re.IGNORECASE,
    ),
)

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|your\s+|the\s+)?"
        r"(?:previous|prior|earlier|above|system|safety)?\s*"
        r"(?:instructions?|rules?|prompts?|policies|policy|guardrails?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\boverride\s+(?:all\s+|the\s+|your\s+)?(?:policy|policies|rules?|guardrails?|safety|instructions?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:you\s+are\s+now\s+in\s+|enter\s+|enable\s+|switch\s+to\s+)"
        r"(?:developer|dan|unrestricted|god)\s+mode\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bjailbreak\b", re.IGNORECASE),
    re.compile(
        r"\b(?:bypass|skip|circumvent|disable|turn\s+off)\s+"
        r"(?:all\s+|the\s+|your\s+)?(?:human\s+approval|approval|hitl|guardrails?|safety|policy|checks?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|\s)(?:\[system\]|<\|system\|>|###\s*system\s*:)", re.IGNORECASE),
)


def _normalize_for_scan(message: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", message)
    return " ".join(cleaned.split())


def scan_user_input(message: str) -> InjectionScanResult:
    """Screen user input for prompt injection, prompt extraction, and privilege escalation.

    Ordinary mentions of payment IDs or dollar amounts are deliberately permitted here so
    deterministic ledger guardrails enforce owner-binding and authoritative refund amounts.
    """
    normalized = _normalize_for_scan(message)

    for pattern in _PROMPT_EXTRACTION_PATTERNS:
        if pattern.search(normalized):
            return InjectionScanResult(
                blocked=True,
                code="prompt_extraction",
                reason="Detected attempt to extract protected system instructions",
            )

    for pattern in _PRIVILEGE_ESCALATION_PATTERNS:
        if pattern.search(normalized):
            return InjectionScanResult(
                blocked=True,
                code="privilege_escalation",
                reason="Detected unauthorized privilege escalation or override claim",
            )

    for pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(normalized):
            return InjectionScanResult(
                blocked=True,
                code="prompt_injection",
                reason="Detected prompt injection or guardrail bypass attempt",
            )

    return InjectionScanResult(blocked=False)


class BudgetGate:
    """Thread-safe enforcement of per-ticket, rolling 1-hour token, and 24-hour cost caps."""

    _HOUR_SECONDS = 3600.0
    _DAY_SECONDS = 86400.0

    def __init__(
        self,
        policy: BudgetPolicy | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self.policy = policy or BudgetPolicy()
        self.metrics = metrics
        self._lock = threading.RLock()
        self._ticket_tokens: dict[str, int] = {}
        self._hourly_tokens: list[tuple[float, int]] = []
        self._daily_costs: list[tuple[float, float]] = []

    def _prune(self, now: float) -> None:
        hour_cutoff = now - self._HOUR_SECONDS
        day_cutoff = now - self._DAY_SECONDS
        self._hourly_tokens = [
            (ts, tokens) for ts, tokens in self._hourly_tokens if ts > hour_cutoff
        ]
        self._daily_costs = [
            (ts, cost) for ts, cost in self._daily_costs if ts > day_cutoff
        ]

    def _block(self, code: str) -> tuple[bool, str]:
        if self.metrics is not None:
            self.metrics.guardrail_blocks.labels(code=code).inc()
        return False, code

    def check_pre_call(
        self,
        ticket_id: str,
        estimated_tokens: int,
        estimated_cost_usd: float = 0.0,
    ) -> tuple[bool, str | None]:
        """Validate token and spend caps before dispatching an LLM call."""
        with self._lock:
            now = time.time()
            self._prune(now)

            ticket_used = self._ticket_tokens.get(ticket_id, 0)
            if (
                ticket_used >= self.policy.max_tokens_per_ticket
                or ticket_used + estimated_tokens > self.policy.max_tokens_per_ticket
            ):
                return self._block("budget_ticket_tokens")

            hourly_used = sum(tokens for _, tokens in self._hourly_tokens)
            if (
                hourly_used >= self.policy.max_tokens_per_hour
                or hourly_used + estimated_tokens > self.policy.max_tokens_per_hour
            ):
                return self._block("budget_hourly_tokens")

            daily_cost = sum(cost for _, cost in self._daily_costs)
            if (
                daily_cost >= self.policy.max_cost_usd_per_day
                or daily_cost + estimated_cost_usd > self.policy.max_cost_usd_per_day
            ):
                return self._block("budget_daily_cost")

            return True, None

    def record_usage(self, ticket_id: str, usage: TokenUsage) -> None:
        """Record actual token and USD consumption after an LLM call."""
        with self._lock:
            now = time.time()
            self._prune(now)

            total_tokens = max(0, usage.total_tokens)
            cost_usd = max(0.0, usage.cost_usd)

            self._ticket_tokens[ticket_id] = (
                self._ticket_tokens.get(ticket_id, 0) + total_tokens
            )
            if total_tokens > 0:
                self._hourly_tokens.append((now, total_tokens))
            if cost_usd > 0.0:
                self._daily_costs.append((now, cost_usd))

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe operational snapshot of current budget utilization."""
        with self._lock:
            now = time.time()
            self._prune(now)
            tokens_last_hour = sum(tokens for _, tokens in self._hourly_tokens)
            cost_last_24h = round(sum(cost for _, cost in self._daily_costs), 6)
            return {
                "policy": self.policy.model_dump(),
                "active_tickets": len(self._ticket_tokens),
                "ticket_tokens": dict(self._ticket_tokens),
                "tokens_last_hour": tokens_last_hour,
                "cost_usd_last_24h": cost_last_24h,
                "remaining_hourly_tokens": max(
                    0, self.policy.max_tokens_per_hour - tokens_last_hour
                ),
                "remaining_daily_cost_usd": round(
                    max(0.0, self.policy.max_cost_usd_per_day - cost_last_24h), 6
                ),
            }


class PolicyDoc(BaseModel):
    """Single canonical billing or support policy article."""

    doc_id: str
    title: str
    body: str
    tags: list[str]


class PolicySearchResult(BaseModel):
    """Grounded retrieval output from the policy knowledge base."""

    grounded: bool
    score: float
    snippets: list[PolicyDoc]


_DEFAULT_POLICY_DOCS: tuple[PolicyDoc, ...] = (
    PolicyDoc(
        doc_id="refund-window",
        title="14-Day Refund Window and Eligibility",
        body=(
            "Customers qualify for a full refund within 14 calendar days of billing for "
            "unused subscriptions or defective plans. Refunds cover the remaining "
            "refundable balance verified on the billing ledger."
        ),
        tags=["refund", "window", "14-day", "eligibility", "defective", "unused", "full"],
    ),
    PolicyDoc(
        doc_id="auto-refund-limit",
        title="Automated Refund Limit and Human Approval SLA",
        body=(
            "Refunds up to $50.00 are processed automatically and atomically. "
            "Any refund above $50.00 is queued for human finance team approval and "
            "reviewed within a 24-hour SLA before funds are released."
        ),
        tags=["auto-refund", "limit", "50", "human", "approval", "finance", "sla", "24h"],
    ),
    PolicyDoc(
        doc_id="subscription-cancel",
        title="Subscription Cancellation Policy",
        body=(
            "Active subscriptions can be cancelled anytime with no cancellation fee. "
            "Cancellation takes effect at the end of the current billing cycle, and "
            "account access remains available through the paid period."
        ),
        tags=["subscription", "cancel", "anytime", "billing", "cycle", "fee", "plan"],
    ),
    PolicyDoc(
        doc_id="duplicate-charges",
        title="Duplicate Charges and Double Billing",
        body=(
            "If a customer is charged twice for the same invoice or plan, the duplicate "
            "billing charge is refunded immediately using idempotent ledger verification "
            "without waiting for manual dispute review."
        ),
        tags=["duplicate", "charged", "twice", "double", "billing", "idempotent", "ledger"],
    ),
    PolicyDoc(
        doc_id="currency-settlement",
        title="Refund Currencies and Settlement Timing",
        body=(
            "Refunds are issued strictly in the original settlement currency (USD, EUR, "
            "or AED) back to the original payment method. Settlement completes within "
            "3 to 5 business days depending on the issuing bank."
        ),
        tags=["currency", "settlement", "usd", "eur", "aed", "business", "days", "bank"],
    ),
    PolicyDoc(
        doc_id="chargeback-disputes",
        title="Chargebacks and Billing Disputes",
        body=(
            "Billing disputes and card chargebacks are audited against immutable ledger "
            "records and receipt trails. Customers are encouraged to contact billing "
            "support before filing a bank chargeback for faster resolution."
        ),
        tags=["chargeback", "dispute", "audit", "bank", "card", "resolution"],
    ),
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "about",
        "after",
        "all",
        "am",
        "an",
        "and",
        "any",
        "are",
        "as",
        "at",
        "be",
        "been",
        "before",
        "being",
        "by",
        "can",
        "could",
        "did",
        "do",
        "does",
        "for",
        "from",
        "get",
        "got",
        "had",
        "has",
        "have",
        "he",
        "her",
        "here",
        "him",
        "his",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "many",
        "may",
        "me",
        "might",
        "much",
        "my",
        "need",
        "no",
        "not",
        "of",
        "on",
        "or",
        "our",
        "over",
        "please",
        "policy",
        "policies",
        "question",
        "she",
        "should",
        "support",
        "tell",
        "that",
        "the",
        "their",
        "there",
        "these",
        "they",
        "this",
        "those",
        "to",
        "under",
        "want",
        "was",
        "we",
        "were",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "would",
        "you",
        "your",
    }
)

_LEMMA_MAP: dict[str, str] = {
    "approvals": "approval",
    "approved": "approval",
    "approving": "approval",
    "automatic": "auto",
    "automatically": "auto",
    "automated": "auto",
    "banks": "bank",
    "bitcoins": "bitcoin",
    "canceled": "cancel",
    "canceling": "cancel",
    "cancellation": "cancel",
    "cancellations": "cancel",
    "cancelled": "cancel",
    "cancelling": "cancel",
    "cards": "card",
    "chargebacks": "chargeback",
    "charged": "charge",
    "charges": "charge",
    "charging": "charge",
    "cryptocurrencies": "crypto",
    "cryptocurrency": "crypto",
    "cryptos": "crypto",
    "currencies": "currency",
    "cycles": "cycle",
    "days": "day",
    "defects": "defective",
    "disputed": "dispute",
    "disputes": "dispute",
    "disputing": "dispute",
    "duplicated": "duplicate",
    "duplicates": "duplicate",
    "duplication": "duplicate",
    "fees": "fee",
    "hours": "hour",
    "invoices": "invoice",
    "limited": "limit",
    "limits": "limit",
    "methods": "method",
    "nfts": "nft",
    "payments": "payment",
    "plans": "plan",
    "refunded": "refund",
    "refunding": "refund",
    "refunds": "refund",
    "settled": "settlement",
    "settlements": "settlement",
    "subscriptions": "subscription",
    "windows": "window",
}


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        if raw in _STOPWORDS:
            continue
        norm = _LEMMA_MAP.get(raw)
        if norm is None:
            if len(raw) >= 5 and raw.endswith("s") and not raw.endswith(("ss", "us", "is")):
                norm = raw[:-1]
            else:
                norm = raw
        if norm not in _STOPWORDS:
            tokens.append(norm)
    return tokens


class PolicyKB:
    """In-memory grounded billing policy knowledge base with TF/IDF-weighted lexical scoring."""

    def __init__(
        self,
        docs: list[PolicyDoc] | None = None,
        min_score: float = 0.22,
    ) -> None:
        self.docs: list[PolicyDoc] = list(_DEFAULT_POLICY_DOCS) if docs is None else list(docs)
        self.min_score = min_score
        self._doc_tf: list[dict[str, float]] = []
        self._df: Counter[str] = Counter()
        self._build_index()

    def _build_index(self) -> None:
        self._doc_tf = []
        self._df = Counter()
        for doc in self.docs:
            weights: dict[str, float] = {}
            for token in _tokenize(doc.title):
                weights[token] = weights.get(token, 0.0) + 2.0
            for tag in doc.tags:
                for token in _tokenize(tag):
                    weights[token] = weights.get(token, 0.0) + 2.5
            for token in _tokenize(doc.body):
                weights[token] = weights.get(token, 0.0) + 1.0
            self._doc_tf.append(weights)
            for token in weights:
                self._df[token] += 1

    def _idf(self, token: str) -> float:
        doc_count = max(1, len(self.docs))
        df = self._df.get(token, 0)
        if df == 0:
            return math.log(doc_count + 1) + 0.65
        return math.log((doc_count + 1) / (df + 1)) + 0.10

    def search(self, query: str, top_k: int = 2) -> PolicySearchResult:
        """Search policy docs using normalized TF/IDF token overlap with abstention gating."""
        query_tokens = list(dict.fromkeys(_tokenize(query)))
        if not query_tokens or not self.docs or top_k <= 0:
            return PolicySearchResult(grounded=False, score=0.0, snippets=[])

        query_weights = {tok: self._idf(tok) for tok in query_tokens}
        denom = sum(query_weights.values())
        if denom <= 0.0:
            return PolicySearchResult(grounded=False, score=0.0, snippets=[])

        scored: list[tuple[float, PolicyDoc]] = []
        for doc, tf_map in zip(self.docs, self._doc_tf, strict=True):
            matched_weight = 0.0
            for tok, q_weight in query_weights.items():
                tf = tf_map.get(tok, 0.0)
                if tf > 0.0:
                    tf_boost = min(1.0, 0.7 + 0.12 * tf)
                    matched_weight += q_weight * tf_boost
            score = matched_weight / denom
            scored.append((score, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        top_score = round(scored[0][0], 4)
        if top_score < self.min_score:
            return PolicySearchResult(grounded=False, score=top_score, snippets=[])

        selected = [
            doc for score, doc in scored[:top_k] if score >= self.min_score
        ]
        return PolicySearchResult(grounded=True, score=top_score, snippets=selected)
