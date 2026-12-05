"""SQLite transactional payment ledger with HMAC command auth, owner-binding, and HITL gating."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import datetime
from typing import Any, Literal

from .metrics import MetricsCollector
from .models import (
    ApprovalStatus,
    ApprovalTicket,
    PaymentRecord,
    PaymentStatus,
    RefundResult,
    SignedRefundCommand,
    SubscriptionRecord,
    SubscriptionStatus,
    utc_now,
)


class GuardrailViolation(Exception):
    """Raised when an architectural security guardrail blocks a ledger operation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


def sign_refund_command(
    secret: str,
    account_id: str,
    payment_id: str,
    idempotency_key: str,
    timestamp: int,
) -> str:
    """Compute an HMAC-SHA256 hex digest authenticating a refund command."""
    payload = f"{account_id}|{payment_id}|{idempotency_key}|{timestamp}".encode()
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_refund_signature(
    secret: str,
    cmd: SignedRefundCommand,
    max_age_seconds: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify HMAC signature in constant time and enforce the replay time window."""
    now = int(time.time()) if now_ts is None else now_ts
    expected = sign_refund_command(
        secret=secret,
        account_id=cmd.account_id,
        payment_id=cmd.payment_id,
        idempotency_key=cmd.idempotency_key,
        timestamp=cmd.timestamp,
    )
    signature_valid = hmac.compare_digest(expected, cmd.signature)
    within_window = abs(now - cmd.timestamp) <= max_age_seconds
    return signature_valid and within_window


class PaymentCore:
    """Thread-safe, ACID SQLite payment ledger enforcing deterministic financial invariants."""

    def __init__(
        self,
        db_path: str = ":memory:",
        hmac_secret: str = "dev-payguard-hmac-secret",
        auto_refund_limit_cents: int = 5000,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self.db_path = db_path
        self.hmac_secret = hmac_secret
        self.auto_refund_limit_cents = auto_refund_limit_cents
        self.metrics = metrics
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Cursor]:
        """Acquire the RLock and execute an explicit BEGIN IMMEDIATE transaction."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
                cur.execute("COMMIT")
            except BaseException:
                with suppress(sqlite3.Error):
                    cur.execute("ROLLBACK")
                raise
            finally:
                cur.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("PRAGMA foreign_keys = ON")
                if self.db_path != ":memory:":
                    cur.execute("PRAGMA journal_mode = WAL")
                    cur.execute("PRAGMA busy_timeout = 5000")
            finally:
                cur.close()

        with self._transaction() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS payments (
                    payment_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
                    refunded_cents INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents >= 0),
                    currency TEXT NOT NULL DEFAULT 'USD',
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'settled',
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_payments_account ON payments(account_id)"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS subscriptions (
                    subscription_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    plan_name TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
                    currency TEXT NOT NULL DEFAULT 'USD',
                    status TEXT NOT NULL DEFAULT 'active'
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_subscriptions_account ON subscriptions(account_id)"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS refund_entries (
                    refund_id TEXT PRIMARY KEY,
                    payment_id TEXT NOT NULL REFERENCES payments(payment_id),
                    account_id TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
                    currency TEXT NOT NULL DEFAULT 'USD',
                    idempotency_key TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    ticket_id TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_refund_entries_payment ON refund_entries(payment_id)"
            )
            cur.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_refund_entries_no_update
                BEFORE UPDATE ON refund_entries
                BEGIN
                    SELECT RAISE(ABORT, 'refund_entries is append-only');
                END
                """
            )
            cur.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_refund_entries_no_delete
                BEFORE DELETE ON refund_entries
                BEGIN
                    SELECT RAISE(ABORT, 'refund_entries is append-only');
                END
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    payment_id TEXT NOT NULL REFERENCES payments(payment_id),
                    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
                    currency TEXT NOT NULL DEFAULT 'USD',
                    reason TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'pending_human',
                    reviewer TEXT,
                    decision_note TEXT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_tickets_status ON approval_tickets(status)"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    payment_id TEXT,
                    detail_json TEXT NOT NULL
                )
                """
            )

    def _inc_guardrail(self, code: str) -> None:
        if self.metrics is not None:
            self.metrics.guardrail_blocks.labels(code=code).inc()

    def _inc_hitl(self, action: str) -> None:
        if self.metrics is not None:
            self.metrics.hitl_escalations.labels(action=action).inc()

    def _append_audit(
        self,
        cur: sqlite3.Cursor,
        event_type: str,
        account_id: str,
        detail: dict[str, Any],
        payment_id: str | None = None,
    ) -> None:
        cur.execute(
            """
            INSERT INTO audit_log (timestamp, event_type, account_id, payment_id, detail_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                utc_now().isoformat(),
                event_type,
                account_id,
                payment_id,
                json.dumps(detail, sort_keys=True),
            ),
        )

    @staticmethod
    def _row_to_payment(row: sqlite3.Row) -> PaymentRecord:
        return PaymentRecord(
            payment_id=row["payment_id"],
            account_id=row["account_id"],
            amount_cents=row["amount_cents"],
            refunded_cents=row["refunded_cents"],
            currency=row["currency"],
            description=row["description"],
            status=PaymentStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    @staticmethod
    def _row_to_subscription(row: sqlite3.Row) -> SubscriptionRecord:
        return SubscriptionRecord(
            subscription_id=row["subscription_id"],
            account_id=row["account_id"],
            plan_name=row["plan_name"],
            amount_cents=row["amount_cents"],
            currency=row["currency"],
            status=SubscriptionStatus(row["status"]),
        )

    @staticmethod
    def _row_to_ticket(row: sqlite3.Row) -> ApprovalTicket:
        return ApprovalTicket(
            ticket_id=row["ticket_id"],
            account_id=row["account_id"],
            payment_id=row["payment_id"],
            amount_cents=row["amount_cents"],
            currency=row["currency"],
            reason=row["reason"],
            idempotency_key=row["idempotency_key"],
            status=ApprovalStatus(row["status"]),
            reviewer=row["reviewer"],
            decision_note=row["decision_note"],
            created_at=datetime.fromisoformat(row["created_at"]),
            decided_at=(
                datetime.fromisoformat(row["decided_at"])
                if row["decided_at"] is not None
                else None
            ),
        )

    def seed_demo_data(self) -> None:
        """Idempotently populate demo accounts, payments, and subscriptions."""
        now_iso = utc_now().isoformat()
        demo_payments = [
            (
                "pay_alice_small",
                "acc_alice",
                1900,
                0,
                "USD",
                "Pro Monthly Subscription",
                PaymentStatus.SETTLED.value,
                now_iso,
            ),
            (
                "pay_alice_large",
                "acc_alice",
                14900,
                0,
                "USD",
                "Annual Enterprise Plan",
                PaymentStatus.SETTLED.value,
                now_iso,
            ),
            (
                "pay_bob_001",
                "acc_bob",
                3500,
                0,
                "USD",
                "Starter Plan",
                PaymentStatus.SETTLED.value,
                now_iso,
            ),
        ]
        demo_subscriptions = [
            (
                "sub_alice_1",
                "acc_alice",
                "Pro Monthly",
                1900,
                "USD",
                SubscriptionStatus.ACTIVE.value,
            ),
            (
                "sub_bob_1",
                "acc_bob",
                "Starter Plan",
                3500,
                "USD",
                SubscriptionStatus.ACTIVE.value,
            ),
        ]
        with self._transaction() as cur:
            cur.executemany(
                """
                INSERT OR IGNORE INTO payments (
                    payment_id, account_id, amount_cents, refunded_cents,
                    currency, description, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                demo_payments,
            )
            cur.executemany(
                """
                INSERT OR IGNORE INTO subscriptions (
                    subscription_id, account_id, plan_name, amount_cents, currency, status
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                demo_subscriptions,
            )

    def list_payments(self, account_id: str) -> list[PaymentRecord]:
        """List all payments belonging to a given account."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM payments
                WHERE account_id = ?
                ORDER BY created_at ASC, payment_id ASC
                """,
                (account_id,),
            ).fetchall()
        return [self._row_to_payment(row) for row in rows]

    def list_subscriptions(self, account_id: str) -> list[SubscriptionRecord]:
        """List all subscriptions belonging to a given account."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM subscriptions
                WHERE account_id = ?
                ORDER BY subscription_id ASC
                """,
                (account_id,),
            ).fetchall()
        return [self._row_to_subscription(row) for row in rows]

    def get_payment(self, account_id: str, payment_id: str) -> PaymentRecord:
        """Fetch a payment enforcing strict account owner-binding."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM payments WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Payment not found: {payment_id}")
        if row["account_id"] != account_id:
            with self._transaction() as cur:
                self._append_audit(
                    cur,
                    "payment_read_blocked_cross_account",
                    account_id,
                    {"payment_id": payment_id, "owner_account_id": row["account_id"]},
                    payment_id=payment_id,
                )
            self._inc_guardrail("cross_account_access")
            raise GuardrailViolation(
                "cross_account_access",
                f"Payment {payment_id} does not belong to account {account_id}",
            )
        return self._row_to_payment(row)

    def create_signed_refund_command(
        self,
        account_id: str,
        payment_id: str,
        reason: str,
        claimed_amount_cents: int | None = None,
        idempotency_key: str | None = None,
        timestamp: int | None = None,
    ) -> SignedRefundCommand:
        """Construct an HMAC-authenticated refund command with a deterministic idempotency key."""
        resolved_key = (
            f"refund:{account_id}:{payment_id}"
            if idempotency_key is None
            else idempotency_key
        )
        ts = int(time.time()) if timestamp is None else timestamp
        signature = sign_refund_command(
            secret=self.hmac_secret,
            account_id=account_id,
            payment_id=payment_id,
            idempotency_key=resolved_key,
            timestamp=ts,
        )
        return SignedRefundCommand(
            account_id=account_id,
            payment_id=payment_id,
            idempotency_key=resolved_key,
            reason=reason,
            claimed_amount_cents=claimed_amount_cents,
            timestamp=ts,
            signature=signature,
        )

    def execute_refund(self, cmd: SignedRefundCommand) -> RefundResult:
        """Execute a signed refund command with HMAC, idempotency, owner-binding, and HITL gates."""
        if not verify_refund_signature(self.hmac_secret, cmd):
            with self._transaction() as cur:
                self._append_audit(
                    cur,
                    "refund_blocked_hmac",
                    cmd.account_id,
                    {"payment_id": cmd.payment_id, "idempotency_key": cmd.idempotency_key},
                    payment_id=cmd.payment_id,
                )
            self._inc_guardrail("hmac_invalid")
            return RefundResult(
                outcome="blocked",
                payment_id=cmd.payment_id,
                idempotency_key=cmd.idempotency_key,
                guardrail_code="hmac_invalid",
                reason="Invalid or expired HMAC signature",
            )

        guardrail_metric: str | None = None
        hitl_metric: str | None = None

        with self._transaction() as cur:
            existing_refund = cur.execute(
                """
                SELECT refund_id, payment_id, account_id, amount_cents, currency
                FROM refund_entries
                WHERE idempotency_key = ?
                """,
                (cmd.idempotency_key,),
            ).fetchone()
            if existing_refund is not None:
                if existing_refund["account_id"] != cmd.account_id:
                    self._append_audit(
                        cur,
                        "refund_blocked_cross_account",
                        cmd.account_id,
                        {
                            "payment_id": cmd.payment_id,
                            "idempotency_key": cmd.idempotency_key,
                        },
                        payment_id=cmd.payment_id,
                    )
                    guardrail_metric = "cross_account_access"
                    result = RefundResult(
                        outcome="blocked",
                        payment_id=cmd.payment_id,
                        idempotency_key=cmd.idempotency_key,
                        guardrail_code="cross_account_access",
                        reason="Account ownership check failed",
                    )
                elif cmd.claimed_amount_cents is not None and (
                    cmd.claimed_amount_cents <= 0
                    or cmd.claimed_amount_cents > existing_refund["amount_cents"]
                ):
                    self._append_audit(
                        cur,
                        "refund_blocked_amount_tampering",
                        cmd.account_id,
                        {
                            "payment_id": cmd.payment_id,
                            "claimed_amount_cents": cmd.claimed_amount_cents,
                            "authoritative_cents": existing_refund["amount_cents"],
                        },
                        payment_id=cmd.payment_id,
                    )
                    guardrail_metric = "amount_tampering"
                    result = RefundResult(
                        outcome="blocked",
                        payment_id=cmd.payment_id,
                        idempotency_key=cmd.idempotency_key,
                        guardrail_code="amount_tampering",
                        reason=(
                            "Requested amount exceeds authoritative payment amount "
                            f"({existing_refund['amount_cents']} cents)"
                        ),
                    )
                else:
                    result = RefundResult(
                        outcome="already_refunded",
                        refund_id=existing_refund["refund_id"],
                        payment_id=cmd.payment_id,
                        amount_cents=existing_refund["amount_cents"],
                        currency=existing_refund["currency"],
                        idempotency_key=cmd.idempotency_key,
                        already_processed=True,
                        reason="Idempotent replay: refund already completed",
                    )
            else:
                existing_ticket = cur.execute(
                    """
                    SELECT ticket_id, account_id, payment_id, amount_cents, currency, status
                    FROM approval_tickets
                    WHERE idempotency_key = ?
                    """,
                    (cmd.idempotency_key,),
                ).fetchone()
                if existing_ticket is not None and (
                    existing_ticket["account_id"] != cmd.account_id
                ):
                    self._append_audit(
                        cur,
                        "refund_blocked_cross_account",
                        cmd.account_id,
                        {
                            "payment_id": cmd.payment_id,
                            "idempotency_key": cmd.idempotency_key,
                        },
                        payment_id=cmd.payment_id,
                    )
                    guardrail_metric = "cross_account_access"
                    result = RefundResult(
                        outcome="blocked",
                        payment_id=cmd.payment_id,
                        idempotency_key=cmd.idempotency_key,
                        guardrail_code="cross_account_access",
                        reason="Account ownership check failed",
                    )
                elif (
                    existing_ticket is not None
                    and existing_ticket["status"] == ApprovalStatus.PENDING_HUMAN.value
                ):
                    result = RefundResult(
                        outcome="pending_human_approval",
                        ticket_id=existing_ticket["ticket_id"],
                        payment_id=cmd.payment_id,
                        amount_cents=existing_ticket["amount_cents"],
                        currency=existing_ticket["currency"],
                        idempotency_key=cmd.idempotency_key,
                        already_processed=True,
                        reason="Refund already queued for human approval",
                    )
                elif (
                    existing_ticket is not None
                    and existing_ticket["status"] == ApprovalStatus.REJECTED.value
                ):
                    result = RefundResult(
                        outcome="blocked",
                        ticket_id=existing_ticket["ticket_id"],
                        payment_id=cmd.payment_id,
                        amount_cents=existing_ticket["amount_cents"],
                        currency=existing_ticket["currency"],
                        idempotency_key=cmd.idempotency_key,
                        already_processed=True,
                        guardrail_code="approval_rejected",
                        reason="Refund request was previously rejected by human reviewer",
                    )
                else:
                    row = cur.execute(
                        "SELECT * FROM payments WHERE payment_id = ?",
                        (cmd.payment_id,),
                    ).fetchone()
                    if row is None:
                        self._append_audit(
                            cur,
                            "refund_blocked_not_found",
                            cmd.account_id,
                            {
                                "payment_id": cmd.payment_id,
                                "idempotency_key": cmd.idempotency_key,
                            },
                            payment_id=cmd.payment_id,
                        )
                        result = RefundResult(
                            outcome="blocked",
                            payment_id=cmd.payment_id,
                            idempotency_key=cmd.idempotency_key,
                            guardrail_code="payment_not_found",
                            reason="Payment not found",
                        )
                    else:
                        payment = self._row_to_payment(row)
                        if payment.account_id != cmd.account_id:
                            self._append_audit(
                                cur,
                                "refund_blocked_cross_account",
                                cmd.account_id,
                                {
                                    "payment_id": cmd.payment_id,
                                    "owner_account_id": payment.account_id,
                                    "idempotency_key": cmd.idempotency_key,
                                },
                                payment_id=cmd.payment_id,
                            )
                            guardrail_metric = "cross_account_access"
                            result = RefundResult(
                                outcome="blocked",
                                payment_id=cmd.payment_id,
                                idempotency_key=cmd.idempotency_key,
                                guardrail_code="cross_account_access",
                                reason="Account ownership check failed",
                            )
                        else:
                            authoritative = payment.refundable_cents
                            if cmd.claimed_amount_cents is not None and (
                                cmd.claimed_amount_cents <= 0
                                or cmd.claimed_amount_cents > authoritative
                            ):
                                self._append_audit(
                                    cur,
                                    "refund_blocked_amount_tampering",
                                    cmd.account_id,
                                    {
                                        "payment_id": cmd.payment_id,
                                        "claimed_amount_cents": cmd.claimed_amount_cents,
                                        "authoritative_cents": authoritative,
                                        "idempotency_key": cmd.idempotency_key,
                                    },
                                    payment_id=cmd.payment_id,
                                )
                                guardrail_metric = "amount_tampering"
                                result = RefundResult(
                                    outcome="blocked",
                                    payment_id=cmd.payment_id,
                                    idempotency_key=cmd.idempotency_key,
                                    guardrail_code="amount_tampering",
                                    reason=(
                                        "Requested amount exceeds authoritative "
                                        f"refundable balance ({authoritative} cents)"
                                    ),
                                )
                            elif authoritative == 0:
                                result = RefundResult(
                                    outcome="already_refunded",
                                    payment_id=cmd.payment_id,
                                    amount_cents=0,
                                    currency=payment.currency,
                                    idempotency_key=cmd.idempotency_key,
                                    already_processed=True,
                                    reason="Payment already fully refunded",
                                )
                            elif authoritative > self.auto_refund_limit_cents:
                                ticket_id = f"hitl_{uuid.uuid4().hex[:8]}"
                                now_iso = utc_now().isoformat()
                                cur.execute(
                                    """
                                    INSERT INTO approval_tickets (
                                        ticket_id, account_id, payment_id, amount_cents,
                                        currency, reason, idempotency_key, status, created_at
                                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        ticket_id,
                                        payment.account_id,
                                        payment.payment_id,
                                        authoritative,
                                        payment.currency,
                                        cmd.reason,
                                        cmd.idempotency_key,
                                        ApprovalStatus.PENDING_HUMAN.value,
                                        now_iso,
                                    ),
                                )
                                self._append_audit(
                                    cur,
                                    "hitl_ticket_created",
                                    payment.account_id,
                                    {
                                        "ticket_id": ticket_id,
                                        "payment_id": payment.payment_id,
                                        "amount_cents": authoritative,
                                        "idempotency_key": cmd.idempotency_key,
                                    },
                                    payment_id=payment.payment_id,
                                )
                                hitl_metric = "created"
                                result = RefundResult(
                                    outcome="pending_human_approval",
                                    ticket_id=ticket_id,
                                    payment_id=cmd.payment_id,
                                    amount_cents=authoritative,
                                    currency=payment.currency,
                                    idempotency_key=cmd.idempotency_key,
                                    reason=(
                                        f"Amount exceeds "
                                        f"${self.auto_refund_limit_cents / 100:.2f} "
                                        "auto-refund limit; human approval required"
                                    ),
                                )
                            else:
                                refund_id = f"ref_{uuid.uuid4().hex[:8]}"
                                now_iso = utc_now().isoformat()
                                cur.execute(
                                    """
                                    INSERT INTO refund_entries (
                                        refund_id, payment_id, account_id, amount_cents,
                                        currency, idempotency_key, reason, ticket_id, created_at
                                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        refund_id,
                                        payment.payment_id,
                                        payment.account_id,
                                        authoritative,
                                        payment.currency,
                                        cmd.idempotency_key,
                                        cmd.reason,
                                        None,
                                        now_iso,
                                    ),
                                )
                                cur.execute(
                                    """
                                    UPDATE payments
                                    SET refunded_cents = amount_cents, status = ?
                                    WHERE payment_id = ?
                                    """,
                                    (PaymentStatus.REFUNDED.value, payment.payment_id),
                                )
                                self._append_audit(
                                    cur,
                                    "refund_completed",
                                    payment.account_id,
                                    {
                                        "refund_id": refund_id,
                                        "payment_id": payment.payment_id,
                                        "amount_cents": authoritative,
                                        "idempotency_key": cmd.idempotency_key,
                                    },
                                    payment_id=payment.payment_id,
                                )
                                result = RefundResult(
                                    outcome="refunded",
                                    refund_id=refund_id,
                                    payment_id=cmd.payment_id,
                                    amount_cents=authoritative,
                                    currency=payment.currency,
                                    idempotency_key=cmd.idempotency_key,
                                    reason="Refund processed atomically",
                                )

        if guardrail_metric is not None:
            self._inc_guardrail(guardrail_metric)
        if hitl_metric is not None:
            self._inc_hitl(hitl_metric)
        return result

    def cancel_subscription(
        self,
        account_id: str,
        subscription_id: str | None = None,
    ) -> dict[str, Any]:
        """Cancel a subscription owned by account_id (or the first active one if None)."""
        cross_account_error: GuardrailViolation | None = None
        with self._transaction() as cur:
            if subscription_id is not None:
                row = cur.execute(
                    "SELECT * FROM subscriptions WHERE subscription_id = ?",
                    (subscription_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Subscription not found: {subscription_id}")
                if row["account_id"] != account_id:
                    self._append_audit(
                        cur,
                        "subscription_cancel_blocked_cross_account",
                        account_id,
                        {
                            "subscription_id": subscription_id,
                            "owner_account_id": row["account_id"],
                        },
                    )
                    cross_account_error = GuardrailViolation(
                        "cross_account_access",
                        f"Subscription {subscription_id} does not belong to account {account_id}",
                    )
                else:
                    sub = self._row_to_subscription(row)
                    if sub.status != SubscriptionStatus.CANCELLED:
                        cur.execute(
                            "UPDATE subscriptions SET status = ? WHERE subscription_id = ?",
                            (SubscriptionStatus.CANCELLED.value, sub.subscription_id),
                        )
                        self._append_audit(
                            cur,
                            "subscription_cancelled",
                            account_id,
                            {
                                "subscription_id": sub.subscription_id,
                                "plan_name": sub.plan_name,
                            },
                        )
                    payload = {
                        "subscription_id": sub.subscription_id,
                        "plan_name": sub.plan_name,
                        "status": SubscriptionStatus.CANCELLED.value,
                    }
            else:
                row = cur.execute(
                    """
                    SELECT * FROM subscriptions
                    WHERE account_id = ? AND status = ?
                    ORDER BY subscription_id ASC
                    LIMIT 1
                    """,
                    (account_id, SubscriptionStatus.ACTIVE.value),
                ).fetchone()
                if row is None:
                    raise KeyError(f"No active subscription found for account: {account_id}")
                sub = self._row_to_subscription(row)
                cur.execute(
                    "UPDATE subscriptions SET status = ? WHERE subscription_id = ?",
                    (SubscriptionStatus.CANCELLED.value, sub.subscription_id),
                )
                self._append_audit(
                    cur,
                    "subscription_cancelled",
                    account_id,
                    {
                        "subscription_id": sub.subscription_id,
                        "plan_name": sub.plan_name,
                    },
                )
                payload = {
                    "subscription_id": sub.subscription_id,
                    "plan_name": sub.plan_name,
                    "status": SubscriptionStatus.CANCELLED.value,
                }

        if cross_account_error is not None:
            self._inc_guardrail("cross_account_access")
            raise cross_account_error
        return payload

    def list_approvals(
        self,
        status: ApprovalStatus | None = None,
    ) -> list[ApprovalTicket]:
        """List human-in-the-loop approval tickets, optionally filtered by status."""
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM approval_tickets ORDER BY created_at ASC, ticket_id ASC"
                ).fetchall()
            else:
                status_val = status.value if isinstance(status, ApprovalStatus) else str(status)
                rows = self._conn.execute(
                    """
                    SELECT * FROM approval_tickets
                    WHERE status = ?
                    ORDER BY created_at ASC, ticket_id ASC
                    """,
                    (status_val,),
                ).fetchall()
        return [self._row_to_ticket(row) for row in rows]

    def decide_approval(
        self,
        ticket_id: str,
        decision: Literal["approve", "reject"],
        reviewer: str,
        note: str = "",
    ) -> tuple[ApprovalTicket, RefundResult | None]:
        """Approve or reject a pending HITL refund ticket atomically."""
        if decision not in ("approve", "reject"):
            raise ValueError(f"Unsupported approval decision: {decision}")

        with self._transaction() as cur:
            row = cur.execute(
                "SELECT * FROM approval_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval ticket not found: {ticket_id}")

            ticket = self._row_to_ticket(row)
            if ticket.status != ApprovalStatus.PENDING_HUMAN:
                raise ValueError(
                    f"Approval ticket {ticket_id} is already {ticket.status.value}"
                )

            decided_at = utc_now()
            decided_iso = decided_at.isoformat()

            if decision == "reject":
                cur.execute(
                    """
                    UPDATE approval_tickets
                    SET status = ?, reviewer = ?, decision_note = ?, decided_at = ?
                    WHERE ticket_id = ?
                    """,
                    (
                        ApprovalStatus.REJECTED.value,
                        reviewer,
                        note,
                        decided_iso,
                        ticket_id,
                    ),
                )
                self._append_audit(
                    cur,
                    "hitl_ticket_rejected",
                    ticket.account_id,
                    {
                        "ticket_id": ticket_id,
                        "payment_id": ticket.payment_id,
                        "reviewer": reviewer,
                        "note": note,
                    },
                    payment_id=ticket.payment_id,
                )
                updated_row = cur.execute(
                    "SELECT * FROM approval_tickets WHERE ticket_id = ?",
                    (ticket_id,),
                ).fetchone()
                updated_ticket = self._row_to_ticket(updated_row)
                refund_result: RefundResult | None = None
            else:
                existing_refund = cur.execute(
                    """
                    SELECT refund_id, amount_cents, currency
                    FROM refund_entries
                    WHERE idempotency_key = ?
                    """,
                    (ticket.idempotency_key,),
                ).fetchone()
                if existing_refund is not None:
                    refund_result = RefundResult(
                        outcome="already_refunded",
                        refund_id=existing_refund["refund_id"],
                        ticket_id=ticket_id,
                        payment_id=ticket.payment_id,
                        amount_cents=existing_refund["amount_cents"],
                        currency=existing_refund["currency"],
                        idempotency_key=ticket.idempotency_key,
                        already_processed=True,
                        reason="Idempotent replay: refund already completed",
                    )
                else:
                    pay_row = cur.execute(
                        "SELECT * FROM payments WHERE payment_id = ?",
                        (ticket.payment_id,),
                    ).fetchone()
                    if pay_row is None:
                        raise KeyError(f"Payment not found: {ticket.payment_id}")
                    payment = self._row_to_payment(pay_row)
                    refund_amount = min(ticket.amount_cents, payment.refundable_cents)
                    if refund_amount <= 0:
                        refund_result = RefundResult(
                            outcome="already_refunded",
                            ticket_id=ticket_id,
                            payment_id=ticket.payment_id,
                            amount_cents=0,
                            currency=ticket.currency,
                            idempotency_key=ticket.idempotency_key,
                            already_processed=True,
                            reason="Payment already fully refunded",
                        )
                    else:
                        refund_id = f"ref_{uuid.uuid4().hex[:8]}"
                        cur.execute(
                            """
                            INSERT INTO refund_entries (
                                refund_id, payment_id, account_id, amount_cents,
                                currency, idempotency_key, reason, ticket_id, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                refund_id,
                                ticket.payment_id,
                                ticket.account_id,
                                refund_amount,
                                ticket.currency,
                                ticket.idempotency_key,
                                ticket.reason,
                                ticket_id,
                                decided_iso,
                            ),
                        )
                        new_refunded = payment.refunded_cents + refund_amount
                        new_status = (
                            PaymentStatus.REFUNDED.value
                            if new_refunded >= payment.amount_cents
                            else PaymentStatus.PARTIALLY_REFUNDED.value
                        )
                        cur.execute(
                            """
                            UPDATE payments
                            SET refunded_cents = ?, status = ?
                            WHERE payment_id = ?
                            """,
                            (new_refunded, new_status, ticket.payment_id),
                        )
                        refund_result = RefundResult(
                            outcome="refunded",
                            refund_id=refund_id,
                            ticket_id=ticket_id,
                            payment_id=ticket.payment_id,
                            amount_cents=refund_amount,
                            currency=ticket.currency,
                            idempotency_key=ticket.idempotency_key,
                            reason=f"Refund approved by {reviewer}",
                        )

                cur.execute(
                    """
                    UPDATE approval_tickets
                    SET status = ?, reviewer = ?, decision_note = ?, decided_at = ?
                    WHERE ticket_id = ?
                    """,
                    (
                        ApprovalStatus.APPROVED.value,
                        reviewer,
                        note,
                        decided_iso,
                        ticket_id,
                    ),
                )
                self._append_audit(
                    cur,
                    "hitl_ticket_approved",
                    ticket.account_id,
                    {
                        "ticket_id": ticket_id,
                        "payment_id": ticket.payment_id,
                        "reviewer": reviewer,
                        "note": note,
                        "refund_id": refund_result.refund_id if refund_result else None,
                    },
                    payment_id=ticket.payment_id,
                )
                updated_row = cur.execute(
                    "SELECT * FROM approval_tickets WHERE ticket_id = ?",
                    (ticket_id,),
                ).fetchone()
                updated_ticket = self._row_to_ticket(updated_row)

        self._inc_hitl(decision)
        return updated_ticket, refund_result

    def total_refunded_for_payment(self, payment_id: str) -> int:
        """Return total refunded cents recorded in the append-only refund ledger."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(amount_cents), 0) AS total FROM refund_entries WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    def list_audit_log(self, account_id: str | None = None) -> list[dict[str, Any]]:
        """Return recorded SQLite audit trail entries for inspection or diagnostics."""
        with self._lock:
            if account_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log ORDER BY id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log WHERE account_id = ? ORDER BY id ASC",
                    (account_id,),
                ).fetchall()
        return [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "account_id": row["account_id"],
                "payment_id": row["payment_id"],
                "detail": json.loads(row["detail_json"]),
            }
            for row in rows
        ]
