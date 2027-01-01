"""Tests for Python AST and brace-aware multi-language structural skeletonization."""

from __future__ import annotations

import ast
import unittest

from ctxpack.skeleton import skeletonize, supports_skeleton


class SkeletonTests(unittest.TestCase):
    def test_python_ast_preserves_api_signatures_and_achieves_high_compression(self) -> None:
        py_src = '''"""Core payment processor module."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from decimal import Decimal

MAX_RETRIES: int = 3
LARGE_LOOKUP_TABLE: dict[str, str] = {
    "k1": "very_long_value_alpha_0001",
    "k2": "very_long_value_beta_0002",
    "k3": "very_long_value_gamma_0003",
}


@dataclass(slots=True)
class ChargeReceipt:
    """Immutable charge confirmation."""

    receipt_id: str
    amount_cents: int = 0

    def is_settled(self) -> bool:
        """Return True when amount is positive and receipt id is non-empty."""
        cleaned = self.receipt_id.strip()
        if not cleaned:
            return False
        if self.amount_cents <= 0:
            return False
        return len(cleaned) >= 6


class PaymentGateway( object ):
    def __init__(self, endpoint: str, timeout: float = 5.0) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.timeout = max(0.1, timeout)
        self._attempts = 0
        self._cache: dict[str, ChargeReceipt] = {}

    async def submit_charge(
        self,
        account_id: str,
        amount_cents: int,
        *,
        idempotency_key: str | None = None,
    ) -> ChargeReceipt:
        """Submit an asynchronous payment charge with retry backoff."""
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        key = idempotency_key or f"{account_id}:{amount_cents}"
        if key in self._cache:
            return self._cache[key]
        for attempt in range(MAX_RETRIES):
            self._attempts += 1
            if attempt >= 0 and account_id:
                receipt = ChargeReceipt(receipt_id=f"rcpt_{key}", amount_cents=amount_cents)
                self._cache[key] = receipt
                return receipt
        raise RuntimeError("unreachable")
'''
        res = skeletonize(py_src, file_path="payments.py")
        self.assertTrue(res.supported)
        self.assertEqual(res.language, "Python")

        # Skeleton output must itself be 100% syntactically valid Python
        parsed = ast.parse(res.content)
        self.assertGreaterEqual(len(parsed.body), 5)

        self.assertIn('"""Core payment processor module."""', res.content)
        self.assertIn("if TYPE_CHECKING:", res.content)
        self.assertIn("MAX_RETRIES: int = 3", res.content)
        self.assertIn("LARGE_LOOKUP_TABLE: dict[str, str] = ...", res.content)
        self.assertIn("@dataclass(slots=True)", res.content)
        self.assertIn("class ChargeReceipt:", res.content)
        self.assertIn("async def submit_charge(", res.content)
        self.assertIn("...", res.content)
        self.assertNotIn("raise RuntimeError", res.content)
        self.assertGreaterEqual(res.compression_ratio, 0.50)

    def test_python_syntax_error_falls_back_gracefully(self) -> None:
        broken_py = "def incomplete(x: int ->\n    pass\n"
        res = skeletonize(broken_py, file_path="broken.py")
        self.assertEqual(res.content, broken_py)

    def test_typescript_skeletonizer_interfaces_classes_and_strings_with_braces(self) -> None:
        ts_src = '''import { EventEmitter } from "events";

export interface TelemetryEvent {
    name: string;
    latencyMs: number;
    tags?: Record<string, string>;
}

/** Buffers telemetry events and flushes batches over HTTP. */
export class TelemetrySink extends EventEmitter {
    private readonly queue: TelemetryEvent[] = [];

    constructor(private readonly endpoint: string, private readonly batchSize: number = 50) {
        super();
        if (!endpoint.startsWith("https://")) {
            throw new Error("Invalid endpoint: {must use https}");
        }
    }

    public record(event: TelemetryEvent): boolean {
        // Ignore events with negative latency { comment brace }
        if (event.latencyMs < 0) {
            return false;
        }
        const tagJson = `{ "event": "${event.name}" }`;
        if (tagJson.length > 0) {
            this.queue.push(event);
        }
        if (this.queue.length >= this.batchSize) {
            this.emit("flush", this.queue.splice(0, this.queue.length));
        }
        return true;
    }
}
'''
        res = skeletonize(ts_src, file_path="telemetry.ts")
        self.assertTrue(res.supported)
        self.assertIn('import { EventEmitter } from "events";', res.content)
        self.assertIn("export interface TelemetryEvent {", res.content)
        self.assertIn("latencyMs: number;", res.content)
        self.assertIn("/** Buffers telemetry events and flushes batches over HTTP. */", res.content)
        self.assertIn("export class TelemetrySink extends EventEmitter {", res.content)
        self.assertIn("public record(event: TelemetryEvent): boolean { ... }", res.content)
        self.assertNotIn("this.queue.splice", res.content)
        self.assertGreater(res.saved_tokens, 80)

    def test_csharp_skeletonizer_attributes_autoproperties_and_verbatim_strings(self) -> None:
        cs_src = '''using System;
using System.Threading.Tasks;

namespace Billing.Engine
{
    /// <summary>Executes invoice settlement workflows.</summary>
    [Serializable]
    public sealed class InvoiceSettler : IDisposable
    {
        public string MerchantId { get; init; }
        public int MaxConcurrency { get; private set; }

        public InvoiceSettler(string merchantId, int maxConcurrency = 4)
        {
            if (string.IsNullOrWhiteSpace(merchantId))
                throw new ArgumentException(@"Invalid ""{merchant}"" value");
            MerchantId = merchantId;
            MaxConcurrency = maxConcurrency;
        }

        public async Task<bool> SettleAsync(Guid invoiceId, decimal total)
        {
            await Task.Delay(5).ConfigureAwait(false);
            if (total <= 0m || invoiceId == Guid.Empty)
            {
                return false;
            }
            return MerchantId.Length > 0 && MaxConcurrency > 0;
        }

        public void Dispose() => GC.SuppressFinalize(this);
    }
}
'''
        res = skeletonize(cs_src, file_path="InvoiceSettler.cs")
        self.assertTrue(res.supported)
        self.assertIn("namespace Billing.Engine {", res.content)
        self.assertIn("/// Executes invoice settlement workflows.", res.content)
        self.assertIn("[Serializable]", res.content)
        self.assertIn("public string MerchantId { get; init; }", res.content)
        self.assertIn("public async Task<bool> SettleAsync(Guid invoiceId, decimal total) { ... }", res.content)
        self.assertNotIn("ConfigureAwait", res.content)

    def test_go_skeletonizer_structs_interfaces_and_methods(self) -> None:
        go_src = '''package storage

import (
    "context"
    "errors"
)

type Record struct {
    Key   string
    Value []byte
}

type Store interface {
    Get(ctx context.Context, key string) (Record, error)
    Put(ctx context.Context, rec Record) error
}

func NewMemoryStore(capacity int) *MemoryStore {
    if capacity <= 0 {
        capacity = 64
    }
    items := make(map[string]Record, capacity)
    return &MemoryStore{items: items}
}

func (m *MemoryStore) Get(ctx context.Context, key string) (Record, error) {
    if err := ctx.Err(); err != nil {
        return Record{}, err
    }
    rec, ok := m.items[key]
    if !ok {
        return Record{}, errors.New("not found: {key}")
    }
    return rec, nil
}
'''
        res = skeletonize(go_src, file_path="store.go")
        self.assertTrue(res.supported)
        self.assertIn("package storage", res.content)
        self.assertIn("type Record struct {", res.content)
        self.assertIn("type Store interface {", res.content)
        self.assertIn("func NewMemoryStore(capacity int) *MemoryStore { ... }", res.content)
        self.assertIn("func (m *MemoryStore) Get(ctx context.Context, key string) (Record, error) { ... }", res.content)
        self.assertNotIn('errors.New("not found: {key}")', res.content)

    def test_rust_skeletonizer_lifetimes_traits_and_raw_strings(self) -> None:
        rs_src = '''use std::{collections::HashMap, fmt::Debug};

#[derive(Debug, Clone)]
pub struct Index<'a, V: Clone + Debug> {
    pub namespace: &'a str,
    entries: HashMap<String, V>,
}

pub trait Lookup<V> {
    fn find(&self, key: &str) -> Option<&V>;
    fn reset(&mut self) {
        let _msg = r#"{ resetting }"#;
    }
}

impl<'a, V: Clone + Debug> Index<'a, V> {
    pub fn with_capacity(namespace: &'a str, cap: usize) -> Self {
        let mut entries = HashMap::new();
        entries.reserve(cap);
        Self { namespace, entries }
    }
}
'''
        res = skeletonize(rs_src, file_path="index.rs")
        self.assertTrue(res.supported)
        self.assertIn("use std::{collections::HashMap, fmt::Debug};", res.content)
        self.assertIn("pub struct Index<'a, V: Clone + Debug> {", res.content)
        self.assertIn("fn find(&self, key: &str) -> Option<&V>;", res.content)
        self.assertIn("fn reset(&mut self) { ... }", res.content)
        self.assertIn("pub fn with_capacity(namespace: &'a str, cap: usize) -> Self { ... }", res.content)
        self.assertNotIn("entries.reserve", res.content)

    def test_unsupported_prose_passthrough(self) -> None:
        md = "# Architecture\n\nDetailed prose explanation.\n"
        self.assertFalse(supports_skeleton("Markdown"))
        res = skeletonize(md, file_path="README.md")
        self.assertFalse(res.supported)
        self.assertEqual(res.content, md)
        self.assertEqual(res.compression_ratio, 0.0)


if __name__ == "__main__":
    unittest.main()
