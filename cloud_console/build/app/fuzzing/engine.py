"""M5: feedback-driven prioritization (explainable, no ML claims)."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from app.core.domain import ExecutionRecord, TestCase

LEAK_WORDS = ("traceback", "secret", "password", "/home/", "stack")


class FuzzingEngine:
    def __init__(self) -> None:
        self.scores: dict[str, float] = defaultdict(float)
        self.seen_signatures: set[str] = set()

    def score(self, record: ExecutionRecord, baseline: ExecutionRecord | None) -> int:
        s = 0
        if record.status_code and record.status_code >= 500:
            s += 3
        if baseline and record.status_code != baseline.status_code:
            s += 2
        if baseline and baseline.response_size and abs(record.response_size - baseline.response_size) / baseline.response_size > 0.3:
            s += 2
        if record.signature and record.signature not in self.seen_signatures:
            s += 2
        if baseline and record.latency_ms > 2 * max(baseline.latency_ms, 1):
            s += 1
        if any(w in record.body_excerpt.lower() for w in LEAK_WORDS):
            s += 2
        if record.signature:
            self.seen_signatures.add(record.signature)
        return s

    def observe(self, family: str, points: int) -> None:
        self.scores[family] = 0.7 * self.scores[family] + 0.3 * points

    def prioritize(self, cases: Iterable[TestCase], limit: int) -> list[TestCase]:
        items = list(cases)
        items.sort(key=lambda tc: (tc.mutation_type.value != "baseline", -self.scores[tc.mutation_type.value]))
        return items[:limit]


def mode_cases(cases: list[TestCase], mode: str, engine: FuzzingEngine, budget: int) -> list[TestCase]:
    if mode == "random":
        import random
        random.seed(7)
        out = list(cases)
        random.shuffle(out)
        return out[:budget]
    if mode == "spec-aware":
        return cases[:budget]
    return engine.prioritize(cases, budget)
