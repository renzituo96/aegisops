"""Lightweight Runbook & Historical Postmortem RAG Retriever (zero heavy ML dependencies).

Uses pure-Python BM25 scoring with bilingual (English word + Chinese bigram) tokenization
plus exact alertname label boosting — ideal for low-RAM 2C4G servers and exact ops error codes.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from app.config import Settings, get_settings
from app.database import Database, get_db


def tokenize(text: str) -> list[str]:
    """Extract normalized English tokens and Chinese unigrams/bigrams."""
    text = text.lower()
    tokens: list[str] = []
    # English/numeric/underscore identifiers
    tokens.extend(re.findall(r"[a-z0-9_.-]+", text))
    # Chinese sequences -> unigrams + bigrams for accurate recall without jieba dependency
    for seq in re.findall(r"[\u4e00-\u9fff]+", text):
        if len(seq) == 1:
            tokens.append(seq)
        else:
            for ch in seq:
                tokens.append(ch)
            for i in range(len(seq) - 1):
                tokens.append(seq[i : i + 2])
    return tokens


class RunbookKnowledgeBase:
    """Loads curated YAML Runbooks and learned historical postmortems for RAG retrieval."""

    def __init__(
        self,
        knowledge_dir: Path | None = None,
        db: Database | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.knowledge_dir = knowledge_dir or self.settings.knowledge_dir
        self.db = db or get_db()
        self._static_runbooks: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> list[dict[str, Any]]:
        runbooks: list[dict[str, Any]] = []
        if self.knowledge_dir.exists():
            for path in sorted(self.knowledge_dir.glob("*.yaml")):
                try:
                    data = yaml.safe_load(path.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("id"):
                        data["source"] = "static_runbook"
                        data["file"] = path.name
                        runbooks.append(data)
                except Exception:
                    continue
        self._static_runbooks = runbooks
        return runbooks

    def list_all(self) -> list[dict[str, Any]]:
        docs = list(self._static_runbooks)
        for entry in self.db.list_knowledge_entries(limit=30):
            docs.append(
                {
                    "id": f"hist-inc-{entry['source_incident_id']}",
                    "title": f"[历史经验] {entry['title']}",
                    "alert_names": [entry["alertname"]],
                    "service": "",
                    "risk_level": "L1",
                    "remediation_action_id": entry["remediation_action"],
                    "keywords": [entry["alertname"], entry["remediation_action"]],
                    "symptoms": [entry["root_cause"]],
                    "diagnostic_steps": [],
                    "sop_markdown": entry["summary"],
                    "source": "historical_postmortem",
                }
            )
        return docs

    def search(
        self,
        query: str,
        *,
        alertname: str = "",
        service: str = "",
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        """Rank runbooks using BM25 + exact alertname/service metadata boost."""
        docs = self.list_all()
        if not docs:
            return []

        corpus_tokens: list[list[str]] = []
        doc_freq: Counter[str] = Counter()

        for d in docs:
            blob = " ".join(
                [
                    str(d.get("title", "")),
                    " ".join(str(x) for x in d.get("alert_names", [])),
                    str(d.get("service", "")),
                    " ".join(str(x) for x in d.get("keywords", [])),
                    " ".join(str(x) for x in d.get("symptoms", [])),
                    str(d.get("sop_markdown", "")),
                ]
            )
            toks = tokenize(blob)
            corpus_tokens.append(toks)
            for t in set(toks):
                doc_freq[t] += 1

        n_docs = len(docs)
        avgdl = sum(len(t) for t in corpus_tokens) / max(n_docs, 1)
        query_tokens = tokenize(f"{alertname} {service} {query}")

        k1 = 1.5
        b = 0.75
        scored: list[tuple[float, dict[str, Any]]] = []

        for d, toks in zip(docs, corpus_tokens):
            tf = Counter(toks)
            dl = len(toks) or 1
            score = 0.0
            for qt in query_tokens:
                if qt not in tf:
                    continue
                df = doc_freq[qt]
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                freq = tf[qt]
                score += idf * (freq * (k1 + 1.0)) / (freq + k1 * (1.0 - b + b * dl / avgdl))

            # Strong deterministic boost for exact alertname match
            alert_names_lower = [a.lower() for a in d.get("alert_names", [])]
            if alertname and alertname.lower() in alert_names_lower:
                score += 12.0
            if service and d.get("service", "").lower() == service.lower():
                score += 1.5
            if d.get("source") == "static_runbook":
                score += 0.5

            if score > 0:
                enriched = {
                    "id": d["id"],
                    "title": d["title"],
                    "score": round(score, 2),
                    "risk_level": d.get("risk_level", "L1"),
                    "remediation_action_id": d.get("remediation_action_id", "observe_only"),
                    "diagnostic_steps": d.get("diagnostic_steps", []),
                    "verification_check": d.get("verification_check", ""),
                    "sop_markdown": d.get("sop_markdown", ""),
                    "source": d.get("source", "static_runbook"),
                }
                scored.append((score, enriched))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in scored[:top_k]]
