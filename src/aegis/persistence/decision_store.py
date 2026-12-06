"""ChromaDB decision store adapter with mandatory `repo_id` isolation."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import Any

from aegis.domain.enums import TriageStatus, Verdict
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import ANALYST_MODEL_ID, Finding

_COLLECTION_NAME = "findings"
_SCHEMA_VERSION = "1"


def _import_chromadb() -> Any:
    """Import `chromadb` (telemetry off) or raise `EnrichmentError` when it is not installed."""
    os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
    logging.getLogger("chromadb.telemetry.product.posthog").setLevel(logging.CRITICAL)
    try:
        import chromadb  # type: ignore[import-not-found]
    except ImportError as exc:
        raise EnrichmentError("ChromaDB kurulu değil (`pip install -e '.[store]'`).") from exc
    return chromadb


def _audit_index_entries(
    records: list[dict[str, Any]],
) -> dict[str, tuple[str, dict[str, Any]]]:
    """Map document id to `(document, metadata)`: the newest indexable audit record per id."""
    entries: dict[str, tuple[str, dict[str, Any]]] = {}
    for rec in reversed(records):
        fp = str(rec.get("fingerprint", ""))
        verdict = rec.get("verdict")
        repo_id = str(rec.get("repo_id", ""))
        doc_id = f"{repo_id}:{fp}" if repo_id else fp
        if not fp or doc_id in entries or not verdict:
            continue
        document = (
            f"[{rec.get('rule_id', '')}] {rec.get('file_path', '')} "
            f"-> {verdict}: {rec.get('rationale', '')}"
        )
        entries[doc_id] = (
            document,
            {
                "rule_id": str(rec.get("rule_id", "")),
                "cwe": str(rec.get("cwe") or ""),
                "severity": str(rec.get("severity", "medium")),
                "file_path": str(rec.get("file_path", "")),
                "language": str(rec.get("language", "unknown")),
                "verdict": str(verdict),
                "confidence": float(rec.get("confidence") or 0.0),
                "repo_id": str(rec.get("repo_id", "")),
                "schema_version": _SCHEMA_VERSION,
                "created_at": str(rec.get("ts", "")),
                "model_id": str(rec.get("model_id") or ""),
                "semgrep_version": str(rec.get("semgrep_version", "")),
                "prompt_version": str(rec.get("prompt_version") or ""),
            },
        )
    return entries


class DecisionStore:
    """Persistent local ChromaDB store for past triage decisions."""

    def __init__(self, store_path: Path = Path(".aegis/chroma"), *, enabled: bool = True) -> None:
        self._path = store_path
        self._enabled = enabled
        self._collection: Any = None

    def _get_collection(self) -> Any:
        if not self._enabled:
            return None
        if self._collection is not None:
            return self._collection
        chromadb = _import_chromadb()
        try:
            self._path.mkdir(parents=True, exist_ok=True)
            try:
                from chromadb.config import Settings  # type: ignore[import-not-found]

                client = chromadb.PersistentClient(
                    path=str(self._path),
                    settings=Settings(anonymized_telemetry=False),
                )
            except ImportError:
                client = chromadb.PersistentClient(path=str(self._path))
            self._collection = client.get_or_create_collection(name=_COLLECTION_NAME)
            return self._collection
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB açılamadı ({self._path}): {exc}") from exc

    def query_similar(
        self,
        summary_text: str,
        *,
        repo_id: str,
        n_results: int = 5,
        prompt_version: str | None = None,
    ) -> list[str]:
        """Return similar past decisions strictly scoped to `repo_id`.

        With `prompt_version`, LLM decisions made under another triage prompt/policy (including
        legacy ones without a version) are excluded; analyst decisions always remain eligible.
        """
        if not repo_id:
            raise ValueError("repo_id filtresi zorunludur.")
        if not self._enabled:
            return []

        collection = self._get_collection()
        if collection is None or collection.count() == 0:
            return []

        where_filter: dict[str, Any] = {
            "$and": [
                {"repo_id": repo_id},
                {"schema_version": _SCHEMA_VERSION},
                {"verdict": {"$ne": Verdict.UNCERTAIN.value}},
            ]
        }
        if prompt_version is not None:
            where_filter["$and"].append(
                {
                    "$or": [
                        {"prompt_version": prompt_version},
                        {"model_id": ANALYST_MODEL_ID},
                    ]
                }
            )
        try:
            res = collection.query(
                query_texts=[summary_text],
                n_results=min(n_results, collection.count()),
                where=where_filter,
            )
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB sorgusu başarısız ({self._path}): {exc}") from exc
        docs = res.get("documents") or []
        if not docs or not isinstance(docs[0], list):
            return []
        return [str(d) for d in docs[0] if d]

    def upsert_findings(self, findings: list[Finding], *, prompt_version: str = "") -> int:
        """Persist triaged findings in a single batch upsert.

        `prompt_version` is recorded for LLM decisions so similarity queries can ignore
        decisions made under an older triage prompt/policy.
        """
        if not self._enabled:
            return 0
        triaged = [
            f
            for f in findings
            if f.triage.status is TriageStatus.TRIAGED and f.triage.verdict is not None
        ]
        if not triaged:
            return 0

        collection = self._get_collection()
        if collection is None:
            return 0

        deduped: dict[str, tuple[str, dict[str, Any]]] = {}
        for f in triaged:
            assert f.triage.verdict is not None
            doc = (
                f"[{f.rule_id}] {f.location.file}:{f.location.start_line} "
                f"-> {f.triage.verdict.value}: {f.triage.rationale}"
            )
            meta = {
                "rule_id": f.rule_id,
                "cwe": f.cwe or "",
                "severity": f.severity.value,
                "file_path": f.location.file,
                "language": f.language,
                "verdict": f.triage.verdict.value,
                "confidence": float(f.triage.confidence or 0.0),
                "repo_id": f.metadata.repo_id,
                "schema_version": _SCHEMA_VERSION,
                "created_at": f.metadata.scanned_at,
                "model_id": f.triage.model_id or "",
                "semgrep_version": f.metadata.semgrep_version,
                "prompt_version": prompt_version,
            }
            doc_id = (
                f"{f.metadata.repo_id}:{f.fingerprint}" if f.metadata.repo_id else f.fingerprint
            )
            deduped[doc_id] = (doc, meta)

        ids = list(deduped.keys())
        documents = [pair[0] for pair in deduped.values()]
        metadatas = [pair[1] for pair in deduped.values()]

        try:
            collection.upsert(ids=ids, documents=documents, metadatas=metadatas)
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB yazımı başarısız ({self._path}): {exc}") from exc
        return len(ids)

    def clear(self) -> None:
        """Remove local ChromaDB directory (audit log is preserved).

        A disabled store does not manage the directory, so it is left untouched.
        """
        if not self._enabled:
            return
        self._collection = None
        if self._path.exists():
            shutil.rmtree(self._path)

    def stats(self) -> dict[str, Any]:
        """Return index statistics."""
        if not self._path.exists():
            return {"exists": False, "count": 0, "size_bytes": 0, "path": str(self._path)}
        size_bytes = sum(p.stat().st_size for p in self._path.rglob("*") if p.is_file())
        count = 0
        try:
            col = self._get_collection()
            if col is not None:
                count = int(col.count())
        except EnrichmentError:
            count = -1
        return {
            "exists": True,
            "count": count,
            "size_bytes": size_bytes,
            "path": str(self._path),
        }

    def rebuild_from_audit(self, records: list[dict[str, Any]]) -> int:
        """Rebuild ChromaDB index from append-only audit records.

        The existing index is only replaced when at least one record can be indexed: a disabled
        store, an empty/wrong audit directory or records without a verdict leave it untouched
        (and return 0) instead of wiping it.
        """
        if not self._enabled:
            return 0
        entries = _audit_index_entries(records)
        if not entries:
            return 0

        # Check before `clear()` that a new index can be written at all: without ChromaDB the
        # rebuild must fail with the old index still in place.
        _import_chromadb()
        self.clear()
        collection = self._get_collection()
        try:
            collection.upsert(
                ids=list(entries),
                documents=[document for document, _ in entries.values()],
                metadatas=[metadata for _, metadata in entries.values()],
            )
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB yazımı başarısız ({self._path}): {exc}") from exc
        return len(entries)
