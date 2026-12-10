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
from aegis.persistence.audit import recorded_confidence

_log = logging.getLogger(__name__)
_COLLECTION_NAME = "findings"
# `rebuild_from_audit` writes the new index into a sibling directory (`<store>.rebuild`) and swaps
# it in only when it is complete; the old directory waits as `<store>.previous` for the one step
# in which the swap could still be undone. Both are private, like the state directories of
# `aegis.app.state` (a layer this one must not import).
_REBUILD_DIR_SUFFIX = ".rebuild"
_PREVIOUS_DIR_SUFFIX = ".previous"
_PRIVATE_DIR_MODE = 0o700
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


def _document_id(repo_id: str, fingerprint: str) -> str:
    """Chroma id of a decision: scoped by repository so identical fingerprints never collide."""
    return f"{repo_id}:{fingerprint}" if repo_id else fingerprint


def _outranks(candidate: dict[str, Any], existing: dict[str, Any]) -> bool:
    """Whether `candidate` is an analyst decision and `existing` (same id) is not.

    A human verdict is the one thing an LLM verdict for the same finding must never replace,
    in either direction of time: not in a later scan and not in an index rebuilt from the audit.
    """
    return candidate.get("model_id") == ANALYST_MODEL_ID and (
        existing.get("model_id") != ANALYST_MODEL_ID
    )


def _audit_index_entries(
    records: list[dict[str, Any]],
) -> dict[str, tuple[str, dict[str, Any]]]:
    """Map document id to `(document, metadata)`: the newest indexable audit record per id.

    An analyst record wins over any LLM record for the same id, however old it is. The audit
    file is hand-editable text: a record with an invalid confidence (`"high"`, NaN, a huge
    integer) is skipped, never allowed to abort the rebuild or reach the index.
    """
    entries: dict[str, tuple[str, dict[str, Any]]] = {}
    skipped = 0
    for rec in reversed(records):  # newest first
        fp = str(rec.get("fingerprint", ""))
        verdict = rec.get("verdict")
        repo_id = str(rec.get("repo_id", ""))
        if not fp or not verdict:
            continue
        try:
            confidence = recorded_confidence(rec.get("confidence"))
        except ValueError:
            skipped += 1
            continue
        document = (
            f"[{rec.get('rule_id', '')}] {rec.get('file_path', '')} "
            f"-> {verdict}: {rec.get('rationale', '')}"
        )
        metadata = {
            "rule_id": str(rec.get("rule_id", "")),
            "cwe": str(rec.get("cwe") or ""),
            "severity": str(rec.get("severity", "medium")),
            "file_path": str(rec.get("file_path", "")),
            "language": str(rec.get("language", "unknown")),
            "verdict": str(verdict),
            "confidence": confidence or 0.0,
            "repo_id": repo_id,
            "schema_version": _SCHEMA_VERSION,
            "created_at": str(rec.get("ts", "")),
            "model_id": str(rec.get("model_id") or ""),
            "semgrep_version": str(rec.get("semgrep_version", "")),
            "prompt_version": str(rec.get("prompt_version") or ""),
        }
        doc_id = _document_id(repo_id, fp)
        existing = entries.get(doc_id)
        if existing is None or _outranks(metadata, existing[1]):
            entries[doc_id] = (document, metadata)
    if skipped:
        _log.warning(
            "%d audit kaydı geçersiz güven değeri nedeniyle indekse alınmadı (audit dosyası "
            "elle değiştirilmiş olabilir).",
            skipped,
        )
    return entries


def _finding_entry(finding: Finding, prompt_version: str) -> tuple[str, str, dict[str, Any]]:
    """`(id, document, metadata)` of a triaged finding."""
    verdict = finding.triage.verdict
    assert verdict is not None
    document = (
        f"[{finding.rule_id}] {finding.location.file}:{finding.location.start_line} "
        f"-> {verdict.value}: {finding.triage.rationale}"
    )
    metadata = {
        "rule_id": finding.rule_id,
        "cwe": finding.cwe or "",
        "severity": finding.severity.value,
        "file_path": finding.location.file,
        "language": finding.language,
        "verdict": verdict.value,
        "confidence": float(finding.triage.confidence or 0.0),
        "repo_id": finding.metadata.repo_id,
        "schema_version": _SCHEMA_VERSION,
        "created_at": finding.metadata.scanned_at,
        "model_id": finding.triage.model_id or "",
        "semgrep_version": finding.metadata.semgrep_version,
        "prompt_version": prompt_version,
    }
    return _document_id(finding.metadata.repo_id, finding.fingerprint), document, metadata


def _drop_overwrites_of_analyst_decisions(
    collection: Any, entries: dict[str, tuple[str, dict[str, Any]]]
) -> None:
    """Remove the non-analyst `entries` whose id already holds an analyst decision in the index."""
    candidate_ids = [
        i for i, (_, meta) in entries.items() if meta.get("model_id") != ANALYST_MODEL_ID
    ]
    if not candidate_ids:
        return
    stored = collection.get(ids=candidate_ids, include=["metadatas"])
    for doc_id, meta in zip(stored.get("ids") or [], stored.get("metadatas") or [], strict=False):
        if isinstance(meta, dict) and meta.get("model_id") == ANALYST_MODEL_ID:
            entries.pop(doc_id, None)


def _open_client(path: Path) -> Any:
    """Open the persistent ChromaDB client of the directory `path` (created if missing)."""
    chromadb = _import_chromadb()
    try:
        path.mkdir(parents=True, exist_ok=True)
        try:
            from chromadb.config import Settings  # type: ignore[import-not-found]

            return chromadb.PersistentClient(
                path=str(path), settings=Settings(anonymized_telemetry=False)
            )
        except ImportError:
            return chromadb.PersistentClient(path=str(path))
    except Exception as exc:
        raise EnrichmentError(f"ChromaDB açılamadı ({path}): {exc}") from exc


def _forget_cached_clients() -> None:
    """Drop ChromaDB's per-process cache of opened directories.

    It is keyed by path and still points at the files of a directory that was just moved or
    removed, so a later client for the same path in this process would read and write those.
    """
    try:
        from chromadb.api.client import SharedSystemClient  # type: ignore[import-not-found]

        SharedSystemClient.clear_system_cache()
    except (ImportError, AttributeError):
        pass  # no ChromaDB, or a version without the cache: nothing is kept per process


def _sibling(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def _remove_leftover(path: Path) -> None:
    """Remove what a crashed rebuild left at `path`, whatever it is.

    Only a real directory is removed recursively: a symlink (to anything), a file, a FIFO or a
    socket is unlinked, so the target of a planted symlink is never followed or deleted.
    """
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path)


def _recover_interrupted_swap(live: Path, previous: Path) -> None:
    """Put the old index back when a rebuild died between the two moves of its swap.

    The store is then missing and `previous` holds the only copy of the old index: it must not
    be deleted as a leftover before the next rebuild has written its replacement.
    """
    if live.is_symlink() or live.exists():
        return
    if previous.is_dir() and not previous.is_symlink():
        os.replace(previous, live)


def _remove_quietly(path: Path) -> None:
    """Clean up a temporary directory without failing: a warning, since it only costs disk."""
    try:
        _remove_leftover(path)
    except OSError as exc:
        _log.warning("Geçici indeks dizini silinemedi (%s): %s", path, exc.strerror or exc)


def _write_index(directory: Path, entries: dict[str, tuple[str, dict[str, Any]]]) -> None:
    """Create the new, private index directory and write every entry into it."""
    directory.parent.mkdir(parents=True, exist_ok=True)
    directory.mkdir(mode=_PRIVATE_DIR_MODE)
    collection = _open_client(directory).get_or_create_collection(name=_COLLECTION_NAME)
    collection.upsert(
        ids=list(entries),
        documents=[document for document, _ in entries.values()],
        metadatas=[metadata for _, metadata in entries.values()],
    )


def _put_back(live: Path, previous: Path, cause: OSError) -> None:
    """Undo the first move of a swap. If that fails too, `cause` stays the error that is raised.

    The failed undo is only reported (a note on `cause`, a log line): the old index is then in
    `previous`, and the next rebuild moves it back (`_recover_interrupted_swap`).
    """
    try:
        os.replace(previous, live)
    except OSError as exc:
        note = (
            f"Eski indeks {previous} dizininde duruyor; geri taşınamadı ({exc.strerror or exc}). "
            "Sonraki `aegis index rebuild` onu geri taşır."
        )
        cause.add_note(note)
        _log.error(note)


def _swap_directories(live: Path, new: Path, previous: Path) -> None:
    """Put the finished `new` directory where `live` is; undo the first move if the second fails.

    `live` is only renamed to `previous` (and back), never opened or modified: it is deleted
    after the new directory is in place.
    """
    had_live = live.is_symlink() or live.exists()
    if had_live:
        os.replace(live, previous)
    try:
        os.replace(new, live)
    except OSError as exc:
        if had_live:
            _put_back(live, previous, exc)
        raise
    # The rebuild succeeded: a `previous` that cannot be removed only costs disk until the next one.
    _remove_quietly(previous)


class DecisionStore:
    """Persistent local ChromaDB store for past triage decisions."""

    def __init__(self, store_path: Path, *, enabled: bool = True) -> None:
        self._path = store_path
        self._enabled = enabled
        self._client: Any = None
        self._collection: Any = None

    def _get_client(self) -> Any:
        """Open (once) the persistent ChromaDB client of the store directory."""
        if self._client is None:
            self._client = _open_client(self._path)
        return self._client

    def _get_collection(self) -> Any:
        if not self._enabled:
            return None
        if self._collection is not None:
            return self._collection
        client = self._get_client()
        try:
            self._collection = client.get_or_create_collection(name=_COLLECTION_NAME)
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB açılamadı ({self._path}): {exc}") from exc
        return self._collection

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
        """Persist triaged findings in a single batch upsert; returns how many were written.

        `prompt_version` is recorded for LLM decisions so similarity queries can ignore
        decisions made under an older triage prompt/policy. A decision an analyst already made
        for the same finding is kept: an LLM verdict (e.g. from a later scan) does not replace it.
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
            doc_id, doc, meta = _finding_entry(f, prompt_version)
            existing = deduped.get(doc_id)
            # Later findings replace earlier ones, but an LLM verdict never replaces an analyst's.
            if existing is None or not _outranks(existing[1], meta):
                deduped[doc_id] = (doc, meta)

        try:
            _drop_overwrites_of_analyst_decisions(collection, deduped)
            if not deduped:
                return 0
            collection.upsert(
                ids=list(deduped),
                documents=[pair[0] for pair in deduped.values()],
                metadatas=[pair[1] for pair in deduped.values()],
            )
        except Exception as exc:
            raise EnrichmentError(f"ChromaDB yazımı başarısız ({self._path}): {exc}") from exc
        return len(deduped)

    def clear(self) -> None:
        """Remove local ChromaDB directory (audit log is preserved).

        A disabled store does not manage the directory, so it is left untouched.
        """
        if not self._enabled:
            return
        self._client = None
        self._collection = None
        _forget_cached_clients()  # it would hand a later client the files deleted below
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
        (and return 0) instead of wiping it. The new index is written to a sibling directory
        (`<store>.rebuild`) and swapped in only once that write has fully succeeded, so a failed
        write (disk full, ChromaDB error) never costs the old index, and the old directory is never
        opened: a corrupt or incompatible one is simply replaced. A rebuild that died between the
        two moves of the swap is repaired first (the old index is moved back), then the leftovers
        of a crashed rebuild (`<store>.rebuild`, `<store>.previous`) are removed.
        """
        if not self._enabled:
            return 0
        entries = _audit_index_entries(records)
        if not entries:
            return 0

        _import_chromadb()  # without ChromaDB the rebuild must fail with nothing touched on disk
        new_dir = _sibling(self._path, _REBUILD_DIR_SUFFIX)
        previous_dir = _sibling(self._path, _PREVIOUS_DIR_SUFFIX)
        try:
            _recover_interrupted_swap(self._path, previous_dir)
            _remove_leftover(new_dir)
            _remove_leftover(previous_dir)
            _write_index(new_dir, entries)
            _swap_directories(self._path, new_dir, previous_dir)
        except Exception as exc:
            _remove_quietly(new_dir)
            raise EnrichmentError(f"ChromaDB yazımı başarısız ({self._path}): {exc}") from exc
        finally:
            self._client = None  # both handles point at the directory that was replaced
            self._collection = None
            _forget_cached_clients()
        return len(entries)
