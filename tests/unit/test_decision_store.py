"""Unit and privacy tests for `DecisionStore` (DATABASE.md §6)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from aegis.domain.enums import Severity, TriageStatus, Verdict
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import Finding, FindingMetadata, Location, TriageVerdict
from aegis.persistence.decision_store import DecisionStore

pytestmark = pytest.mark.unit


class _FakeCollection:
    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.last_where: dict[str, Any] | None = None

    def count(self) -> int:
        return len(self.records)

    def upsert(
        self,
        *,
        ids: list[str],
        documents: list[str],
        metadatas: list[dict[str, Any]],
    ) -> None:
        for idx, fid in enumerate(ids):
            self.records[fid] = {"document": documents[idx], "metadata": metadatas[idx]}

    def query(
        self,
        *,
        query_texts: list[str],
        n_results: int,
        where: dict[str, Any],
    ) -> dict[str, Any]:
        self.last_where = where
        docs = [r["document"] for r in self.records.values()][:n_results]
        return {"documents": [docs]}


def _sample_finding(fp: str = "sha256:1", repo_id: str = "sha256:repoA") -> Finding:
    return Finding(
        fingerprint=fp,
        rule_id="py.sqli",
        title="SQLi",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="app/db.py", start_line=10, end_line=10),
        message="msg",
        metadata=FindingMetadata(
            semgrep_version="1.60.0",
            scanned_at="2026-11-14T00:00:00Z",
            repo_id=repo_id,
        ),
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.TRUE_POSITIVE,
            confidence=0.9,
            rationale="Direct SQL interpolation",
            model_id="gpt-4o-mini",
        ),
    )


def test_query_requires_repo_id() -> None:
    store = DecisionStore(enabled=True)
    with pytest.raises(ValueError, match="repo_id"):
        store.query_similar("sqli", repo_id="")


def test_store_upsert_query_and_no_absolute_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)

    finding = _sample_finding()
    written = store.upsert_findings([finding])
    assert written == 1
    assert not Path(
        fake_col.records["sha256:repoA:sha256:1"]["metadata"]["file_path"]
    ).is_absolute()

    similar = store.query_similar("SQLi", repo_id="sha256:repoA")
    assert len(similar) == 1
    assert fake_col.last_where is not None
    assert {"repo_id": "sha256:repoA"} in fake_col.last_where["$and"]


def test_store_rebuild_from_audit_and_clear(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / "dummy.bin").write_bytes(b"123")

    store = DecisionStore(store_dir, enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)

    records = [
        {
            "fingerprint": "sha256:abc",
            "rule_id": "py.sqli",
            "file_path": "app/db.py",
            "verdict": "false_positive",
            "confidence": 0.85,
            "repo_id": "sha256:repoA",
            "rationale": "Sanitized",
            "ts": "2026-11-14T00:00:00Z",
        }
    ]
    count = store.rebuild_from_audit(records)
    assert count == 1
    assert "sha256:repoA:sha256:abc" in fake_col.records


def test_store_raises_enrichment_error_when_chromadb_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins

    real_import = builtins.__import__

    def _no_chroma(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "chromadb":
            raise ImportError("No module named 'chromadb'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_chroma)
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    with pytest.raises(EnrichmentError, match="ChromaDB kurulu değil"):
        store.query_similar("sqli", repo_id="sha256:repoA")


def test_upsert_deduplicates_identical_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)

    f1 = _sample_finding(fp="sha256:dup")
    f2 = _sample_finding(fp="sha256:dup")
    count = store.upsert_findings([f1, f2])
    assert count == 1
    assert list(fake_col.records.keys()) == ["sha256:repoA:sha256:dup"]


def test_upsert_isolates_identical_fingerprints_across_repos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)

    f_a = _sample_finding(fp="sha256:same", repo_id="sha256:repoA")
    f_b = _sample_finding(fp="sha256:same", repo_id="sha256:repoB")
    assert store.upsert_findings([f_a, f_b]) == 2
    assert set(fake_col.records.keys()) == {"sha256:repoA:sha256:same", "sha256:repoB:sha256:same"}


class _FailingCollection(_FakeCollection):
    def upsert(self, **kwargs: Any) -> None:
        raise RuntimeError("disk full")


def test_upsert_wraps_backend_write_errors(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: _FailingCollection())
    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.upsert_findings([_sample_finding()])
    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.rebuild_from_audit([{"fingerprint": "sha256:x", "verdict": "true_positive"}])


def test_rebuild_keeps_latest_record_and_skips_incomplete(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)
    records = [
        {"fingerprint": "sha256:a", "verdict": "true_positive", "rationale": "old"},
        {"fingerprint": "sha256:a", "verdict": "false_positive", "rationale": "new"},
        {"fingerprint": "", "verdict": "true_positive"},
        {"fingerprint": "sha256:b", "verdict": None},
    ]
    assert store.rebuild_from_audit(records) == 1
    assert fake_col.records["sha256:a"]["metadata"]["verdict"] == "false_positive"


def test_disabled_store_is_noop(tmp_path: Path) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=False)
    assert store.upsert_findings([_sample_finding()]) == 0
    assert store.query_similar("sqli", repo_id="sha256:repoA") == []
    assert store.rebuild_from_audit([{"fingerprint": "x", "verdict": "true_positive"}]) == 0


def _store_dir_with_index(tmp_path: Path) -> Path:
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / "index.bin").write_bytes(b"existing index")
    return store_dir


@pytest.mark.parametrize(
    "records",
    [
        [],  # empty or wrong audit directory
        [{"fingerprint": "sha256:a", "verdict": None}],  # nothing indexable
        [{"fingerprint": "", "verdict": "true_positive"}],
    ],
)
def test_rebuild_without_indexable_records_keeps_the_existing_index(
    tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    store_dir = _store_dir_with_index(tmp_path)
    store = DecisionStore(store_dir, enabled=True)

    assert store.rebuild_from_audit(records) == 0
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_disabled_store_never_touches_the_index_directory(tmp_path: Path) -> None:
    store_dir = _store_dir_with_index(tmp_path)
    store = DecisionStore(store_dir, enabled=False)

    assert store.rebuild_from_audit([]) == 0
    assert store.rebuild_from_audit([{"fingerprint": "sha256:a", "verdict": "false_positive"}]) == 0
    store.clear()
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_rebuild_keeps_the_index_when_chromadb_cannot_be_imported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The old index must survive a rebuild that has no way to write the new one.
    store_dir = _store_dir_with_index(tmp_path)
    monkeypatch.setitem(sys.modules, "chromadb", None)  # makes `import chromadb` raise ImportError
    store = DecisionStore(store_dir, enabled=True)

    with pytest.raises(EnrichmentError, match="kurulu değil"):
        store.rebuild_from_audit([{"fingerprint": "sha256:a", "verdict": "true_positive"}])
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_stats_reports_missing_and_existing_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = tmp_path / "chroma"
    store = DecisionStore(store_dir, enabled=True)
    assert store.stats()["exists"] is False

    store_dir.mkdir()
    (store_dir / "data.bin").write_bytes(b"12345")
    fake_col = _FakeCollection()
    fake_col.records["sha256:1"] = {"document": "d", "metadata": {}}
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)
    stats = store.stats()
    assert stats == {"exists": True, "count": 1, "size_bytes": 5, "path": str(store_dir)}

    def _broken() -> Any:
        raise EnrichmentError("corrupt")

    monkeypatch.setattr(store, "_get_collection", _broken)
    assert store.stats()["count"] == -1


def test_get_collection_disables_telemetry_and_caches_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys
    import types

    created: list[dict[str, Any]] = []

    class _Client:
        def __init__(self, *, path: str, settings: Any = None) -> None:
            created.append({"path": path, "settings": settings})

        def get_or_create_collection(self, *, name: str) -> _FakeCollection:
            return _FakeCollection()

    chroma_mod = types.ModuleType("chromadb")
    chroma_mod.PersistentClient = _Client  # type: ignore[attr-defined]
    config_mod = types.ModuleType("chromadb.config")
    config_mod.Settings = lambda **kw: kw  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chromadb", chroma_mod)
    monkeypatch.setitem(sys.modules, "chromadb.config", config_mod)
    monkeypatch.delenv("ANONYMIZED_TELEMETRY", raising=False)

    store = DecisionStore(tmp_path / "chroma", enabled=True)
    first = store._get_collection()
    second = store._get_collection()

    assert first is second
    assert len(created) == 1
    assert created[0]["settings"] == {"anonymized_telemetry": False}
    import os

    assert os.environ["ANONYMIZED_TELEMETRY"] == "False"
    store.clear()
    assert store._collection is None


class _FailingQueryCollection(_FakeCollection):
    def count(self) -> int:
        return 1

    def query(self, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("corrupt hnsw index")


def test_query_similar_wraps_backend_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: _FailingQueryCollection())
    with pytest.raises(EnrichmentError, match="sorgusu başarısız"):
        store.query_similar("sql injection", repo_id="sha256:repo1")


def test_query_similar_filters_by_prompt_version_but_keeps_analyst(tmp_path: Path) -> None:
    store = DecisionStore(tmp_path / "chroma")
    fake_col = _FakeCollection()
    store._collection = fake_col
    store.upsert_findings([_sample_finding()], prompt_version="sha256:v2")
    assert fake_col.records["sha256:repoA:sha256:1"]["metadata"]["prompt_version"] == "sha256:v2"

    store.query_similar("py.sqli msg", repo_id="sha256:repoA", prompt_version="sha256:v2")
    assert fake_col.last_where is not None
    version_clause = {"$or": [{"prompt_version": "sha256:v2"}, {"model_id": "analyst"}]}
    assert version_clause in fake_col.last_where["$and"]

    # Without a version (legacy callers) no version clause is added.
    store.query_similar("py.sqli msg", repo_id="sha256:repoA")
    assert all("$or" not in c for c in fake_col.last_where["$and"])


def test_rebuild_from_audit_keeps_prompt_version(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_col = _FakeCollection()
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: fake_col)
    base = {"rule_id": "py.sqli", "verdict": "true_positive", "repo_id": "sha256:repoA"}
    store.rebuild_from_audit(
        [
            {**base, "fingerprint": "sha256:cur", "prompt_version": "sha256:v2"},
            {**base, "fingerprint": "sha256:legacy"},  # pre-versioning record
        ]
    )
    meta = {k: v["metadata"] for k, v in fake_col.records.items()}
    assert meta["sha256:repoA:sha256:cur"]["prompt_version"] == "sha256:v2"
    assert meta["sha256:repoA:sha256:legacy"]["prompt_version"] == ""
