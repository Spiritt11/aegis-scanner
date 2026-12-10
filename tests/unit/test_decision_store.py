"""Unit and privacy tests for `DecisionStore` (DATABASE.md §6)."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest

from aegis.domain.enums import Severity, TriageStatus, Verdict
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import (
    ANALYST_MODEL_ID,
    Finding,
    FindingMetadata,
    Location,
    TriageVerdict,
)
from aegis.persistence.decision_store import (
    _COLLECTION_NAME,
    _PREVIOUS_COLLECTION_NAME,
    _STAGING_COLLECTION_NAME,
    DecisionStore,
)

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

    def get(self, *, ids: list[str], include: list[str] | None = None) -> dict[str, Any]:
        """Like Chroma: only ids that exist come back."""
        found = [fid for fid in ids if fid in self.records]
        return {"ids": found, "metadatas": [self.records[fid]["metadata"] for fid in found]}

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


class _ClientCollection(_FakeCollection):
    """A collection owned by a `_FakeChromaClient`; `modify(name=...)` renames it like Chroma."""

    def __init__(self, client: _FakeChromaClient, name: str) -> None:
        super().__init__()
        self.client = client
        self.name = name

    def upsert(self, **kwargs: Any) -> None:
        if self.client.upsert_error is not None:
            raise self.client.upsert_error
        super().upsert(**kwargs)

    def modify(self, *, name: str) -> None:
        self.client.rename(self, name)


class _FakeChromaClient:
    """In-memory `chromadb.PersistentClient`: unique collection names, rename and delete.

    Failures are injected per test: `upsert_error` makes every write fail (a full disk),
    `failing_renames` makes the next rename *to* each listed name fail once, and `undeletable`
    names refuse to be deleted. `calls` records which client methods ran.
    """

    def __init__(self) -> None:
        self.collections: dict[str, _ClientCollection] = {}
        self.calls: list[str] = []
        self.upsert_error: Exception | None = None
        self.failing_renames: list[str] = []
        self.undeletable: set[str] = set()

    @property
    def live(self) -> _ClientCollection:
        return self.collections[_COLLECTION_NAME]

    def with_live_records(self, *ids: str) -> _ClientCollection:
        """Create the live collection holding one old record per id."""
        live = self.get_or_create_collection(name=_COLLECTION_NAME)
        live.records.update({i: {"document": f"old {i}", "metadata": {}} for i in ids})
        return live

    def get_or_create_collection(self, *, name: str) -> _ClientCollection:
        self.calls.append("get_or_create_collection")
        return self.collections.setdefault(name, _ClientCollection(self, name))

    def create_collection(self, *, name: str) -> _ClientCollection:
        self.calls.append("create_collection")
        if name in self.collections:
            raise RuntimeError(f"Collection {name} already exists")
        return self.collections.setdefault(name, _ClientCollection(self, name))

    def delete_collection(self, name: str) -> None:
        self.calls.append("delete_collection")
        if name in self.undeletable:
            raise RuntimeError(f"cannot delete {name}")
        if name not in self.collections:
            raise ValueError(f"Collection {name} does not exist.")
        del self.collections[name]

    def rename(self, collection: _ClientCollection, new_name: str) -> None:
        self.calls.append("rename")
        if new_name in self.failing_renames:
            self.failing_renames.remove(new_name)
            raise RuntimeError("rename failed")
        if new_name in self.collections:
            raise RuntimeError("UNIQUE constraint failed: collections.name")
        del self.collections[collection.name]
        collection.name = new_name
        self.collections[new_name] = collection


def _store_with_client(tmp_path: Path, client: _FakeChromaClient) -> DecisionStore:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    store._client = client
    return store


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


def test_query_requires_repo_id(tmp_path: Path) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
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


def test_store_rebuild_from_audit_and_clear(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / "dummy.bin").write_bytes(b"123")

    store = _store_with_client(tmp_path, client)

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
    assert "sha256:repoA:sha256:abc" in client.live.records

    store.clear()
    assert not store_dir.exists()
    assert store._client is None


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


def test_upsert_wraps_backend_write_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    monkeypatch.setattr(store, "_get_collection", lambda: _FailingCollection())
    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.upsert_findings([_sample_finding()])


def test_rebuild_keeps_latest_record_and_skips_incomplete(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    store = _store_with_client(tmp_path, client)
    records = [
        {"fingerprint": "sha256:a", "verdict": "true_positive", "rationale": "old"},
        {"fingerprint": "sha256:a", "verdict": "false_positive", "rationale": "new"},
        {"fingerprint": "", "verdict": "true_positive"},
        {"fingerprint": "sha256:b", "verdict": None},
    ]
    assert store.rebuild_from_audit(records) == 1
    assert client.live.records["sha256:a"]["metadata"]["verdict"] == "false_positive"


@pytest.mark.parametrize(
    "confidence",
    ["high", [0.9], {"v": 1}, 10**400, float("nan"), float("inf"), 1.5, -0.1, True],
    ids=["str", "list", "dict", "huge-int", "nan", "inf", "above-1", "negative", "bool"],
)
def test_rebuild_skips_a_record_with_an_invalid_confidence_instead_of_crashing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, confidence: object
) -> None:
    # One hand-edited line used to abort `aegis index rebuild` (ValueError / TypeError /
    # OverflowError) or, for NaN, put NaN into the index metadata.
    client = _FakeChromaClient()
    store = _store_with_client(tmp_path, client)
    records = [
        {"fingerprint": "sha256:good", "verdict": "true_positive", "confidence": 0.85},
        {"fingerprint": "sha256:bad", "verdict": "true_positive", "confidence": confidence},
        {"fingerprint": "sha256:none", "verdict": "false_positive", "confidence": None},
    ]

    with caplog.at_level("WARNING", logger="aegis.persistence.decision_store"):
        assert store.rebuild_from_audit(records) == 2

    records_in_index = client.live.records
    assert set(records_in_index) == {"sha256:good", "sha256:none"}
    assert records_in_index["sha256:good"]["metadata"]["confidence"] == 0.85
    assert records_in_index["sha256:none"]["metadata"]["confidence"] == 0.0
    assert "1 audit kaydı geçersiz güven değeri" in caplog.text


def test_rebuild_with_only_invalid_confidences_keeps_the_existing_index(tmp_path: Path) -> None:
    store_dir = _store_dir_with_index(tmp_path)
    store = DecisionStore(store_dir, enabled=True)
    records = [{"fingerprint": "sha256:a", "verdict": "true_positive", "confidence": "high"}]

    assert store.rebuild_from_audit(records) == 0
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


# --- `index rebuild` writes a separate collection and swaps it in only when it is complete ------
_OLD_IDS = ("sha256:repoA:sha256:old1", "sha256:repoA:sha256:old2")


def _new_audit_records() -> list[dict[str, Any]]:
    base = {"rule_id": "py.sqli", "verdict": "true_positive", "repo_id": "sha256:repoA"}
    return [{**base, "fingerprint": "sha256:new1"}, {**base, "fingerprint": "sha256:new2"}]


def test_rebuild_replaces_the_old_index_with_only_the_new_records(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    store = _store_with_client(tmp_path, client)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert set(client.live.records) == {"sha256:repoA:sha256:new1", "sha256:repoA:sha256:new2"}
    assert set(client.collections) == {_COLLECTION_NAME}  # no staging / previous copy left over


def test_rebuild_builds_the_index_when_none_exists_yet(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    store = _store_with_client(tmp_path, client)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert len(client.live.records) == 2
    assert set(client.collections) == {_COLLECTION_NAME}


def test_rebuild_does_not_serve_the_replaced_collection_afterwards(tmp_path: Path) -> None:
    # A handle cached before the swap points at the collection that was just replaced.
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    store = _store_with_client(tmp_path, client)
    assert store._get_collection().count() == 2

    store.rebuild_from_audit(_new_audit_records()[:1])

    assert store._get_collection() is client.live
    assert store._get_collection().count() == 1


def test_a_failed_index_write_keeps_the_old_index_queryable(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    store = _store_with_client(tmp_path, client)
    assert store._get_collection().count() == 2
    client.upsert_error = RuntimeError("disk full")

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*disk full"):
        store.rebuild_from_audit(_new_audit_records())

    assert set(client.live.records) == set(_OLD_IDS)  # same records, same count
    assert store.query_similar("old", repo_id="sha256:repoA") == [
        "old sha256:repoA:sha256:old1",
        "old sha256:repoA:sha256:old2",
    ]
    assert set(client.collections) == {_COLLECTION_NAME}  # the temporary collection is gone


def test_a_failed_rename_rolls_back_to_the_old_index(tmp_path: Path) -> None:
    # The new data is complete, but moving it under the live name fails: the old index returns.
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    client.failing_renames = [_COLLECTION_NAME]
    store = _store_with_client(tmp_path, client)

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.rebuild_from_audit(_new_audit_records())

    assert set(client.live.records) == set(_OLD_IDS)
    assert set(client.collections) == {_COLLECTION_NAME}
    assert store._get_collection() is client.live


def test_a_failed_first_rename_leaves_the_old_index_untouched(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    client.failing_renames = [_PREVIOUS_COLLECTION_NAME]
    store = _store_with_client(tmp_path, client)

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.rebuild_from_audit(_new_audit_records())

    assert set(client.live.records) == set(_OLD_IDS)
    assert set(client.collections) == {_COLLECTION_NAME}


def test_rebuild_removes_collections_left_by_an_earlier_crashed_rebuild(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    for name in (_STAGING_COLLECTION_NAME, _PREVIOUS_COLLECTION_NAME):
        client.get_or_create_collection(name=name).records["junk"] = {
            "document": "x",
            "metadata": {},
        }
    store = _store_with_client(tmp_path, client)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert "junk" not in client.live.records
    assert len(client.live.records) == 2
    assert set(client.collections) == {_COLLECTION_NAME}


def test_a_leftover_that_cannot_be_removed_stops_the_rebuild_before_the_swap(
    tmp_path: Path,
) -> None:
    # Writing into a stale staging collection would mix its records into the new index.
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    stale = client.get_or_create_collection(name=_STAGING_COLLECTION_NAME)
    stale.records["junk"] = {"document": "x", "metadata": {}}
    client.undeletable = {_STAGING_COLLECTION_NAME}
    store = _store_with_client(tmp_path, client)

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.rebuild_from_audit(_new_audit_records())

    assert set(client.live.records) == set(_OLD_IDS)
    assert set(stale.records) == {"junk"}  # never written to


@pytest.mark.parametrize(
    "records",
    [[], [{"fingerprint": "sha256:a", "verdict": None}]],
    ids=["no-records", "nothing-indexable"],
)
def test_rebuild_without_indexable_records_never_opens_the_collections(
    tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    client.calls.clear()
    store = _store_with_client(tmp_path, client)

    assert store.rebuild_from_audit(records) == 0

    assert client.calls == []
    assert set(client.live.records) == set(_OLD_IDS)


def test_disabled_store_never_opens_the_client(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    client.with_live_records(*_OLD_IDS)
    client.calls.clear()
    store = DecisionStore(tmp_path / "chroma", enabled=False)
    store._client = client

    assert store.rebuild_from_audit(_new_audit_records()) == 0

    assert client.calls == []
    assert set(client.live.records) == set(_OLD_IDS)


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
    assert store._client is None


def _install_chromadb(monkeypatch: pytest.MonkeyPatch, persistent_client: Any) -> None:
    """Make `import chromadb` return a module whose `PersistentClient` is `persistent_client`."""
    chroma_mod = types.ModuleType("chromadb")
    chroma_mod.PersistentClient = persistent_client  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chromadb", chroma_mod)


def test_rebuild_keeps_the_index_when_chromadb_cannot_open_the_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _cannot_open(**kwargs: Any) -> None:
        raise RuntimeError("database is locked")

    _install_chromadb(monkeypatch, _cannot_open)
    monkeypatch.setitem(sys.modules, "chromadb.config", None)  # the no-`Settings` fallback path
    store_dir = _store_dir_with_index(tmp_path)
    store = DecisionStore(store_dir, enabled=True)

    with pytest.raises(EnrichmentError, match="ChromaDB açılamadı .*database is locked"):
        store.rebuild_from_audit([{"fingerprint": "sha256:a", "verdict": "true_positive"}])
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_get_collection_wraps_a_failure_to_open_the_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Client:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def get_or_create_collection(self, *, name: str) -> None:
            raise RuntimeError("corrupt sqlite")

    _install_chromadb(monkeypatch, _Client)
    store = DecisionStore(tmp_path / "chroma", enabled=True)

    with pytest.raises(EnrichmentError, match="ChromaDB açılamadı .*corrupt sqlite"):
        store._get_collection()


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


def test_rebuild_from_audit_keeps_prompt_version(tmp_path: Path) -> None:
    client = _FakeChromaClient()
    store = _store_with_client(tmp_path, client)
    base = {"rule_id": "py.sqli", "verdict": "true_positive", "repo_id": "sha256:repoA"}
    store.rebuild_from_audit(
        [
            {**base, "fingerprint": "sha256:cur", "prompt_version": "sha256:v2"},
            {**base, "fingerprint": "sha256:legacy"},  # pre-versioning record
        ]
    )
    meta = {k: v["metadata"] for k, v in client.live.records.items()}
    assert meta["sha256:repoA:sha256:cur"]["prompt_version"] == "sha256:v2"
    assert meta["sha256:repoA:sha256:legacy"]["prompt_version"] == ""


# --- An analyst decision is never replaced by an LLM verdict for the same finding --------------
_DOC_ID = "sha256:repoA:sha256:1"


def _decided(
    verdict: Verdict, model_id: str, *, fp: str = "sha256:1", rationale: str = "why"
) -> Finding:
    finding = _sample_finding(fp=fp)
    finding.triage = TriageVerdict(
        status=TriageStatus.TRIAGED,
        verdict=verdict,
        confidence=1.0 if model_id == ANALYST_MODEL_ID else 0.9,
        rationale=rationale,
        model_id=model_id,
    )
    return finding


def _store_with(collection: _FakeCollection, tmp_path: Path) -> DecisionStore:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    store._collection = collection
    return store


def _stored(collection: _FakeCollection, doc_id: str = _DOC_ID) -> dict[str, Any]:
    return collection.records[doc_id]["metadata"]


def test_llm_verdict_does_not_overwrite_an_existing_analyst_decision(tmp_path: Path) -> None:
    # `aegis triage --fingerprint X --verdict false_positive` writes `model_id="analyst"`; the next
    # `aegis scan` triaged the same finding with the LLM and upserted over the same id.
    col = _FakeCollection()
    store = _store_with(col, tmp_path)
    assert store.upsert_findings([_decided(Verdict.FALSE_POSITIVE, ANALYST_MODEL_ID)]) == 1

    written = store.upsert_findings(
        [
            _decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini"),  # same id as the analyst decision
            _decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini", fp="sha256:2"),
        ],
        prompt_version="sha256:v2",
    )

    assert written == 1  # only the finding nobody decided by hand
    assert _stored(col)["model_id"] == ANALYST_MODEL_ID
    assert _stored(col)["verdict"] == "false_positive"
    assert _stored(col, "sha256:repoA:sha256:2")["model_id"] == "gpt-4o-mini"


def test_analyst_decision_replaces_llm_and_older_analyst_decisions(tmp_path: Path) -> None:
    col = _FakeCollection()
    store = _store_with(col, tmp_path)
    store.upsert_findings([_decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini")])

    store.upsert_findings([_decided(Verdict.FALSE_POSITIVE, ANALYST_MODEL_ID)])
    assert (_stored(col)["model_id"], _stored(col)["verdict"]) == (
        ANALYST_MODEL_ID,
        "false_positive",
    )

    store.upsert_findings(
        [_decided(Verdict.TRUE_POSITIVE, ANALYST_MODEL_ID)]
    )  # analyst changes mind
    assert (_stored(col)["model_id"], _stored(col)["verdict"]) == (
        ANALYST_MODEL_ID,
        "true_positive",
    )


def test_llm_verdict_replaces_an_older_llm_verdict(tmp_path: Path) -> None:
    col = _FakeCollection()
    store = _store_with(col, tmp_path)
    store.upsert_findings([_decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini")])

    store.upsert_findings([_decided(Verdict.FALSE_POSITIVE, "other-model")])

    assert (_stored(col)["model_id"], _stored(col)["verdict"]) == ("other-model", "false_positive")


@pytest.mark.parametrize("analyst_first", [True, False], ids=["analyst-first", "llm-first"])
def test_analyst_decision_wins_inside_a_single_batch(tmp_path: Path, analyst_first: bool) -> None:
    col = _FakeCollection()
    store = _store_with(col, tmp_path)
    batch = [
        _decided(Verdict.FALSE_POSITIVE, ANALYST_MODEL_ID),
        _decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini"),
    ]

    written = store.upsert_findings(batch if analyst_first else batch[::-1])

    assert written == 1
    assert (_stored(col)["model_id"], _stored(col)["verdict"]) == (
        ANALYST_MODEL_ID,
        "false_positive",
    )


def test_upsert_writes_nothing_when_every_entry_is_an_analyst_decision_it_must_keep(
    tmp_path: Path,
) -> None:
    col = _FakeCollection()
    store = _store_with(col, tmp_path)
    store.upsert_findings([_decided(Verdict.FALSE_POSITIVE, ANALYST_MODEL_ID)])

    assert store.upsert_findings([_decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini")]) == 0
    assert _stored(col)["verdict"] == "false_positive"


def test_upsert_does_not_overwrite_when_the_existing_decision_cannot_be_read(
    tmp_path: Path,
) -> None:
    class _UnreadableCollection(_FakeCollection):
        def get(self, **kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("corrupt segment")

    col = _UnreadableCollection()
    store = _store_with(col, tmp_path)

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        store.upsert_findings([_decided(Verdict.TRUE_POSITIVE, "gpt-4o-mini")])
    assert col.records == {}  # not knowing whether an analyst decided: write nothing


def _audit_rec(verdict: str, model_id: str, ts: str, **extra: Any) -> dict[str, Any]:
    return {
        "fingerprint": "sha256:1",
        "repo_id": "sha256:repoA",
        "rule_id": "py.sqli",
        "verdict": verdict,
        "model_id": model_id,
        "ts": ts,
        **extra,
    }


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        pytest.param(
            [
                _audit_rec("false_positive", ANALYST_MODEL_ID, "t1"),
                _audit_rec("true_positive", "gpt-4o-mini", "t2"),  # newer LLM verdict
            ],
            ("false_positive", ANALYST_MODEL_ID),
            id="analyst-then-newer-llm",
        ),
        pytest.param(
            [
                _audit_rec("true_positive", "gpt-4o-mini", "t1"),
                _audit_rec("false_positive", ANALYST_MODEL_ID, "t2"),
            ],
            ("false_positive", ANALYST_MODEL_ID),
            id="llm-then-newer-analyst",
        ),
        pytest.param(
            [
                _audit_rec("false_positive", ANALYST_MODEL_ID, "t1"),
                _audit_rec("true_positive", ANALYST_MODEL_ID, "t2"),
                _audit_rec("false_positive", "gpt-4o-mini", "t3"),
            ],
            ("true_positive", ANALYST_MODEL_ID),
            id="newest-analyst-wins-among-analysts",
        ),
        pytest.param(
            [
                _audit_rec("true_positive", "gpt-4o-mini", "t1"),
                _audit_rec("false_positive", "other-model", "t2"),
            ],
            ("false_positive", "other-model"),
            id="newest-llm-wins-without-analyst",
        ),
    ],
)
def test_rebuild_prefers_an_analyst_record_over_llm_records(
    tmp_path: Path, records: list[dict[str, Any]], expected: tuple[str, str]
) -> None:
    client = _FakeChromaClient()
    store = _store_with_client(tmp_path, client)

    assert store.rebuild_from_audit(records) == 1

    assert (_stored(client.live)["verdict"], _stored(client.live)["model_id"]) == expected
