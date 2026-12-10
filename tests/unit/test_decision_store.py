"""Unit and privacy tests for `DecisionStore` (DATABASE.md §6)."""

from __future__ import annotations

import contextlib
import json
import os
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


class _DiskCollection(_FakeCollection):
    """A fake collection persisted as JSON inside its directory, as Chroma persists its files."""

    def __init__(self, directory: Path, chroma: _FakeChroma) -> None:
        super().__init__()
        self._file = directory / "findings.json"
        self._chroma = chroma
        if self._file.exists():
            self.records = json.loads(self._file.read_text(encoding="utf-8"))

    def upsert(self, **kwargs: Any) -> None:
        if self._chroma.upsert_error is not None:
            raise self._chroma.upsert_error
        super().upsert(**kwargs)
        self._file.write_text(json.dumps(self.records), encoding="utf-8")


class _DiskClient:
    def __init__(self, directory: Path, chroma: _FakeChroma) -> None:
        self._directory = directory
        self._chroma = chroma

    def get_or_create_collection(self, *, name: str) -> _DiskCollection:
        return _DiskCollection(self._directory, self._chroma)


_UNREADABLE = "UNREADABLE"  # a file with this name makes the fake fail to open the directory


class _FakeChroma:
    """Replaces `_open_client`: each directory it opens holds one JSON-persisted collection.

    `opened` lists the directories a client was opened on, `upsert_error` makes every write fail
    (a full disk), and a directory holding a file named `UNREADABLE` cannot be opened (a corrupt
    or incompatible ChromaDB directory).
    """

    def __init__(self) -> None:
        self.opened: list[Path] = []
        self.upsert_error: Exception | None = None

    def __call__(self, path: Path) -> _DiskClient:
        self.opened.append(path)
        if (path / _UNREADABLE).exists():
            raise EnrichmentError(f"ChromaDB açılamadı ({path}): file is not a database")
        path.mkdir(parents=True, exist_ok=True)
        return _DiskClient(path, self)

    @staticmethod
    def seed(directory: Path, *ids: str) -> None:
        """Write an index of one old record per id into `directory`."""
        directory.mkdir(parents=True, exist_ok=True)
        records = {i: {"document": f"old {i}", "metadata": {}} for i in ids}
        (directory / "findings.json").write_text(json.dumps(records), encoding="utf-8")


@pytest.fixture
def chroma(chromadb_installed: None, monkeypatch: pytest.MonkeyPatch) -> _FakeChroma:
    """The `DecisionStore` talks to in-memory fake directories instead of ChromaDB."""
    fake = _FakeChroma()
    monkeypatch.setattr("aegis.persistence.decision_store._open_client", fake)
    return fake


def _index_records(store: DecisionStore) -> dict[str, dict[str, Any]]:
    """Records the store currently serves from its (fake) index."""
    return store._get_collection().records  # type: ignore[no-any-return]


def _snapshot(directory: Path) -> dict[str, bytes]:
    """Every file below `directory` with its bytes: two equal snapshots are the same directory."""
    return {
        str(p.relative_to(directory)): p.read_bytes()
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }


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


def test_store_rebuild_from_audit_and_clear(tmp_path: Path, chroma: _FakeChroma) -> None:
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / "dummy.bin").write_bytes(b"123")

    store = DecisionStore(store_dir, enabled=True)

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
    assert "sha256:repoA:sha256:abc" in _index_records(store)
    assert not (store_dir / "dummy.bin").exists()  # the whole old directory was replaced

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


def test_rebuild_keeps_latest_record_and_skips_incomplete(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    records = [
        {"fingerprint": "sha256:a", "verdict": "true_positive", "rationale": "old"},
        {"fingerprint": "sha256:a", "verdict": "false_positive", "rationale": "new"},
        {"fingerprint": "", "verdict": "true_positive"},
        {"fingerprint": "sha256:b", "verdict": None},
    ]
    assert store.rebuild_from_audit(records) == 1
    assert _index_records(store)["sha256:a"]["metadata"]["verdict"] == "false_positive"


@pytest.mark.parametrize(
    "confidence",
    ["high", [0.9], {"v": 1}, 10**400, float("nan"), float("inf"), 1.5, -0.1, True],
    ids=["str", "list", "dict", "huge-int", "nan", "inf", "above-1", "negative", "bool"],
)
def test_rebuild_skips_a_record_with_an_invalid_confidence_instead_of_crashing(
    tmp_path: Path, chroma: _FakeChroma, caplog: pytest.LogCaptureFixture, confidence: object
) -> None:
    # One hand-edited line used to abort `aegis index rebuild` (ValueError / TypeError /
    # OverflowError) or, for NaN, put NaN into the index metadata.
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    records = [
        {"fingerprint": "sha256:good", "verdict": "true_positive", "confidence": 0.85},
        {"fingerprint": "sha256:bad", "verdict": "true_positive", "confidence": confidence},
        {"fingerprint": "sha256:none", "verdict": "false_positive", "confidence": None},
    ]

    with caplog.at_level("WARNING", logger="aegis.persistence.decision_store"):
        assert store.rebuild_from_audit(records) == 2

    records_in_index = _index_records(store)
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


# --- `index rebuild` writes a sibling directory and swaps it in only when it is complete ------
_OLD_IDS = ("sha256:repoA:sha256:old1", "sha256:repoA:sha256:old2")


def _new_audit_records() -> list[dict[str, Any]]:
    base = {"rule_id": "py.sqli", "verdict": "true_positive", "repo_id": "sha256:repoA"}
    return [{**base, "fingerprint": "sha256:new1"}, {**base, "fingerprint": "sha256:new2"}]


def _siblings(store_dir: Path) -> list[str]:
    """Names next to the store directory (a finished rebuild leaves none of its temporary ones)."""
    return sorted(p.name for p in store_dir.parent.iterdir() if p.name != store_dir.name)


def test_rebuild_replaces_the_old_index_with_only_the_new_records(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    (store_dir / "index.bin").write_bytes(b"old files")
    store = DecisionStore(store_dir, enabled=True)
    assert set(_index_records(store)) == set(_OLD_IDS)  # a handle opened before the rebuild

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert store._client is None and store._collection is None  # both pointed at the old directory
    assert set(_index_records(store)) == {"sha256:repoA:sha256:new1", "sha256:repoA:sha256:new2"}
    assert not (store_dir / "index.bin").exists()
    assert _siblings(store_dir) == []  # no `.rebuild` / `.previous` left behind


def test_rebuild_builds_the_index_when_none_exists_yet(tmp_path: Path, chroma: _FakeChroma) -> None:
    store_dir = tmp_path / "not" / "yet" / "chroma"
    store = DecisionStore(store_dir, enabled=True)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert len(_index_records(store)) == 2
    assert _siblings(store_dir) == []


def test_the_new_index_is_built_in_a_private_sibling_directory(
    tmp_path: Path, chroma: _FakeChroma, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = tmp_path / "chroma"
    modes: list[int] = []

    def _record_mode(path: Path) -> Any:
        modes.append(path.stat().st_mode & 0o777)  # the directory exists before it is opened
        return chroma(path)

    monkeypatch.setattr("aegis.persistence.decision_store._open_client", _record_mode)

    DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert chroma.opened == [tmp_path / "chroma.rebuild"]
    assert modes == [0o700]


def test_a_failed_index_write_keeps_the_old_index_byte_for_byte_and_queryable(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    (store_dir / "index.bin").write_bytes(b"existing index")
    before = _snapshot(store_dir)
    chroma.upsert_error = RuntimeError("disk full")
    store = DecisionStore(store_dir, enabled=True)

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*disk full"):
        store.rebuild_from_audit(_new_audit_records())

    assert chroma.opened == [tmp_path / "chroma.rebuild"]  # the old directory was never opened
    assert _snapshot(store_dir) == before  # same files, same bytes
    assert store.query_similar("old", repo_id="sha256:repoA") == [
        "old sha256:repoA:sha256:old1",
        "old sha256:repoA:sha256:old2",
    ]
    assert _siblings(store_dir) == []  # the half-written directory is gone


def test_a_failed_second_move_puts_the_old_directory_back(
    tmp_path: Path, chroma: _FakeChroma, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)
    new_dir = tmp_path / "chroma.rebuild"
    real_replace = os.replace

    def _fail_moving_the_new_directory(src: Any, dst: Any) -> None:
        if Path(src) == new_dir:
            raise OSError("cannot move")
        real_replace(src, dst)

    monkeypatch.setattr(
        "aegis.persistence.decision_store.os.replace", _fail_moving_the_new_directory
    )

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*cannot move"):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert _snapshot(store_dir) == before
    assert _siblings(store_dir) == []


def test_a_failed_first_move_leaves_the_old_directory_untouched(
    tmp_path: Path, chroma: _FakeChroma, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)

    def _fail(src: Any, dst: Any) -> None:
        raise OSError("cannot move")

    monkeypatch.setattr("aegis.persistence.decision_store.os.replace", _fail)

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert _snapshot(store_dir) == before
    assert _siblings(store_dir) == []


def test_rebuild_removes_directories_left_by_an_earlier_crashed_rebuild(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    chroma.seed(tmp_path / "chroma.rebuild", "sha256:repoA:sha256:junk")  # half-written
    (tmp_path / "chroma.previous").mkdir()
    (tmp_path / "chroma.previous" / "old.bin").write_bytes(b"x")
    store = DecisionStore(store_dir, enabled=True)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert set(_index_records(store)) == {"sha256:repoA:sha256:new1", "sha256:repoA:sha256:new2"}
    assert _siblings(store_dir) == []


def test_a_leftover_symlink_is_unlinked_and_its_target_never_deleted(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "precious.txt").write_text("keep me", encoding="utf-8")
    store_dir = tmp_path / "state" / "chroma"
    store_dir.parent.mkdir()
    (store_dir.parent / "chroma.rebuild").symlink_to(victim)
    (store_dir.parent / "chroma.previous").symlink_to(victim)

    assert DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records()) == 2

    assert (victim / "precious.txt").read_text(encoding="utf-8") == "keep me"
    assert sorted(p.name for p in victim.iterdir()) == ["precious.txt"]  # nothing written there
    assert _siblings(store_dir) == []


def test_a_leftover_that_cannot_be_removed_stops_the_rebuild_and_keeps_the_old_index(
    tmp_path: Path, chroma: _FakeChroma, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)
    (tmp_path / "chroma.rebuild").mkdir()

    def _cannot_remove(path: Any, *args: Any, **kwargs: Any) -> None:
        raise OSError("device busy")

    monkeypatch.setattr("aegis.persistence.decision_store.shutil.rmtree", _cannot_remove)

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*device busy"):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert _snapshot(store_dir) == before
    assert chroma.opened == []


def test_the_old_directory_that_cannot_be_removed_after_the_swap_is_only_a_warning(
    tmp_path: Path,
    chroma: _FakeChroma,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)

    def _cannot_remove(path: Any, *args: Any, **kwargs: Any) -> None:
        raise OSError("device busy")

    monkeypatch.setattr("aegis.persistence.decision_store.shutil.rmtree", _cannot_remove)
    store = DecisionStore(store_dir, enabled=True)

    with caplog.at_level("WARNING", logger="aegis.persistence.decision_store"):
        assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert set(_index_records(store)) == {"sha256:repoA:sha256:new1", "sha256:repoA:sha256:new2"}
    assert "silinemedi" in caplog.text
    assert _siblings(store_dir) == ["chroma.previous"]  # the next rebuild removes it


def test_rebuild_repairs_an_old_index_directory_that_cannot_be_opened(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    # A corrupt or incompatible directory used to be wiped by `clear()`; the old directory is
    # never opened by the rebuild, so it is replaced like any other.
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / _UNREADABLE).write_bytes(b"garbage")
    store = DecisionStore(store_dir, enabled=True)
    with pytest.raises(EnrichmentError, match="ChromaDB açılamadı"):
        store.query_similar("old", repo_id="sha256:repoA")
    chroma.opened.clear()

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert chroma.opened == [tmp_path / "chroma.rebuild"]
    assert len(_index_records(store)) == 2
    assert not (store_dir / _UNREADABLE).exists()
    assert _siblings(store_dir) == []


def _track_cache_clearing(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Make ChromaDB's `clear_system_cache` a recorder; one entry per call."""
    cleared: list[bool] = []
    shared = types.ModuleType("chromadb.api.client")
    shared.SharedSystemClient = type(  # type: ignore[attr-defined]
        "SharedSystemClient",
        (),
        {"clear_system_cache": staticmethod(lambda: cleared.append(True))},
    )
    monkeypatch.setitem(sys.modules, "chromadb.api", types.ModuleType("chromadb.api"))
    monkeypatch.setitem(sys.modules, "chromadb.api.client", shared)
    return cleared


@pytest.mark.parametrize("fails", [False, True], ids=["after-a-rebuild", "after-a-failed-rebuild"])
def test_rebuild_forgets_the_chromadb_clients_cached_for_the_moved_directories(
    tmp_path: Path, chroma: _FakeChroma, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    # ChromaDB caches an opened directory per path for the whole process; after the swap that
    # cache points at the directory that was moved away (a second rebuild in the same process
    # failed with "attempt to write a readonly database").
    cleared = _track_cache_clearing(monkeypatch)
    if fails:
        chroma.upsert_error = RuntimeError("disk full")

    with pytest.raises(EnrichmentError) if fails else contextlib.nullcontext():
        DecisionStore(tmp_path / "chroma", enabled=True).rebuild_from_audit(_new_audit_records())

    assert cleared == [True]


def test_clear_forgets_the_chromadb_clients_cached_for_the_deleted_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A client opened in this process after `clear()` would otherwise reuse the cached system of
    # the directory that was just deleted.
    cleared = _track_cache_clearing(monkeypatch)
    store_dir = _store_dir_with_index(tmp_path)

    DecisionStore(store_dir, enabled=True).clear()

    assert not store_dir.exists()
    assert cleared == [True]


def test_a_disabled_store_does_not_touch_the_chromadb_cache_on_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cleared = _track_cache_clearing(monkeypatch)
    store_dir = _store_dir_with_index(tmp_path)

    DecisionStore(store_dir, enabled=False).clear()

    assert (store_dir / "index.bin").exists()
    assert cleared == []


def test_a_rebuild_that_died_between_the_two_moves_is_repaired_before_a_failing_write(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    # SIGKILL after the live directory was renamed to `.previous`: the store directory does not
    # exist and the only copy of the old index is `.previous`. The next rebuild must not delete it
    # as a leftover before it has a replacement; if its own write fails, the old index is back.
    store_dir = tmp_path / "chroma"
    chroma.seed(tmp_path / "chroma.previous", *_OLD_IDS)
    before = _snapshot(tmp_path / "chroma.previous")
    chroma.upsert_error = RuntimeError("disk full")

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*disk full"):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert _snapshot(store_dir) == before
    assert _siblings(store_dir) == []


def test_a_rebuild_that_died_between_the_two_moves_is_repaired_and_then_succeeds(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(tmp_path / "chroma.previous", *_OLD_IDS)
    chroma.seed(tmp_path / "chroma.rebuild", "sha256:repoA:sha256:junk")
    store = DecisionStore(store_dir, enabled=True)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert set(_index_records(store)) == {"sha256:repoA:sha256:new1", "sha256:repoA:sha256:new2"}
    assert _siblings(store_dir) == []


def test_a_previous_symlink_is_never_taken_for_the_old_index(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    victim = tmp_path / "victim"
    chroma.seed(victim, "sha256:repoA:sha256:other")
    before = _snapshot(victim)
    store_dir = tmp_path / "state" / "chroma"
    store_dir.parent.mkdir()
    (store_dir.parent / "chroma.previous").symlink_to(victim)
    chroma.upsert_error = RuntimeError("disk full")

    with pytest.raises(EnrichmentError, match="yazımı başarısız"):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert not store_dir.exists()  # the symlink was not moved into place
    assert _snapshot(victim) == before
    assert _siblings(store_dir) == []


def test_when_putting_the_old_directory_back_fails_too_the_original_error_is_raised(
    tmp_path: Path,
    chroma: _FakeChroma,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)
    new_dir, previous_dir = tmp_path / "chroma.rebuild", tmp_path / "chroma.previous"
    real_replace = os.replace

    def _fail_both_moves(src: Any, dst: Any) -> None:
        if Path(src) in (new_dir, previous_dir):  # the second move, then the undo of the first
            raise OSError(f"cannot move {Path(src).name}")
        real_replace(src, dst)

    monkeypatch.setattr("aegis.persistence.decision_store.os.replace", _fail_both_moves)

    with (
        caplog.at_level("ERROR", logger="aegis.persistence.decision_store"),
        pytest.raises(
            EnrichmentError, match="yazımı başarısız .*cannot move chroma.rebuild"
        ) as info,
    ):
        DecisionStore(store_dir, enabled=True).rebuild_from_audit(_new_audit_records())

    assert "cannot move chroma.previous" not in str(info.value)  # the undo's error is not the error
    notes = " ".join(getattr(info.value.__cause__, "__notes__", []))
    assert str(previous_dir) in notes and "geri taşınamadı" in notes
    assert str(previous_dir) in caplog.text  # the user is told where the old index is
    assert not store_dir.exists()
    assert _snapshot(previous_dir) == before  # still there, untouched, for the next rebuild


@pytest.mark.parametrize("kind", ["file", "fifo"])
def test_a_leftover_that_is_not_a_directory_is_removed_instead_of_stopping_the_rebuild(
    tmp_path: Path, chroma: _FakeChroma, kind: str
) -> None:
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("no FIFOs on this platform")
    store_dir = tmp_path / "chroma"
    for suffix in (".rebuild", ".previous"):
        leftover = tmp_path / f"chroma{suffix}"
        if kind == "fifo":
            os.mkfifo(leftover)
        else:
            leftover.write_bytes(b"not a directory")
    store = DecisionStore(store_dir, enabled=True)

    assert store.rebuild_from_audit(_new_audit_records()) == 2

    assert len(_index_records(store)) == 2
    assert _siblings(store_dir) == []


@pytest.mark.parametrize(
    "records",
    [[], [{"fingerprint": "sha256:a", "verdict": None}]],
    ids=["no-records", "nothing-indexable"],
)
def test_rebuild_without_indexable_records_touches_nothing_on_disk(
    tmp_path: Path, chroma: _FakeChroma, records: list[dict[str, Any]]
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)

    assert DecisionStore(store_dir, enabled=True).rebuild_from_audit(records) == 0

    assert chroma.opened == []
    assert _snapshot(store_dir) == before
    assert _siblings(store_dir) == []


def test_disabled_store_never_opens_or_creates_anything(
    tmp_path: Path, chroma: _FakeChroma
) -> None:
    store_dir = tmp_path / "chroma"
    chroma.seed(store_dir, *_OLD_IDS)
    before = _snapshot(store_dir)

    assert DecisionStore(store_dir, enabled=False).rebuild_from_audit(_new_audit_records()) == 0

    assert chroma.opened == []
    assert _snapshot(store_dir) == before
    assert _siblings(store_dir) == []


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
    assert _siblings(store_dir) == []  # nothing was created next to it either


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
    assert os.environ["ANONYMIZED_TELEMETRY"] == "False"
    store.clear()
    assert store._collection is None
    assert store._client is None


def _install_chromadb(monkeypatch: pytest.MonkeyPatch, persistent_client: Any) -> None:
    """Make `import chromadb` return a module whose `PersistentClient` is `persistent_client`."""
    chroma_mod = types.ModuleType("chromadb")
    chroma_mod.PersistentClient = persistent_client  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chromadb", chroma_mod)


def test_rebuild_keeps_the_old_index_when_chromadb_cannot_open_the_new_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []

    def _cannot_open(**kwargs: Any) -> None:
        opened.append(kwargs["path"])
        raise RuntimeError("database is locked")

    _install_chromadb(monkeypatch, _cannot_open)
    monkeypatch.setitem(sys.modules, "chromadb.config", None)  # the no-`Settings` fallback path
    store_dir = _store_dir_with_index(tmp_path)
    store = DecisionStore(store_dir, enabled=True)

    with pytest.raises(EnrichmentError, match="yazımı başarısız .*ChromaDB açılamadı .*locked"):
        store.rebuild_from_audit([{"fingerprint": "sha256:a", "verdict": "true_positive"}])
    assert opened == [str(tmp_path / "chroma.rebuild")]  # the old directory was never opened
    assert (store_dir / "index.bin").read_bytes() == b"existing index"
    assert _siblings(store_dir) == []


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


def test_rebuild_from_audit_keeps_prompt_version(tmp_path: Path, chroma: _FakeChroma) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)
    base = {"rule_id": "py.sqli", "verdict": "true_positive", "repo_id": "sha256:repoA"}
    store.rebuild_from_audit(
        [
            {**base, "fingerprint": "sha256:cur", "prompt_version": "sha256:v2"},
            {**base, "fingerprint": "sha256:legacy"},  # pre-versioning record
        ]
    )
    meta = {k: v["metadata"] for k, v in _index_records(store).items()}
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
    tmp_path: Path,
    chroma: _FakeChroma,
    records: list[dict[str, Any]],
    expected: tuple[str, str],
) -> None:
    store = DecisionStore(tmp_path / "chroma", enabled=True)

    assert store.rebuild_from_audit(records) == 1

    stored = _stored(store._get_collection())
    assert (stored["verdict"], stored["model_id"]) == expected
