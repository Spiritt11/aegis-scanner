"""Where Aegis keeps its own state: per user, outside every scanned repository (D-P6).

The scanned repository is untrusted data. The audit log doubles as the verdict cache and the
ChromaDB store feeds "similar past decisions" into the prompt, so a directory the repository can
plant (`<repo>/.aegis/audit`) would let it decide what the LLM triage believes. Both therefore live
under one per-user state directory and are keyed by the scan root's *path*, which only the user
picks. The git remote is deliberately not part of the key: `.git/config` belongs to the repository,
and a repository that claims another project's remote must not read that project's cache.

This is the one place the default location is decided; `scan`, `triage` and the `index` / `audit`
commands all go through it.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from aegis.config import AegisConfig
from aegis.domain.errors import ConfigError
from aegis.persistence import DecisionStore

_APP_DIR_NAME = "aegis"
_REPOS_DIR_NAME = "repos"
_AUDIT_DIR_NAME = "audit"
_STORE_DIR_NAME = "chroma"
_REPO_KEY_LENGTH = 16  # hex digits (64 bits): plenty to tell one user's checkouts apart


def default_state_dir() -> Path:
    """`$XDG_STATE_HOME/aegis`, else `~/.local/state/aegis`.

    The variable is read from the real process environment (a repository's `.env` can only set
    `AEGIS_*` keys), and a relative value is ignored, as the XDG specification requires.
    """
    configured = os.environ.get("XDG_STATE_HOME", "")
    if configured and Path(configured).is_absolute():
        return Path(configured) / _APP_DIR_NAME
    try:
        home = Path.home()
    except RuntimeError as exc:  # no HOME and no passwd entry
        raise ConfigError(
            "Kullanıcı dizini belirlenemedi; durum dizini için XDG_STATE_HOME ayarlayın."
        ) from exc
    return home / ".local" / "state" / _APP_DIR_NAME


def repo_state_dir(root: Path) -> Path:
    """The state directory of the repository scanned from `root` (key: short hash of its path)."""
    key = hashlib.sha256(os.fsencode(str(root.resolve()))).hexdigest()[:_REPO_KEY_LENGTH]
    return default_state_dir() / _REPOS_DIR_NAME / key


def audit_dir_for(root: Path) -> Path:
    """Default audit log / verdict cache directory of the repository at `root`."""
    return repo_state_dir(root) / _AUDIT_DIR_NAME


def decision_store_for(config: AegisConfig, root: Path) -> DecisionStore:
    """The ChromaDB decision store: `store.path` / `AEGIS_STORE_PATH` when set, else the default."""
    path = Path(config.store.path) if config.store.path else repo_state_dir(root) / _STORE_DIR_NAME
    return DecisionStore(path, enabled=config.store.enabled)
