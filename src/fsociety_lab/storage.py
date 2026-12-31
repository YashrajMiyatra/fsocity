"""Atomic JSON persistence and workspace path management."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from fsociety_lab.models import UserState

ENV_HOME = "FSOCIETY_LAB_HOME"


def get_lab_home() -> Path:
    """Return the root directory for saved progress and sandboxed lab files."""
    override = os.environ.get(ENV_HOME)
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".fsociety_lab").resolve()


def get_state_path(home: Path | None = None) -> Path:
    root = home or get_lab_home()
    return root / "progress.json"


def get_workspace_dir(lab_id: str, home: Path | None = None) -> Path:
    root = home or get_lab_home()
    return root / "workspace" / lab_id


def load_state(home: Path | None = None) -> UserState:
    """Load persisted state, falling back cleanly if missing or corrupted."""
    path = get_state_path(home)
    if not path.exists():
        return UserState()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return UserState()
        return UserState.from_dict(raw)
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return UserState()


def save_state(state: UserState, home: Path | None = None) -> Path:
    """Persist state atomically via temp file + fsync + os.replace."""
    path = get_state_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".json.tmp")
    payload = json.dumps(state.to_dict(), indent=2, sort_keys=True) + "\n"
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)
    return path


def reset_all(home: Path | None = None) -> None:
    """Delete saved progress and generated lab workspace files."""
    root = home or get_lab_home()
    state_path = get_state_path(root)
    if state_path.exists():
        state_path.unlink()
    workspace = root / "workspace"
    if workspace.exists():
        shutil.rmtree(workspace)
