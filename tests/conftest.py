"""Shared pytest fixtures ensuring tests never touch the real user state directory."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_user_state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Redirect XDG_STATE_HOME to a per-test temporary directory."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))
