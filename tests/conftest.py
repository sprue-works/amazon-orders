"""Shared pytest fixtures ensuring tests never touch the real user state directory or open a real browser."""

from __future__ import annotations

from pathlib import Path
from typing import NoReturn

import pytest

import amazon_orders.fetch.own_browser as own_browser


@pytest.fixture(autouse=True)
def _isolate_user_state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Redirect XDG_STATE_HOME to a per-test temporary directory."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))


@pytest.fixture(autouse=True)
def _never_open_an_app(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(_command: list[str]) -> NoReturn:
        raise AssertionError("a test tried to open a real app")

    monkeypatch.setattr(own_browser, "_run_open", _refuse)
