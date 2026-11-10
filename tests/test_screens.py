from __future__ import annotations

import pytest
from textual.widgets import Button, Checkbox

from hndl.app import HndlApp
from hndl.models import Handle, Preflight
from hndl.screens import KillScreen, ReleaseScreen
from hndl.source import DemoSource


def make_handle() -> Handle:
    return Handle(
        fd=5,
        target="/srv/app/data/metrics.db",
        kind="REG",
        perm="r+",
        size=4096,
        lock="w",
        inode=123,
        dev_major=8,
        dev_minor=1,
    )


@pytest.mark.asyncio
async def test_release_screen_requires_the_checkbox() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    results: list[bool] = []
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.3)
        app.push_screen(
            ReleaseScreen(12450, "postgres", make_handle(), Preflight(True)),
            callback=results.append,
        )
        await pilot.pause(0.2)
        screen = app.screen_stack[-1]
        assert isinstance(screen, ReleaseScreen)
        okay = screen.query_one("#release-ok", Button)
        assert okay.disabled

        await pilot.press("space")
        await pilot.pause(0.1)
        assert not okay.disabled

        await pilot.press("tab", "tab", "enter")
        await pilot.pause(0.2)
        assert results == [True]
        assert not isinstance(app.screen_stack[-1], ReleaseScreen)


@pytest.mark.asyncio
async def test_release_screen_refuses_without_ack_when_preflight_fails() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    results: list[bool] = []
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.3)
        check = Preflight(False, "ptrace attach was denied")
        app.push_screen(
            ReleaseScreen(12450, "postgres", make_handle(), check),
            callback=results.append,
        )
        await pilot.pause(0.2)
        screen = app.screen_stack[-1]
        assert isinstance(screen, ReleaseScreen)
        assert len(screen.query("#ack")) == 0
        assert len(screen.query("#release-ok")) == 0
        await pilot.press("escape")
        await pilot.pause(0.2)
        assert results == [False]


@pytest.mark.asyncio
async def test_kill_screen_requires_the_checkbox_and_maps_signals() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    results: list[str | None] = []
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.3)
        app.push_screen(
            KillScreen(12450, "postgres", "postgres -D /var/lib/postgresql"),
            callback=results.append,
        )
        await pilot.pause(0.2)
        screen = app.screen_stack[-1]
        assert isinstance(screen, KillScreen)
        assert screen.query_one("#term", Button).disabled
        assert screen.query_one("#kill", Button).disabled

        await pilot.press("space")
        await pilot.pause(0.1)
        assert not screen.query_one("#term", Button).disabled

        await pilot.press("tab", "tab", "enter")
        await pilot.pause(0.2)
        assert results == ["term"]
