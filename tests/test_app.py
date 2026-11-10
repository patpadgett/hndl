from __future__ import annotations

import pytest
from textual.widgets import DataTable, Input

from hndl.app import HndlApp
from hndl.screens import HelpScreen, KillScreen, ReleaseScreen
from hndl.source import DemoSource


def row_keys(table: DataTable) -> list[str]:
    return [
        table.coordinate_to_cell_key((index, 0)).row_key.value
        for index in range(table.row_count)
    ]


@pytest.mark.asyncio
async def test_demo_snapshot_selection_and_handles() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.5)
        assert app.snapshot is not None
        assert len(app.rows) == 8

        processes = app.query_one("#processes", DataTable)
        handles = app.query_one("#handles", DataTable)
        assert processes.row_count == 8
        assert handles.row_count > 0

        processes.move_cursor(row=row_keys(processes).index("12450"))
        await pilot.pause(0.5)
        assert app.selected_pid == 12450
        assert app.snapshot.detail_pid == 12450
        assert handles.row_count == 8
        assert any(handle.lock == "w" for handle in app.snapshot.detail_handles)
        assert "postgres" in str(app.query_one("#detail").render())


@pytest.mark.asyncio
async def test_filter_apply_and_clear() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        await pilot.press("f")
        filter_input = app.query_one("#filter", Input)
        assert filter_input.has_focus

        filter_input.value = ".db"
        await pilot.press("enter")
        await pilot.pause(0.5)

        assert app.filter_tokens == (".db",)
        assert [row.name for row in app.rows] == ["sqlite3"]
        assert app.query_one("#processes", DataTable).row_count == 1
        assert app.selected_pid == 15302
        assert app.query_one("#handles", DataTable).row_count == 3

        await pilot.press("escape")
        await pilot.pause(0.5)
        assert app.filter_text == ""
        assert app.filter_tokens == ()
        assert app.query_one("#processes", DataTable).row_count == 8


@pytest.mark.asyncio
async def test_pause_stops_automatic_updates_but_forced_samples_work() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        await pilot.press("p")
        assert app.paused

        before = app.snapshot
        await pilot.pause(0.6)
        assert app.snapshot is before

        processes = app.query_one("#processes", DataTable)
        processes.move_cursor(row=row_keys(processes).index("12450"))
        await pilot.pause(0.5)
        assert app.snapshot is not before
        assert app.snapshot.detail_pid == 12450
        assert app.paused

        await pilot.press("p")
        assert not app.paused


@pytest.mark.asyncio
async def test_sort_cycles_and_reorders_rows() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        assert app.sort_mode == "io"
        assert app.rows[0].name == "ffmpeg"

        await pilot.press("s")
        assert app.sort_mode == "open"
        assert max(row.open_count or 0 for row in app.rows) == app.rows[0].open_count

        await pilot.press("s")
        assert app.sort_mode == "locked"
        assert app.rows[0].locked_count >= app.rows[-1].locked_count

        await pilot.press("s")
        assert app.sort_mode == "pid"
        assert [row.pid for row in app.rows] == sorted(row.pid for row in app.rows)

        await pilot.press("s")
        assert app.sort_mode == "name"
        assert [row.name for row in app.rows] == sorted(row.name for row in app.rows)

        await pilot.press("s")
        assert app.sort_mode == "io"


@pytest.mark.asyncio
async def test_help_modal_opens_and_closes() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        await pilot.press("question_mark")
        await pilot.pause(0.2)
        assert isinstance(app.screen_stack[-1], HelpScreen)
        await pilot.press("escape")
        await pilot.pause(0.2)
        assert not isinstance(app.screen_stack[-1], HelpScreen)


@pytest.mark.asyncio
async def test_demo_mode_disables_dangerous_actions() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        base_screens = len(app.screen_stack)

        await pilot.press("u")
        await pilot.pause(0.2)
        assert len(app.screen_stack) == base_screens
        assert not isinstance(app.screen_stack[-1], ReleaseScreen)

        await pilot.press("K")
        await pilot.pause(0.2)
        assert len(app.screen_stack) == base_screens
        assert not isinstance(app.screen_stack[-1], KillScreen)


@pytest.mark.asyncio
async def test_auto_refresh_does_not_change_selection_or_force_samples() -> None:
    app = HndlApp(DemoSource(), interval=10.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        processes = app.query_one("#processes", DataTable)
        processes.move_cursor(row=row_keys(processes).index("12450"))
        await pilot.pause(0.6)

        assert app.selected_pid == 12450
        settled = app.snapshot
        assert settled is not None
        assert settled.detail_pid == 12450

        await pilot.pause(0.8)
        assert app.selected_pid == 12450
        assert app.snapshot is settled, "background refresh forced extra samples"


@pytest.mark.asyncio
async def test_markup_characters_in_filter_do_not_crash_the_ui() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        await pilot.press("f")
        app.query_one("#filter", Input).value = "[/]"
        await pilot.press("enter")
        await pilot.pause(0.5)

        assert app.filter_tokens == ("[/]",)
        assert app.rows == []
        subtitle = app.query_one("#processes", DataTable).border_subtitle
        assert "[/]" in str(subtitle)


@pytest.mark.asyncio
async def test_copy_selected_path_uses_the_clipboard() -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.4)
        app.query_one("#handles", DataTable).focus()
        await pilot.pause(0.1)
        handle = app._selected_handle()
        assert handle is not None
        await pilot.press("y")
        await pilot.pause(0.1)
        assert app._clipboard == handle.target
