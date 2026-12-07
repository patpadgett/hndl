from __future__ import annotations

import pytest

from hndl import __version__
from hndl.cli import main


def test_version_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert f"hndl {__version__}" in capsys.readouterr().out


def test_demo_once_renders_a_table(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--demo", "--once"]) == 0
    output = capsys.readouterr().out
    assert "postgres" in output
    assert "8 processes" in output
    assert "46 open descriptors" in output
    assert "8 locks" in output


def test_demo_once_filter_narrows_rows(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--demo", "--once", "--filter", ".db"]) == 0
    output = capsys.readouterr().out
    assert "sqlite3" in output
    assert "postgres" not in output
    assert "1 process" in output
    assert "3 open descriptors" in output
    assert "2 locks" in output


def test_interval_must_be_positive(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--interval", "0"])
    assert excinfo.value.code == 2
    assert "greater than zero" in capsys.readouterr().err


def test_filter_with_markup_characters_does_not_crash(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--demo", "--once", "--filter", "[/]"]) == 0
    output = capsys.readouterr().out
    assert "No matching processes." in output
    assert "0 processes" in output
