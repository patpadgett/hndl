from hndl.format import clean_text, human_bytes, human_count, human_size, shorten


def test_human_bytes() -> None:
    assert human_bytes(0) == "0 B"
    assert human_bytes(1023) == "1023 B"
    assert human_bytes(1024) == "1.0 kB"
    assert human_bytes(1536) == "1.5 kB"
    assert human_bytes(1024**3) == "1.0 GB"
    assert human_bytes(None) == "—"
    assert human_bytes(-1) == "—"


def test_human_bytes_rate() -> None:
    assert human_bytes(0, rate=True) == "0 B/s"
    assert human_bytes(1024, rate=True) == "1.0 kB/s"
    assert human_bytes(1_500_000, rate=True) == "1.4 MB/s"


def test_human_size_and_count() -> None:
    assert human_size(4096) == "4.0 kB"
    assert human_size(None) == "—"
    assert human_count(1420) == "1,420"
    assert human_count(None) == "—"


def test_shorten() -> None:
    assert shorten("abcdef", 6) == "abcdef"
    assert shorten("abcdef", 5) == "abcd…"
    assert shorten("abcdef", 1) == "…"
    assert shorten("abcdef", 0) == ""


def test_clean_text_makes_control_characters_visible() -> None:
    assert clean_text("a\nb\tc") == "a\\nb\\tc"
    assert clean_text("plain /path") == "plain /path"
