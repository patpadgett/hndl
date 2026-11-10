from hndl.filtering import describe_filter, matches_path, parse_filter


def test_parse_filter() -> None:
    assert parse_filter("") == ()
    assert parse_filter(" .db, .log ,, .db ") == (".db", ".log")
    assert parse_filter("node_modules,*.db") == ("node_modules", "*.db")


def test_substring_filter_is_case_insensitive() -> None:
    tokens = parse_filter(".DB")
    assert matches_path("/srv/app/data/metrics.db", tokens)
    assert matches_path("/srv/app/data/metrics.db-wal", tokens)
    assert not matches_path("/srv/app/data/metrics.sqlite", tokens)


def test_glob_filter_matches_whole_path() -> None:
    tokens = parse_filter("*/node_modules/*")
    assert matches_path("/home/pat/project/node_modules/react/index.js", tokens)
    assert not matches_path("/home/pat/project/node_modules", tokens)
    tokens = parse_filter("*.log")
    assert matches_path("/var/log/syslog.log", tokens)
    assert not matches_path("/var/log/syslog.log.1", tokens)


def test_multiple_tokens_are_or() -> None:
    tokens = parse_filter(".db,.log")
    assert matches_path("/data/app.db", tokens)
    assert matches_path("/var/log/app.log", tokens)
    assert not matches_path("/data/app.bin", tokens)


def test_empty_filter_matches_everything() -> None:
    assert matches_path("/anything", ())
    assert matches_path("socket:[1]", ())
    assert describe_filter((".db", ".log")) == ".db, .log"
