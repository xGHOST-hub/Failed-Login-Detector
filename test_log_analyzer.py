from datetime import datetime, timedelta

from log_analyzer import collect_failures, is_bruteforce, parse_line


def make_times(seconds_list):
    start = datetime(2026, 12, 6, 10, 0, 0)
    return [start + timedelta(seconds=s) for s in seconds_list]


def test_failed_line_is_parsed():
    result = parse_line("2026-12-06 10:01:10 Failed login from 10.0.0.9 user=root")
    assert result[1] == "10.0.0.9"


def test_successful_line_is_ignored():
    assert parse_line("2026-12-06 10:00:01 Successful login from 1.2.3.4") is None


def test_five_failures_in_window_is_flagged():
    assert is_bruteforce(make_times([0, 10, 20, 30, 40])) is True


def test_exactly_two_minutes_is_flagged():
    assert is_bruteforce(make_times([0, 30, 60, 90, 120])) is True


def test_four_failures_not_flagged():
    assert is_bruteforce(make_times([0, 10, 20, 30])) is False


def test_five_failures_spread_out_not_flagged():
    assert is_bruteforce(make_times([0, 60, 120, 180, 240])) is False


def test_custom_threshold():
    assert is_bruteforce(make_times([0, 10, 20]), threshold=3) is True


def test_collect_failures_groups_by_ip(tmp_path):
    log = tmp_path / "small.log"
    log.write_text(
        "2026-12-06 10:00:00 Failed login from 1.1.1.1 user=a\n"
        "2026-12-06 10:00:05 Failed login from 1.1.1.1 user=b\n"
        "2026-12-06 10:00:10 Failed login from 2.2.2.2 user=c\n"
        "2026-12-06 10:00:15 Successful login from 3.3.3.3 user=d\n"
    )
    failures = collect_failures(str(log))
    assert len(failures["1.1.1.1"]) == 2
    assert len(failures["2.2.2.2"]) == 1
    assert "3.3.3.3" not in failures