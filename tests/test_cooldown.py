import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "analysis"))
from cooldown import benefit, campaigns, cost, known_by, takeovers, when

T = lambda **v: {"time": {"created": "2020-01-01T00:00:00Z", **{k.replace("_", "."): x for k, x in v.items()}}, "live": []}


def test_only_established_packages_count():
    rec = [["old", ["2.0"], "2025-01-02T12:00:00Z", "a"], ["new", ["1.0"], "2025-01-02T12:00:00Z", "b"]]
    tm = {"old": T(**{"1_0": "2024-01-01T00:00:00Z", "2_0": "2025-01-01T12:00:00Z"}), "new": T(**{"1_0": "2025-01-01T12:00:00Z"})}
    rows, flow = takeovers(rec, tm)
    assert [(r[0], r[2]) for r in rows] == [("old", 1.0)] and flow["not an established package"] == 1


def test_first_malicious_release_and_first_record():
    rec = [["p", ["2.0", "2.1"], "2025-01-05T00:00:01Z", "a"], ["p", ["2.1"], "2025-01-04T00:00:01Z", "b"]]
    tm = {"p": T(**{"1_0": "2024-01-01T00:00:00Z", "2_1": "2025-01-03T00:00:01Z", "2_0": "2025-01-02T00:00:01Z"})}
    assert takeovers(rec, tm)[0][0][2] == 2.0


def test_midnight_stamp_is_end_of_day():
    assert known_by("2025-01-01T00:00:00Z") == when("2025-01-02T00:00:00Z")
    assert known_by("2025-01-01T00:00:01Z") == when("2025-01-01T00:00:01Z")


def test_campaign_joining():
    s = [when(f"2025-01-{d:02}T10:00:00Z") for d in (1, 1, 2, 9)]
    assert campaigns(s).tolist() == [0, 0, 1, 2] and campaigns(s, 2).tolist() == [0, 0, 0, 1]


def test_attack_day_average():
    a, b = when("2025-01-01T10:00:00Z"), when("2025-02-01T10:00:00Z")
    r = benefit([("a", a, .5), ("b", a, .5), ("c", a, .5), ("d", b, 20)])
    assert r["per_package"][3]["est"] == .75 and r["per_attack_day"][3]["est"] == .5 and r["per_package"][30]["est"] == 1


def test_cost():
    r = cost([("a", 0), ("b", 5), ("c", 100), ("d", 7)])
    assert r["held_back"][7]["est"] == .5 and r["mean_extra_days"][7]["est"] == 9 / 4


def test_last_burst_ignores_older_listed_release():
    from extra import last_burst
    rec = [["p", ["1.5", "2.0"], "2025-06-03T00:00:01Z", "a"]]
    tm = {"p": T(**{"1_0": "2024-01-01T00:00:00Z", "1_5": "2025-01-01T00:00:01Z", "2_0": "2025-06-02T00:00:01Z"})}
    rows, _ = takeovers(rec, tm)
    assert rows[0][2] == 153 and last_burst(rec, tm, rows)[0][2] == 1


def test_registry_placeholder_is_not_an_attack():
    rec = [["p", ["0.0.1-security"], "2025-01-05T00:00:01Z", "a"]]
    rows, flow = takeovers(rec, {"p": T(**{"1_0": "2024-01-01T00:00:00Z"}) | {"time": {"1.0": "2024-01-01T00:00:00Z", "0.0.1-security": "2025-01-04T00:00:01Z"}}})
    assert not rows and flow["malicious release has no time"] == 1
