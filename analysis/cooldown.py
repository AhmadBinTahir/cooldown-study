"""How many days should a new release wait? Benefit and cost of a waiting period.

usage: cooldown.py benefit CANDIDATES_JSON TIMES_JSON [EXPLORATION_TIMES_JSON] OUT_JSON
       cooldown.py cost {npm|pypi} OSV_ZIP RELEASES_JSON OUT_JSON
"""
import json, sys
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta

import numpy as np

WAITS = (1, 2, 3, 5, 7, 14, 30)
B = 2000


def when(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def known_by(s):
    """Records stamped exactly midnight carry only a date, so they count as known at the end of that day."""
    return when(s) + (timedelta(days=1) if s[11:19] == "00:00:00" else timedelta())


def takeovers(records, times, min_age=90, min_versions=1):
    """First malicious release of each package that already had a clean history of at least min_age days."""
    by, C, out = defaultdict(list), Counter(), []
    for p, versions, published, _ in records:
        by[p].append((versions, published))
    for p, d in times.items():
        if not isinstance(d, dict):
            C["registry has no record"] += 1
            continue
        t = {v: when(x) for v, x in d["time"].items() if v not in ("created", "modified", "unpublished") and isinstance(x, str)}
        bad = {v for vs, _ in by[p] for v in vs}
        mal = [t[v] for v in bad if v in t and "security" not in v]  # npm's own placeholder is not an attack
        if not mal:
            C["malicious release has no time"] += 1
            continue
        start = min(mal)
        clean = [x for v, x in t.items() if v not in bad and "security" not in v and x < start]
        if not clean or (start - min(clean)).days < min_age or len(clean) < min_versions:
            C["not an established package"] += 1
            continue
        known = min(known_by(q) for _, q in by[p])
        if known < start:
            C["record older than release"] += 1
            continue
        C["analysed"] += 1
        out.append((p, start, (known - start).total_seconds() / 86400))
    return out, dict(C)


def campaigns(starts, gap=0):
    """Label takeovers by attack day; with gap > 0, days at most `gap` apart are joined."""
    label, prev, k = {}, None, -1
    for d in sorted({s.date() for s in starts}):
        if prev is None or (d - prev).days > max(gap, 0) or gap == 0:
            k += 1
        label[d], prev = k, d
    return np.array([label[s.date()] for s in starts])


def shares(delay, group):
    """Share caught within each wait: per package, and averaged with every attack day counting once."""
    hit = np.array([delay <= w for w in WAITS], float)
    n = np.bincount(group)
    per = np.array([np.bincount(group, h) for h in hit])
    return hit, per, n


def benefit(rows, gap=0, seed=1):
    delay, group = np.array([r[2] for r in rows]), campaigns([r[1] for r in rows], gap)
    hit, per, n = shares(delay, group)
    k = len(n)
    rng = np.random.default_rng(seed)
    P, G = [], []
    for _ in range(B):
        m = np.bincount(rng.integers(0, k, k), minlength=k)
        P.append(per @ m / (n @ m))
        G.append((per / n) @ m / k)
    P, G = np.array(P), np.array(G)
    p, g, i = hit.mean(1), (per / n).mean(1), {w: j for j, w in enumerate(WAITS)}
    ci = lambda x: [round(float(v), 4) for v in np.percentile(x, [2.5, 97.5])]
    e = lambda x, bs: {"est": round(float(x), 4), "ci": ci(bs)}
    return {"packages": len(rows), "attack_days": k, "median_days": round(float(np.median(delay)), 3),
            "largest_groups": sorted(n.tolist(), reverse=True)[:5],
            "per_package": {w: e(p[j], P[:, j]) for w, j in i.items()},
            "per_attack_day": {w: e(g[j], G[:, j]) for w, j in i.items()},
            "gain_3_to_14_per_package": e(p[i[14]] - p[i[3]], P[:, i[14]] - P[:, i[3]]),
            "gain_3_to_14_per_attack_day": e(g[i[14]] - g[i[3]], G[:, i[14]] - G[:, i[3]]),
            "package_minus_attack_day_at_3": e(p[i[3]] - g[i[3]], P[:, i[3]] - G[:, i[3]])}


def cost(events, seed=1):
    """events: (package, age in days of the recommended fix on the day its advisory was alerted)."""
    names = {p: i for i, p in enumerate(sorted({p for p, _ in events}))}
    row, age = np.array([names[p] for p, _ in events]), np.array([a for _, a in events])
    held = np.array([age < w for w in WAITS], float)
    extra = np.array([np.maximum(0, w - age) for w in WAITS], float)
    n, H, X = np.bincount(row), np.array([np.bincount(row, h) for h in held]), np.array([np.bincount(row, x) for x in extra])
    rng, bh, bx = np.random.default_rng(seed), [], []
    for _ in range(B):
        m = np.bincount(rng.integers(0, len(n), len(n)), minlength=len(n))
        bh.append(H @ m / (n @ m)), bx.append(X @ m / (n @ m))
    bh, bx, i = np.array(bh), np.array(bx), {w: j for j, w in enumerate(WAITS)}
    e = lambda x, bs: {"est": round(float(x), 4), "ci": [round(float(v), 4) for v in np.percentile(bs, [2.5, 97.5])]}
    return {"events": len(events), "packages": len(n), "median_age": float(np.median(age)),
            "held_back": {w: e(held[j].mean(), bh[:, j]) for w, j in i.items()},
            "mean_extra_days": {w: e(extra[j].mean(), bx[:, j]) for w, j in i.items()},
            "rise_3_to_14": e(held[i[14]].mean() - held[i[3]].mean(), bh[:, i[14]] - bh[:, i[3]])}


def fix_ages(eco, zip_path, rel_path, covered=False):
    """Fix events. Fixes that another known advisory already covers are left out unless covered=True."""
    from packaging.utils import canonicalize_name
    from packaging.version import Version
    from core import fixes, load
    from npmver import NpmVersion
    parse, norm, name = (Version, canonicalize_name, "PyPI") if eco == "pypi" else (NpmVersion, str, "npm")
    advs, _ = load(zip_path, name, parse, norm)
    rel = {}
    for p, d in json.load(open(rel_path, encoding="utf8")).items():
        rel[p] = []
        for v, (t, gone) in (d.items() if isinstance(d, dict) else ()):
            try:
                gone or rel[p].append((parse(v), when(t).date()))
            except ValueError:
                pass
    end = max(a.day for l in advs.values() for a in l)
    return [f for f in fixes(advs, rel, end) if covered or not f.dirty_min]


def main():
    if sys.argv[1] == "benefit":
        rec, times = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
        rows, flow = takeovers(rec, times)
        R = {"flow": flow, "main": benefit(rows), "days_joined_within_2": benefit(rows, 2),
             "at_least_10_clean_versions": benefit(takeovers(rec, times, 90, 10)[0]),
             "clean_history_365_days": benefit(takeovers(rec, times, 365)[0]),
             "by_year": {y: benefit(Y) for y in range(2022, 2027) if len(Y := [r for r in rows if r[1].year == y]) >= 20}}
        if len(sys.argv) > 5:  # strict holdout: drop attack days already seen while exploring
            seen = {r[1].date() for r in takeovers(rec, json.load(open(sys.argv[4])))[0]}
            R["unseen_attack_days"] = benefit([r for r in rows if r[1].date() not in seen])
    else:
        F = fix_ages(*sys.argv[2:5])
        ev = lambda G: cost([(f.package, (f.day - f.min_released).days) for f in G])
        R = {"main": ev([f for f in F if f.day >= date(2025, 1, 1)]), "all_years": ev(F),
             "with_covered_fixes": ev([f for f in fix_ages(*sys.argv[2:5], covered=True) if f.day >= date(2025, 1, 1)]),
             "high_critical": ev([f for f in F if f.day >= date(2025, 1, 1) and f.severe_batch])}
    json.dump(R, open(sys.argv[-1], "w", newline="\n"), indent=1)
    print(json.dumps(R["main"]), R.get("flow", ""))


if __name__ == "__main__":
    main()
