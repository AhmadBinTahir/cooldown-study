"""List malicious-package records that name specific versions of an npm package.

usage: candidates.py OSV_NPM_ZIP OUT_JSON
"""
import json, sys, zipfile

out = []
with zipfile.ZipFile(sys.argv[1]) as z:
    for n in z.namelist():
        if not n.startswith("MAL"):
            continue
        r = json.loads(z.read(n))
        a = r["affected"][0]
        whole = any(e.get("introduced") == "0" and not any("fixed" in q or "last_affected" in q for q in g["events"])
                    for g in a.get("ranges", []) for e in g["events"])
        if not r.get("withdrawn") and not whole and a.get("versions"):
            out.append((a["package"]["name"], a["versions"], r["published"], r["id"]))
json.dump(out, open(sys.argv[2], "w"))
