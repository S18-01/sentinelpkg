"""Compare two scanner builds on the same packages and fail if detection drops.

    python3 compare.py LABELS MAL_BEFORE MAL_AFTER FRESH_BEFORE FRESH_AFTER REPORT.json
"""
import collections, json, os, sys

labels = json.load(open(sys.argv[1]))
load = lambda p: {r["input"].split("/")[-1]: r for r in map(json.loads, open(p)) if not r.get("error")}
mal, fresh = (load(sys.argv[2]), load(sys.argv[3])), (load(sys.argv[4]), load(sys.argv[5]))
hit = lambda r: r["verdict"] == "malicious"


def notice(title, lines):
    print(f"\n== {title}\n" + "\n".join(lines))
    print(f"::notice title={title}::" + "%0A".join(lines))


cases = [c for c in labels if c in mal[0] and c in mal[1]]
rows = collections.defaultdict(lambda: [0, 0, 0])
for c in cases:
    l = labels[c]
    for key in ("all", l["half"], f'{l["half"]} {l["ecosystem"]}/{l["kind"]}'):
        rows[key][0] += 1
        rows[key][1] += hit(mal[0][c])
        rows[key][2] += hit(mal[1][c])
notice("Real malware detected", [f"{k}: {n} packages, before {b} ({b/n:.1%}), after {a} ({a/n:.1%})" for k, (n, b, a) in sorted(rows.items())])

both = [k for k in fresh[0] if k in fresh[1]]
f = [sum(hit(fresh[i][k]) for k in both) for i in (0, 1)]
eco = lambda k: "npm" if k.endswith(".tgz") else "pypi"
notice("Brand-new packages flagged for review", [f"{len(both)} packages, before {f[0]} ({f[0]/max(len(both),1):.1%}), after {f[1]} ({f[1]/max(len(both),1):.1%})"] +
       [f"{e}: {sum(eco(k) == e for k in both)} packages, before {sum(eco(k) == e and hit(fresh[0][k]) for k in both)}, after {sum(eco(k) == e and hit(fresh[1][k]) for k in both)}" for e in ("pypi", "npm")])

show = lambda c, i: f'{labels[c]["ecosystem"]}/{labels[c]["kind"]}/{labels[c]["name"]} score {mal[i][c]["score"]} {",".join(mal[i][c].get("rules") or [])}'
tune = [c for c in cases if labels[c]["half"] == "tune"]
lost = [c for c in tune if hit(mal[0][c]) and not hit(mal[1][c])]
missed = [c for c in tune if not hit(mal[1][c])]
notice("Tune half: newly missed", [show(c, 0) + "  ->  " + show(c, 1).split(" score ")[1] for c in lost[:60]] or ["none"])


def shape(c):
    """What the package runs on install and its largest files, to see why it was missed."""
    root = os.path.join(os.path.dirname(sys.argv[1]), "mal", c)
    sizes = sorted(((os.path.getsize(p), os.path.relpath(p, root)) for d, _, fs in os.walk(root) for f in fs
                    if not os.path.islink(p := os.path.join(d, f))), reverse=True)
    hooks = remote = ""
    try:
        m = json.load(open(os.path.join(root, "package.json")))
        hooks = "; ".join(f"{k}={str(v)[:70]}" for k, v in (m.get("scripts") or {}).items() if k in ("preinstall", "install", "postinstall", "prepare"))
        deps = {**(m.get("dependencies") or {}), **(m.get("optionalDependencies") or {})}
        remote = " ".join(f"{k}:{str(v)[:50]}" for k, v in deps.items() if ":" in str(v) or "/" in str(v))
    except (OSError, ValueError, AttributeError):
        pass
    return f"{len(sizes)} files, " + " ".join(f"{n[-32:]}={s//1024}k" for s, n in sizes[:4]) + f" | {hooks} | {remote[:120]}"


for group in sorted({(labels[c]["ecosystem"], labels[c]["kind"]) for c in missed}):
    these = [c for c in missed if (labels[c]["ecosystem"], labels[c]["kind"]) == group]
    notice("Tune half: still missed, " + "/".join(group), [f"{len(these)} in total"] + [show(c, 1).split("/", 2)[2] + " | " + shape(c) for c in these[:45]])

n, b, a = rows["holdout"]
json.dump({"malware": {k: dict(zip(("packages", "before", "after"), v)) for k, v in rows.items()},
           "fresh": {"packages": len(both), "before": f[0], "after": f[1]}}, open(sys.argv[6], "w"), indent=1)
if a < b:
    print(f"::error::detection on the holdout half fell from {b} to {a} of {n}")
    sys.exit(1)
