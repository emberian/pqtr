"""Tables for REPORT.md from the JSON lines in out/. Usage: python3 -I summarize.py"""
import collections, json, os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")


def load(name):
    p = os.path.join(OUT, name)
    if not os.path.exists(p):
        return []
    rows = []
    for l in open(p):
        l = l.strip()
        if l.startswith("{"):
            rows.append(json.loads(l))
    return rows


def methods(v):
    c = collections.Counter(r.get("method", "?").split(" ")[0] for r in v)
    return ", ".join(f"{k} {n}" for k, n in sorted(c.items()))


def unpacked(name, title):
    rows = load(name)
    if not rows:
        return
    print(f"\n### {title} ({len(rows)} runs, {sum(r['recovered'] for r in rows)} recovered)\n")
    print("| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |")
    print("|---|---|---|---|---|---|---|---|---|")
    g = collections.OrderedDict()
    for r in rows:
        g.setdefault((r["degree"], r.get("absent", 0), r["wrong"]), []).append(r)
    for (deg, ab, e), v in g.items():
        print(f"| {deg} | {ab} | {e} | {v[0]['D']} | {v[0]['worst_case_bound']} | {max(r['dim'] for r in v)} | {len(v)} | {sum(r['recovered'] for r in v)} | "
              f"{methods(v)} |")
    bad = [r for r in rows if not r["recovered"]]
    for r in bad:
        print(f"\nnot recovered: degree {r['degree']}, pattern {r['pattern']} {r['param']}, seed {r['seed']}, dimension {r['dim']}, {r.get('method')}, {r.get('error', '')}")
    worst = [r for r in rows if r["dim"] == r["worst_case_bound"] and r["dim"] > 0]
    pats = collections.Counter(f"{r['pattern']}" for r in worst)
    allp = collections.Counter(f"{r['pattern']}" for r in rows)
    print("\nRuns per pattern (and how many of them reached the bound): "
          + ", ".join(f"{k} {n} ({pats.get(k, 0)})" for k, n in allp.items()) + ".")


def packed(name, title):
    rows = load(name)
    if not rows:
        return
    print(f"\n### {title} ({len(rows)} runs, {sum(r['recovered'] for r in rows)} recovered)\n")
    print("| secrets per polynomial | share (elements, bytes) | degree | privacy | spare D | bound | largest dimension seen | runs | recovered | selection |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    g = collections.OrderedDict()
    for r in rows:
        g.setdefault((r["ell"], r["D"]), []).append(r)
    for (ell, D), v in g.items():
        r0 = v[0]
        print(f"| {ell} | {r0['share_elements']}, {r0['share_elements'] * 1.5:.0f} | {r0['degree']} | {r0['privacy']} ({r0['privacy'] / r0['f']:.2f} f) | {D} | {r0['worst_case_bound']} | "
              f"{max(r['dim'] for r in v if r['dim'] is not None)} | {len(v)} | {sum(r['recovered'] for r in v)} | {methods(v)} |")
    for r in rows:
        if not r["recovered"]:
            print(f"\nnot recovered: ell {r['ell']}, D {r['D']}, pattern {r['pattern']} {r['param']}, dimension {r['dim']}, {r.get('method')}, {r.get('error', '')}")


def folded(name, title):
    rows = load(name)
    if not rows:
        return
    done = [r for r in rows if "skipped" not in r]
    print(f"\n### {title} ({len(done)} runs, {sum(r['recovered'] for r in done)} recovered)\n")
    print("| bundle m | slots w | share (elements, bytes) | K | privacy | s | list bound | polynomials listed, by pattern of the wrong bundles | largest space dimension | recovered |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    g = collections.OrderedDict()
    for r in rows:
        g.setdefault((r["m"], r["w"]), []).append(r)
    for (m, w), v in g.items():
        d = [r for r in v if "skipped" not in r]
        r0 = d[0]
        lists = ", ".join(f"{r['kind']} {r['list']}" + (f" ({r['distinct_secrets']} secret)" if r["distinct_secrets"] < r["list"] else "") if "skipped" not in r
                          else f"{r['kind']} not constructible" for r in v)
        print(f"| {m} | {w} | {r0['share_elements']}, {r0['share_elements'] * 1.5:.0f} | {r0['K']} | {r0['privacy']} ({r0['privacy'] / r0['f']:.2f} f) | {r0['s']} | "
              f"{r0['list_bound']} | {lists} | {max(r['space_dim'] for r in d)} | {sum(r['recovered'] for r in d)} of {len(d)} |")


def boundary(name, title):
    rows = load(name)
    if not rows:
        return
    print(f"\n### {title}\n")
    print("| coset dimension | lattice dimension | recovered | reduction that found the key | seconds |")
    print("|---|---|---|---|---|")
    g = collections.OrderedDict()
    for r in rows:
        g.setdefault(r["w"], []).append(r)
    for w, v in g.items():
        print(f"| {w} | {v[0].get('lattice_dim')} | {sum(r['recovered'] for r in v)} of {len(v)} | {', '.join(r['method'] for r in v)} | {', '.join(str(r['seconds']) for r in v)} |")


def times(name):
    rows = load(name)
    if not rows:
        return
    print("\n### Times, best of three\n")
    print("| decoder | case | dimension | candidates step, s | selection step, s | recovered |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        c = r["case"]
        if r["kind"] == "unpacked":
            d = f"n = {c['n']}, degree 2f - {c['c']}, {c['pattern']} {c['param'] or ''}"
        elif r["kind"] == "packed":
            d = f"n = {c['n']}, {c['ell']} secrets per polynomial, D = {c['D']}, {c['pattern']} {c['param'] or ''}"
        else:
            d = f"n = {c['n']}, m = {c['m']}, w = {c['w']}, {c['kind']}"
        print(f"| {r['kind']} | {d} | {r['dimension']} ({r['method']}) | {r['first_step_seconds']:.2f} | {r['second_step_seconds']:.2f} | {r['recovered']} |")


def estimates(name):
    rows = load(name)
    if not rows:
        return
    by = collections.OrderedDict()
    for r in rows:
        by.setdefault(r["tag"], {})[r["attack"]] = r
    full = ["usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid", "arora-gb", "bkw"]
    print("\n### Lattice estimator\n")
    print("| instance | unknowns | sigma | cheapest attack (MATZOV gates, log2) | primal uSVP | block size | Core-SVP uSVP | Core-SVP dual hybrid | attacks run |")
    print("|---|---|---|---|---|---|---|---|---|")

    def key(t):
        kind = 0 if t.startswith("reference") else 1 if t.startswith("outsider") else 2 if "one bit" not in t else 3
        S = int(t.split("S=")[1].split(" ")[0]) if "S=" in t else 0
        return (kind, "2f" in t, S)
    for tag in sorted(by, key=key):
        a = by[tag]
        fin = {k: a[k]["log2_rop"] for k in full if k in a and a[k].get("log2_rop") is not None}
        b = min(fin, key=fin.get)
        par = a[b]["params"]
        n = par.split("n=")[1].split(",")[0]
        xs = par.split("Xs=")[1].split(", Xe")[0]
        sig = xs.split("stddev=")[1].split(",")[0] if "stddev=" in xs else xs
        g = lambda k: "" if k not in a or a[k].get("log2_rop") is None else f"{a[k]['log2_rop']:.1f}"
        print(f"| {tag} | {n} | {sig} | {fin[b]:.1f} ({b}) | {g('usvp')} | {a['usvp'].get('beta', '')} | {g('rough_usvp')} | {g('rough_dual_hybrid')} | {len(a)} |")


if __name__ == "__main__":
    estimates("bitslot_estimates.jsonl")
    unpacked("release_n100.jsonl", "Unpacked, n = 100, f = 33, all shares present")
    unpacked("release_n2000.jsonl", "Unpacked, n = 2000, f = 666, all shares present")
    unpacked("release_absent.jsonl", "Unpacked, n = 100, silent validators")
    packed("release_packed100.jsonl", "Packed (interleaved), n = 100, 33 wrong shares")
    packed("release_packed2000.jsonl", "Packed (interleaved), n = 2000, 666 wrong shares")
    folded("folded_n100.jsonl", "Folded, n = 100, 33 wrong bundles")
    boundary("lattice_boundary_first.jsonl", "Selection step alone, generic cosets, first run (fixed choice of coordinates)")
    boundary("lattice_boundary.jsonl", "Selection step alone, generic cosets, second run (random choice of coordinates)")
    times("timing.jsonl")
