#!/usr/bin/env python3
"""Parse amber_wrap.py stderr logs into the 2026/021 Table 1 comparison."""
import re, sys
ROWS = [("κ=128, non-robust (Q=2^46, d=2048, β=2^41)", 128, 133, "6,688 / 28,544"),
        ("κ=128, robust (Q=2^24, d=2048, β=2^37)", 130, 133, "8,224 / 30,368"),
        ("κ=256, non-robust (Q=2^44, d=4096, β=2^40)", 263, 267, "13,888 / 57,056"),
        ("κ=256, robust (Q=2^22, d=4096, β=2^37)", 263, 267, "16,448 / 61,696")]
def parse(path):
    inst = []
    for l in open(path):
        m = re.match(r"## instance LWEParameters\(n=(\d+), q=(\d+), Xs=D\(σ=([\d.]+)\).*m=(\d+), tag='(\w+ ?\w*)'", l)
        if m:
            inst.append({"n": int(m[1]), "sigma": m[3], "m": int(m[4]), "tag": m[5], "att": {}}); continue
        m = re.match(r"##\s+(\S+)\s+rop=2\^(\S+)", l)
        if m and inst:
            inst[-1]["att"][m[1]] = float(m[2])
        m = re.match(r"##\s+\(took (\d+)s\)", l)
        if m and inst: inst[-1]["done"] = True
    return [i for i in inst if i.get("done")]
def latex_rows(path):
    try:
        return [l.strip() for l in open(path) if "&" in l]
    except FileNotFoundError:
        return []
def table(logs):
    P = []
    P.append("| Table 1 row | Instance (as built by `amber_sec.py`) | Claimed (paper Table 1) | Real, estimator `d2bf9ca` (pinned by 2026/021) | Real, estimator `6876cd0` (HEAD) | Per attack, MATZOV gate count (HEAD) | Δ | Verdict |")
    P.append("|---|---|---|---|---|---|---|---|")
    data = {k: parse(v) for k, v in logs.items()}
    for r, (name, ek, ct, sizes) in enumerate(ROWS):
        for which, claim, idx in (("ct", ct, 2 * r), ("ek", ek, 2 * r + 1)):
            cells = []; per = "not finished"; inst_txt = ""; mins = []
            for k in ("pinned", "head"):
                d = data[k]
                if idx < len(d):
                    a = d[idx]["att"]; fin = {x: v for x, v in a.items() if v == v and v != float("inf")}
                    b = min(fin, key=fin.get); mins.append(fin[b])
                    cells.append(f"{fin[b]:.2f} ({b}) → **{int(fin[b])}**")
                    inst_txt = f"{which}: n={d[idx]['n']}, m={d[idx]['m']}, σ={d[idx]['sigma']}, q=2^50"
                    if k == "head": per = ", ".join(f"{x} {'∞' if v == float('inf') else f'{v:.1f}'}" for x, v in a.items())
                else:
                    cells.append("not finished")
            if mins:
                delta = int(min(mins)) - claim; verdict = "reproduced" if all(int(x) == claim for x in mins) else "differs"
                P.append(f"| {name} | {inst_txt} | {claim} | {cells[0]} | {cells[1]} | {per} | {delta:+d} | {verdict} |")
            else:
                P.append(f"| {name} | {which} | {claim} | not finished | not finished | | | not run to completion |")
    return "\n".join(P)
if __name__ == "__main__":
    print(table({"pinned": "amber_pinned/job.err", "head": "amber_head/job.err"}))
    for k in ("amber_pinned", "amber_head"):
        print(k, latex_rows(k + "/job.log"))
