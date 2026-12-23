"""Atomic commit across validator-set changes, with and without late corruption
of retired validator sets.

The function `run` is the explicit-state model of the atomic-commit paper
(pqois, docs/design/scripts/atomic-commit/confirm.py, as of 2026-12-22), copied
with two rules and one option added. With the old rules and the option off it
is that file's model, and its rows are reproduced below.

  evidence+  no confirmation step. Apply takes a lock receipt that conflicts
             with the handover the participant recorded (the old rule
             "evidence"), and a later arbiter endorses a commit on proofs of
             the locks that are checked from the checkpoint in the descriptor
             and not against its recorded handovers.
  excuse     the protocol ("carried"), and an instance that holds a statement
             of an arbiter's old validator set which the handover it recorded
             for that arbiter excludes treats the arbiter as forked. It no
             longer needs that arbiter's receipt, provided some arbiter's
             receipt for the outcome is accepted. An arbiter all of whose
             predecessors have forked decides as the first arbiter does.
  relay      (option) a handover of an unsafe instance that one safe instance
             recorded is eventually shown to every other safe instance, and a
             statement inside a recorded boundary can be shown to whoever
             recorded it. The paper's model leaves both to the adversary.

`late` is the model's late corruption: a safe participant hands over, every
verifier records it, and only then the retired validator set is corrupted. A
run with late = () is a run in which validators erased their keys on retiring.
The question is which of the paper's negative results need `late`. The model
has no late corruption of an arbiter; that the excuse rule is unsound with it
is the paper's theorem `fork_blocks`, not a run here.

Run: python3 -I 03-handover-erasure.py   (about fifteen minutes; output in
03-handover-erasure.out)
"""
from itertools import chain, combinations

C, F = "commit", "fail"
RULES = ("receipts", "confirm", "carried", "all check", "word", "evidence", "give up",
         "evidence+", "excuse")


def subsets(xs):
    xs = sorted(xs)
    return [frozenset(c) for c in chain.from_iterable(
        combinations(xs, r) for r in range(len(xs) + 1))]


def run(rule, k, m, unsafe=(), dead=(), late=(), exit="",
        answers="", forge="lock", relay=False):
    """(violated properties, number of states)"""
    P = [f"P{i}" for i in range(1, k + 1)]
    R = [f"R{i}" for i in range(1, m + 1)]
    unsafe, dead = frozenset(unsafe), frozenset(dead)
    confirms = rule in ("confirm", "carried", "all check", "excuse")
    excuses = rule == "excuse"
    own = {**{p: ("lock", "conf") if confirms else ("lock",) for p in P},
           **{r: (C, F) for r in R}}
    safe = [x for x in P + R if x not in unsafe]
    assert not exit or not set(P) & (unsafe | dead)

    # pool: statements issued. st: per safe instance, "free", "locked",
    # "confirmed", or an outcome. rec: (verifier, unsafe instance) -> subset.
    # gone: safe participants whose retired validator set has been corrupted
    # after every verifier recorded a handover with the given statements.
    def successors(s):
        pool, st, passed, rec, gone = s
        S, K, G = dict(st), dict(rec), dict(gone)

        def acc(v, x, stmt):
            if (v, x) in K and (x + "'", stmt) in pool:
                return True
            if relay and x in R and answers == "branches" and (
                    v, x) in K and stmt in K[v, x]:
                # The next validator set serves what its boundary contains.
                return True
            if (x, stmt) not in pool:
                return False
            return (v, x) not in K or stmt in K[v, x]

        def proofs():
            return all((p, "conf") in pool or (p, "forged conf") in pool
                       for p in P)

        def stands(o, before):
            return all((q, o) in pool for q in before) and (
                o == F or proofs())

        def conflict(v, x):
            """A lock receipt of x exists that v's record of x excludes."""
            return ((x, "lock") in pool and (v, x) in K
                    and "lock" not in K[v, x]) or (x, "forged") in pool

        def every(v, stmt):
            return all(acc(v, p, stmt) for p in P)

        def forked(v, x):
            """v holds a statement of x's old validator set that the handover
            v recorded for x excludes: two branches signed by one set."""
            return excuses and (v, x) in K and any(
                (x, stmt) in pool and stmt not in K[v, x] for stmt in own[x])

        def heard(v, o, arbs):
            """Every arbiter in arbs certified o or is shown to have forked,
            and at least one certified o."""
            return all(acc(v, r, o) or forked(v, r) for r in arbs) and any(
                acc(v, r, o) for r in arbs)

        def go(must, add=(), who=None, to=None, **new):
            return ((pool | frozenset(add),
                     tuple(sorted({**S, who: to}.items())) if who else st,
                     new.get("passed", passed), new.get("rec", rec),
                     new.get("gone", gone)), must)

        for x in unsafe:
            owed = [o for o in (C, F) if x in R and answers and x not in dead
                    and stands(o, R[:R.index(x)])]
            if any((x, o) in pool for o in owed):
                owed = []
            for stmt in own[x]:
                if (x, stmt) not in pool:
                    yield go(stmt in owed, [(x, stmt)])
            face = {K[e] for e in K if e[1] == x}
            if x in R and answers == "branches" and face:
                # The other branch: what it inherited or has certified.
                sub, = face
                said = sub | {o for o in (C, F) if (x + "'", o) in pool}
                for o in (C, F):
                    if not said and stands(o, R[:R.index(x)]):
                        yield go(x not in dead, [(x + "'", o)])
            for v in safe:
                if (v, x) not in K and not (x in R and answers == "one chain"):
                    for sub in subsets(own[x]):
                        if x in R and answers and (
                                len(sub) > 1 or face and sub not in face):
                            continue
                        yield go(False, rec=tuple(sorted(
                            {**K, (v, x): sub}.items(),
                            key=lambda e: (e[0], sorted(e[1])))))
        if relay:
            # A handover that a safe instance recorded is shown to the others.
            for x in unsafe:
                for sub in {K[e] for e in K if e[1] == x}:
                    for v in safe:
                        if (v, x) not in K:
                            yield go(True, rec=tuple(sorted(
                                {**K, (v, x): sub}.items(),
                                key=lambda e: (e[0], sorted(e[1])))))
        for x in late:
            if x in S and x not in G:
                yield go(False, gone=tuple(sorted({**G, x: S[x] in (
                    ("confirmed", C, F) if forge == "conf" else
                    ("locked", "confirmed", C, F))}.items())))
            elif x in G and not G[x]:
                yield go(False, [(x, "forged conf" if forge == "conf"
                                  else "forged")])
        for p in P:
            if p in unsafe:
                continue
            live = p not in dead
            if S[p] == "free":
                yield go(False, [(p, "lock")], p, "locked")
            if S[p] == "locked" and confirms and every(p, "lock"):
                yield go(live, [(p, "conf")], p, "confirmed")
            if exit:
                asked = any((q, "out") in pool for q in P)
                if S[p] == "free":
                    yield go(asked, [(p, "out")], p, "refused")
                elif S[p] in ("locked", "confirmed"):
                    yield go(asked, [(p, "out")], p, S[p] + ", frozen")
                elif S[p].endswith("frozen"):
                    sound = S[p].startswith("confirmed")
                    if not sound and every(p, "lock"):
                        yield go(True, [(p, "conf")], p, "confirmed, frozen")
                    rest = [q for q in P if q != p]
                    if all((q, "out") in pool for q in rest):
                        yield go(True, (), p, F)
                    elif all(any((q, x) in pool for x in ("out", C, F))
                             for q in rest):
                        for o in (C, F):
                            if any((q, o) in pool for q in rest) and all(
                                    acc(p, r, o) if exit == "recorded"
                                    else (r, o) in pool for r in R) \
                                    and (o == F or sound):
                                yield go(True, (), p, o)
            if S[p] not in ("locked", "confirmed"):
                continue
            for o in (C, F):
                if not (heard(p, o, R) if excuses
                        else all(acc(p, r, o) for r in R)):
                    continue
                ok, out = True, o
                if o == C:
                    if confirms:
                        ok = S[p] == "confirmed"
                    elif rule == "word":
                        ok = True
                    elif rule in ("evidence", "evidence+"):
                        ok = all(acc(p, q, "lock") or conflict(p, q)
                                 for q in P)
                    elif not every(p, "lock"):
                        ok = rule == "give up" and any(
                            conflict(p, q) for q in P)
                        out = F
                if ok:
                    yield go(live, [(p, out)] if exit else (), p, out)
        for i, r in enumerate(R):
            if r in unsafe:
                continue
            live = r not in dead
            need = "conf" if confirms else "lock"
            if i == 0:
                if not passed:
                    yield go(live, passed=True)
                    if S[r] == "free" and every(r, need):
                        yield go(False, [(r, C)], r, C)
                elif S[r] == "free":
                    yield go(live, [(r, F)], r, F)
                continue
            if excuses and S[r] == "free" and all(
                    forked(r, q) for q in R[:i]):
                # Every arbiter before r has forked: r decides as the first.
                yield go(live, [(r, F)], r, F)
                if proofs():
                    yield go(False, [(r, C)], r, C)
            for o in (C, F):
                if S[r] == "free" and (
                        heard(r, o, R[:i]) if excuses
                        else all(acc(r, q, o) for q in R[:i])) and (
                        o == F or rule == "confirm"
                        or (proofs() if rule in ("carried", "excuse")
                            else all((p, "lock") in pool for p in P)
                            if rule == "evidence+"
                            else every(r, need))):
                    yield go(live, [(r, o)], r, o)

    s0 = (frozenset(), tuple(sorted((x, "free") for x in safe)),
          R[0] in unsafe, (), ())
    seen, todo, bad = {s0}, [s0], set()
    while todo:
        s = todo.pop()
        nexts, S = list(successors(s)), dict(s[1])
        done = {S[p] for p in P if p in S} & {C, F}
        if len(done) == 2:
            bad.add("agreement")
        if C in done and (
                any(S.get(p) in ("free", "refused") for p in P)
                or any((p, "lock") not in s[0] for p in P)):
            bad.add("validity")
        stuck = {"locked", "confirmed", "locked, frozen", "confirmed, frozen"}
        if not any(must for _, must in nexts) and any(
                S.get(p) in stuck and p not in dead for p in P) and (
                not exit or any((p, "out") in s[0] for p in P)):
            bad.add("termination")
        for t, _ in nexts:
            if t not in seen:
                seen.add(t)
                todo.append(t)
    return bad, len(seen)


def sweep(rule, sizes, **kw):
    """Every assignment of unsafe and dead instances, no late corruption.
    Per size and cause: assignments, and how many violate termination,
    validity, agreement, and the prediction for agreement."""
    rows = {}
    for k, m in sizes:
        P = {f"P{i}" for i in range(1, k + 1)}
        R = {f"R{i}" for i in range(1, m + 1)}
        for u in subsets(P | R):
            for d in subsets((P | R) - u):
                if len(u) + len(d) > (4 if k + m < 4 else 2):
                    continue
                bad, _ = run(rule, k, m, u, d, **kw)
                someone = bool(P - u - d)       # a live safe participant
                cause = ("arbiter dead" if someone and R & d else
                         "arbiter unsafe" if someone and R & u else
                         "participant unsafe" if someone and P & u else
                         "nobody to block")
                row = rows.setdefault(((k, m), cause), [0, 0, 0, 0, 0])
                row[0] += 1
                row[1] += "termination" in bad
                row[2] += "validity" in bad
                row[3] += "agreement" in bad
                row[4] += ("agreement" in bad) != (
                    R <= u and len(P - u) > 1)
    return rows


def show(label, *a, **kw):
    bad, n = run(*a, **kw)
    print(f"   {label}: {n} states; violated: "
          f"{', '.join(sorted(bad)) or 'none'}", flush=True)


def main():
    print("1. The confirmation step. No late corruption; every assignment of "
          "unsafe and dead instances.\n"
          "   Columns: assignments, of which termination fails, validity "
          "fails, agreement fails,\n"
          "   agreement differs from 'fails iff every arbiter is unsafe and "
          "two participants are safe'.")
    for rule in ("receipts", "evidence", "evidence+", "carried"):
        print(f"   rule {rule}")
        for (km, cause), row in sorted(sweep(
                rule, ((2, 1), (2, 2), (3, 1))).items()):
            print(f"     k,m={km}  {cause:18s} {row}", flush=True)
    print("\n2. The same with the retired validator set of the safe P1 "
          "corrupted after every verifier\n   recorded its handover (R1 "
          "unsafe, k=2, m=1; agreement and termination fail in every row\n"
          "   because the only arbiter is unsafe).")
    for rule in ("evidence", "evidence+", "carried"):
        show(f"{rule:9s} late", rule, 2, 1, {"R1"}, (), {"P1"})
    show("evidence+ no late", "evidence+", 2, 1, {"R1"})
    print("   The paper's run M15 (k=2, m=2, R1 unsafe on one chain, P2 "
          "unsafe, a confirmation of the\n   safe P1 forged after its "
          "handover), and the same assignment without the forgery:")
    show("carried   late", "carried", 2, 2, {"R1", "P2"}, (), {"P1"},
         answers="one chain", forge="conf")
    show("carried   no late", "carried", 2, 2, {"R1", "P2"},
         answers="one chain", forge="conf")
    print("\n3. Arbiters with two branches at a handover (the paper's run "
          "M14). No late corruption.")
    print("   The paper's model:")
    for who in ("R1", "R2"):
        show(f"carried m=2, {who} forks", "carried", 2, 2, {who},
             answers="branches")
    print("   With relay:")
    for k, m, who in ((2, 2, ("R1",)), (2, 2, ("R2",)), (2, 3, ("R1",)),
                      (2, 3, ("R2",)), (2, 3, ("R3",)), (3, 2, ("R1",)),
                      (3, 2, ("R2",)), (2, 2, ("R1", "P1")),
                      (2, 2, ("R2", "P1")), (2, 3, ("R1", "R2")),
                      (2, 3, ("R1", "R3")), (2, 2, ("R1", "R2"))):
        for rule in ("carried", "excuse"):
            show(f"{rule:8s} k={k} m={m}, unsafe and forking: "
                 f"{', '.join(who)}", rule, k, m, set(who),
                 answers="branches", relay=True)


if __name__ == "__main__":
    main()
