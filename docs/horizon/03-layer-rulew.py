"""Rule W of 03-pqois-layer.md in the explicit-state model of the companion
note, and the control that the companion proposes.

The model is 03-handover-erasure.py (beside this file), which is the model of
the atomic-commit paper with the rule "excuse" added. This script loads that
source, makes the eight textual replacements listed in PATCHES, and runs it. With
the old rule names the patched model is the companion's, which the first
block below checks on three of its rows.

  wild       Rule W: an instance that holds evidence that an arbiter forked
             counts that arbiter as having certified both outcomes. A later
             arbiter endorses an outcome that every earlier arbiter certified
             or is convicted for (commit only with the confirmations). No
             arbiter has a deadline of its own, and no real receipt is asked
             for when every arbiter is convicted.
  EXT        (option) what an unsafe arbiter owes. In the companion's model
             it owes an outcome once every earlier arbiter's first validator
             set has certified that outcome. With EXT it also owes one when
             an earlier arbiter has two branches, which is "answers" as
             Theorem 1 of the note reads it: a convicted arbiter is one at
             which both outcomes stand.
  late_arb   (control) late corruption of a safe arbiter: after it has
             certified its outcome, its retired validator set signs a second
             branch, so that every instance holds "evidence" of a fork. With
             closed epochs this move does not exist.

Run: python3 -I 03-layer-rulew.py     (a few minutes)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "03-handover-erasure.py")).read()

PATCHES = (
    # 1. the new rule has the confirmation step and excuses
    ('confirms = rule in ("confirm", "carried", "all check", "excuse")',
     'confirms = rule in ("confirm", "carried", "all check", "excuse", '
     '"wild")'),
    ('excuses = rule == "excuse"',
     'excuses = rule in ("excuse", "wild")'),
    # 2. a forged fork (the control) convicts; otherwise as before
    ('            return excuses and (v, x) in K and any(\n'
     '                (x, stmt) in pool and stmt not in K[v, x] '
     'for stmt in own[x])',
     '            return excuses and ((x, "forged fork") in pool or (\n'
     '                (v, x) in K and any((x, stmt) in pool and stmt not in '
     'K[v, x]\n                                    for stmt in own[x])))'),
    # 3. Rule W asks for no real receipt
    ('            return all(acc(v, r, o) or forked(v, r) for r in arbs) '
     'and any(\n                acc(v, r, o) for r in arbs)',
     '            return all(acc(v, r, o) or forked(v, r) for r in arbs) '
     'and (\n                rule == "wild" or any(acc(v, r, o) '
     'for r in arbs))'),
    # 4. no arbiter decides on its own under Rule W; it endorses
    ('            if excuses and S[r] == "free" and all(',
     '            if rule == "excuse" and S[r] == "free" and all('),
    ('                        or (proofs() if rule in ("carried", "excuse")',
     '                        or (proofs() if rule in ("carried", "excuse", '
     '"wild")'),
    # 6. EXT: an outcome also stands at an earlier arbiter with two branches
    ('            return all((q, o) in pool for q in before) and (\n'
     '                o == F or proofs())',
     '            return all((q, o) in pool or (EXT and q in unsafe and any(\n'
     '                e[1] == q and any((q, t) in pool and t not in K[e]\n'
     '                                  for t in own[q]) for e in K))\n'
     '                       for q in before) and (o == F or proofs())'),
    # 5. the control move
    ('        for x in late:\n',
     '        for x in LATE_ARB:\n'
     '            if S.get(x) in (C, F) and (x, "forged fork") not in pool:\n'
     '                yield go(False, [(x, "forged fork")])\n'
     '        for x in late:\n'),
)


def load():
    src = SRC
    for old, new in PATCHES:
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    env = {"__name__": "model", "LATE_ARB": (), "EXT": False}
    exec(compile(src, "03-handover-erasure.py (patched)", "exec"), env)
    return env


def main():
    env = load()
    run = env["run"]

    def show(label, rule, k, m, unsafe, late_arb=(), **kw):
        env["LATE_ARB"] = tuple(late_arb)
        bad, n = run(rule, k, m, set(unsafe), **kw)
        env["LATE_ARB"] = ()
        print(f"   {label}: {n} states; violated: "
              f"{', '.join(sorted(bad)) or 'none'}", flush=True)
        return bad

    print("0. The patched model with the companion's rules, three of its "
          "rows (expected: termination;\n   none; termination).")
    show("carried k=2 m=2, R1 forks", "carried", 2, 2, {"R1"},
         answers="branches", relay=True)
    show("excuse  k=2 m=2, R1 forks", "excuse", 2, 2, {"R1"},
         answers="branches", relay=True)
    show("excuse  k=2 m=3, R1 and R3 fork", "excuse", 2, 3, {"R1", "R3"},
         answers="branches", relay=True)

    print("\n1. Rule W, arbiters with two branches at a handover, no late "
          "corruption.")
    for k, m, who in ((2, 2, ("R1",)), (2, 2, ("R2",)), (2, 3, ("R1",)),
                      (2, 3, ("R2",)), (2, 3, ("R3",)), (3, 2, ("R1",)),
                      (3, 2, ("R2",)), (2, 2, ("R1", "P1")),
                      (2, 2, ("R2", "P1")), (2, 3, ("R1", "R2")),
                      (2, 3, ("R1", "R3")), (2, 3, ("R2", "R3")),
                      (2, 2, ("R1", "R2"))):
        show(f"wild k={k} m={m}, unsafe and forking: {', '.join(who)}",
             "wild", k, m, who, answers="branches", relay=True)

    print("   The row that fails, with EXT:")
    env["EXT"] = True
    show("wild k=2 m=3, unsafe and forking: R1, R3", "wild", 2, 3,
         ("R1", "R3"), answers="branches", relay=True)
    show("carried k=2 m=3, unsafe and forking: R1, R3", "carried", 2, 3,
         ("R1", "R3"), answers="branches", relay=True)
    env["EXT"] = False

    print("\n2. Rule W with no fork at all: every assignment of unsafe and "
          "dead instances, against the\n   paper's protocol. Columns as in "
          "the companion: assignments, termination fails, validity\n   "
          "fails, agreement fails, agreement differs from the paper's "
          "characterization.")
    sweep = env["sweep"]
    same = True
    for sizes in (((2, 1),), ((2, 2),), ((3, 1),)):
        a = sweep("carried", sizes)
        b = sweep("wild", sizes)
        same &= a == b
        for key in sorted(b):
            print(f"     k,m={key[0]}  {key[1]:18s} wild {b[key]}  "
                  f"carried {a[key]}", flush=True)
    print(f"   identical rows: {same}")

    print("\n3. The control: a safe arbiter's retired validator set signs a "
          "second branch after the arbiter\n   has decided. The other "
          "arbiter is unsafe (k=2, m=2).")
    for rule in ("carried", "excuse", "wild"):
        show(f"{rule:7s} R2 unsafe, late corruption of R1", rule, 2, 2,
             {"R2"}, late_arb=("R1",))
        show(f"{rule:7s} R1 unsafe, late corruption of R2", rule, 2, 2,
             {"R1"}, late_arb=("R2",))
        show(f"{rule:7s} R2 unsafe, no late corruption", rule, 2, 2, {"R2"})


if __name__ == "__main__":
    sys.exit(main())
