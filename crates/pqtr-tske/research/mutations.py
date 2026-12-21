#!/usr/bin/env python3
"""Remove one security mechanism at a time and run the tests meant to notice.

Run from the workspace root: python3 -I crates/pqtr-tske/research/mutations.py
Each entry is (name, file, text to replace, replacement, test filters). The
source file is restored after every run, also on error. A mutation is
"killed" when at least one of its tests fails.
"""
import subprocess, sys, re, os

SRC = "crates/pqtr-tske/src/"

RELEASE_ON_PRECOMMIT = """                        self.vote(VoteKind::Precommit, Some(id), out);
                        let voted = p.block.clone();
                        let mut books = std::mem::take(&mut self.books);
                        for book in &mut books {
                            let slots: Vec<(usize, u32)> =
                                book.setup.slots_of_round(voted.height).map(|(i, s)| (i, s.outcome)).collect();
                            for (i, outcome) in slots {
                                if outcome == voted.outcome {
                                    if let Some(r) = book.release(&self.key, i, id, [0; 32]) {
                                        out.push(Msg::Release(r));
                                    }
                                }
                            }
                        }
                        self.books = books;
"""

MUTATIONS = [
    ("projection norm bound not checked", "dkg.rs", ".sum::<u64>() > BV2)", ".sum::<u64>() > u64::MAX)",
     ["oversized_contribution"]),
    ("public constant of w not checked against (t, v)", "dkg.rs", "if deal.w[0] != w0 {", "if false && deal.w[0] != w0 {",
     ["rushing_dealer", "oversized_contribution", "shifting_t"]),
    ("receivers do not check their point of w", "dkg.rs",
     "        fp_dot(&self.ww, &o.shares) == fp_poly_eval(&self.deal.w, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["rushing_dealer", "oversized_contribution"]),
    ("degree test g not checked", "dkg.rs",
     "        fp_dot(&self.wg, &o.shares) == fp_poly_eval(&self.deal.g, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["wrong_or_missing_release_fingerprints", "never_blamed"]),
    ("fingerprint challenge does not depend on the posted (t, v)", "dkg.rs",
     "    for t in &deal.t {\n        pack_bits(flat(t), 32, &mut enc);\n    }\n    for v in &deal.v {\n        v.iter().for_each(|x| enc.extend(x.to_le_bytes()));\n    }\n    keccak(&[\n        b\"pqtr/tske/v1/deal-challenge\"",
     "    keccak(&[\n        b\"pqtr/tske/v1/deal-challenge\"",
     ["shifting_t"]),
    ("projection does not depend on the committed shares", "dkg.rs",
     "            slot_root,\n        ]);", "            &[0u8; 32],\n        ]);",
     ["committing_a_kernel_vector"]),
    ("phase-2 post not checked against the phase-1 commitment", "dkg.rs",
     "if commit_root(setup, i, &deal.slot_roots) != *root {", "if false && commit_root(setup, i, &deal.slot_roots) != *root {",
     ["dealing_changed"]),
    ("a complaint with any committed opening convicts the dealer", "dkg.rs",
     "if committed && !(dp.degree_ok(setup, o) && dp.value_ok(setup, o)) {", "if committed {",
     ["false_complaints", "never_blamed"]),
    ("an answer to a missing-share complaint is accepted unchecked", "dkg.rs",
     "Some(o) if self.opening_correct(setup, i, j, o) => {", "Some(o) if o.to == j => {",
     ["withheld_shares", "never_blamed"]),
    ("openings not checked against the dealer's Merkle roots", "dkg.rs",
     "        o.paths[b].index == o.to as u32\n            && o.paths[b].verify(&deal.slot_roots[b], setup.n as u32, leaf)",
     "        let _ = &leaf;\n        true",
     ["false_complaints", "never_blamed"]),
    ("release challenge fixed before the share commitments", "dkg.rs",
     "&board.digest(Phase::ShareCommit),", "&board.digest(Phase::Answer),",
     ["guessed_release_challenge"]),
    ("a refuted release fingerprint is not rebuilt", "dkg.rs",
     "                    self.rebuild.insert(o.dealer);\n", "",
     ["wrong_or_missing_release_fingerprints"]),
    ("board admits posts without a valid signature", "dkg.rs",
     "        if !setup.roster[post.from as usize].verify(&digest, &post.sig) {", "        if false {",
     ["board_admits"]),
    ("release share not checked against the share commitment", "release.rs",
     "    if rel.path.index != rel.slot || !rel.path.verify(root, setup.slots.len() as u32, leaf) {", "    if false && leaf == *root {",
     ["corrupt_release_shares"]),
    ("release signature not checked", "release.rs",
     "    if !setup.roster[rel.seat as usize].verify(&rel.digest(), &r.sig) {", "    if false {",
     ["corrupt_release_shares"]),
    ("shares dealt at degree f instead of 2f", "params.rs", "            d: 2 * f,", "            d: f,",
     ["pooled_view", "collusion_threshold"]),
    ("release fingerprint not masked", "validator.rs",
     "                        acc[l][a] += x as u64;", "                        let _ = x;",
     ["pooled_view"]),
    ("degree test not masked", "dkg.rs", "(a == a2) as u32;", "0;",
     ["pooled_view"]),
    ("share released with the precommit instead of after the decision", "bft.rs",
     "                        self.vote(VoteKind::Precommit, Some(id), out);\n", RELEASE_ON_PRECOMMIT,
     ["precommitted_block"]),
    ("shares of losing outcomes not erased at decision", "bft.rs",
     "                    book.erase(i);", "                    let _ = i;",
     ["precommitted_block"]),
    ("a certificate needs only one precommit", "bft.rs",
     "        }) && seats.len() >= chain.quorum()", "        }) && !seats.is_empty()",
     ["certificate_below_quorum"]),
    ("LosingRelease accepts a release of the decided outcome", "bft.rs",
     "                    && (release.rel.block != cert.block || !realised))", "                    && (release.rel.block != cert.block || !realised || true))",
     ["losing_and_early"]),
    ("EarlyRelease accepts a release carried one height later", "bft.rs",
     "                    && block.height <= slot.round\n", "                    && block.height <= slot.round + 1\n",
     ["random_byzantine", "losing_and_early"]),
    ("decryption skips the re-encryption check", "kem.rs", "    if u != ct.u || v != ct.v {", "    if false {",
     ["honest_generation"]),
    ("a locked node prevotes any fresh proposal", "bft.rs",
     "                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);", "                    let vote = ok;",
     ["random_byzantine", "precommitted_block"]),
]

def run(filters):
    cmd = ["cargo", "test", "--release", "-p", "pqtr-tske", "--"] + filters
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out:
        return None, out
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
    ran = len(re.findall(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M))
    return (failed, ran), out

def main():
    only = sys.argv[1:]
    killed = 0
    total = 0
    for name, file, old, new, filters in MUTATIONS:
        if only and not any(o in name for o in only):
            continue
        total += 1
        path = SRC + file
        original = open(path).read()
        if original.count(old) != 1:
            print(f"SKIPPED  {name}: anchor found {original.count(old)} times in {file}")
            continue
        try:
            open(path, "w").write(original.replace(old, new))
            res, out = run(filters)
        finally:
            open(path, "w").write(original)
        if res is None:
            err = [l for l in out.splitlines() if l.startswith("error")][:2]
            print(f"NO BUILD {name}: {err}")
            continue
        failed, ran = res
        if failed:
            killed += 1
            print(f"KILLED   {name}\n           {file}; ran {ran}, failed: {', '.join(f.split('::')[-1] for f in failed)}")
        else:
            print(f"SURVIVED {name}\n           {file}; ran {ran} tests of {filters}, none failed")
        sys.stdout.flush()
    print(f"{killed} of {total} mutations killed")
    res, _ = run(["honest_generation"])
    print("source restored; control run:", "ok" if res and not res[0] else "FAILED")

main()
