"""Run focused tests against one source change at a time in a scratch crate.

`python3 mutations.py [word]` runs only the cases whose test name contains the word.
"""
from pathlib import Path
import sys
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
# (file, [(before, after), ...], the test that must then fail). A change
# that weakens the verifier is paired with the same change in the prover
# where an honest proof would otherwise stop verifying.
CASES = [
    # The key part of B[n+2] and the void rule (src/block.rs, src/cipher.rs).
    ("block.rs", [("if key.open(ct).is_ok() {", "if false {")], "tests::a_void_is_confirmed_by_one_key_set"),
    ("block.rs", [("(Some(_), false) => return Err(Invalid::KeysWithoutVoid),", "(Some(_), false) => None,")],
     "tests::opened_tickets_carry_tapes_and_no_key_set"),
    ("block.rs", [("(None, true) => return Err(Invalid::VoidWithoutKeys),", "(None, true) => None,")],
     "tests::a_void_is_confirmed_by_one_key_set"),
    ("block.rs", [("if keys.len() != self.t {", "if keys.len() < self.t {")],
     "tests::a_void_is_confirmed_by_one_key_set"),
    ("block.rs", [(".any(|(e, (t, _))| e.ticket() != *t)", ".any(|_| false)")],
     "tests::opened_tickets_carry_tapes_and_no_key_set"),
    ("block.rs", [("Some(i) => each + u64::from((i as u64) < rest),", "Some(_) => each,")],
     "tests::a_spoiler_in_every_slot_pays_for_its_key_set"),
    ("block.rs", [("                None => 0,\n", "                None => each,\n")],
     "tests::buy_every_ticket_and_spoil_all_ciphertexts"),
    # Row (ii) directory-free verification and non-empty batch indexing (src/dirfree.rs).
    ("dirfree.rs", [("if verify_merkle(leaf, merkle_idx, &auth.path) != self.roots[i] {", "if false {")],
     "tests::row_ii_directory_free_validator_and_nonempty_batch_indexing"),
    ("dirfree.rs", [("if verify_merkle(leaf, merkle_idx, &col.path) != self.roots[j] {", "if false {")],
     "tests::row_ii_directory_free_validator_and_nonempty_batch_indexing"),
    ("dirfree.rs", [("DirectoryFreeWitness::Empty => Ok(vec![]),",
                     "DirectoryFreeWitness::Empty => { self.next_batch += 1; Ok(vec![]) },")],
     "tests::row_ii_directory_free_validator_and_nonempty_batch_indexing"),
    # The challenge code (src/index.rs).
    ("index.rs", [("let y = self.field.evaluate(&self.message(id), i as u16);",
                   "let y = self.field.evaluate(&self.message(id), (i % 16) as u16);")],
     "tests::sibling_blocks_open_exactly_below_f_plus_k"),
    ("index.rs", [("if name >> 8 == 1 { 1 } else { -1 },", "1,")], "index::tests::names_are_one_to_one"),
    ("index.rs", [("let width = if s == 0 { usize::from(NAME) } else { m };\n            out.push",
                   "let width = m;\n            out.push")], "index::tests::parameters"),
    ("lib.rs", [("d > 4 && d < s.ring.q - 4", "false")], "tests::release_mutations"),
    ("lib.rs", [("if seen[r.member]", "if false")], "tests::release_mutations"),
    ("cipher.rs", [("if self.build_header(tape) != header {", "if false {")],
     "cipher::tests::reauthenticated_absent_wrap"),
    # Shares 14 and 31 are the same evaluation.
    ("field.rs", [("(rows, targets)", "(rows, &targets.iter().map(|x| x & 14).collect::<Vec<_>>())")],
     "field::tests::privacy_rank"),
    # Registration. The first is the prototype's assumption: no proof checked.
    ("lib.rs", [("if !proof::Ctx::new(self, self.shape).verify(&statement, &columns, &posted.proof) {",
                 "if false {")], "tests::malformed_registrations_name_their_member"),
    ("lib.rs", [("        h.update(&(member as u32).to_be_bytes());\n", "")],
     "tests::malformed_registrations_name_their_member"),
    ("lib.rs", [("        h.update(&epoch.number.to_be_bytes());\n", "")],
     "tests::malformed_registrations_name_their_member"),
    ("lib.rs", [("        h.update(&epoch.first_slot.to_be_bytes());\n", "")],
     "tests::malformed_registrations_name_their_member"),
    ("lib.rs", [("if values.iter().any(|&v| v >= self.field.q) {", "if false {")],
     "tests::malformed_registrations_name_their_member"),
    ("lib.rs", [("        if index >= epoch.slots as u64 {\n            return Err(Error::Parameters);\n        }\n        if let Some(i) =\n            (0..roster.len()).find(|&i| roster[i].member != i || roster[i].epoch != epoch)",
                 "        if index >= epoch.slots as u64 {\n            return Err(Error::Parameters);\n        }\n        if let Some(i) =\n            (0..roster.len()).find(|&i| roster[i].epoch != epoch)")],
     "tests::committee_limits"),
    ("lib.rs", [("        if index >= epoch.slots as u64 {\n            return Err(Error::Parameters);\n        }\n        if let Some(i) =\n            (0..roster.len()).find(|&i| roster[i].member != i || roster[i].epoch != epoch)",
                 "        if index >= epoch.slots as u64 {\n            return Err(Error::Parameters);\n        }\n        if let Some(i) =\n            (0..roster.len()).find(|&i| roster[i].member != i)")],
     "tests::committee_limits"),
    ("lib.rs", [("if index >= epoch.slots as u64 {", "if false {")], "tests::committee_limits"),
    # The proof's verifier.
    ("proof.rs", [("if hash != root {", "if false {")], "proof::tests::every_part_of_a_proof_is_checked"),
    ("proof.rs", [("rest.is_empty().then_some(())", "Some(())")],
     "proof::tests::every_part_of_a_proof_is_checked"),
    ("proof.rs", [("(0..self.shape.t)\n", "(0..1)\n")], "proof::tests::every_part_of_a_proof_is_checked"),
    ("proof.rs", [("f.eval_ext(w, eta) == targets.0 &&", "true &&")],
     "proof::tests::a_changed_combination_or_quotient_is_refused"),
    ("proof.rs", [("&& f.ext_scale(&f.eval_ext(g, eta), vanish) == targets.1", "&& true")],
     "proof::tests::a_changed_combination_or_quotient_is_refused"),
    ("proof.rs", [("&& f.ext_scale(&f.eval_ext(g, eta), vanish) == targets.1", "&& true")],
     "proof::tests::a_witness_that_is_not_ternary_has_no_proof"),
    ("lib.rs", [("let du = if k == 5 { 13 } else { 12 };", "let du = 12;")],
     "tests::the_worst_admitted_key_meets_the_failure_target"),
    # A proof would have a second encoding: an element written as itself
    # plus q, or a padding bit set.
    ("proof.rs", [("        if x >= f.q {\n            return None;\n        }\n", "")],
     "proof::tests::a_second_encoding_of_a_proof_is_refused"),
    ("proof.rs", [("(buf == 0).then_some(out)", "Some(out)")],
     "proof::tests::a_second_encoding_of_a_proof_is_refused"),
    # No range check on the derived errors, then none on the committed secrets/errors,
    # in both the prover and the verifier.
    ("proof.rs", [("let (ca, cb) = (self.cube(ea[j]) as u64, self.cube(eb[j]) as u64);",
                   "let (ca, cb) = (0u64, 0u64);"),
                  ("let (ca, cb) = (self.cube(ea) as u64, self.cube(eb) as u64);",
                   "let (ca, cb) = (0u64, 0u64);")],
     "proof::tests::a_witness_that_is_not_ternary_has_no_proof"),
    ("proof.rs", [("let u_cube = self.cube(c.evals[r][j]) as u64;", "let u_cube = 0u64;"),
                  ("let u_cube = self.cube(u[r]) as u64;", "let u_cube = 0u64;")],
     "proof::tests::a_witness_that_is_not_ternary_has_no_proof"),
    # The mask of g no longer enters the check or the answer.
    ("proof.rs", [("let for_g = f.ext_add(&acc.map(|x| f.red(x)), &f.ext_scale(&mask, vanish));",
                   "let for_g = acc.map(|x| f.red(x)); let _ = mask;"),
                  ("*slot = f.ext_add(slot, &blind(i + 1, d));", "let _ = slot;")],
     "proof::tests::every_passing_view_comes_from_exactly_one_choice_of_coins"),
]


if len(sys.argv) > 1:
    CASES = [case for case in CASES if sys.argv[1] in case[-1]]


def run(root, name, expect_pass):
    cmd = ["cargo", "test", "--locked", "--lib", name, "--", "--exact"]
    p = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    result = "ok" if expect_pass else "FAILED"
    if (p.returncode == 0) != expect_pass or f"test {name} ... {result}" not in p.stdout:
        raise RuntimeError(p.stderr + p.stdout)
    print(f"{name}: {result}", flush=True)


with tempfile.TemporaryDirectory(dir=HERE) as scratch:
    root = Path(scratch)
    for file in ("Cargo.toml", "Cargo.lock"):
        # A shared Cargo target can otherwise reuse a mutant test binary
        # for the unmodified package after the scratch tree is removed.
        data = (HERE / file).read_text()
        assert data.count('name = "srpw"') == 1
        data = data.replace('name = "srpw"', 'name = "srpw-mutant"')
        # The scratch crate sits elsewhere, so paths into the repository are absolute there.
        data = data.replace('path = "../../', f'path = "{HERE.parent.parent}/')
        (root / file).write_text(data)
    # Give the baseline sources fresh mtimes on repeated runs.
    shutil.copytree(HERE / "src", root / "src", copy_function=shutil.copy)
    for name in dict.fromkeys(case[-1] for case in CASES):
        run(root, name, True)
    for file, edits, name in CASES:
        path = root / "src" / file
        original = path.read_text()
        changed = original
        for before, after in edits:
            assert changed.count(before) == 1, before
            changed = changed.replace(before, after)
            print(f"Mutating {before!r} to {after!r}", flush=True)
        path.write_text(changed)
        run(root, name, False)
        path.write_text(original)
