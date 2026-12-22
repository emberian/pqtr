# pqtr

Post-quantum threshold release: secrets sealed to a future decision of a BFT chain
(a slot and its outcome) and opened when that outcome is final. Validators release
their shares only after they have decided, or bound to the protocol's own decision
unit on a locked vote; a share carried on a precommit for a key named only by
(height, outcome) can be collected for an outcome that loses.

Crates under `crates/`:

- `pqtr-core`: shared hashing, Merkle trees, body encryption, ML-DSA signatures.
- `pqtr-sched` (construction A): per-operator committed per-slot ML-KEM keys,
  sender-chosen access structures, resolution lanes, recipient release, branch
  sealing, linear (sum-only) release.
- `pqtr-mpc`: dealer-free exact threshold ML-KEM-768 key generation with
  replay-based identifiable abort, and release.
- `pqtr-tske`: per-slot Module-LWE keys from a linear DKG, decryptable by 2f+1.
  Fewer colluders learn nothing only while at least 2f+1 validators deal,
  which its parameters allow up to 105 validators.
- `pqtr-c1`: threshold identity-based release for arbitrary identities (v2).

Reports for each piece, including the attacks found on earlier versions, are in
`docs/reports/`. This is research code: nothing here is audited, and several
earlier versions were found broken (see the reports).

Licensed under the GNU General Public License, version 3 or later.
