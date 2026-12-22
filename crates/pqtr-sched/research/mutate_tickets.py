#!/usr/bin/env python3
"""Source-level mutation runs for the ticketed lanes of pqtr-sched.

Each mutation removes one mechanism by editing one place in one source file. The runner
then runs the crate's unit tests and tests/tickets.rs and lists the tests that fail. A
mutation with no failing test survived. The source file is restored after every run and
compared byte for byte.

Usage (from the workspace root):
    python3 crates/pqtr-sched/research/mutate_tickets.py [--only NAME[,NAME...]] [--out FILE]

Exit status 0 if every mutation is killed, 1 otherwise. Do not run other cargo commands on
this crate while it runs: the working tree is temporarily mutated.

The runner refuses to start while another copy holds its lock, or while the crate's sources
differ from git (a mutation left behind by a killed run, or uncommitted work that a restore
could confuse). On SIGTERM or SIGINT it restores the file before exiting.
"""
import argparse
import fcntl
import hashlib
import os
import re
import signal
import subprocess
import sys
import tempfile

SRC = os.path.join("crates", "pqtr-sched", "src")
TEST = ["cargo", "test", "--release", "-p", "pqtr-sched", "--lib", "--test", "tickets",
        "--no-fail-fast"]

# (name, file, old text, new text, what the mutation removes)
MUTATIONS = [
    ("no-erasure", "master.rs",
     "            some => Some(self.ticket_release(epoch, tag, some)?),\n        };\n"
     "        self.puncture_lane(tag);\n",
     "            some => Some(self.ticket_release(epoch, tag, some)?),\n        };\n",
     "resolve_tickets erases the lane after releasing"),
    ("erase-tag-only", "master.rs",
     "            some => Some(self.ticket_release(epoch, tag, some)?),\n        };\n"
     "        self.puncture_lane(tag);\n",
     "            some => Some(self.ticket_release(epoch, tag, some)?),\n        };\n"
     "        self.puncture(tag);\n",
     "the erasure takes the lane's other outcomes with it"),
    ("cover-half-full", "tickets.rs",
     "        if hi - lo == size as usize {\n",
     "        if 2 * (hi - lo) > size as usize {\n",
     "a cover node is emitted only for a fully included subtree"),
    ("cover-root", "tickets.rs",
     "        if hi - lo == size as usize {\n",
     "        if true {\n",
     "the cover is minimal (here: the whole space whenever anything is included)"),
    ("release-unchecked-master", "master.rs",
     "        if release.verify(&epoch.commitment, tag, table.bits).is_err() {\n",
     "        if false {\n",
     "a master checks its cover against the schedule before publishing"),
    ("release-verify-no-proof", "tickets.rs",
     "        self.leaf()?.verify(c, expected)\n    }\n\n    /// [TicketRelease::verify], and",
     "        Ok(())\n    }\n\n    /// [TicketRelease::verify], and",
     "a release is checked against the committed seed tree"),
    ("release-verify-any-cover", "tickets.rs",
     "            return Err(Error::WrongTickets);\n",
     "            return self.verify(c, expected, bits);\n",
     "verify_exact requires the cover of the finalized list"),
    ("cover-not-canonical", "tickets.rs",
     "            if first < end || siblings {\n",
     "            if first < end {\n",
     "a cover with two nodes their parent would replace is refused"),
    ("key-fetch-no-path", "tickets.rs",
     "        self.leaf()?.verify(c, expected.tag)?;\n        if !kem::validate_public_key",
     "        if !kem::validate_public_key",
     "a fetched ticket key is checked against the member's root"),
    ("key-fetch-any-ticket", "tickets.rs",
     "        if self.ticket != expected {\n            return Err(Error::WrongSlot);\n        }\n"
     "        self.leaf()?.verify(c, expected.tag)?;\n",
     "        self.leaf()?.verify(c, expected.tag)?;\n",
     "a fetched key must be the key of the ticket asked for"),
    ("admit-without-key-match", "envelope.rs",
     "            if pair.pk() != m.key.as_ref() {\n",
     "            if false {\n",
     "a disclosure is admitted only if its seed regenerates the policy's key"),
    ("header-omits-ticket", "policy.rs",
     "            Some(t) => t.encode().to_vec(),\n",
     "            Some(t) => t.tag.encode().to_vec(),\n",
     "the policy and the header name the ticket"),
    ("opening-no-path", "tickets.rs",
     "    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {\n"
     "        self.leaf()?.verify(c, expected)\n    }\n\n    pub fn encode(&self) -> Result<Vec<u8>, Error> {\n"
     "        let mut out = self.member.to_le_bytes().to_vec();\n        out.extend(self.ticket.encode());\n"
     "        out.extend(self.seed);\n",
     "    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {\n"
     "        c.check(self.member, self.ticket.tag, expected)\n    }\n\n    pub fn encode(&self) -> Result<Vec<u8>, Error> {\n"
     "        let mut out = self.member.to_le_bytes().to_vec();\n        out.extend(self.ticket.encode());\n"
     "        out.extend(self.seed);\n",
     "a ticket opening is checked against the member's root"),
    ("seed-leaf-unbound", "tickets.rs",
     "    keccak(&[b\"pqtr/v2/ticket-seed-leaf\", &j.to_le_bytes(), seed])\n",
     "    keccak(&[b\"pqtr/v2/ticket-seed-leaf\", &0u32.to_le_bytes(), seed])\n",
     "a seed leaf names its ticket (the path position still binds it)"),
    ("excluded-any-opening", "tickets.rs",
     "        self.0.verify(c, expected)?;\n        if included.contains(&self.0.ticket.index) {\n",
     "        let _ = (c, expected);\n        if included.contains(&self.0.ticket.index) {\n",
     "over-release evidence needs a verified opening"),
    ("excluded-any-ticket", "tickets.rs",
     "        if included.contains(&self.0.ticket.index) {\n",
     "        if false {\n",
     "over-release evidence needs a ticket outside the finalized list"),
    ("equivocation-any-tags", "tickets.rs",
     "        if !self.0.tag().conflicts(&self.1.tag()) {\n",
     "        if false {\n",
     "fork evidence needs two outcomes of one lane"),
    ("fraud-any-key", "tickets.rs",
     "        if keys_commitment(t.bits, &root) != self.opening.keys {\n",
     "        if false {\n",
     "a fraud proof's key hash is the one committed for the ticket"),
    ("double-reserve", "reservation.rs",
     "        if self.holders.contains_key(&index) {\n",
     "        if false {\n",
     "a ticket has one holder"),
    ("admit-any-holder", "reservation.rs",
     "        if self.holders.get(&r.ticket.index) != Some(&r.holder) {\n",
     "        if false {\n",
     "a cell enters only under the reservation on record"),
    ("cell-unsigned", "reservation.rs",
     "            || !key.verify(\n                CELL,\n"
     "                &Self::digest(&self.reservation, &self.ciphertext),\n"
     "                &self.signature,\n            )\n",
     "",
     "the holder's key signs the ciphertext"),
    ("cell-any-key", "reservation.rs",
     "            || admission_key(&key) != self.reservation.holder\n",
     "",
     "the signing key is the reservation's holder"),
    ("cell-other-ticket", "reservation.rs",
     "                if t != Some(ticket) {\n",
     "                if false {\n",
     "the ciphertext names the cell's ticket and no other of the tag"),
    ("cell-unnamed", "reservation.rs",
     "        if !named {\n",
     "        if false {\n",
     "the ciphertext names the cell's tag at all"),
    ("two-cells-one-ticket", "reservation.rs",
     "        if self.included.contains_key(&r.ticket.index) {\n",
     "        if false {\n",
     "one cell per ticket"),
    ("double-assignment-same-holder", "reservation.rs",
     "        if a.ticket != b.ticket || a.holder == b.holder {\n",
     "        if a.ticket != b.ticket {\n",
     "double assignment needs two holders"),
    ("double-assignment-one-signature", "reservation.rs",
     "        self.0.verify(assigner)?;\n        self.1.verify(assigner)?;\n",
     "        self.0.verify(assigner)?;\n",
     "both receipts carry the assigner's signature"),
]

ACTIVE = None  # (path, original bytes) while a file is mutated


def restore():
    global ACTIVE
    if ACTIVE is not None:
        path, original = ACTIVE
        with open(path, "wb") as f:
            f.write(original)
        ACTIVE = None


def on_signal(signum, _frame):
    restore()
    sys.exit(128 + signum)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    global ACTIVE
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    only = {n for n in args.only.split(",") if n}
    unknown = only - {m[0] for m in MUTATIONS}
    if unknown:
        sys.exit(f"unknown mutations: {sorted(unknown)}")

    lock = open(os.path.join(tempfile.gettempdir(), "pqtr-sched-mutate.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("another mutation run holds the lock")
    if subprocess.run(["git", "diff", "--quiet", "--", SRC]).returncode != 0:
        sys.exit(f"{SRC} differs from git; commit or restore it first")
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    rows = []
    for name, file, old, new, what in MUTATIONS:
        if only and name not in only:
            continue
        path = os.path.join(SRC, file)
        with open(path, "rb") as f:
            original = f.read()
        text = original.decode()
        if text.count(old) != 1:
            rows.append((name, "STALE", [], what))
            print(f"{name}: STALE (pattern occurs {text.count(old)} times)", flush=True)
            continue
        ACTIVE = (path, original)
        try:
            with open(path, "wb") as f:
                f.write(text.replace(old, new).encode())
            run = subprocess.run(TEST, capture_output=True, text=True, timeout=1800)
        finally:
            restore()
        with open(path, "rb") as f:
            assert sha(f.read()) == sha(original), f"{path} not restored"
        out = run.stdout + run.stderr
        failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
        if "could not compile" in out:
            status = "BUILD"
        elif failed:
            status = "killed"
        else:
            status = "SURVIVED"
        rows.append((name, status, failed, what))
        print(f"{name}: {status} {' '.join(failed)}", flush=True)

    lines = ["| Mutation | Removes | Result | Failing tests |", "|---|---|---|---|"]
    for name, status, failed, what in rows:
        lines.append(f"| `{name}` | {what} | {status} | {', '.join(f'`{t}`' for t in failed)} |")
    table = "\n".join(lines) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(table)
    print(table)
    sys.exit(0 if all(r[1] == "killed" for r in rows) else 1)


if __name__ == "__main__":
    main()
