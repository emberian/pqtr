#!/usr/bin/env python3
"""Source-level mutation runs for the ticketed lanes of pqtr-sched.

Each mutation removes one mechanism by editing one place in one source file. The runner
then runs the crate's unit tests and tests/tickets.rs and lists the tests that fail. A
mutation with no failing test survived. The source file is restored after every run and
compared byte for byte.

Usage (from the workspace root):
    python3 crates/pqtr-sched/research/mutate_tickets.py [--only NAME[,NAME...]] [--out FILE]
        [--allow-dirty FILE[,FILE...]] [--log-dir DIR]

Exit status 0 if every mutation is killed, 1 otherwise. Do not run other cargo commands on
this crate while it runs: the working tree is temporarily mutated.

A mutation counts as survived only on positive evidence: cargo exited with success and both
test targets reported a passing result. A run that failed without naming a failed test (a
crashed test binary, a cargo error) is reported as ERROR, and a run whose test binaries are
older than the mutated source (another build of the crate got in between, in a shared target
directory) as STALE-BINARY. Neither says anything about the mutation; run it again.

The runner refuses to start while another copy holds its lock, or while the crate's sources
differ from git (a mutation left behind by a killed run, or uncommitted work that a restore
could confuse). In a shared tree, --allow-dirty names source files whose uncommitted state
is someone else's work in progress: they are taken as they stand, and the run fails at the
end if any of them changed meanwhile. In a copy of the tree without git (a synced build
directory, which is the better place to run this) there is nothing to compare with and the
check is skipped. On SIGTERM or SIGINT it restores the file before exiting.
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
        "--test", "extensions", "--no-fail-fast"]
TARGETS = 3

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
    ("release-verify-claimed-space", "tickets.rs",
     "        c.check(self.member, self.tag, expected)?;\n        if self.bits != bits {\n"
     "            return Err(Error::WrongSlot);\n        }\n        self.leaf()?.verify(c, expected)\n",
     "        c.check(self.member, self.tag, expected)?;\n        let _ = bits;\n"
     "        self.leaf()?.verify(c, expected)\n",
     "a release is checked in the lane's ticket space, not the one it claims"),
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
     "        if self.holds.contains_key(&at) {\n",
     "        if false {\n",
     "a ticket has one holder"),
    ("admit-any-holder", "reservation.rs",
     "            .filter(|h| h.holder == r.holder)\n",
     "",
     "a cell enters only under the reservation on record"),
    ("admit-unacknowledged", "reservation.rs",
     "        if !hold.acknowledged {\n",
     "        if false {\n",
     "a cell enters only once a quorum receipt for its ticket is on record"),
    ("cell-unsigned", "reservation.rs",
     " || !self.signature.verify(&self.reservation.holder, &digest)",
     "",
     "the holder's one-time key signs the cell"),
    ("cell-other-ticket", "reservation.rs",
     "                if t != Some(ticket) {\n",
     "                if false {\n",
     "the ciphertext names the cell's ticket and no other of the tag"),
    ("cell-unnamed", "reservation.rs",
     "        if !named {\n",
     "        if false {\n",
     "the ciphertext names the cell's tag at all"),
    ("two-cells-one-ticket", "reservation.rs",
     "        if self.cells.contains_key(&at) {\n",
     "        if false {\n",
     "one cell per ticket"),
    ("request-unfunded", "reservation.rs",
     "        funding.charge(r, reference)?;\n",
     "        let _ = funding.charge(r, reference);\n",
     "a request holds a ticket only if the chain charged it"),
    ("request-after-freeze", "reservation.rs",
     "            return Err(Error::Frozen);\n        }\n        let at = self.at(r)?;\n",
     "        }\n        let at = self.at(r)?;\n",
     "no request at or after the freeze"),
    ("receipt-in-block-after-freeze", "reservation.rs",
     "        if height >= self.admission.freeze || receipt.height > height {\n",
     "        if receipt.height > height {\n",
     "no receipt is recorded at or after the freeze"),
    ("receipt-from-the-future", "reservation.rs",
     "        if height >= self.admission.freeze || receipt.height > height {\n",
     "        if height >= self.admission.freeze {\n",
     "a receipt is dated no later than the block that records it"),
    ("receipt-dated-after-freeze", "reservation.rs",
     "        if self.height >= policy.freeze {\n",
     "        if false {\n",
     "no acknowledgment dated at or after the freeze counts"),
    ("receipt-short-quorum", "reservation.rs",
     " || self.acks.len() < policy.threshold",
     "",
     "a receipt needs threshold acknowledgments"),
    ("receipt-repeated-signer", "reservation.rs",
     "        let ascending = self.acks.windows(2).all(|p| p[0].signer < p[1].signer);\n",
     "        let ascending = true;\n",
     "a receipt's acknowledgers are distinct"),
    ("receipt-other-holder", "reservation.rs",
     "        if hold.holder != receipt.reservation.holder || hold.funding != receipt.funding {\n",
     "        if hold.funding != receipt.funding {\n",
     "a receipt counts only for the holder on record"),
    ("receipt-other-funding", "reservation.rs",
     "        if hold.holder != receipt.reservation.holder || hold.funding != receipt.funding {\n",
     "        if hold.holder != receipt.reservation.holder {\n",
     "a receipt counts only for the funding that was charged"),
    ("honest-ack-reassigns", "reservation.rs",
     "            Some(h) if *h != r.holder => return Err(Error::TicketTaken),\n",
     "            Some(h) if false && *h != r.holder => return Err(Error::TicketTaken),\n",
     "an honest acknowledger acknowledges a ticket for one holder"),
    ("honest-ack-after-freeze", "reservation.rs",
     "        if height >= policy.freeze {\n            return Err(Error::Frozen);\n        }\n        if !r.ticket.valid()",
     "        if !r.ticket.valid()",
     "an honest acknowledger stops at the freeze"),
    ("quorums-need-not-meet", "reservation.rs",
     " || 2 * threshold <= m",
     "",
     "quorums intersect (2t > m)"),
    ("double-assignment-same-holder", "reservation.rs",
     "        if a.ticket != b.ticket || a.holder == b.holder {\n",
     "        if a.ticket != b.ticket {\n",
     "double assignment needs two holders"),
    ("double-assignment-one-quorum", "reservation.rs",
     "        self.0.verify(policy)?;\n        self.1.verify(policy)?;\n",
     "        self.0.verify(policy)?;\n",
     "both receipts carry a quorum"),
    ("decision-before-commit", "lanes.rs",
     "        if self.committed.is_none_or(|c| c < height) {\n",
     "        if false {\n",
     "a decision exists only after the local commit of the admitting block"),
    ("committed-height-reopened", "lanes.rs",
     "            Some(c) if height <= c => Err(Error::WrongLane),\n",
     "            Some(c) if height < c => Err(Error::WrongLane),\n",
     "no block is applied at a committed height"),
    ("commit-backwards", "lanes.rs",
     "        if self.committed.is_some_and(|c| height < c) {\n",
     "        if false {\n",
     "commits only move forward"),
    ("lane-open-after-admission", "lanes.rs",
     "        if l.admitted.is_some() || tag.outcome() >= l.resolution.outcomes {\n",
     "        if tag.outcome() >= l.resolution.outcomes {\n",
     "no reservation or cell once the outcome is admitted"),
    ("lost-outcome-is-no-evidence", "lanes.rs",
     "            return evidence.0.verify(c, t.tag);\n",
     "            return Err(Error::NotExcluded);\n",
     "an opening of a ticket of an outcome that lost is evidence"),
    ("excluded-against-any-list", "lanes.rs",
     "        evidence.verify(c, d.tag, included)\n",
     "        evidence.verify(c, d.tag, &[])\n",
     "over-release is judged against the decided list"),
    ("ots-any-sum", "ots.rs",
     "        if sum(&d) != SUM {\n            return None;\n        }\n",
     "",
     "a one-time signature's digest has the fixed digit sum"),
    ("ots-chain-start", "ots.rs",
     "            std::array::from_fn(|i| walk(&self.public, i, d[i], TOP, &self.chains[i]));",
     "            std::array::from_fn(|i| walk(&self.public, i, 0, TOP, &self.chains[i]));",
     "a verifier walks each chain from the digit the digest names"),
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
    ap.add_argument("--allow-dirty", default="")
    ap.add_argument("--log-dir", default="")
    args = ap.parse_args()
    only = {n for n in args.only.split(",") if n}
    unknown = only - {m[0] for m in MUTATIONS}
    if unknown:
        sys.exit(f"unknown mutations: {sorted(unknown)}")

    # One run per tree: copies of the tree elsewhere on the host run freely.
    tree = hashlib.sha256(os.path.abspath(SRC).encode()).hexdigest()[:16]
    lock = open(os.path.join(tempfile.gettempdir(), f"pqtr-sched-mutate-{tree}.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("another mutation run holds the lock")
    allowed = {os.path.join(SRC, f) for f in args.allow_dirty.split(",") if f}
    dirty = set()
    if subprocess.run(["git", "rev-parse", "--is-inside-work-tree"],
                      capture_output=True).returncode == 0:
        dirty = set(subprocess.run(["git", "diff", "--name-only", "--", SRC],
                                   capture_output=True, text=True, check=True).stdout.split())
    else:
        print("not a git work tree: taking the sources as they stand", flush=True)
    if dirty - allowed:
        sys.exit(f"{sorted(dirty - allowed)} differ from git; commit or restore them first")
    held = {}
    for path in sorted(dirty):
        with open(path, "rb") as f:
            held[path] = sha(f.read())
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
            written = os.stat(path).st_mtime_ns
            run = subprocess.run(TEST, capture_output=True, text=True, timeout=3600)
        finally:
            restore()
        with open(path, "rb") as f:
            assert sha(f.read()) == sha(original), f"{path} not restored"
        out = run.stdout + run.stderr
        if args.log_dir:
            os.makedirs(args.log_dir, exist_ok=True)
            with open(os.path.join(args.log_dir, name + ".log"), "w") as f:
                f.write(out)
        failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
        binaries = re.findall(r"^\s*Running .*\((\S+)\)$", out, re.M)
        fresh = all(os.stat(b).st_mtime_ns >= written for b in binaries)
        passed = len(re.findall(r"^test result: ok\.", out, re.M))
        if "could not compile" in out:
            status = "BUILD"
        elif len(binaries) != TARGETS:
            status = "ERROR"
        elif not fresh:
            status = "STALE-BINARY"
        elif failed:
            status = "killed"
        elif run.returncode == 0 and passed == TARGETS:
            status = "SURVIVED"
        else:
            status = "ERROR"
        rows.append((name, status, failed, what))
        print(f"{name}: {status} {' '.join(failed)}", flush=True)
        if status in ("ERROR", "STALE-BINARY", "BUILD"):
            print("\n".join(out.splitlines()[-30:]), flush=True)

    lines = ["| Mutation | Removes | Result | Failing tests |", "|---|---|---|---|"]
    for name, status, failed, what in rows:
        lines.append(f"| `{name}` | {what} | {status} | {', '.join(f'`{t}`' for t in failed)} |")
    table = "\n".join(lines) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(table)
    print(table)
    for path, digest in held.items():
        with open(path, "rb") as f:
            if sha(f.read()) != digest:
                sys.exit(f"{path} changed during the run; its results are void")
    sys.exit(0 if all(r[1] == "killed" for r in rows) else 1)


if __name__ == "__main__":
    main()
