"""Arithmetic behind docs/authentication-layer.md. It measures nothing.

Inputs are byte counts and message counts copied from the reports named
beside them. Run: python3 costs.py > costs.out
"""
from math import ceil, log2

SIG = 3309          # ML-DSA-65 signature (crates/pqtr-core/src/sig.rs)
ROOT = 32
WOTS = 608          # WOTS+C admission key signature (docs/reports/pqtr-tickets.md R2.3)
# Dovetail proof bytes for ML-DSA-65 by padded batch size (pqois aggregation.md 1.3)
PROOF = {256: 107_461, 1024: 109_261, 4096: 111_580, 16384: 113_552}


def proof(n):
    return next(size for batch, size in sorted(PROOF.items()) if n <= batch)


def cert(n):
    """One round's statements as one certificate: proof, bitmap, a root per signer."""
    return proof(n) + ceil(n / 8) + ROOT * n


def kb(x):
    return f"{x / 1000:,.1f} kB" if x < 1_000_000 else f"{x / 1e6:,.2f} MB"


print("1. One round, received by one validator (bytes)")
print("   n | own signature per root | (a) root in a flat vote, marginal | (a)+(e) certificate, whole"
      " | (d) one-time key in a tree of 1,024")
for n in [16, 31, 100, 128, 1000, 2000]:
    hbs = WOTS + ROOT * 10 + ROOT
    print(f"   {n:5} | {kb(n * (SIG + ROOT)):>10} | {kb(n * ROOT):>9} | {kb(cert(n)):>9} | {kb(n * hbs):>10}")
cross = next(n for n in range(1, 400) if cert(n) < n * (SIG + ROOT))
print(f"   a certificate is smaller than a list of signed roots from n = {cross}")

print("\n2. An opening (hashes of 32 B) for one private message, g recipients, s sessions in the round")
for g, s in [(100, 1), (100, 8), (2000, 1), (2000, 8)]:
    group = ceil(log2(g))
    shown = 1 + ceil(log2(s)) + group
    print(f"   g={g:5} s={s}: to its recipient, per sender and round {ROOT * (1 + group)} B for all {s};"
          f" shown to a third party {ROOT * shown} B (+32 if the sender also broadcast)")

print("\n3. function-release-rs, n = 100, 1,000 orders (REPORT.md, mask tickets, B unit, fan 2, digit 2)")
online_rounds, offline_rounds, post = 17, 13, 3353
values, paths = 9.9e3 + 261.0e3, 22.6e3
now = values + paths + (online_rounds + offline_rounds) * post
after = values + paths + (online_rounds + offline_rounds) * ROOT
print(f"   sent per validator per batch: {kb(now)} now ({kb(online_rounds * post)} online and"
      f" {kb(offline_rounds * post)} offline signed roots), {kb(after)} with roots in votes")
print(f"   received signed roots per validator per batch: {kb(99 * 30 * post)} now, {kb(99 * 30 * ROOT)} as roots")
print(f"   receipt per block: {kb(51 * SIG)} now, a Merkle path of a grant with roots in votes")

print("\n4. ef-mempool-a section 7, gossip per slot, 64 tickets")
for members, gossip in [(128, 1.4347e6), (2048, 22.18e6)]:
    sigs = 2 * members * SIG
    in_votes = gossip - sigs + 2 * members * ROOT
    certs = gossip - sigs + 2 * cert(members)
    print(f"   N={members}: {kb(gossip)} now, {kb(sigs)} of it signatures; {kb(in_votes)} with roots in"
          f" attestations; {kb(certs)} with two certificates")

print("\n5. pq-shuffle-rs (sent per validator, a board post charged n - 1 times)")
rounds = 8                      # 7 preprocessing rounds and the mask round
print(f"   n=100: {kb(rounds * 99 * (SIG + 36))} of the 51.4 MB (MACs online) is signed roots;"
      f" {kb(rounds * 99 * ROOT)} as roots")
print("   n=100, signed online: 93.9 MB now; the 126 online steps under tags, closed by the statements of"
      f" the heights they span, cost {99 * ROOT} B per height more than MACs alone ({kb(7 * 99 * ROOT)} over 7 heights)")
print(f"   n=1,000: 24 MB of 43 MB of preprocessing is signatures (the report's estimate);"
      f" {kb(rounds * 999 * ROOT)} as roots")

print("\n6. pqtr-mpc packed sessions (docs/reports/pqtr-mpc-pk.md sections 5, 6)")
for n, sigs in [(100, 673), (2000, 11_974)]:
    print(f"   n={n}: {sigs} signed roots per session, {kb(sigs * (SIG + 36))} downloaded per validator;"
          f" {kb(sigs * ROOT)} as roots in votes")

print("\n7. pqtr-tske (docs/reports/pqtr-tske.md: four signed posts per seat per pool)")
for n in [100, 1000, 2000]:
    print(f"   n={n}: {kb(4 * n * SIG)} of signatures read per pool; {kb(4 * n * ROOT)} as roots")

print("\n8. Smaller signatures that stand alone (bytes)")
for name, sig, key, note in [
    ("ML-DSA-65", 3309, 1952, "stateless; in use"),
    ("ML-DSA-44", 2420, 1312, "stateless; category 2"),
    ("FN-DSA-512", 666, 897, "stateless; category 1; floating-point sampler"),
    ("WOTS+C, w = 256, 24-byte values", WOTS, 32, "one message per key"),
    ("the same under a tree of 1,024 keys", WOTS + 10 * ROOT, 32, "one message per leaf; leaf = round"),
    ("WOTS+C, w = 16", 1184, 32, "one message per key; an eighth of the hashing"),
    ("SLH-DSA-128s", 7856, 32, "stateless; larger"),
]:
    print(f"   {name:38} signature {sig:5}  key {key:5}  {note}")
