"""Exact numbers of "When May a Validator Release Its Share?".

    python3 -I numbers.py [THEORIES]      THEORIES: the isabelle/ directory, for the event counts

Share size, the distance of z from uniform (the theorem on the value z), and the lengths of the two event
lists of the six-round execution. The constants are read from the sources, not repeated here.
"""
import re, sys
from fractions import Fraction
from math import floor, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[1] / "crates/pqtr-mpc/src"


def const(name, file):
    m = re.search(rf"const {name}: \w+ = (\d+);", (SRC / file).read_text())
    return int(m[1])


def lg(x):
    """log2 of a positive fraction whose terms are too long for a float."""
    s = x.numerator.bit_length() - x.denominator.bit_length()
    return s + log2(float(x / (Fraction(2) ** s)))


q = 3329
z_elems = const("Z_ELEMS", "release.rs")
s_elems = 3 * 256                              # ML-KEM-768: k = 3 polynomials of 256 coefficients
elems = s_elems + z_elems
bits = q.bit_length()
print(f"share: {s_elems} + {z_elems} = {elems} field elements of {bits} bits = {elems * bits} bits = {(elems * bits + 7) // 8:,} bytes")
print(f"evaluation points 1..n are distinct and nonzero in GF({q}) for n <= {q - 1}")

N, M = q ** z_elems, 2 ** 256
b = N % M
zeta = Fraction(b * (M - b), N * M)
print(f"zeta_{z_elems} = b(2^256 - b)/(N 2^256), N = {q}^{z_elems}: log2 = {lg(zeta):.2f}; below 2^{floor(lg(zeta)) + 1}: {zeta < Fraction(1, 2 ** 148)} at 2^-148")
print(f"2 zeta_{z_elems}: log2 = {lg(2 * zeta):.2f}; below 2^-147: {2 * zeta < Fraction(1, 2 ** 147)}")

theories = Path(sys.argv[1]) if len(sys.argv) > 1 else None
if theories:
    for name, file, prefix in [("six_rounds", "coupling/Tendermint_Model.thy", ""),
                               ("csix_rounds", "consensus_models/CometBFT_Model.thy", "C")]:
        text = (theories / file).read_text()
        body = re.search(rf'definition {name} ::.*?where\s*"(.*?)"\s*\n', text, re.S)[1]
        body = re.sub(r"\\<comment> \\<open>.*?\\<close>", "", body, flags=re.S)
        each = len(re.findall(rf"{prefix}NextRound", re.search(r'definition c?next_all.*?where\s*"(.*?)"', text, re.S)[1]))
        blocks = len(re.findall(r"next_all \d", body))
        kinds = "Corrupt|PrevoteNil|Prevote|ByzPrevote|PrecommitNil|Precommit|ByzPrecommit|Decide|Unlock"
        own = len(re.findall(rf"\b{prefix}(?:{kinds}) \d", body))
        print(f"{name}: {own} listed + {blocks} x {each} round changes = {own + blocks * each} events")
