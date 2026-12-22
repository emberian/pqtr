"""mlkem.py against OpenSSL (>= 3.5): same ek from the same seed, and a shared secret that OpenSSL
encapsulates to our ek is recovered by our decapsulation. Skips if no suitable openssl is on PATH."""
import hashlib, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I drops the script directory
import mlkem


def run(*a, **kw):
    return subprocess.run(a, check=True, capture_output=True, **kw)


def main():
    try:
        run("openssl", "list", "-kem-algorithms")
    except Exception:
        print("SKIP: no openssl"); return
    d = hashlib.sha3_256(b"folded-and-bitslot test d").digest()
    z = hashlib.sha3_256(b"folded-and-bitslot test z").digest()
    ek, dk = mlkem.keygen(d, z)
    with tempfile.TemporaryDirectory() as t:
        priv, pub, ct, ss = (os.path.join(t, x) for x in ("priv.pem", "pub.der", "ct", "ss"))
        run("openssl", "genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + (d + z).hex(), "-out", priv)
        run("openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pub)
        der = open(pub, "rb").read()
        assert der == mlkem.SPKI_PREFIX + ek, "ek differs from OpenSSL"
        print("keygen: ek equals OpenSSL's for the same (d, z)")
        for i in range(3):
            run("openssl", "pkeyutl", "-encap", "-inkey", pub, "-keyform", "DER", "-pubin", "-out", ct, "-secret", ss)
            assert mlkem.decaps(dk, open(ct, "rb").read()) == open(ss, "rb").read()
        print("decaps: 3 OpenSSL encapsulations recovered")
        m = hashlib.sha3_256(b"m").digest()
        k, c = mlkem.encaps(ek, m)
        open(ct, "wb").write(c)
        run("openssl", "pkeyutl", "-decap", "-inkey", priv, "-in", ct, "-secret", ss)
        assert open(ss, "rb").read() == k
        print("encaps: OpenSSL decapsulates our ciphertext to the same secret")
        s_hat = [mlkem.byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(3)]
        assert mlkem.key_valid(ek, s_hat)
        s_hat[0][5] = (s_hat[0][5] + 1) % mlkem.Q
        assert not mlkem.key_valid(ek, s_hat)
        print("key_valid: accepts the key, rejects a changed coefficient")


if __name__ == "__main__":
    main()
