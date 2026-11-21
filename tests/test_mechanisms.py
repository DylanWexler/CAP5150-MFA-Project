import hashlib, random, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from mfa_eval.mechanisms import hotp, totp, make, UserContext, PHISH_ORIGIN, RP_ORIGIN, MECHANISMS

SECRET = b"12345678901234567890"

def test_rfc4226_vectors():
    exp = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
    assert [hotp(SECRET, i) for i in range(10)] == exp

def test_rfc6238_sha1_vectors():
    for t, code in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]:
        assert totp(SECRET, t, digits=8) == code

def test_legit_login_succeeds_for_all():
    rng = random.Random(1)
    for name in MECHANISMS + ["Push+NM"]:
        m = make(name, rng); ch, dv = m.begin(1.7e9, rng)
        r = m.user_response(dv, ch, UserContext(delay=10, rng=rng))
        assert r is not None and m.verify(ch, r, 1.7e9 + 10), name

def test_fido_rejects_wrong_origin():
    rng = random.Random(2); m = make("FIDO2 Key", rng); ch, dv = m.begin(1.7e9, rng)
    assert m.user_response(dv, ch, UserContext(page_origin=PHISH_ORIGIN)) is None

def test_fido_server_checks_origin_field():
    import json
    rng = random.Random(3); m = make("FIDO2 Key", rng); ch, dv = m.begin(1.7e9, rng)
    r = m.user_response(dv, ch, UserContext(page_origin=RP_ORIGIN))
    cd = json.loads(r["clientDataJSON"]); cd["origin"] = PHISH_ORIGIN
    r2 = dict(r, clientDataJSON=json.dumps(cd).encode())
    assert not m.verify(ch, r2, 1.7e9 + 5)

def test_attempt_lockout():
    rng = random.Random(4); m = make("Auth App", rng); ch, _ = m.begin(1.7e9, rng)
    for _ in range(5): m.verify(ch, {"code": "000000"}, 1.7e9)
    good = {"code": totp(m.secret, 1.7e9)}
    assert not m.verify(ch, good, 1.7e9)

if __name__ == "__main__":
    for k, f in list(globals().items()):
        if k.startswith("test_"):
            f(); print("PASS", k)
