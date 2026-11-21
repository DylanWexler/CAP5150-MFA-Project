"""Protocol-level models of the four MFA mechanisms (verifier + user device).

These are *models*, not production authenticators: the simulation RNG is a seeded
`random.Random` for reproducibility. Real deployments must use a CSPRNG.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import struct
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

RP_ORIGIN = "https://bank.example"          # genuine relying party
RP_ID = "bank.example"
PHISH_ORIGIN = "https://bank-example-login.test"  # attacker's look-alike origin
MAX_ATTEMPTS = 5                              # verifier lock-out threshold


# ---------------------------------------------------------------- RFC 4226 / 6238
def hotp(secret: bytes, counter: int, digits: int = 6, algo=hashlib.sha1) -> str:
    mac = hmac.new(secret, struct.pack(">Q", counter), algo).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret: bytes, t: float, step: int = 30, digits: int = 6, algo=hashlib.sha1) -> str:
    return hotp(secret, int(t) // step, digits, algo)


# ------------------------------------------------------------------ shared types
@dataclass
class UserContext:
    """What the (honest) user is doing when a challenge reaches them."""
    page_origin: str = RP_ORIGIN      # origin shown in the browser's address bar
    sees_login_page: bool = True      # user is looking at the page that started this login
    approve_impulse: bool = False     # user taps "approve" on an unexpected prompt
    delay: float = 8.0                # seconds between challenge issue and answer
    rng: Optional[random.Random] = None


@dataclass
class Challenge:
    id: str
    issued_at: float
    public: dict = field(default_factory=dict)   # visible on the login page (and to a relaying proxy)
    secret: dict = field(default_factory=dict)   # verifier-side state
    attempts: int = 0


class Mechanism:
    name = "base"

    def begin(self, now: float, rng: random.Random):
        """Server starts a second-factor step. Returns (challenge, out_of_band_delivery)."""
        raise NotImplementedError

    def user_response(self, delivery, ch: Challenge, ctx: UserContext):
        """Response the honest user/device produces for this challenge, or None."""
        raise NotImplementedError

    def verify(self, ch: Challenge, resp, now: float) -> bool:
        raise NotImplementedError

    def attacker_forge(self, ch: Challenge, delivery_seen, rng: random.Random):
        """Best-effort response an attacker can build WITHOUT the user's device,
        given any out-of-band material it intercepted."""
        raise NotImplementedError

    @staticmethod
    def _locked(ch: Challenge) -> bool:
        ch.attempts += 1
        return ch.attempts > MAX_ATTEMPTS


# --------------------------------------------------------------------- SMS / e-mail
class SmsOtp(Mechanism):
    name = "SMS/Email"
    TTL = 600  # seconds

    def begin(self, now, rng):
        code = f"{rng.randrange(10 ** 6):06d}"
        ch = Challenge(id=f"{rng.getrandbits(64):016x}", issued_at=now, secret={"code": code})
        return ch, {"channel": "sms", "body": code}

    def user_response(self, delivery, ch, ctx):
        if not ctx.sees_login_page or delivery is None:
            return None  # user has no login in progress, so nothing is typed anywhere
        return {"code": delivery["body"]}

    def verify(self, ch, resp, now):
        if self._locked(ch) or now - ch.issued_at > self.TTL or resp is None:
            return False
        return hmac.compare_digest(resp.get("code", ""), ch.secret["code"])

    def attacker_forge(self, ch, delivery_seen, rng):
        if delivery_seen is not None:                      # SIM swap / inbox access
            return {"code": delivery_seen["body"]}
        return {"code": f"{rng.randrange(10 ** 6):06d}"}


# ------------------------------------------------------------------- authenticator app
class TotpApp(Mechanism):
    name = "Auth App"

    def __init__(self, secret: bytes, step: int = 30, window: int = 1):
        self.secret, self.step, self.window = secret, step, window

    def begin(self, now, rng):
        return Challenge(id=f"{rng.getrandbits(64):016x}", issued_at=now), None

    def user_response(self, delivery, ch, ctx):
        if not ctx.sees_login_page:
            return None
        return {"code": totp(self.secret, ch.issued_at + ctx.delay, self.step)}

    def verify(self, ch, resp, now):
        if self._locked(ch) or resp is None:
            return False
        return any(hmac.compare_digest(resp.get("code", ""),
                                       totp(self.secret, now + d * self.step, self.step))
                   for d in range(-self.window, self.window + 1))

    def attacker_forge(self, ch, delivery_seen, rng):
        return {"code": f"{rng.randrange(10 ** 6):06d}"}    # nothing to intercept: blind guess


# ----------------------------------------------------------------------- push approval
class PushApp(Mechanism):
    def __init__(self, device_key: bytes, number_matching: bool = False):
        self.key, self.nm = device_key, number_matching
        self.name = "Push+NM" if number_matching else "Push"

    def _mac(self, rid: str, number: Optional[int]) -> str:
        return hmac.new(self.key, f"{rid}|{number}".encode(), hashlib.sha256).hexdigest()

    def begin(self, now, rng):
        ch = Challenge(id=f"{rng.getrandbits(64):016x}", issued_at=now)
        if self.nm:
            n = rng.randrange(10, 100)
            ch.public["number"] = n      # shown on the login page that started the request
            ch.secret["number"] = n
        return ch, {"channel": "push", "request_id": ch.id}

    def user_response(self, delivery, ch, ctx):
        if delivery is None:
            return None
        number = None
        if self.nm:
            if ctx.sees_login_page:
                number = ch.public["number"]          # user reads number off the page they are using
            elif ctx.approve_impulse:
                number = ctx.rng.randrange(10, 100)   # user cannot know it: blind guess
            else:
                return None
        elif not (ctx.sees_login_page or ctx.approve_impulse):
            return None
        return {"request_id": ch.id, "number": number, "mac": self._mac(ch.id, number)}

    def verify(self, ch, resp, now):
        if self._locked(ch) or resp is None or resp.get("request_id") != ch.id:
            return False
        if self.nm and resp.get("number") != ch.secret["number"]:
            return False
        return hmac.compare_digest(resp.get("mac", ""), self._mac(ch.id, resp.get("number")))

    def attacker_forge(self, ch, delivery_seen, rng):
        # attacker may read the request id from an intercepted notification but lacks the device key
        rid = delivery_seen["request_id"] if delivery_seen else ch.id
        return {"request_id": rid, "number": None, "mac": f"{rng.getrandbits(256):064x}"}


# ------------------------------------------------------------------ FIDO2 / WebAuthn key
def _host(origin: str) -> str:
    return urlparse(origin).hostname or ""


class Fido2Key(Mechanism):
    name = "FIDO2 Key"

    def __init__(self):
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self.creds = {RP_ID: self._priv}        # credentials are scoped to an RP ID
        self.server_pub = self._priv.public_key()
        self.counter = 0

    def begin(self, now, rng):
        chal = base64.urlsafe_b64encode(rng.randbytes(32)).decode()
        return Challenge(id=f"{rng.getrandbits(64):016x}", issued_at=now, public={"challenge": chal},
                         secret={"challenge": chal}), None

    def user_response(self, delivery, ch, ctx):
        if not ctx.sees_login_page:
            return None                          # no browser is asking the key to sign
        rp = _host(ctx.page_origin)              # RP ID is derived by the browser from the real origin
        priv = self.creds.get(rp)
        if priv is None:
            return None                          # key holds no credential for this origin
        self.counter += 1
        cdj = json.dumps({"type": "webauthn.get", "challenge": ch.public["challenge"],
                          "origin": ctx.page_origin}).encode()
        auth = hashlib.sha256(rp.encode()).digest() + b"\x05" + struct.pack(">I", self.counter)
        sig = priv.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return {"authData": auth, "clientDataJSON": cdj, "sig": sig}

    def verify(self, ch, resp, now):
        if self._locked(ch) or resp is None:
            return False
        try:
            cd = json.loads(resp["clientDataJSON"])
            if cd.get("type") != "webauthn.get" or cd.get("challenge") != ch.secret["challenge"]:
                return False
            if cd.get("origin") != RP_ORIGIN:                      # origin binding
                return False
            if resp["authData"][:32] != hashlib.sha256(RP_ID.encode()).digest():
                return False
            self.server_pub.verify(resp["sig"],
                                   resp["authData"] + hashlib.sha256(resp["clientDataJSON"]).digest(),
                                   ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, KeyError):
            return False

    def attacker_forge(self, ch, delivery_seen, rng):
        # attacker can craft every field except a valid signature
        cdj = json.dumps({"type": "webauthn.get", "challenge": ch.public["challenge"],
                          "origin": RP_ORIGIN}).encode()
        auth = hashlib.sha256(RP_ID.encode()).digest() + b"\x05" + struct.pack(">I", 1)
        return {"authData": auth, "clientDataJSON": cdj, "sig": rng.randbytes(70)}


# ------------------------------------------------------------------------- factory
MECHANISMS = ["SMS/Email", "Auth App", "Push", "FIDO2 Key"]
VARIANTS = ["Push+NM"]


def make(name: str, rng: random.Random) -> Mechanism:
    if name == "SMS/Email":
        return SmsOtp()
    if name == "Auth App":
        return TotpApp(rng.randbytes(20))
    if name == "Push":
        return PushApp(rng.randbytes(32), number_matching=False)
    if name == "Push+NM":
        return PushApp(rng.randbytes(32), number_matching=True)
    if name == "FIDO2 Key":
        return Fido2Key()
    raise KeyError(name)
