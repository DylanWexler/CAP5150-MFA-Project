"""Controlled attack simulations (Monte-Carlo over randomized secrets, timing, behaviour)."""
from __future__ import annotations

import math
import random
from typing import Callable

from .mechanisms import MAX_ATTEMPTS, PHISH_ORIGIN, RP_ORIGIN, UserContext, make


def wilson(k: int, n: int, z: float = 1.96):
    """95% Wilson score interval for a binomial proportion."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _now(rng):
    return rng.uniform(1.7e9, 1.8e9)


def legit_baseline(name: str, n: int, rng: random.Random) -> int:
    """Sanity check: an honest user on the genuine origin must always succeed."""
    ok = 0
    for _ in range(n):
        m, now = make(name, rng), _now(rng)
        ch, dv = m.begin(now, rng)
        d = rng.uniform(3, 20)
        r = m.user_response(dv, ch, UserContext(page_origin=RP_ORIGIN, delay=d, rng=rng))
        ok += bool(r is not None and m.verify(ch, r, now + d))
    return ok


def phishing_relay(name: str, n: int, rng: random.Random) -> int:
    """A1 - real-time reverse proxy. The victim follows the normal login flow on the
    attacker's origin; the proxy forwards the challenge and returns the response."""
    wins = 0
    for _ in range(n):
        m, now = make(name, rng), _now(rng)
        ch, dv = m.begin(now, rng)                         # proxy starts a login at the real site
        d = rng.uniform(3, 20)                             # victim + proxy latency
        r = m.user_response(dv, ch, UserContext(page_origin=PHISH_ORIGIN, sees_login_page=True,
                                                delay=d, rng=rng))
        wins += bool(r is not None and m.verify(ch, r, now + d))
    return wins


def interception(name: str, n: int, rng: random.Random) -> int:
    """A2 - attacker holds the password and taps the out-of-band channel (SIM swap / SMS
    interception) but does not possess the user's device or key."""
    wins = 0
    for _ in range(n):
        m, now = make(name, rng), _now(rng)
        ch, dv = m.begin(now, rng)
        seen = dv                                          # attacker sees whatever is delivered
        for _a in range(MAX_ATTEMPTS):
            if m.verify(ch, m.attacker_forge(ch, seen, rng), now + 5):
                wins += 1
                break
    return wins


def fatigue(name: str, n: int, k: int, p: float, rng: random.Random) -> int:
    """A3 - attacker holds the password and floods the victim with k prompts; the victim,
    who is NOT at a login page, taps approve on any given prompt with probability p."""
    wins = 0
    for _ in range(n):
        m = make(name, rng)
        for _i in range(k):
            now = _now(rng)
            ch, dv = m.begin(now, rng)
            ctx = UserContext(page_origin=RP_ORIGIN, sees_login_page=False,
                              approve_impulse=rng.random() < p, rng=rng)
            r = m.user_response(dv, ch, ctx)
            if r is not None and m.verify(ch, r, now + 5):
                wins += 1
                break
    return wins


def fatigue_analytic(k: int, p: float, number_matching: bool = False) -> float:
    q = p / 90.0 if number_matching else p
    return 1 - (1 - q) ** k
