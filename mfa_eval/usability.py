"""Structural usability model.

No participants were recruited. Usability is therefore approximated by countable
properties of each mechanism's canonical flow (documented below), NOT by measured
times or questionnaire scores. Edit the lists to test other assumptions.
"""
from __future__ import annotations

CODE_DIGITS = 6

# Per-login user actions (after the password), canonical flow.
LOGIN_ACTIONS = {
    "SMS/Email": ["open message/inbox", "read code", "type code"],
    "Auth App":  ["open authenticator app", "read code", "type code"],
    "Push":      ["see notification", "tap approve"],
    "FIDO2 Key": ["insert/present key", "touch key"],
}
# Digits manually transcribed per login.
TRANSCRIBED = {"SMS/Email": CODE_DIGITS, "Auth App": CODE_DIGITS, "Push": 0, "FIDO2 Key": 0}
# 1 if the login's critical path waits on a network delivery (carrier, mail, push service).
DELIVERY_DEPENDENT = {"SMS/Email": 1, "Auth App": 0, "Push": 1, "FIDO2 Key": 0}

# One-time enrollment steps, canonical flow.
ENROLL_STEPS = {
    "SMS/Email": ["enter phone/e-mail", "receive code", "confirm code"],
    "Auth App":  ["install app", "scan QR secret", "confirm first code", "store backup codes"],
    "Push":      ["install app", "link account to device", "allow notifications", "approve test prompt"],
    "FIDO2 Key": ["acquire key", "register (insert + touch)", "name key", "register backup key", "store backup key"],
}
# External dependencies the user must own/maintain.
DEPENDENCIES = {
    "SMS/Email": ["mobile number or mailbox", "carrier/mail delivery"],
    "Auth App":  ["smartphone"],
    "Push":      ["smartphone", "data connectivity"],
    "FIDO2 Key": ["hardware token", "compatible port/NFC", "backup token"],
}


def counts():
    return {m: {"UAC": len(LOGIN_ACTIONS[m]), "TR": TRANSCRIBED[m], "DD": DELIVERY_DEPENDENT[m],
                "ES": len(ENROLL_STEPS[m]), "DEP": len(DEPENDENCIES[m])} for m in LOGIN_ACTIONS}


def _norm(vals: dict):
    lo, hi = min(vals.values()), max(vals.values())
    return {k: (0.0 if hi == lo else (v - lo) / (hi - lo)) for k, v in vals.items()}


def usability_scores():
    c = counts()
    n = {key: _norm({m: c[m][key] for m in c}) for key in ["UAC", "TR", "DD", "ES", "DEP"]}
    out = {}
    for m in c:
        daily = (n["UAC"][m] + n["TR"][m] + n["DD"][m]) / 3      # per-login friction F_d
        setup = (n["ES"][m] + n["DEP"][m]) / 2                    # one-time friction F_s
        out[m] = {"F_d": daily, "F_s": setup, "U": 1 - (daily + setup) / 2, **c[m]}
    return out
