"""Security score, composite score, risk profiles and crossover points."""
from __future__ import annotations

# Recovery-path risk, rated from the qualitative findings of Amft et al. (CCS'23) and
# the NIST SP 800-63B recovery guidance. Rated, NOT simulated.
RECOVERY_RISK = {"SMS/Email": 1.0, "Auth App": 0.5, "Push": 0.5, "Push+NM": 0.5, "FIDO2 Key": 0.25}
RECOVERY_LABEL = {1.0: "High", 0.5: "Moderate", 0.25: "Low"}

# Highest NIST SP 800-63B authenticator assurance level each mechanism can reach (our reading).
NIST_AAL = {"SMS/Email": "AAL2 (restricted)", "Auth App": "AAL2", "Push": "AAL2", "FIDO2 Key": "AAL3"}

PROFILES = {"Security-critical": 0.8, "Balanced": 0.5, "Convenience-first": 0.1}


def security_score(asr_phish, asr_intercept, asr_fatigue, recovery, w=(0.25, 0.25, 0.25, 0.25)):
    risk = w[0] * asr_phish + w[1] * asr_intercept + w[2] * asr_fatigue + w[3] * recovery
    return 1 - risk


def composite(S, U, alpha):
    return alpha * S + (1 - alpha) * U


def crossover(a, b):
    """alpha at which mechanisms a=(S,U) and b=(S,U) tie, or None if they never cross in (0,1)."""
    dS, dU = a[0] - b[0], a[1] - b[1]
    den = dS - dU
    if den == 0:
        return None
    alpha = -dU / den
    return alpha if 0 < alpha < 1 else None


def pareto(points: dict):
    """Names of non-dominated mechanisms (higher S and U are better)."""
    front = []
    for k, (s, u) in points.items():
        dominated = any((s2 >= s and u2 >= u) and (s2 > s or u2 > u)
                        for k2, (s2, u2) in points.items() if k2 != k)
        if not dominated:
            front.append(k)
    return front
