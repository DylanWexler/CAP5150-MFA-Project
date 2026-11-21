# MFA security/usability evaluation (CAP5150 project)

Protocol-level models of four MFA mechanisms (SMS/email OTP, TOTP, push approval, FIDO2 key),
three controlled attacks (phishing relay, interception, prompt flooding), a structural usability
model, and a risk-weighted selection model.

```
pip install -r requirements.txt
python tests/test_mechanisms.py     # RFC 4226/6238 vectors, FIDO2 origin checks, lock-out
python run_all.py                   # regenerates ../tables/*.tex, ../images/*.pdf, results/results.json
```

* Seed: `20261121` (set in `run_all.py`). Runtime is a few seconds.
* **Assumed parameters** (not measured): approval probability `p = 0.05`, prompts `K = 10`
  (`run_all.py`); canonical flows (`mfa_eval/usability.py`); recovery ratings (`mfa_eval/scoring.py`).
* **No human-subject data** is used. Usability is a structural proxy.
* The simulation RNG is a seeded `random.Random`; do not reuse these models as production authenticators.
