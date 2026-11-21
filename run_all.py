"""Reproduce every number, table and figure in the report.   Usage: python run_all.py"""
from __future__ import annotations

import json
import pathlib
import random
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from mfa_eval import attacks as A
from mfa_eval import scoring as S
from mfa_eval import usability as U
from mfa_eval.mechanisms import MECHANISMS, VARIANTS

SEED, N_LEGIT, N_PHISH, N_INTERCEPT, N_FATIGUE = 20261121, 2000, 2000, 20000, 20000
K_BASE, P_BASE = 10, 0.05
ROOT = pathlib.Path(__file__).resolve().parent
IMG = ROOT.parent / "images"; RES = ROOT / "results"
TAB = ROOT.parent / "tables"
IMG.mkdir(exist_ok=True); RES.mkdir(exist_ok=True); TAB.mkdir(exist_ok=True)
plt.rcParams.update({"font.family": "serif", "font.size": 8, "pdf.fonttype": 42,
                     "axes.spines.top": False, "axes.spines.right": False})
rng = random.Random(SEED)
t0 = time.time()

# ------------------------------------------------------------- Experiment 1: attacks
sim = {}
for m in MECHANISMS + VARIANTS:
    row = {}
    for key, fn, n in [("legit", lambda m_, n_: A.legit_baseline(m_, n_, rng), N_LEGIT),
                       ("phish", lambda m_, n_: A.phishing_relay(m_, n_, rng), N_PHISH),
                       ("intercept", lambda m_, n_: A.interception(m_, n_, rng), N_INTERCEPT),
                       ("fatigue", lambda m_, n_: A.fatigue(m_, n_, K_BASE, P_BASE, rng), N_FATIGUE)]:
        k = fn(m, n)
        row[key] = {"k": k, "n": n, "asr": k / n, "ci": A.wilson(k, n)}
    sim[m] = row
    print(f"{m:10s}", {k: round(v["asr"], 4) for k, v in row.items()}, f"[{time.time()-t0:.0f}s]")

# fatigue sweep (push only): Monte-Carlo vs analytic
SWEEP_K = [1, 2, 3, 5, 10, 15, 20, 30]
SWEEP_P = [0.01, 0.03, 0.05]
sweep = {str(p): {"mc": [A.fatigue("Push", 5000, k, p, rng) / 5000 for k in SWEEP_K],
                  "analytic": [A.fatigue_analytic(k, p) for k in SWEEP_K]} for p in SWEEP_P}

# ------------------------------------------------------------- Experiment 2/3: scores
us = U.usability_scores()
us["Push+NM"] = us["Push"]  # same flow plus one number entry; kept equal for the variant (see report)
sec = {}
for m, r in sim.items():
    rec = S.RECOVERY_RISK[m]
    sec[m] = S.security_score(r["phish"]["asr"], r["intercept"]["asr"], r["fatigue"]["asr"], rec)

points = {m: (sec[m], us[m]["U"]) for m in MECHANISMS}
profiles = {pn: {m: S.composite(*points[m], a) for m in MECHANISMS} for pn, a in S.PROFILES.items()}
best = {pn: max(v, key=v.get) for pn, v in profiles.items()}
alphas = [i / 100 for i in range(101)]
curve = {m: [S.composite(*points[m], a) for a in alphas] for m in MECHANISMS}
winner_by_alpha = [max(MECHANISMS, key=lambda m: curve[m][i]) for i in range(101)]
cross = {f"{a}|{b}": S.crossover(points[a], points[b])
         for a in MECHANISMS for b in MECHANISMS if a < b}

# sensitivity of S_Push (and rankings) to the assumed approval probability p
sens = {}
for p in [0.01, 0.02, 0.05, 0.10, 0.20]:
    s_push = S.security_score(sim["Push"]["phish"]["asr"], sim["Push"]["intercept"]["asr"],
                              A.fatigue_analytic(K_BASE, p), S.RECOVERY_RISK["Push"])
    pts = dict(points); pts["Push"] = (s_push, us["Push"]["U"])
    sens[str(p)] = {"S_push": s_push,
                    "best": {pn: max(MECHANISMS, key=lambda m: S.composite(*pts[m], a))
                             for pn, a in S.PROFILES.items()},
                    "pareto": S.pareto(pts)}

# sensitivity to attack weights (security-weights: phishing-heavy, interception-heavy, uniform)
wsens = {}
for name, w in {"uniform": (.25, .25, .25, .25), "phishing-heavy": (.4, .2, .2, .2),
                "recovery-heavy": (.2, .2, .2, .4)}.items():
    sc = {m: S.security_score(sim[m]["phish"]["asr"], sim[m]["intercept"]["asr"],
                              sim[m]["fatigue"]["asr"], S.RECOVERY_RISK[m], w) for m in MECHANISMS}
    wsens[name] = {"S": sc, "order": sorted(sc, key=sc.get, reverse=True)}

out = {"seed": SEED, "K": K_BASE, "p": P_BASE, "sim": sim, "S": sec, "usability": us,
       "profiles": profiles, "best": best, "crossover": cross, "pareto": S.pareto(points),
       "sensitivity_p": sens, "sensitivity_weights": wsens, "sweep": {"K": SWEEP_K, **sweep},
       "winner_alpha_ranges": {m: [a for a, w in zip(alphas, winner_by_alpha) if w == m] and
                               [min(a for a, w in zip(alphas, winner_by_alpha) if w == m),
                                max(a for a, w in zip(alphas, winner_by_alpha) if w == m)]
                               for m in MECHANISMS if m in winner_by_alpha}}
(RES / "results.json").write_text(json.dumps(out, indent=2, default=str))

# ------------------------------------------------------------- LaTeX tables
def pct(x):
    v = 100 * x
    return f"{v:.2f}" if 0 < v < 1 else f"{v:.1f}"
def wrap(spec, header, rows, pre=""):
    return (pre + "\\begin{tabular}{" + spec + "}\n\\toprule\n" + header + " \\\\ \\midrule\n"
            + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}\n")

def cell(r): return f"{pct(r['asr'])}\\,\\,[{pct(r['ci'][0])}, {pct(r['ci'][1])}]"

rows = []
for m in MECHANISMS + VARIANTS:
    r = sim[m]
    label = m.replace("+NM", " + number match.").replace("/", "/")
    rows.append(f"{label} & {pct(r['legit']['asr'])} & {cell(r['phish'])} & {cell(r['intercept'])} & "
                f"{cell(r['fatigue'])} & {S.RECOVERY_LABEL[S.RECOVERY_RISK[m]]} & {sec[m]:.2f} \\\\")
    if m == "FIDO2 Key":
        rows.append("\\midrule")
(TAB / "table_security.tex").write_text(wrap("@{}lccccccc@{}", "\\textbf{Mechanism} & \\textbf{LSR} & \\textbf{A1 phishing} & \\textbf{A2 interception} & \\textbf{A3 flooding} & \\textbf{Recovery} & $\\boldsymbol{S_m}$", rows))

rows = []
for m in MECHANISMS:
    u = us[m]
    rows.append(f"{m} & {u['UAC']} & {u['TR']} & {u['DD']} & {u['ES']} & {u['DEP']} & "
                f"{u['F_d']:.2f} & {u['F_s']:.2f} & {u['U']:.2f} \\\\")
(TAB / "table_usability.tex").write_text(wrap("@{}lccccccccc@{}", "\\textbf{Mech.} & UAC & TR & DD & ES & DEP & $F^d$ & $F^s$ & $U_m$", rows, "\\setlength{\\tabcolsep}{3.5pt}\n"))

rows = []
for m in MECHANISMS:
    cells = []
    for pn in S.PROFILES:
        v = f"{profiles[pn][m]:.2f}"
        cells.append(f"\\textbf{{{v}}}" if best[pn] == m else v)
    rows.append(f"{m} & {sec[m]:.2f} & {us[m]['U']:.2f} & " + " & ".join(cells) + " \\\\")
(TAB / "table_profiles.tex").write_text(wrap("@{}lccccc@{}", "\\textbf{Mechanism} & $S_m$ & $U_m$ & $\\alpha{=}0.8$ & $\\alpha{=}0.5$ & $\\alpha{=}0.1$", rows))

short = {"FIDO2 Key": "FIDO2", "Push": "Push", "Auth App": "TOTP", "SMS/Email": "SMS"}
rows = [f"{float(pp):.2f} & {v['S_push']:.2f} & " + " & ".join(short[v['best'][pn]] for pn in S.PROFILES) + " \\\\"
        for pp, v in sens.items()]
(TAB / "table_sens.tex").write_text(wrap("@{}ccccc@{}", "$p$ & $S_{\\mathrm{push}}$ & $\\alpha{=}0.8$ & $\\alpha{=}0.5$ & $\\alpha{=}0.1$", rows))

# ------------------------------------------------------------- Figures
fig, ax = plt.subplots(figsize=(3.3, 2.45))
for p, c in zip(SWEEP_P, ["#4c72b0", "#dd8452", "#c44e52"]):
    ax.plot(SWEEP_K, sweep[str(p)]["analytic"], "-", color=c, lw=1.2, label=f"$p$={p} (analytic)")
    ax.plot(SWEEP_K, sweep[str(p)]["mc"], "o", color=c, ms=3)
ax.axhline(sim["Push+NM"]["fatigue"]["asr"], color="gray", ls=":", lw=1)
ax.text(30, 0.03, f"Push + number matching ($K$={K_BASE}, $p$=0.05)", fontsize=6.5, color="gray", ha="right")
ax.set_xlabel("Prompts sent by attacker, $K$"); ax.set_ylabel("Attack success rate")
ax.set_ylim(0, 0.8); ax.legend(frameon=False, fontsize=6.5, loc="upper left")
fig.tight_layout(pad=0.4); fig.savefig(IMG / "fig_fatigue.pdf"); plt.close(fig)

fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 2.3), gridspec_kw={"width_ratios": [1, 1.15]})
col = {"SMS/Email": "#c44e52", "Auth App": "#dd8452", "Push": "#4c72b0", "FIDO2 Key": "#55a868"}
for m in MECHANISMS:
    a1.scatter(*points[m][::-1], s=40, color=col[m], zorder=3)
    dx, dy = {"SMS/Email": (0.02, 0.01), "Auth App": (-0.015, 0.035), "Push": (0.02, -0.04),
              "FIDO2 Key": (-0.02, -0.045)}[m]
    a1.annotate(m, (points[m][1], points[m][0]), (points[m][1] + dx, points[m][0] + dy), fontsize=7,
                ha="left" if dx > 0 else "right")
fr = sorted(S.pareto(points), key=lambda m: points[m][1])
a1.plot([points[m][1] for m in fr], [points[m][0] for m in fr], "--", color="gray", lw=0.9, zorder=2)
a1.set_xlabel("Usability score $U_m$"); a1.set_ylabel("Security score $S_m$")
a1.set_xlim(0.3, 0.7); a1.set_ylim(0.15, 1.02); a1.set_title("(a) Security\u2013usability plane", fontsize=8)
for m in MECHANISMS:
    a2.plot(alphas, curve[m], color=col[m], lw=1.4, label=m)
for pn, a in S.PROFILES.items():
    a2.axvline(a, color="gray", ls=":", lw=0.8)
a2.set_xlabel(r"Security weight $\alpha$"); a2.set_ylabel(r"Composite score $C_m(\alpha)$")
a2.set_title("(b) Composite score vs. risk profile", fontsize=8)
a2.legend(frameon=False, fontsize=6.5, loc="upper left", ncol=2)
fig.tight_layout(pad=0.4); fig.savefig(IMG / "fig_tradeoff.pdf"); plt.close(fig)

print("done in", round(time.time() - t0), "s")
print(json.dumps({k: out[k] for k in ["S", "best", "crossover", "pareto", "winner_alpha_ranges"]}, indent=1, default=str))
print(json.dumps(out["sensitivity_p"], indent=1)); print(json.dumps(out["sensitivity_weights"], indent=1))
print(json.dumps({m: {k: round(v, 3) if isinstance(v, float) else v for k, v in us[m].items()} for m in us}, indent=1))
