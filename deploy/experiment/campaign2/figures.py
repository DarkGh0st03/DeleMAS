#!/usr/bin/env python3
"""Campaign 2 figures and sample-size analysis (read-only).

    python3 deploy/experiment/campaign2/figures.py OUT_DIR [--sampling]

Reads OUT_DIR/c2-sessions.csv (written by summarize.mjs) and draws, for the
primary set only (DeleMAS Batch vs CapAgent Grouped), PNG figures in
OUT_DIR/figures/. Medians with the distribution-free 95% CI of the median.
With --sampling, writes OUT_DIR/c2-sampling.csv: per workload, configuration
and metric the coefficient of variation and the expected relative half-width
of the 95% CI of the median for n = 5, 10, 15, 20, 30 (bootstrap resampling
of the observed sessions), and the first-session effect (repetition 1 versus
the others) used to justify the warm-up policy.
"""
import csv, os, sys, random, statistics as st

OUT = sys.argv[1]
rows = [r for r in csv.DictReader(open(os.path.join(OUT, "c2-sessions.csv"))) if r["set"] == "primary"]
CONF = ["DeleMAS Batch", "CapAgent Grouped"]
STY = {"DeleMAS Batch": dict(color="#CC79A7", hatch=None), "CapAgent Grouped": dict(color="#009E73", hatch="//")}
num = lambda x: float(x) if x not in ("", None) else None

def ci_median(v):
    s, n = sorted(v), len(v)
    if n < 6: return (min(s), max(s)) if s else (None, None)
    from math import comb
    c, k = 0.0, 0
    for j in range(n + 1):
        c += comb(n, j) / 2 ** n
        if c > 0.025: k = j; break
    return s[max(0, k - 1)], s[min(n - 1, n - k)]

def cell(w, c, m, kind="performance"):
    return [num(r[m]) for r in rows if r["workload"] == w and r["config"] == c and r["kind"] == kind and num(r[m]) is not None]

def bars(name, title, metric, ylabel, kind="performance", scale=1.0, log=False):
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ws = sorted({r["workload"] for r in rows if r["kind"] == kind})
    fig, ax = plt.subplots(figsize=(8.4, 3.6))
    w = 0.38
    for j, c in enumerate(CONF):
        X, Y, L, H = [], [], [], []
        for i, wl in enumerate(ws):
            v = [x * scale for x in cell(wl, c, metric, kind)]
            if not v: continue
            m = st.median(v); lo, hi = ci_median(v)
            X.append(i + (j - 0.5) * w); Y.append(m); L.append(m - lo); H.append(hi - m)
        ax.bar(X, Y, width=w, color=STY[c]["color"], hatch=STY[c]["hatch"], edgecolor="white", linewidth=0.8,
               label=c, yerr=[L, H], capsize=2, error_kw=dict(lw=0.8))
    ax.set_xticks(range(len(ws))); ax.set_xticklabels(ws); ax.set_ylabel(ylabel)
    if log: ax.set_yscale("log")
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.grid(axis="y", color="#dddddd", lw=0.6); ax.set_axisbelow(True)
    fig.suptitle(title, fontsize=10)
    fig.legend(*ax.get_legend_handles_labels(), loc="upper center", bbox_to_anchor=(0.5, 0.93), ncol=2, frameon=False, fontsize=8)
    n = len(cell(ws[0], CONF[0], metric, kind)) if ws else 0
    fig.text(0.01, 0.01, f"Campaign 2, protocol P1 (scripted, no model), primary configurations; median, error bars: 95% CI of the median; n = {n} per cell",
             fontsize=6.5, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 0.86))
    os.makedirs(os.path.join(OUT, "figures"), exist_ok=True)
    fig.savefig(os.path.join(OUT, "figures", name + ".png"), dpi=200); plt.close(fig)

if "--sampling" in sys.argv:
    random.seed(20261215)
    out = []
    for wl in sorted({r["workload"] for r in rows if r["kind"] == "performance"}):
        for c in CONF:
            for m in ["total_ms", "delegation_overhead_ms", "authorization_ms", "credential_lifecycle_ms", "presentation_bytes_sum"]:
                v = cell(wl, c, m)
                if len(v) < 3: continue
                med = st.median(v); cv = st.pstdev(v) / st.mean(v) if st.mean(v) else 0
                rec = {"workload": wl, "config": c, "metric": m, "n_observed": len(v), "median": med, "cv": round(cv, 4)}
                for n in (5, 10, 15, 20, 30):
                    widths = []
                    for _ in range(400):
                        s = [random.choice(v) for _ in range(n)]
                        lo, hi = ci_median(s)
                        widths.append((hi - lo) / 2 / med if med else 0)
                    rec[f"rel_halfwidth_n{n}"] = round(st.median(widths), 4)
                reps = [(int(r["repetition"]), num(r[m])) for r in rows if r["workload"] == wl and r["config"] == c and r["kind"] == "performance" and num(r[m]) is not None]
                first = [x for k, x in reps if k == 1]; rest = [x for k, x in reps if k > 1]
                rec["first_over_rest_median"] = round(first[0] / st.median(rest), 4) if first and rest else ""
                out.append(rec)
    if not out: print("sampling: at least 3 sessions per cell are needed"); sys.exit(0)
    with open(os.path.join(OUT, "c2-sampling.csv"), "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(out[0].keys())); wr.writeheader(); wr.writerows(out)
    print(f"sampling rows: {len(out)}")
else:
    bars("C2_01_session_duration", "Session duration by workload", "total_ms", "session duration (s)", scale=1/1000)
    bars("C2_02_delegation_overhead", "Delegation overhead (credential lifecycle and authorization, union of intervals)", "delegation_overhead_ms", "overhead (s)", scale=1/1000)
    bars("C2_03_overhead_share", "Delegation overhead as a share of session duration", "delegation_overhead_share", "share of session (%)", scale=100)
    bars("C2_04_authorization", "Gateway authorization time (union, without provider operations)", "authorization_ms", "authorization (ms, log)", log=True)
    bars("C2_05_presentation_bytes", "Evidence transmitted (sum of presentation sizes per session)", "presentation_bytes_sum", "bytes (log)", log=True)
    bars("C2_06_native_verification", "Time in native verification (DeleMAS: crypto + trust infrastructure; CapAgent: verifier)", "verification_native_ms", "ms (log)", log=True)
    bars("C2_07_mechanism_crypto", "Time in the mechanism's own cryptography (DeleMAS crypto components; CapAgent cap_verify)", "mechanism_crypto_ms", "ms (log)", log=True)
    print("figures written")
