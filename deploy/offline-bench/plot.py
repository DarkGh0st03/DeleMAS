#!/usr/bin/env python3
"""Figures of the controlled offline campaign, generated ONLY from DIR/summary.csv
(and DIR/infrastructure/summary.csv for E10). No value is typed in this script.

    python3 deploy/offline-bench/plot.py DIR [--log] [--format png,pdf]

Writes DIR/figures/F01_*.{png,pdf} ... and DIR/figures/index.txt (what was drawn,
what was skipped and why). Every figure of a non-final campaign carries the
label of the dataset (e.g. SMOKE) in its title. Medians with their
distribution-free 95% confidence interval are drawn for timings; sizes are
deterministic under fixed fixtures and drawn as values.

Requires matplotlib (pip install matplotlib).
"""
import csv
import json
import os
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Okabe-Ito colours (colour-blind safe) + distinct markers and line styles,
# so that identity never depends on colour alone.
STYLE = {
    "delemas-individual": dict(color="#0072B2", marker="o", linestyle="-", label="DeleMAS, individual membership checks (reference)"),
    "delemas-randomized-batch": dict(color="#CC79A7", marker="D", linestyle="-.", label="DeleMAS, randomized batch (experimental)"),
    "capagent-per-permission": dict(color="#D55E00", marker="s", linestyle="--", label="CapAgent, one request per permission (sensitivity)"),
    "capagent-grouped": dict(color="#009E73", marker="^", linestyle=":", label="CapAgent, grouped requests (primary reference)"),
}
LAYER_DASH = {"native": "-", "native-core": (0, (1, 1)), "binding": "--", "adapter": "-.", "gateway-verifier": (0, (5, 1)),
              "native-chain": "--", "legacy-binding": (0, (3, 1, 1, 1))}


def load(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


class Figures:
    def __init__(self, d, log, formats):
        self.dir = d
        self.rows = load(os.path.join(d, "summary.csv"))
        self.manifest = json.load(open(os.path.join(d, "manifest.json")))
        self.label = self.manifest.get("label", "?")
        self.log = log
        self.formats = formats
        self.out = os.path.join(d, "figures")
        os.makedirs(self.out, exist_ok=True)
        self.index = []

    def select(self, campaign, operation, configuration=None, layer=None, metric=None):
        r = [x for x in self.rows if x["campaign"] == campaign and x["operation"] == operation and x["count"] not in ("", "0")]
        if configuration:
            r = [x for x in r if x["configuration"] == configuration]
        if layer:
            r = [x for x in r if x["layer"] == layer]
        if metric:
            r = [x for x in r if x["metric"] == metric]
        return r

    def series(self, ax, rows, xkey, conf, layer=None, label_suffix="", dashed=None):
        pts = sorted(((num(r[xkey]), r) for r in rows if num(r[xkey]) is not None), key=lambda t: t[0])
        if not pts:
            return False
        xs = [p[0] for p in pts]
        ys = [num(p[1]["median"]) for p in pts]
        lo = [num(p[1]["ci95_median_low"]) for p in pts]
        hi = [num(p[1]["ci95_median_high"]) for p in pts]
        st = dict(STYLE[conf])
        st["label"] = st["label"] + label_suffix
        if dashed is not None:
            st["linestyle"] = dashed
        ax.plot(xs, ys, linewidth=1.8, markersize=6, **st)
        if all(v is not None for v in lo + hi) and any(h != l for h, l in zip(hi, lo)):
            ax.fill_between(xs, lo, hi, color=st["color"], alpha=0.15, linewidth=0)
        return True

    def finish(self, fig, ax, name, title, xlabel, ylabel, xlog=False, ylog=False):
        ax.set_xlabel(xlabel)
        ax.set_ylabel(ylabel)
        if xlog:
            ax.set_xscale("log", base=2)
        if ylog or self.log:
            ax.set_yscale("log")
        ax.grid(True, color="#dddddd", linewidth=0.6)
        ax.spines[["top", "right"]].set_visible(False)
        tag = "" if self.label == "final" else f"\n[{self.label.upper()} DATA - NOT RESULTS]"
        ax.set_title(title + tag, fontsize=10)
        if ax.get_legend_handles_labels()[0]:
            ax.legend(fontsize=8, frameon=False)
        fig.tight_layout()
        for fmt in self.formats:
            fig.savefig(os.path.join(self.out, f"{name}.{fmt}"), dpi=200, bbox_inches="tight")
        plt.close(fig)
        self.index.append(f"{name}: drawn")

    def skip(self, name, why):
        self.index.append(f"{name}: skipped ({why})")

    def lines(self, name, title, campaign, operation, xkey, xlabel, ylabel, layers, xlog=False, ylog=False, metric=None):
        fig, ax = plt.subplots(figsize=(6.4, 4.2))
        drawn = False
        for conf, layer, suffix in layers:
            rows = self.select(campaign, operation if isinstance(operation, str) else operation[conf], conf, layer, metric)
            drawn |= self.series(ax, rows, xkey, conf, layer, suffix, LAYER_DASH.get(layer) if suffix else None)
        if not drawn:
            plt.close(fig)
            return self.skip(name, f"no {campaign} data")
        self.finish(fig, ax, name, title, xlabel, ylabel, xlog, ylog)

    def run(self):
        A, NC = "adapter", "native-chain"
        both = [("delemas-individual", "native", ""), ("capagent-per-permission", A, ""), ("capagent-grouped", A, "")]
        self.lines("F01_credential_size_vs_n", "Credential size vs held permissions (E1, d=1)", "E1",
                   {"delemas-individual": "credential_bytes_level_1", "capagent-per-permission": "credential_bytes_level_1",
                    "capagent-grouped": "capability_bytes_level_1"}, "n", "held permissions n", "bytes",
                   [("delemas-individual", "native", ""), ("capagent-per-permission", A, " - adapter envelope"),
                    ("capagent-grouped", "native", " - library capabilities only")], xlog=True)
        self.lines("F02_evidence_size_vs_n", "Evidence size vs held permissions (E1, k=1, d=1)", "E1", "evidence_bytes",
                   "n", "held permissions n", "bytes at the Gateway", both, xlog=True)
        self.lines("F03_evidence_size_vs_k", "Evidence size vs requested permissions (E2, n=64, d=1)", "E2", "evidence_bytes",
                   "k", "requested permissions k", "bytes at the Gateway", both, xlog=True)
        self.lines("F04_verification_vs_k", "Verification time vs requested permissions (E2)", "E2", "verify", "k",
                   "requested permissions k", "time (us), median and 95% CI",
                   [("delemas-individual", "native", " - native, in-memory trust"),
                    ("delemas-randomized-batch", "native", " - native, in-memory trust"),
                    ("capagent-per-permission", "native", " - native C"),
                    ("capagent-grouped", "native", " - native C"),
                    ("capagent-per-permission", "gateway-verifier", " - Gateway verifier")], xlog=True, ylog=True)
        self.lines("F05_evidence_size_vs_depth", "Evidence size vs delegation depth (E3, n=8, k=4)", "E3",
                   {"delemas-individual": "evidence_bytes", "capagent-per-permission": "request_bytes", "capagent-grouped": "request_bytes"},
                   "d", "depth d of the presenting credential", "bytes",
                   [("delemas-individual", "native", ""), ("capagent-per-permission", NC, " - native chain, requests only"),
                    ("capagent-grouped", NC, " - native chain, requests only")])
        self.lines("F06_verification_vs_depth", "Verification time vs delegation depth (E3)", "E3", "verify", "d",
                   "depth d", "time (us)", [("delemas-individual", "native", ""), ("delemas-randomized-batch", "native", ""),
                                            ("capagent-per-permission", NC, " - native chain"),
                                            ("capagent-grouped", NC, " - native chain")], ylog=True)
        self.lines("F07_issuance_vs_n", "Child issuance time vs delegated permissions (E4, n=k)", "E4", "issue_level_1", "n",
                   "delegated permissions n", "time (us)", [("delemas-individual", "native", ""), ("capagent-per-permission", A, "")],
                   xlog=True, ylog=True)
        self.lines("F08_presentation_vs_k", "Evidence construction time vs requested permissions (E2)", "E2", "present", "k",
                   "requested permissions k", "time (us)", both, xlog=True, ylog=True)
        self.lines("F09_attenuation", "Progressive attenuation (E5, n halves per level from 64)", "E5",
                   {"delemas-individual": "evidence_bytes", "capagent-per-permission": "request_bytes", "capagent-grouped": "request_bytes"},
                   "d", "depth d (leaf holds 64 / 2^d permissions, all presented)", "bytes",
                   [("delemas-individual", "native", ""), ("capagent-per-permission", NC, " - native chain"),
                    ("capagent-grouped", NC, " - native chain")])
        self.batch_speedup()
        self.ancestor()
        self.partition()
        self.layers()
        self.infrastructure()
        self.sensitivity()
        with open(os.path.join(self.out, "index.txt"), "w") as f:
            f.write(f"dataset label: {self.label}\n" + "\n".join(self.index) + "\n")
        print("\n".join(self.index))

    def batch_speedup(self):
        """F15: membership and complete verification, randomized batch vs individual (paired, same presentations)."""
        name = "F15_batch_vs_individual"
        fig, ax = plt.subplots(figsize=(6.4, 4.2))
        drawn = False
        for op, label, style in (("verify:accumulator_witnesses", "membership verification", "-"),
                                 ("verify:cryptography", "cryptographic verification", "--"),
                                 ("verify", "complete presentation verification", ":")):
            ind = {r["k"]: num(r["median"]) for r in self.select("E2", op, "delemas-individual", "native")}
            bat = {r["k"]: num(r["median"]) for r in self.select("E2", op, "delemas-randomized-batch", "native")}
            ks = sorted((k for k in ind if k in bat and bat[k]), key=float)
            if ks:
                ax.plot([float(k) for k in ks], [ind[k] / bat[k] for k in ks], linestyle=style, marker="D",
                        color=STYLE["delemas-randomized-batch"]["color"], label=f"individual / batch: {label}")
                drawn = True
        if not drawn:
            plt.close(fig)
            return self.skip(name, "no E2 data for both DeleMAS configurations")
        ax.axhline(1.0, color="#888888", linewidth=0.8)
        self.finish(fig, ax, name, "DeleMAS speed-up of randomized batch verification (E2, n=64, d=1)",
                    "requested permissions k", "ratio of medians (>1: batch faster)", xlog=True)

    def ancestor(self):
        name = "F10_ancestor_evidence"
        rows = [r for r in self.select("E6", "verify", "delemas-individual", "native")]
        if not rows:
            return self.skip(name, "no E6 data")
        fig, ax = plt.subplots(figsize=(6.4, 4.2))
        for r in rows:
            a, y = num(r["a"]), num(r["median"])
            if a is None or y is None:
                continue
            ax.errorbar([a], [y], yerr=[[y - (num(r["ci95_median_low"]) or y)], [(num(r["ci95_median_high"]) or y) - y]],
                        fmt="o", color=STYLE["delemas-individual"]["color"], capsize=3)
            ax.annotate(r["point_id"].replace("E6-", ""), (a, y), textcoords="offset points", xytext=(5, 4), fontsize=8)
        ax.plot([], [], "o", color=STYLE["delemas-individual"]["color"], label="DeleMAS (mechanism-specific: no CapAgent equivalent)")
        self.finish(fig, ax, name, "Ancestor evidence objects vs verification time (E6, k=8)",
                    "distinct ancestor permission objects a in the presentation", "verification time (us)")

    # Coarse classes of the byte partition (the fine categories stay in the data).
    CLASSES = [
        ("signatures", ["holder_signature", "leaf_issuer_signature", "ancestor_issuer_signature", "chain_signatures",
                        "request_signature"]),
        ("accumulators and witnesses", ["leaf_accumulator", "ancestor_accumulator", "leaf_witnesses", "ancestor_witnesses"]),
        ("keys and hashes", ["request_key", "request_parent_key_hash", "request_params_hash"]),
        ("permissions / resource identifiers", ["leaf_permissions", "ancestor_permissions", "restriction_resource_tokens",
                                                "restriction_resource_prefixes", "restriction_operation"]),
        ("delegation-chain and subject metadata", ["leaf_subject_metadata", "ancestor_subject_metadata",
                                                   "chain_expiry_flags_counts", "restriction_headers", "request_expiry"]),
        ("identification and request binding", ["request_binding_and_holder", "restriction_identification_locks", "request_uid"]),
        ("framework / adapter metadata", ["context_and_type", "credential_metadata", "restriction_parameter_name_map",
                                          "adapter_envelope", "jws_header_and_separators"]),
        ("encoding expansion (base64url, escaping)", ["base64url_expansion", "json_string_escaping"]),
        ("JSON structure", ["json_structure"]),
    ]
    CLASS_COLORS = ["#0072B2", "#E69F00", "#56B4E9", "#009E73", "#F0E442", "#D55E00", "#CC79A7", "#999999", "#000000"]

    def partition(self):
        name = "F11_serialization_partition"
        point = "E2-k8"
        data = defaultdict(dict)
        for r in self.rows:
            if r["point_id"] == point and r["layer"] == "serialization" and r["level"] == "L1" and r["operation"].startswith("evidence:"):
                data[r["configuration"]][r["operation"][9:]] = num(r["median"]) or 0
        if not data:
            return self.skip(name, f"no derived partition for {point}")
        confs = [c for c in STYLE if c in data]
        known = {c for _, cs in self.CLASSES for c in cs}
        classes = self.CLASSES + [("other", sorted({c for d in data.values() for c in d} - known))]
        fig, ax = plt.subplots(figsize=(8.0, 5.2))
        left = [0] * len(confs)
        for i, (cls, members) in enumerate(classes):
            vals = [sum(data[x].get(c, 0) for c in members) for x in confs]
            if not any(vals):
                continue
            ax.barh(range(len(confs)), vals, left=left, color=(self.CLASS_COLORS + ["#BBBBBB"])[i], edgecolor="white",
                    linewidth=1.0, label=cls)
            left = [a + b for a, b in zip(left, vals)]
        for y, total in enumerate(left):
            ax.annotate(f"{int(total)} B", (total, y), textcoords="offset points", xytext=(4, -3), fontsize=8)
        ax.set_xlim(0, max(left) * 1.15)
        ax.set_yticks(range(len(confs)), [STYLE[c]["label"] for c in confs], fontsize=8)
        ax.legend(fontsize=7, frameon=False, bbox_to_anchor=(0.5, -0.22), loc="upper center", ncol=3)
        ax.set_xlabel("bytes (exact partition of the evidence received by the Gateway)")
        tag = "" if self.label == "final" else f"\n[{self.label.upper()} DATA - NOT RESULTS]"
        ax.set_title(f"Evidence composition, {point} (n=64, k=8, d=1){tag}", fontsize=10)
        ax.spines[["top", "right"]].set_visible(False)
        fig.tight_layout()
        for fmt in self.formats:
            fig.savefig(os.path.join(self.out, f"{name}.{fmt}"), dpi=200, bbox_inches="tight")
        plt.close(fig)
        self.index.append(f"{name}: drawn")

    def layers(self):
        name = "F12_measurement_boundaries"
        rows = [r for r in self.rows if r["campaign"] == "E9" and r["point_id"] == "E9-n8" and r["metric"] == "time"
                and r["operation"] in ("verify", "verify:cap_verify") and r["kind"] == "measured"]
        if not rows:
            return self.skip(name, "no E9 data")
        order = ["native-core", "native", "binding", "legacy-binding", "native-chain", "gateway-verifier"]
        fig, ax = plt.subplots(figsize=(7.2, 4.2))
        labels, vals, cols = [], [], []
        for conf in STYLE:
            for layer in order:
                for r in rows:
                    if r["configuration"] == conf and r["layer"] == layer:
                        labels.append(f"{STYLE[conf]['label'].split(',')[0]}\n{layer}")
                        vals.append(num(r["median"]))
                        cols.append(STYLE[conf]["color"])
        ax.bar(range(len(vals)), vals, color=cols)
        ax.set_xticks(range(len(vals)), labels, fontsize=6, rotation=60, ha="right")
        self.finish(fig, ax, name, "Verification time per measurement layer (E9, n=k=8, d=1)", "", "time (us), median",
                    ylog=True)

    def infrastructure(self):
        name = "F13_infrastructure_breakdown"
        path = os.path.join(self.dir, "infrastructure", "breakdown.csv")
        if not os.path.exists(path):
            return self.skip(name, "no infrastructure/breakdown.csv (run run-infrastructure.sh)")
        rows = load(path)
        confs = sorted({r["configuration"] for r in rows})
        comps = sorted({r["component"] for r in rows})
        fig, ax = plt.subplots(figsize=(7.2, 4.2))
        cmap = plt.get_cmap("tab10")
        left = [0] * len(confs)
        for i, c in enumerate(comps):
            vals = [sum(num(r["median_ms"]) or 0 for r in rows if r["configuration"] == x and r["component"] == c) for x in confs]
            ax.barh(range(len(confs)), vals, left=left, color=cmap(i % 10), label=c)
            left = [a + b for a, b in zip(left, vals)]
        ax.set_yticks(range(len(confs)), confs, fontsize=8)
        ax.set_xscale("log") if self.log else None
        self.finish(fig, ax, name, "DeleMAS verification: infrastructure components (E10)", "time (ms), median", "")

    def sensitivity(self):
        name = "F14_capagent_granularity_sensitivity"
        fig, ax = plt.subplots(figsize=(6.4, 4.2))
        drawn = False
        for op, style in (("evidence_bytes", "-"), ("requests", ":")):
            per = {r["k"]: num(r["median"]) for r in self.select("E2", op, "capagent-per-permission", "adapter")}
            grp = {r["k"]: num(r["median"]) for r in self.select("E2", op, "capagent-grouped", "adapter")}
            ks = sorted((k for k in per if k in grp and per[k]), key=float)
            if ks:
                ax.plot([float(k) for k in ks], [grp[k] / per[k] for k in ks], linestyle=style, marker="^",
                        color=STYLE["capagent-grouped"]["color"], label=f"grouped / per-permission: {op}")
                drawn = True
        if not drawn:
            plt.close(fig)
            return self.skip(name, "no E2 CapAgent data")
        ax.axhline(1.0, color="#888888", linewidth=0.8)
        self.finish(fig, ax, name, "CapAgent adapter sensitivity: grouped vs per-permission (E2)", "requested permissions k",
                    "ratio", xlog=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    fmts = ["png", "pdf"]
    if "--format" in sys.argv:
        fmts = sys.argv[sys.argv.index("--format") + 1].split(",")
    Figures(sys.argv[1], "--log" in sys.argv, fmts).run()
