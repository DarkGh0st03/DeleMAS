"""Summary table of the measurement rounds (actual values, no projection).

Usage: python3 summarize.py <round-dir>  (files 2304d923.jsonl, 8d1e5e0.jsonl, dedup.jsonl)
"""
import json, sys

d = sys.argv[1]
names = ["2304d923", "8d1e5e0", "dedup"]
runs = {n: [json.loads(l) for l in open(f"{d}/{n}.jsonl")] for n in names}
head = ("scenario", "VP bytes", "credential bytes", "ancestor pw (distinct)", "membership checks",
        "verify ms (median)", "child issuance ms", "selection us", "presentation ms", "coverage us")
print(" | ".join(head))
for rows in zip(*(runs[n] for n in names)):
    a, b, c = rows
    assert a["scenario"] == b["scenario"] == c["scenario"]
    print(" | ".join([
        a["scenario"],
        "/".join(str(r["vp_bytes"]) for r in rows),
        "/".join(str(r["credential_bytes"]) for r in rows),
        "/".join(f'{r["vp_ancestor_pw"]}({r["vp_ancestor_distinct"]})' for r in rows),
        "/".join(str(r["membership_checks"]) for r in rows),
        "/".join(f'{r["verify_us_median"] / 1000:.2f}' for r in rows),
        "/".join(f'{r["propagation_issue_us_median"] / 1000:.2f}' for r in rows),
        f'{c["ancestor_selection_us_median"]:.1f}',
        "/".join(f'{r["present_us_median"] / 1000:.3f}' for r in rows),
        f'{c["coverage_us_median"]:.1f}',
    ]))
