#!/usr/bin/env python3
import argparse
import json
import re
from pathlib import Path
import yaml


def analyze_events(events: list[dict], rules: dict) -> list[dict]:
    lotl_bins = {b.lower() for b in rules.get("lotl_binaries", [])}
    susp_parents = {p.lower() for p in rules.get("suspicious_parents", [])}
    patterns = rules.get("suspicious_patterns", [])
    parent_bonus = int(rules.get("suspicious_parent_bonus", 20))
    suppressed_cmds = [s.lower() for s in rules.get("suppressed_commands", [])]

    alerts = []
    for ev in events:
        proc = (ev.get("proc") or "").lower()
        parent = (ev.get("parent_proc") or "").lower()
        cmdline = ev.get("cmdline") or ""
        cmd_lower = cmdline.lower()

        if any(sup in cmd_lower for sup in suppressed_cmds):
            continue

        score = 0
        reasons = []
        techniques = []

        if proc in lotl_bins:
            score += 15
            reasons.append(f"LotL interpreter/utility invoked: {ev.get('proc')}")

        if parent in susp_parents:
            score += parent_bonus
            reasons.append(f"Suspicious parent-child lineage: {ev.get('parent_proc')} -> {ev.get('proc')}")

        for pat in patterns:
            if re.search(pat["regex"], cmd_lower):
                score += int(pat["weight"])
                reasons.append(f"Matched pattern [{pat['name']}]")
                if pat.get("mitre") and pat["mitre"] not in techniques:
                    techniques.append(pat["mitre"])

        if score >= 35:
            severity = "HIGH" if score >= 65 else "MEDIUM"
            alerts.append({
                "ts": ev.get("ts"),
                "host": ev.get("host"),
                "user": ev.get("user"),
                "lineage": f"{ev.get('parent_proc')} -> {ev.get('proc')}",
                "cmdline": cmdline,
                "score": score,
                "severity": severity,
                "mitre": techniques,
                "reasons": reasons,
            })

    return alerts


def main() -> None:
    p = argparse.ArgumentParser(description="Detect Living-off-the-Land execution from process events.")
    p.add_argument("events", type=Path, help="Path to process events JSON")
    p.add_argument("--rules", type=Path, default=Path("config/lotl_rules.yaml"))
    args = p.parse_args()

    events = json.loads(args.events.read_text(encoding="utf-8"))
    rules = yaml.safe_load(args.rules.read_text(encoding="utf-8"))
    for a in analyze_events(events, rules):
        print(f"[{a['severity']}] host={a['host']} user={a['user']} score={a['score']} lineage={a['lineage']} mitre={a['mitre']}")
        print(f"   cmd: {a['cmdline']}")
        for r in a["reasons"]:
            print(f"   - {r}")


if __name__ == "__main__":
    main()
