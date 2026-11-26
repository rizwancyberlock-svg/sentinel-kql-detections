#!/usr/bin/env python3
"""
lint.py - metadata checks for Sentinel analytics-rule YAML, plus catalog generation.

The KQL itself is validated separately by tools/validator (Microsoft's Sentinel KQL
analyzer). This script checks everything around the query:

  * required keys, unique IDs and names, valid severity / tactics / technique IDs
  * queryPeriod >= queryFrequency
  * every entity-mapping column is actually produced by the query
  * writes docs/CATALOG.md and docs/catalog.json

Standard library only (Python 3.10+). No YAML library needed: the rule files use a
small, regular subset of YAML that this parser understands.

Usage:
    python tools/lint.py detections [--catalog docs/CATALOG.md --json docs/catalog.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

REQUIRED = ["id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency",
            "queryPeriod", "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques",
            "query", "entityMappings", "version", "kind"]
SEVERITIES = {"Informational", "Low", "Medium", "High"}
TACTICS = ["Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
           "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
           "Collection", "CommandAndControl", "Exfiltration", "Impact"]
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DUR_RE = re.compile(r"^(\d+)([mhd])$")


def parse(text: str) -> dict:
    """Parse the regular YAML subset used by the rule files."""
    data: dict = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([A-Za-z]\w*):\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key, rest = m.group(1), m.group(2)
        i += 1
        body = []
        while i < len(lines) and (lines[i].startswith(" ") or lines[i] == ""):
            body.append(lines[i])
            i += 1
        if rest == "|":
            data[key] = "\n".join(l[2:] if l.startswith("  ") else l for l in body).strip("\n")
        elif rest:
            data[key] = rest.strip()
        else:
            data[key] = body
    return data


def items(block: list[str]) -> list[str]:
    return [l.strip()[2:].strip() for l in block if l.strip().startswith("- ") and not l.startswith("    ")]


def entity_columns(block: list[str]) -> list[tuple[str, str]]:
    out, etype = [], None
    for l in block:
        s = l.strip()
        if s.startswith("- entityType:"):
            etype = s.split(":", 1)[1].strip()
        elif s.startswith("columnName:"):
            out.append((etype, s.split(":", 1)[1].strip()))
    return out


def minutes(d: str) -> int:
    m = DUR_RE.match(d or "")
    if not m:
        return -1
    n, u = int(m.group(1)), m.group(2)
    return n * {"m": 1, "h": 60, "d": 1440}[u]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("rules_dir", type=Path)
    ap.add_argument("--catalog", type=Path)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()

    files = sorted(args.rules_dir.rglob("*.yaml"))
    errors, rules, seen_ids, seen_names = [], [], {}, {}
    for f in files:
        rel = f.relative_to(args.rules_dir).as_posix()
        d = parse(f.read_text(encoding="utf-8"))
        err = lambda msg: errors.append(f"{rel}: {msg}")  # noqa: E731
        for k in REQUIRED:
            if k not in d or d[k] in ("", []):
                err(f"missing '{k}'")
        if d.get("id") and not GUID_RE.match(d["id"]):
            err("id must be a lowercase GUID")
        for key, store in (("id", seen_ids), ("name", seen_names)):
            if d.get(key) in store:
                err(f"duplicate {key} (also in {store[d[key]]})")
            store[d.get(key)] = rel
        if d.get("severity") not in SEVERITIES:
            err(f"severity must be one of {sorted(SEVERITIES)}")
        tactics = items(d.get("tactics", []))
        techniques = items(d.get("relevantTechniques", []))
        for t in tactics:
            if t not in TACTICS:
                err(f"unknown tactic '{t}' (Sentinel uses names like CredentialAccess)")
        for t in techniques:
            if not TECH_RE.match(t):
                err(f"bad technique id '{t}'")
        if minutes(d.get("queryPeriod", "")) < minutes(d.get("queryFrequency", "")):
            err("queryPeriod must be >= queryFrequency")
        query = d.get("query", "")
        for etype, col in entity_columns(d.get("entityMappings", [])):
            if not re.search(rf"\b{re.escape(col)}\b", query):
                err(f"entity {etype} maps column '{col}' which the query never produces")
        tables = sorted({l.strip() for l in d.get("requiredDataConnectors", []) if l.startswith("      - ")})
        tables = [t[2:] for t in tables]
        rules.append({
            "name": d.get("name", ""), "path": f"detections/{rel}", "area": rel.split("/")[0],
            "severity": d.get("severity", ""), "tactics": tactics, "techniques": techniques,
            "tables": tables, "description": d.get("description", "").split("\n\nFalse positives:")[0].replace("\n", " "),
        })

    for e in errors:
        print("ERROR  " + e)
    print(f"\n{len(files)} rules linted: {len(errors)} error(s)")

    if args.catalog:
        by_area = defaultdict(list)
        for r in rules:
            by_area[r["area"]].append(r)
        techs = sorted({t for r in rules for t in r["techniques"]})
        lines = ["# Detection catalog", "",
                 "> Generated by `tools/lint.py`. Every query below is validated against the Microsoft Sentinel",
                 "> table schemas by `tools/validator` on every commit.", "",
                 f"**{len(rules)} detections** · **{len(techs)} ATT&CK techniques** · "
                 f"**{len({t for r in rules for t in r['tables']})} Sentinel tables**", ""]
        for area in sorted(by_area):
            lines += [f"## {area.capitalize()}", "", "| Detection | Severity | Tables | ATT&CK |", "|---|---|---|---|"]
            for r in sorted(by_area[area], key=lambda x: x["name"]):
                tech = ", ".join(f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in r["techniques"])
                lines.append(f"| [{r['name']}](../{r['path']}) | {r['severity']} | {', '.join(r['tables'])} | {tech} |")
            lines.append("")
        args.catalog.parent.mkdir(parents=True, exist_ok=True)
        args.catalog.write_text("\n".join(lines), encoding="utf-8", newline="\n")
        print(f"wrote {args.catalog}")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"count": len(rules), "rules": rules}, indent=1) + "\n",
                             encoding="utf-8", newline="\n")
        print(f"wrote {args.json}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
