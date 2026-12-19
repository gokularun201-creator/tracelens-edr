"""TraceLens-EDR deterministic log analyzer, IOC extractor, and MITRE ATT&CK mapper."""

import json
import re
from pathlib import Path
from typing import Any

RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "sigma_rules.json"

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")
PID_RE = re.compile(r"\bpid[=:](\d+)\b", re.IGNORECASE)
PPID_RE = re.compile(r"\bppid[=:](\d+)\b", re.IGNORECASE)
PROC_RE = re.compile(r"\b(?:proc|process)[=:]([A-Za-z0-9_.\-/]+)", re.IGNORECASE)
HOST_RE = re.compile(r"\bhost[=:]([A-Za-z0-9_.\-]+)", re.IGNORECASE)

SEVERITY_SCORE = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def load_rules(rules_path: Path = RULES_PATH) -> list[dict[str, Any]]:
    with open(rules_path, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_iocs(text: str) -> dict[str, list[str]]:
    ips = sorted({ip for ip in IPV4_RE.findall(text) if not ip.startswith(("127.", "0."))})
    urls = sorted(set(URL_RE.findall(text)))
    sha256s = sorted(set(SHA256_RE.findall(text)))
    md5s = sorted(set(MD5_RE.findall(text)))
    return {
        "ips": ips,
        "urls": urls,
        "sha256": sha256s,
        "md5": md5s,
    }


def _parse_line(line: str, index: int) -> dict[str, Any]:
    ts_match = TS_RE.search(line)
    pid_match = PID_RE.search(line)
    ppid_match = PPID_RE.search(line)
    proc_match = PROC_RE.search(line)
    host_match = HOST_RE.search(line)
    return {
        "index": index + 1,
        "timestamp": ts_match.group(1) if ts_match else f"Event #{index + 1}",
        "host": host_match.group(1) if host_match else "endpoint-01",
        "process": proc_match.group(1) if proc_match else "system",
        "pid": pid_match.group(1) if pid_match else None,
        "ppid": ppid_match.group(1) if ppid_match else None,
        "raw": line,
    }


def analyze_logs(raw_text: str, rules_path: Path = RULES_PATH) -> dict[str, Any]:
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    rules = load_rules(rules_path)
    iocs = extract_iocs(raw_text)

    parsed_events = [_parse_line(ln, idx) for idx, ln in enumerate(lines)]
    lowered_lines = [ln.lower() for ln in lines]

    alerts: list[dict[str, Any]] = []
    story_nodes: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    for rule in rules:
        patterns = [p.lower() for p in rule.get("patterns", [])]
        min_count = int(rule.get("min_count", 1))
        matched_events = []
        for ev, low in zip(parsed_events, lowered_lines):
            if any(pat in low for pat in patterns):
                matched_events.append(ev)

        if len(matched_events) >= min_count and rule["id"] not in seen_rules:
            seen_rules.add(rule["id"])
            is_fp = rule["id"].startswith("SIGMA-FP")
            alerts.append({
                "rule_id": rule["id"],
                "title": rule["title"],
                "platform": rule["platform"],
                "tactic": rule["tactic"],
                "technique_id": rule["technique_id"],
                "technique_name": rule["technique_name"],
                "severity": rule["severity"],
                "match_count": len(matched_events),
                "classification": "Likely False Positive" if is_fp else "True Positive (Actionable)",
                "confidence": 65 if is_fp else min(98, 75 + len(matched_events) * 5),
                "explanation": rule["explanation"],
                "evidence": [m["raw"] for m in matched_events[:4]],
                "next_steps": rule["next_steps"],
            })
            first_ev = matched_events[0]
            story_nodes.append({
                "step": len(story_nodes) + 1,
                "timestamp": first_ev["timestamp"],
                "host": first_ev["host"],
                "process": first_ev["process"],
                "tactic": rule["tactic"],
                "technique_id": rule["technique_id"],
                "label": rule["title"],
                "severity": rule["severity"],
            })

    alerts.sort(key=lambda a: SEVERITY_SCORE.get(a["severity"], 0), reverse=True)
    story_nodes.sort(key=lambda n: n["timestamp"])
    for idx, node in enumerate(story_nodes):
        node["step"] = idx + 1

    actionable = [a for a in alerts if a["classification"].startswith("True Positive")]
    overall_severity = (
        max((SEVERITY_SCORE.get(a["severity"], 0) for a in actionable), default=1)
    )
    severity_label = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}[overall_severity]

    mitre_techniques = sorted({a["technique_id"] for a in actionable})

    return {
        "summary": {
            "events_analyzed": len(lines),
            "alerts_triggered": len(alerts),
            "actionable_alerts": len(actionable),
            "false_positives": len(alerts) - len(actionable),
            "overall_severity": severity_label,
            "mitre_techniques_count": len(mitre_techniques),
            "mitre_techniques": mitre_techniques,
            "estimated_manual_triage_sec": max(15, len(lines) * 12),
            "tracelens_triage_sec": 2,
        },
        "iocs": iocs,
        "alerts": alerts,
        "attack_story_graph": story_nodes,
    }
