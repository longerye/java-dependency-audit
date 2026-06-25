#!/usr/bin/env python3
"""Query OSV API for Maven coordinates. Input: group:artifact:version per line on stdin."""

import json
import re
import sys
import urllib.error
import urllib.request

OSV_URL = "https://api.osv.dev/v1/query"
BATCH_URL = "https://api.osv.dev/v1/querybatch"


def parse_coordinate(line: str):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split(":")
    if len(parts) < 3:
        return None
    group, artifact, version = parts[0], parts[1], parts[2]
    if not group or not artifact or not version:
        return None
    return {
        "group": group,
        "artifact": artifact,
        "version": version,
        "name": f"{group}:{artifact}",
    }


def query_osv(coord: dict) -> dict:
    payload = {
        "version": coord["version"],
        "package": {
            "ecosystem": "Maven",
            "name": coord["name"],
        }
    }
    req = urllib.request.Request(
        OSV_URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}"}
    except urllib.error.URLError as e:
        return {"error": str(e.reason)}


def version_key(version: str):
    """Best-effort Maven-ish version comparison key for choosing upgrade suggestions."""
    nums = [int(x) for x in re.findall(r"\d+", version or "")]
    return nums or [0]


def version_gt(candidate: str, current: str) -> bool:
    cand = version_key(candidate)
    cur = version_key(current)
    width = max(len(cand), len(cur))
    cand += [0] * (width - len(cand))
    cur += [0] * (width - len(cur))
    return cand > cur


def suggest_fix(vuln: dict, current_version: str) -> str:
    """Extract the nearest fixed version greater than the currently scanned version."""
    candidates = []
    for affected in vuln.get("affected", []):
        for version_range in affected.get("ranges", []):
            for event in version_range.get("events", []):
                if "fixed" in event:
                    candidates.append(event["fixed"])
    db = vuln.get("database_specific", {})
    if db.get("fixed_versions"):
        candidates.extend(db["fixed_versions"])

    viable = [v for v in candidates if version_gt(v, current_version)]
    if not viable:
        return ""
    return sorted(viable, key=version_key)[0]


def severity_of(vuln: dict) -> str:
    sev = vuln.get("severity", [])
    if sev:
        return sev[0].get("score", sev[0].get("type", "UNKNOWN"))
    db = vuln.get("database_specific", {})
    return db.get("severity", "UNKNOWN")


def main():
    coords = []
    for line in sys.stdin:
        c = parse_coordinate(line)
        if c:
            coords.append(c)

    # dedupe
    seen = set()
    unique = []
    for c in coords:
        key = (c["name"], c["version"])
        if key not in seen:
            seen.add(key)
            unique.append(c)

    results = []
    for coord in unique:
        data = query_osv(coord)
        vulns = data.get("vulns", [])
        for v in vulns:
            fix = suggest_fix(v, coord["version"])
            results.append(
                {
                    "coordinate": f"{coord['name']}:{coord['version']}",
                    "name": coord["name"],
                    "version": coord["version"],
                    "id": v.get("id", ""),
                    "summary": (v.get("summary") or "")[:200],
                    "severity": severity_of(v),
                    "suggested_version": fix,
                }
            )

    json.dump({"vulnerabilities": results, "scanned": len(unique)}, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
