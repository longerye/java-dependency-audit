#!/usr/bin/env python3
"""Render OSV JSON as markdown table."""

import json
import sys
from collections import defaultdict


def main():
    data = json.load(sys.stdin)
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        print("_未检出已知漏洞，或依赖未扫描_")
        return

    grouped = defaultdict(list)
    for v in vulns:
        grouped[v.get("coordinate", "")].append(v)

    rows = []
    for coord, items in grouped.items():
        ids = [item.get("id", "") for item in items if item.get("id")]
        fixes = sorted({item.get("suggested_version", "") for item in items if item.get("suggested_version")})
        severities = [item.get("severity", "UNKNOWN") for item in items]
        rows.append(
            {
                "coordinate": coord,
                "count": len(items),
                "sample_ids": ", ".join(ids[:3]) + (" ..." if len(ids) > 3 else ""),
                "sample_severity": severities[0] if severities else "UNKNOWN",
                "suggested_version": fixes[0] if fixes else "见 advisory",
            }
        )

    rows.sort(key=lambda row: row["count"], reverse=True)

    print("| 坐标 | 漏洞数 | 示例 CVE/OSV | 严重度样例 | 建议升级到 |")
    print("|------|--------|---------------|------------|------------|")
    for row in rows[:20]:
        print(
            f"| {row['coordinate']} | {row['count']} | {row['sample_ids']} | "
            f"{row['sample_severity']} | {row['suggested_version']} |"
        )

    if len(rows) > 20:
        print(f"\n_另有 {len(rows) - 20} 个依赖未展示；完整漏洞明细请使用 --json。_")


if __name__ == "__main__":
    main()
