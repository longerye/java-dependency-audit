#!/usr/bin/env python3
"""Turn audit vulnerabilities into actionable Maven remediation steps."""

import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

# Groups commonly managed by spring-boot-dependencies BOM
SPRING_BOOT_MANAGED_PREFIXES = (
    "org.springframework",
    "org.apache.tomcat.embed",
    "com.fasterxml.jackson",
    "ch.qos.logback",
    "org.yaml",
    "org.slf4j",
    "org.apache.commons",
    "io.micrometer",
    "jakarta.",
)

BOM_IMPORT_HINTS = {
    "spring-boot-dependencies": "spring-boot.version",
    "spring-cloud-dependencies": "spring-cloud.version",
    "spring-cloud-alibaba-dependencies": "spring-cloud-alibaba.version",
}


def parse_pom(pom_path: Path):
    tree = ET.parse(pom_path)
    root = tree.getroot()
    ns_uri = root.tag.split("}")[0].strip("{") if root.tag.startswith("{") else "http://maven.apache.org/POM/4.0.0"
    ns = {"m": ns_uri}

    props = {}
    for p in root.findall(".//m:properties/*", ns):
        props[p.tag.split("}")[-1]] = (p.text or "").strip()

    bom_imports = []
    for dep in root.findall(".//m:dependencyManagement/m:dependencies/m:dependency", ns):
        aid = (dep.findtext("m:artifactId", default="", namespaces=ns) or "").strip()
        ver = (dep.findtext("m:version", default="", namespaces=ns) or "").strip()
        if dep.findtext("m:type", default="jar", namespaces=ns) == "pom" and dep.findtext("m:scope", default="", namespaces=ns) == "import":
            bom_imports.append((aid, ver))

    pinned = {}
    for dep in root.findall(".//m:dependency", ns):
        g = (dep.findtext("m:groupId", default="", namespaces=ns) or "").strip()
        a = (dep.findtext("m:artifactId", default="", namespaces=ns) or "").strip()
        v = (dep.findtext("m:version", default="", namespaces=ns) or "").strip()
        if not g or not a or not v:
            continue
        prop = None
        if v.startswith("${") and v.endswith("}"):
            prop = v[2:-1]
            v = props.get(prop, v)
        pinned[f"{g}:{a}"] = {"version": v, "property": prop}

    dm_pinned = {}
    for dep in root.findall(".//m:dependencyManagement/m:dependencies/m:dependency", ns):
        if dep.findtext("m:type", default="jar", namespaces=ns) == "pom":
            continue
        g = (dep.findtext("m:groupId", default="", namespaces=ns) or "").strip()
        a = (dep.findtext("m:artifactId", default="", namespaces=ns) or "").strip()
        v = (dep.findtext("m:version", default="", namespaces=ns) or "").strip()
        if not g or not a or not v:
            continue
        prop = None
        if v.startswith("${") and v.endswith("}"):
            prop = v[2:-1]
        dm_pinned[f"{g}:{a}"] = {"version": v, "property": prop}

    return {
        "properties": props,
        "bom_imports": bom_imports,
        "pinned": pinned,
        "dm_pinned": dm_pinned,
    }


def classify_coordinate(name: str, pom_meta: dict) -> dict:
    """Classify how a vulnerable coordinate is likely controlled."""
    if name in pom_meta["pinned"]:
        info = pom_meta["pinned"][name]
        if info.get("property"):
            return {"strategy": "property", "property": info["property"], "source": "direct dependency"}
        return {"strategy": "direct", "source": "direct dependency with fixed version"}

    if name in pom_meta["dm_pinned"]:
        info = pom_meta["dm_pinned"][name]
        if info.get("property"):
            return {"strategy": "property", "property": info["property"], "source": "dependencyManagement"}

    props = pom_meta["properties"]
    for prefix in SPRING_BOOT_MANAGED_PREFIXES:
        if name.startswith(prefix) and props.get("spring-boot.version"):
            return {
                "strategy": "bom",
                "property": "spring-boot.version",
                "bom": "spring-boot-dependencies",
                "source": "Spring Boot BOM",
            }

    if name.startswith("com.alibaba.cloud") and props.get("spring-cloud-alibaba.version"):
        return {
            "strategy": "bom",
            "property": "spring-cloud-alibaba.version",
            "bom": "spring-cloud-alibaba-dependencies",
            "source": "Spring Cloud Alibaba BOM",
        }

    # log4j often manually pinned in Spring Boot projects using log4j2 starter
    if name.startswith("org.apache.logging.log4j") and props.get("log4j2.version"):
        return {"strategy": "property", "property": "log4j2.version", "source": "log4j2 property pin"}

    return {"strategy": "transitive", "source": "transitive dependency; inspect dependency tree"}


def group_vulns(vulns: list) -> dict:
    grouped = defaultdict(lambda: {"count": 0, "records": 0, "suggest": set(), "ids": []})
    for v in vulns:
        coord = v.get("coordinate", "")
        name = v.get("name") or ":".join(coord.split(":")[:2])
        key = name
        grouped[key]["count"] = 1
        grouped[key]["records"] += 1
        if v.get("suggested_version"):
            grouped[key]["suggest"].add(v["suggested_version"])
        if v.get("id"):
            grouped[key]["ids"].append(v["id"])
    return grouped


def spring_upgrade_hint(props: dict) -> list:
    hints = []
    boot = props.get("spring-boot.version", "")
    cloud = props.get("spring-cloud.version", "")
    alibaba = props.get("spring-cloud-alibaba.version", "")

    if boot:
        hints.append(f"当前 Spring Boot：`{boot}`")
        major_minor = ".".join(boot.split(".")[:2]) if boot.count(".") >= 1 else boot
        if major_minor in ("3.0", "3.1"):
            hints.append(
                "建议先在 **同线 patch 升级**（如 3.0.7 → 3.0.13），验证通过后再考虑 3.2.x / 3.3.x。"
            )
        elif major_minor in ("3.2", "3.3"):
            hints.append("已在较新主线，优先升到该线最新 patch，再复扫。")

    if cloud:
        hints.append(f"当前 Spring Cloud：`{cloud}`（需与 Spring Boot 配套，勿单独升 Boot）")

    if alibaba and "RC" in alibaba.upper():
        hints.append(
            f"⚠️ Spring Cloud Alibaba 为预览版 `{alibaba}`，建议换成正式版（如 2022.0.0.0 或配套 2023.0.x）。"
        )
    elif alibaba:
        hints.append(f"当前 Spring Cloud Alibaba：`{alibaba}`")

    return hints


def render_markdown(pom_path: Path, vuln_data: dict) -> str:
    vulns = vuln_data.get("vulnerabilities", [])
    if not vulns:
        return "_无漏洞，无需修复行动计划。_"

    pom_meta = parse_pom(pom_path) if pom_path.exists() else {"properties": {}, "bom_imports": [], "pinned": {}, "dm_pinned": {}}
    grouped = group_vulns(vulns)

    by_strategy = defaultdict(list)
    for name, info in grouped.items():
        cls = classify_coordinate(name, pom_meta)
        suggest = sorted(info["suggest"], key=lambda x: [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", x)])
        best = suggest[-1] if suggest else ""
        by_strategy[cls["strategy"]].append({
            "name": name,
            "records": info["records"],
            "suggest": best,
            "ids": info["ids"][:2],
            "class": cls,
        })

    lines = ["## 修复行动计划", ""]
    lines.append("按**修复策略**分组，优先改 BOM / property，不要逐个 jar 手改版本。")
    lines.append("")

    # Executive summary
    lines.append("### 执行顺序")
    lines.append("")
    lines.append("1. **先升 BOM**（`spring-boot.version` 等）— 一次解决大部分传递依赖")
    lines.append("2. **再改 property pin**（如 `log4j2.version`）— 你手动锁定的版本")
    lines.append("3. **最后处理传递依赖** — 用 `dependencyManagement` 覆盖或排除")
    lines.append("4. **`mvn clean test` 后复扫** — 确认 `affected_deps` 下降")
    lines.append("")

    hints = spring_upgrade_hint(pom_meta["properties"])
    if hints:
        lines.append("### 技术栈提示")
        lines.append("")
        for h in hints:
            lines.append(f"- {h}")
        lines.append("")

    strategy_labels = {
        "bom": ("升级 BOM（推荐优先）", "改 `<properties>` 里对应版本，连带升级整组传递依赖"),
        "property": ("升级 property pin", "改 `<properties>` 中列出的属性"),
        "direct": ("改直接声明依赖", "在 `<dependencies>` 或 `<dependencyManagement>` 中改版本"),
        "transitive": ("传递依赖 / 需排查", "先升 BOM；仍残留再用 dependencyManagement 覆盖"),
    }

    for strategy in ("bom", "property", "direct", "transitive"):
        items = sorted(by_strategy.get(strategy, []), key=lambda x: x["records"], reverse=True)
        if not items:
            continue
        title, desc = strategy_labels[strategy]
        lines.append(f"### {title}")
        lines.append("")
        lines.append(f"_{desc}_")
        lines.append("")
        lines.append("| 依赖 | 漏洞记录 | 控制方式 | 建议动作 |")
        lines.append("|------|----------|----------|----------|")
        seen_props = set()
        for item in items[:15]:
            cls = item["class"]
            control = cls.get("property") or cls.get("bom") or cls.get("source", "")
            if strategy == "bom" and cls.get("property"):
                if cls["property"] in seen_props:
                    action = f"（同上，随 `{cls['property']}` 一起升）"
                else:
                    seen_props.add(cls["property"])
                    cur = pom_meta["properties"].get(cls["property"], "?")
                    action = f"`<{cls['property']}>` {cur} → 升到该线最新 patch"
            elif strategy == "property":
                cur = pom_meta["properties"].get(cls.get("property", ""), "?")
                action = f"`<{cls.get('property', '')}>` {cur} → {item['suggest'] or '见 OSV'}"
            else:
                action = item["suggest"] or "见 dependency:tree"
            lines.append(f"| `{item['name']}` | {item['records']} | {control} | {action} |")
        lines.append("")

    # Concrete pom snippet for top BOM property
    bom_items = by_strategy.get("bom", [])
    if bom_items and pom_meta["properties"].get("spring-boot.version"):
        prop = "spring-boot.version"
        cur = pom_meta["properties"][prop]
        lines.append("### 可复制修改示例（BOM 升级）")
        lines.append("")
        lines.append("```xml")
        lines.append("<properties>")
        lines.append(f"    <!-- 当前 {cur}；先升到同线最新 patch，例如： -->")
        parts = cur.split(".")
        if len(parts) >= 3 and parts[0] == "3" and parts[1] == "0":
            lines.append(f"    <{prop}>3.0.13</{prop}>")
        elif len(parts) >= 3 and parts[0] == "3" and parts[1] == "2":
            lines.append(f"    <{prop}>3.2.12</{prop}>")
        else:
            lines.append(f"    <{prop}>【该线最新 patch】</{prop}>")
        if pom_meta["properties"].get("spring-cloud-alibaba.version", "").upper().find("RC") >= 0:
            lines.append("    <spring-cloud-alibaba.version>2022.0.0.0</spring-cloud-alibaba.version>")
        if pom_meta["properties"].get("log4j2.version"):
            lines.append("    <!-- log4j 建议跟 Boot BOM 对齐，或显式升到 2.20+ -->")
            lines.append("    <log4j2.version>2.20.0</log4j2.version>")
        lines.append("</properties>")
        lines.append("```")
        lines.append("")

    lines.append("### 验证命令")
    lines.append("")
    lines.append("```bash")
    lines.append("mvn clean test")
    lines.append("bash scripts/audit.sh   # 或你的 skill 路径")
    lines.append("```")
    lines.append("")

    return "\n".join(lines)


def main():
    if len(sys.argv) < 3:
        print("Usage: remediation.py <pom.xml> <vuln.json>", file=sys.stderr)
        sys.exit(1)
    pom_path = Path(sys.argv[1])
    vuln_data = json.loads(Path(sys.argv[2]).read_text())
    print(render_markdown(pom_path, vuln_data))


if __name__ == "__main__":
    main()
