#!/usr/bin/env bash
# Java dependency conflict & vulnerability audit for Maven / Gradle projects.
# Usage: ./audit.sh [--json] [--skip-vuln] [--max-deps N]

case "${BASH:-}" in
  */bash|bash) ;;
  *) exec /usr/bin/env bash "$0" "$@" ;;
esac

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_FORMAT="markdown"
SKIP_VULN=0
MAX_DEPS=80
QUICK=0
PROJECT_ROOT="$(pwd)"
BUILD_TYPE=""
BUILD_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) OUTPUT_FORMAT="json"; shift ;;
    --skip-vuln) SKIP_VULN=1; shift ;;
    --max-deps) MAX_DEPS="$2"; shift 2 ;;
    --project) PROJECT_ROOT="$2"; shift 2 ;;
    --quick) QUICK=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

cd "$PROJECT_ROOT"

detect_project() {
  if [[ -f "pom.xml" ]]; then
    BUILD_TYPE="maven"
    BUILD_FILE="pom.xml"
  elif [[ -f "build.gradle.kts" ]]; then
    BUILD_TYPE="gradle"
    BUILD_FILE="build.gradle.kts"
  elif [[ -f "build.gradle" ]]; then
    BUILD_TYPE="gradle"
    BUILD_FILE="build.gradle"
  else
    echo "No pom.xml or build.gradle(.kts) found in $PROJECT_ROOT" >&2
    exit 1
  fi
}

# --- Maven ---
maven_tree() {
  if ! command -v mvn >/dev/null 2>&1; then
    echo "mvn not found" >&2
    return 1
  fi
  # Do not use -q here: dependency:tree can exit 0 while suppressing the tree output.
  local mvn_cmd=(mvn dependency:tree -Dverbose -DoutputType=text -DskipTests)
  if command -v timeout >/dev/null 2>&1; then
    timeout 90 "${mvn_cmd[@]}" 2>/dev/null || \
      timeout 90 mvn dependency:tree -Dverbose -DskipTests 2>/dev/null
  else
    "${mvn_cmd[@]}" 2>/dev/null || mvn dependency:tree -Dverbose -DskipTests 2>/dev/null
  fi
}

maven_conflicts() {
  maven_tree 2>/dev/null | grep -E "omitted for conflict|conflict with" || true
}

maven_updates() {
  if command -v mvn >/dev/null 2>&1; then
    mvn versions:display-dependency-updates -DprocessDependencies -DskipTests 2>/dev/null | \
      grep -E "^\[INFO\].*->" | head -30 || true
  fi
}

maven_coords() {
  maven_tree 2>/dev/null | grep -oE '[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+:jar:[^:]+' | \
    sed 's/:jar:/:/' | sort -u | head -n "$MAX_DEPS" || true
}

# --- Gradle ---
gradle_wrapper() {
  if [[ -x "./gradlew" ]]; then
    echo "./gradlew"
  elif command -v gradle >/dev/null 2>&1; then
    echo "gradle"
  else
    return 1
  fi
}

gradle_tree() {
  local gw
  gw="$(gradle_wrapper)" || return 1
  $gw -q dependencies --configuration runtimeClasspath 2>/dev/null || \
    $gw dependencies --configuration compileClasspath 2>/dev/null || \
    $gw dependencies 2>/dev/null
}

gradle_conflicts() {
  gradle_tree 2>/dev/null | grep -E "->|\(c\)" || true
}

gradle_coords() {
  gradle_tree 2>/dev/null | grep -oE '[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+:[0-9][^ ]*' | \
    head -n "$MAX_DEPS" || true
}

# --- Fallback: parse pom.xml declarations (no transitives) ---
pom_declared_coords() {
  python3 - <<'PY' 2>/dev/null || true
import re, xml.etree.ElementTree as ET
try:
    tree = ET.parse("pom.xml")
except Exception:
    raise SystemExit(0)
root = tree.getroot()
ns = {"m": "http://maven.apache.org/POM/4.0.0"}
if root.tag.startswith("{"):
    ns["m"] = root.tag.split("}")[0].strip("{")
deps = root.findall(".//m:dependencies/m:dependency", ns)
props = {}
for p in root.findall(".//m:properties/*", ns):
    tag = p.tag.split("}")[-1]
    props[tag] = (p.text or "").strip()
for d in deps:
    g = (d.findtext("m:groupId", default="", namespaces=ns) or "").strip()
    a = (d.findtext("m:artifactId", default="", namespaces=ns) or "").strip()
    v = (d.findtext("m:version", default="", namespaces=ns) or "").strip()
    if v.startswith("${") and v.endswith("}"):
        v = props.get(v[2:-1], v)
    if g and a and v and not v.startswith("${"):
        print(f"{g}:{a}:{v}")
PY
}

# --- Vulnerability scan via OSV ---
scan_vulns() {
  local coords="$1"
  [[ -z "$coords" ]] && echo '{"vulnerabilities":[],"scanned":0}' && return
  echo "$coords" | python3 "$SCRIPT_DIR/osv_check.py"
}

status_icon() {
  case "$1" in
    ok) echo "✅" ;;
    warn) echo "⚠️" ;;
    crit) echo "🔴" ;;
    *) echo "ℹ️" ;;
  esac
}

detect_project

CONFLICTS=""
COORDS=""
UPDATES=""
TREE_SNIPPET=""
COVERAGE_STATUS="ok"
COVERAGE_DETAIL="full dependency tree"

if [[ "$BUILD_TYPE" == "maven" ]]; then
  if [[ "$QUICK" -eq 0 ]]; then
    CONFLICTS="$(maven_conflicts)"
    COORDS="$(maven_coords)"
    UPDATES="$(maven_updates)"
    TREE_SNIPPET="$(maven_tree 2>/dev/null | head -40 || true)"
  fi
  if [[ -z "$COORDS" ]]; then
    COORDS="$(pom_declared_coords)"
    COVERAGE_STATUS="warn"
    COVERAGE_DETAIL="pom.xml declared dependencies only; transitive dependencies not scanned"
  fi
  if [[ "$QUICK" -eq 1 ]]; then
    COVERAGE_STATUS="warn"
    COVERAGE_DETAIL="quick mode: pom.xml declared dependencies only"
  elif [[ -z "$TREE_SNIPPET" ]]; then
    COVERAGE_STATUS="warn"
    COVERAGE_DETAIL="dependency tree unavailable; fallback coverage only"
  fi
else
  CONFLICTS="$(gradle_conflicts)"
  COORDS="$(gradle_coords)"
  TREE_SNIPPET="$(gradle_tree 2>/dev/null | head -40 || true)"
  if [[ -z "$TREE_SNIPPET" ]]; then
    COVERAGE_STATUS="warn"
    COVERAGE_DETAIL="Gradle dependency tree unavailable"
  fi
fi

CONFLICT_COUNT=0
[[ -n "$CONFLICTS" ]] && CONFLICT_COUNT="$(echo "$CONFLICTS" | grep -c . || echo 0)"

VULN_JSON='{"vulnerabilities":[],"scanned":0}'
VULN_COUNT=0
VULN_PACKAGE_COUNT=0
if [[ "$SKIP_VULN" -eq 0 ]] && [[ -n "$COORDS" ]]; then
  VULN_JSON="$(scan_vulns "$COORDS")"
  VULN_COUNT="$(echo "$VULN_JSON" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('vulnerabilities',[])))")"
  VULN_PACKAGE_COUNT="$(echo "$VULN_JSON" | python3 -c "import json,sys; print(len({v.get('coordinate') for v in json.load(sys.stdin).get('vulnerabilities',[])}))")"
fi

CONFLICT_STATUS="ok"
(( CONFLICT_COUNT > 0 )) && CONFLICT_STATUS="warn"
(( CONFLICT_COUNT > 5 )) && CONFLICT_STATUS="crit"

VULN_STATUS="ok"
(( VULN_COUNT > 0 )) && VULN_STATUS="warn"
(( VULN_COUNT > 3 )) && VULN_STATUS="crit"

OVERALL="ok"
for s in "$COVERAGE_STATUS" "$CONFLICT_STATUS" "$VULN_STATUS"; do
  [[ "$s" == "crit" ]] && OVERALL="crit"
done
[[ "$OVERALL" != "crit" ]] && for s in "$COVERAGE_STATUS" "$CONFLICT_STATUS" "$VULN_STATUS"; do
  [[ "$s" == "warn" ]] && OVERALL="warn"
done

HOSTNAME_VAL="$(hostname 2>/dev/null || echo unknown)"
TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

REMEDIATION_SECTION="_无漏洞或未生成修复计划。_"
if [[ "$BUILD_TYPE" == "maven" ]] && [[ -f "pom.xml" ]] && (( VULN_PACKAGE_COUNT > 0 )); then
  REMEDIATION_TMP="$(mktemp)"
  printf '%s' "$VULN_JSON" > "$REMEDIATION_TMP"
  REMEDIATION_SECTION="$(python3 "$SCRIPT_DIR/remediation.py" pom.xml "$REMEDIATION_TMP" 2>/dev/null || echo "_修复计划生成失败_")"
  rm -f "$REMEDIATION_TMP"
fi

if [[ "$OUTPUT_FORMAT" == "json" ]]; then
  AUDIT_TMP="$(mktemp -d)"
  printf '%s' "$CONFLICTS" > "$AUDIT_TMP/conflicts.txt"
  printf '%s' "$UPDATES" > "$AUDIT_TMP/updates.txt"
  printf '%s' "$VULN_JSON" > "$AUDIT_TMP/vuln.json"
  printf '%s' "$REMEDIATION_SECTION" > "$AUDIT_TMP/remediation.md"
  python3 - <<PY
import json
with open("$AUDIT_TMP/conflicts.txt") as f:
    conflicts = f.read()
with open("$AUDIT_TMP/updates.txt") as f:
    updates = f.read()
with open("$AUDIT_TMP/vuln.json") as f:
    vuln = json.load(f)
with open("$AUDIT_TMP/remediation.md") as f:
    remediation = f.read()
out = {
    "timestamp_utc": "$TIMESTAMP",
    "project_root": "$PROJECT_ROOT",
    "build_type": "$BUILD_TYPE",
    "build_file": "$BUILD_FILE",
    "overall": "$OVERALL",
    "coverage": {
        "status": "$COVERAGE_STATUS",
        "detail": "$COVERAGE_DETAIL"
    },
    "conflicts": {
        "status": "$CONFLICT_STATUS",
        "count": $CONFLICT_COUNT,
        "details": conflicts,
    },
    "vulnerabilities": vuln,
    "affected_dependency_count": $VULN_PACKAGE_COUNT,
    "dependency_updates": updates,
    "remediation_markdown": remediation,
}
print(json.dumps(out, indent=2, ensure_ascii=False))
PY
  rm -rf "$AUDIT_TMP"
  case "$OVERALL" in crit) exit 2 ;; warn) exit 1 ;; *) exit 0 ;; esac
fi

cat <<EOF
# Java 依赖审计报告

| 项目 | 值 |
|------|-----|
| 路径 | ${PROJECT_ROOT} |
| 构建 | ${BUILD_TYPE} (${BUILD_FILE}) |
| 时间 (UTC) | ${TIMESTAMP} |
| 总体状态 | $(status_icon "$OVERALL") **$(echo "$OVERALL" | tr '[:lower:]' '[:upper:]')** |

## 概览

| 检查项 | 状态 | 详情 |
|--------|------|------|
| 扫描覆盖率 | $(status_icon "$COVERAGE_STATUS") ${COVERAGE_STATUS} | ${COVERAGE_DETAIL} |
| 版本冲突 | $(status_icon "$CONFLICT_STATUS") ${CONFLICT_STATUS} | count=${CONFLICT_COUNT} |
| 已知漏洞 | $(status_icon "$VULN_STATUS") ${VULN_STATUS} | records=${VULN_COUNT}, affected_deps=${VULN_PACKAGE_COUNT}, scanned=$(echo "$VULN_JSON" | python3 -c "import json,sys; print(json.load(sys.stdin).get('scanned',0))") |

## 版本冲突

$( if [[ -n "$CONFLICTS" ]]; then echo '```'; echo "$CONFLICTS"; echo '```'; else echo "_未检测到冲突（或需运行 mvn/gradle 获取完整依赖树）_"; fi )

## 高危漏洞（OSV）

$( printf '%s' "$VULN_JSON" | python3 "$SCRIPT_DIR/render_vuln_table.py" )

${REMEDIATION_SECTION}

## 可升级依赖（Maven）

$( if [[ -n "$UPDATES" ]]; then echo '```'; echo "$UPDATES"; echo '```'; else echo "_仅 Maven 支持 versions:display-dependency-updates；Gradle 请用 \`./gradlew dependencyUpdates\`_"; fi )

## 依赖树摘要

\`\`\`
${TREE_SNIPPET:-未获取到依赖树，请确认 mvn/gradlew 可用}
\`\`\`

## 建议操作

$( if [[ "$VULN_STATUS" != "ok" ]]; then
  echo "- **按上方「修复行动计划」执行**，优先升 BOM/property，勿逐 jar 改版本。"
  echo "- 改完后 \`mvn clean test\`，再复扫对比 \`affected_deps\` 是否下降。"
fi
if [[ "$COVERAGE_STATUS" != "ok" ]]; then
  echo "- 当前不是全量传递依赖扫描；建议先确保 \`mvn dependency:tree -Dverbose\` 或 \`./gradlew dependencies\` 可正常输出。"
fi
if [[ "$CONFLICT_STATUS" != "ok" ]]; then
  echo "- 用 \`mvn dependency:tree -Dverbose\` 或 \`./gradlew dependencies\` 定位冲突链，排除传递依赖或显式声明版本。"
fi
if [[ "$OVERALL" == "ok" ]]; then
  echo "- 当前扫描范围内未发现严重问题，建议纳入 CI 定期执行。"
fi )

---
数据源：依赖树来自 Maven/Gradle；漏洞来自 [OSV](https://osv.dev)。生产环境建议叠加 OWASP Dependency-Check 或 Snyk。
EOF

case "$OVERALL" in crit) exit 2 ;; warn) exit 1 ;; *) exit 0 ;; esac
