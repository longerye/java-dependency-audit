---
name: java-dependency-audit
description: Use when auditing Java Maven or Gradle dependencies, detecting version conflicts, CVEs, vulnerable libraries in pom.xml or build.gradle, or before release/security review.
---

# Java 依赖漏洞与冲突检测

解析 `pom.xml` / `build.gradle`，检测版本冲突与已知高危漏洞，给出升级建议。

## 何时使用

- 用户说「依赖冲突」「jar 包漏洞」「CVE」「pom 检查」「gradle 依赖审计」
- 升级 Spring / Log4j / Fastjson 等前的安全排查
- PR 合并前、发版前的依赖健康检查

**不适用：** 非 Java 项目、仅需许可证合规扫描、需离线气隙环境（OSV 需联网）。

## 工作流

```
Task Progress:
- [ ] 1. 定位项目根（含 pom.xml 或 build.gradle）
- [ ] 2. 确认构建工具可用（mvn / gradlew）
- [ ] 3. 执行 audit.sh
- [ ] 4. 解读冲突与 CVE，给出可落地的 pom/gradle 修改建议
- [ ] 5. 向用户呈现报告摘要 + 关键修复项
```

## 执行方式

**Maven 项目：**

```bash
cd /path/to/java-project
bash /path/to/java-dependency-audit/scripts/audit.sh
```

**Gradle 项目：**

```bash
cd /path/to/java-project
bash /path/to/java-dependency-audit/scripts/audit.sh --project .
```

**参数：**

| 参数 | 默认 | 说明 |
|------|------|------|
| `--json` | 关闭 | JSON 报告 |
| `--skip-vuln` | 关闭 | 跳过 OSV 漏洞查询（仅冲突检测） |
| `--max-deps` | `80` | 最多扫描依赖坐标数（控制 OSV 请求量） |
| `--project` | 当前目录 | 指定项目根路径 |
| `--quick` | 关闭 | 仅解析 pom 声明依赖，不跑 mvn/gradle（适合快速扫描） |

## 检测能力

| 能力 | Maven | Gradle |
|------|-------|--------|
| 依赖树 | `mvn dependency:tree -Dverbose` | `./gradlew dependencies` |
| 版本冲突 | verbose 树中 `omitted for conflict` | 依赖树中 `(c)` / `->` |
| 可升级版本 | `versions:display-dependency-updates` | 需 `dependencyUpdates` 插件（脚本提示） |
| 漏洞 | OSV API（Maven 坐标） | 同左 |
| 修复行动计划 | 解析 pom，按 BOM/property/传递分组 | Maven |
| 无构建工具 | 解析 pom 直接声明的依赖 | 需 gradlew |

报告中的「扫描覆盖率」必须一起解读：

- `ok / full dependency tree`：已拿到传递依赖树，结果可作为完整依赖扫描参考
- `warn / pom.xml declared dependencies only`：只扫了 pom 直接声明依赖，未覆盖传递依赖
- `warn / dependency tree unavailable`：构建工具未正常输出依赖树，先修 `mvn dependency:tree -Dverbose`

## 报告怎么读

| 字段 | 看什么 | 怎么行动 |
|------|--------|----------|
| `affected_deps` | 几个 jar 有问题 | **比 records 更重要**，优先处理数量少的 BOM 升级 |
| `records` | OSV 漏洞条目数 | 同一 jar 可对应多条 CVE，勿逐个改 |
| 扫描覆盖率 | 是否全量树 | 非 `full dependency tree` 时先修 mvn/gradle，再信结果 |
| **修复行动计划** | 按 BOM/property/传递分组 | **直接按此节改 pom，不要手改每个 jar** |

## 报告呈现

脚本输出 Markdown，**必须包含「修复行动计划」节**。向用户展示时：

1. 先给 **3 行摘要**：状态、`affected_deps`、首要动作（升哪个 BOM/property）
2. 再展示 **修复行动计划**（可复制 pom 片段）
3. 漏洞明细表仅作参考，不要让用户逐 jar 升级

```markdown
## 审计摘要

- **总体状态：** CRIT
- **受影响依赖：** 13 个（records=66 为 CVE 条数，可忽略）
- **首要动作：** 升级 `spring-boot.version` 3.0.7 → 3.0.13，去掉 Alibaba RC2
- **验证：** `mvn clean test` 后复扫
```

有 CRIT 时摘要置顶。**禁止**只列 CVE 不给 pom 改法。

## 修复优先级（Agent 必须遵守）

```
1. BOM 升级（spring-boot.version / spring-cloud.version）— 一次解决 70%+ 漏洞
2. property pin（log4j2.version 等）— 根 pom 里手动锁定的版本
3. dependencyManagement 覆盖 — 仅 BOM 升完仍残留的坐标
4. 排除传递依赖 — 仅冲突场景
```

**禁止**对 Spring Boot 项目给出 13 个独立 jar 的升级清单；应归纳为 1～3 条 property/BOM 修改。

## 修复建议模板

**Maven — 统一版本（dependencyManagement）：**

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.15.4</version>
    </dependency>
  </dependencies>
</dependencyManagement>
```

**Maven — 排除传递依赖：**

```xml
<dependency>
  <groupId>org.example</groupId>
  <artifactId>some-lib</artifactId>
  <exclusions>
    <exclusion>
      <groupId>commons-logging</groupId>
      <artifactId>commons-logging</artifactId>
    </exclusion>
  </exclusions>
</dependency>
```

**Gradle — 强制版本：**

```kotlin
configurations.all {
    resolutionStrategy.force("com.fasterxml.jackson.core:jackson-databind:2.15.4")
}
```

## 退出码

| 码 | 含义 |
|----|------|
| `0` | OK |
| `1` | WARN（有冲突或少量漏洞） |
| `2` | CRIT（冲突多或漏洞多） |

## 常见问题

| 现象 | 处理 |
|------|------|
| `mvn not found` | 安装 Maven 或只用 pom 声明依赖 + OSV（无传递依赖） |
| 依赖树为空 | 先 `mvn compile` 或 `./gradlew build` |
| OSV 超时 | `--skip-vuln` 或减小 `--max-deps` |
| 漏洞误报/漏报 | OSV 为公开库；私有包需换 Dependency-Check |

## 扩展（用户明确要求时）

```bash
# OWASP Dependency-Check（需单独安装）
mvn org.owasp:dependency-check-maven:check

# Gradle 版本检查插件
./gradlew dependencyUpdates
```

## 禁止事项

- **禁止** 不跑脚本就断言「没有漏洞」
- **禁止** 给出无依据的「最新版本」；优先 OSV fixed 版本或 `display-dependency-updates` 输出
- **禁止** 忽略冲突项只报漏洞
