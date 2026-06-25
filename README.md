# java-dependency-audit

Java **Maven / Gradle** 依赖审计工具：检测版本冲突、查询 [OSV](https://osv.dev) 已知漏洞，并给出升级建议。附带 [Cursor Agent Skill](SKILL.md)，适合 Java 开发者日常安全排查。

## 功能

| 能力 | 说明 |
|------|------|
| 构建识别 | 自动识别 `pom.xml`、`build.gradle`、`build.gradle.kts` |
| 版本冲突 | Maven verbose 依赖树 / Gradle dependencies 输出 |
| 漏洞检测 | 通过 OSV API 查询 Maven 坐标已知 CVE |
| **修复行动计划** | 解析 pom，按 BOM / property / 传递依赖分组，给出可复制的修改步骤 |
| 升级建议 | Maven `versions:display-dependency-updates` + OSV fixed 版本 |
| 报告 | Markdown 或 JSON，退出码反映风险等级 |

## 快速开始

```bash
git clone <your-repo-url>
cd java-dependency-audit

# 在 Java 项目根目录执行
cd /path/to/your-java-app
bash /path/to/java-dependency-audit/scripts/audit.sh

# JSON 输出
bash scripts/audit.sh --json

# 仅冲突检测（跳过联网漏洞查询）
bash scripts/audit.sh --skip-vuln
```

## 环境要求

- **bash** + **python3**（OSV 查询）
- **Maven**（`mvn`）或 **Gradle**（`./gradlew` / `gradle`）— 获取完整依赖树
- 漏洞扫描需联网访问 `api.osv.dev`

无 `mvn` 时，脚本会回退解析 `pom.xml` 中**直接声明**的依赖（不含传递依赖）。

报告中的「扫描覆盖率」会提示本次是否拿到了完整依赖树。只有 `ok / full dependency tree` 才代表传递依赖也被纳入扫描；`warn` 表示结果只能作为部分扫描参考。

## 命令行参数

| 参数 | 默认 | 说明 |
|------|------|------|
| `--json` | 关闭 | JSON 报告 |
| `--skip-vuln` | 关闭 | 跳过 OSV 漏洞查询 |
| `--max-deps` | `80` | 最多扫描依赖数 |
| `--project` | `.` | 项目根目录 |
| `--quick` | 关闭 | 仅解析 pom，不跑 mvn/gradle |

## 退出码

| 码 | 含义 |
|----|------|
| `0` | OK |
| `1` | WARN |
| `2` | CRIT |

## 在 Cursor 中使用

```bash
cp -r java-dependency-audit ~/.cursor/skills/
```

对话示例：

> 帮我检查一下这个 Maven 项目的依赖冲突和漏洞

## 目录结构

```
java-dependency-audit/
├── README.md
├── SKILL.md
└── scripts/
    ├── audit.sh          # 主审计脚本
    └── osv_check.py      # OSV API 查询
```

## 局限与增强

- OSV 覆盖公开 Maven 生态，**不能替代** OWASP Dependency-Check / Snyk 的完整扫描
- Gradle 自动升级建议需 `com.github.ben-manes.versions` 插件
- 私有制品库坐标 OSV 可能无记录

推荐 CI 中叠加：

```bash
mvn org.owasp:dependency-check-maven:check
```

## License

MIT
