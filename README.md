# java-blast-radius-audit (`bra`)

面向云与 AI 工程架构的离线、确定性 **Java 17** 爆炸半径与封禁韧性审计工具。工具基于声明式 JSON 拓扑清单，识别共命运（shared-fate）封禁耦合、伪冗余容灾（false redundancy）、Tarjan 割点单点故障（articulation-point SPOF）、AI 支出与滥用护栏缺失，以及重试风暴引发的服务条款（ToS）升级风险。

## 背景与参考资料

该项目源自一次真实案例讨论：单个实验性 Gemini 接口违规疑虑触发整个 GCP 项目被封禁，进而波及核心生产服务。本工具通过离线拓扑建模与规则校验，帮助团队在上线前量化隔离边界。

- [Google suspended our whole GCP project on a suspected Gemini terms violation（Canarics 博客）](https://canarics.com/blog/google-suspended-our-gcp-project)
- [RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format](https://datatracker.ietf.org/doc/html/rfc8259)
- [OASIS SARIF 规范仓库（sarif-spec）](https://github.com/oasis-tcs/sarif-spec)
- [AWS Fault Isolation Boundaries 白皮书](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/welcome.html)
- [Google Cloud Resource Hierarchy 官方文档](https://cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy)
- [Java SE 17 API 官方文档](https://docs.oracle.com/en/java/javase/17/docs/api/)
- [Apache Maven 官方网站](https://maven.apache.org/)

## 复用与自研边界清单

- **复用标准与生态**：
  - Java 17 标准库（`java.nio`、`java.time`、`java.util`），**零外部运行时依赖**；
  - 测试期使用 JUnit Jupiter `5.10.3`；
  - 构建采用 Apache Maven（启用 UTF-8 编码、`maven-compiler-plugin` `3.13.0` 的 `<release>17</release>` 与 `-Xlint:all -Werror`、`maven-surefire-plugin` `3.2.5`、`maven-jar-plugin` `3.4.2`、`maven-enforcer-plugin` `3.0.0`）；
  - 输出格式遵循 RFC 8259 JSON、OASIS SARIF v2.1.0 与 Graphviz DOT 语法。
- **自研薄层代码（`io.github.dddd56656.bra`）**：
  - `json`：有界严格 RFC 8259 JSON 解析器（拒绝非法 UTF-8、重复键、尾随垃圾、前导零、未转义控制字符、非有限数、嵌套深度 `> 64`、体积 `> 8 MiB`）与确定性 JSON 输出器；
  - `model`：版本 `1` 拓扑清单与策略文件模型、严格闭环（fail-closed）Schema 校验器与时间盒抑制（expiry 校验）；
  - `graph`：有向依赖/共命运图、**迭代式（非递归）Tarjan 割点检测**（可在 `5000+` 深度链上无栈溢出运行）与双阶段确定性 BFS 爆炸半径模拟（仅在容灾目标存活且属独立故障域时放行 `fallback_to`）；
  - `rules`：12 条确定性审计规则 `BRA001..BRA012` 与抑制策略引擎；
  - `report`：JSON、SARIF v2.1.0、Markdown（转义 `|` 与反引号）、DOT（标识符与标签转义）及 `diff-manifest` 回归比对；
  - `cli`：`bra` 命令行入口（强制 UTF-8 标准输出/错误流），退出码 `0` 正常 / `1` 用法、IO、JSON 或 Schema 错误 / `2` `--strict` 下发现问题或回归。

## 审计规则表（`BRA001..BRA012`）

| 规则 | 级别 | 说明 |
| --- | --- | --- |
| `BRA001` | ERROR | 核心生产工作负载与实验性或非核心 AI 工作负载共享 `project_id` |
| `BRA002` | ERROR | 核心生产工作负载与实验性或非核心 AI 工作负载共享 `billing_account` |
| `BRA003` | ERROR | API Key 或服务账号拥有通配/高危权限（`*`、`owner`、`editor`、`admin`、`roles/owner`、`roles/editor`、`roles/admin`），或跨 `core` 与 `experimental` 层复用 |
| `BRA004` | WARN | 凭据缺少 `expires_at`、缺少 `rotation_days` 或 `rotation_days > 90` |
| `BRA005` | ERROR | 面向 AI 的工作负载缺少 `spend_limit`、`rate_limit` 或 `abuse_filter` 护栏 |
| `BRA006` | WARN | 核心工作负载缺少指向独立故障域的 `fallback_to` 边 |
| `BRA007` | ERROR | 伪冗余容灾：`fallback_to` 目标与主工作负载共享 `project_id`、`billing_id`、`org_id` 或 `provider` |
| `BRA008` | WARN | Tarjan 割点分离 `>= 2` 个核心工作负载，或共享基础设施节点扇入 `>= 2` 个核心工作负载 |
| `BRA009` | ERROR | 多租户工作负载（`multi_tenant=true`）缺少 `per_tenant_quota`，或与其他工作负载共享项目或 API Key |
| `BRA010` | WARN | 组织或项目缺少 `appeal_contact`、`runbook_url` 或独立跨组织 `break_glass` 身份 |
| `BRA011` | WARN | AI 或外部 API 工作负载 `max_retries > 5` 或缺少/`none` 退避策略，存在重试风暴与 ToS 升级风险 |
| `BRA012` | ERROR | 备份/逃生舱节点共享主项目或主组织，或缺少 `data_escape_hatch=true` |

## 示例与清单结构

仓库 `examples/` 目录包含三份示例文件：

- `examples/clean-bulkhead.json`：生产、容灾、实验 AI 与独立保险库备份彼此隔离的参考拓扑（`0` 告警，实验 AI 项目被封禁时核心影响 `0.0%`）；
- `examples/vulnerable-monolith.json`：单组织强耦合反例拓扑（命中全部 12 条规则，共计 `22` 条告警，其中 `10` 条 ERROR、`12` 条 WARN，主项目被封禁时核心影响 `100.0%`）；
- `examples/policy-sample.json`：包含 1 条未过期抑制（`BRA010` / `proj-fake-dr`，截止 `2027-12-31`）与 1 条已过期抑制（`BRA004` / `key-master`，截止 `2026-06-01`，不再豁免）。

## 实测构建、单测与 CLI 验证摘要

环境：JDK 17、Maven `3.9.5`（UTF-8 编码、`-Xlint:all -Werror` 零警告）。

```sh
mvn -B test package
```

实测结果：

- 编译与打包：`BUILD SUCCESS`（主代码 26 个源文件、测试代码 6 个源文件，零编译警告）；
- 单元测试：`Tests run: 33, Failures: 0, Errors: 0, Skipped: 0`（覆盖严格 JSON 边界、Schema 闭环校验、5000 节点深链迭代式 Tarjan、BFS 故障传播与独立容灾判定、全部 `BRA001..BRA012` 正反例、策略过期判定、SARIF v2.1.0 结构、Markdown/DOT 转义、`diff-manifest` 三种结论及 CLI 退出码）。

常用 CLI 命令与实测输出摘要：

```sh
java -jar target/java-blast-radius-audit-0.1.0.jar --version
# exit=0: bra 0.1.0

java -jar target/java-blast-radius-audit-0.1.0.jar rules --format text
# exit=0: 输出 BRA001..BRA012 共 12 条规则

java -jar target/java-blast-radius-audit-0.1.0.jar demo
# exit=0: clean_findings=0, vulnerable_findings=22, all_12_rules_hit=true,
#         clean_exp_fault_core_impact_pct=0.0, clean_max_fault_core_impact_pct=50.0,
#         vulnerable_proj_fault_core_impact_pct=100.0, diff_verdict_vuln_to_clean=improved,
#         max_core_impact_delta_pct=-50.0, all_passed=true, temp_cleaned=true

java -jar target/java-blast-radius-audit-0.1.0.jar audit examples/clean-bulkhead.json --strict
# exit=0: active_findings=0, max_single_fault_impact_pct=50.0

java -jar target/java-blast-radius-audit-0.1.0.jar audit examples/vulnerable-monolith.json --format json --strict
# exit=2: active_findings=22 (errors=10, warnings=12), max_single_fault_impact_pct=100.0

java -jar target/java-blast-radius-audit-0.1.0.jar audit examples/vulnerable-monolith.json --format sarif --strict
# exit=2: SARIF version=2.1.0, driver.rules=12

java -jar target/java-blast-radius-audit-0.1.0.jar audit examples/vulnerable-monolith.json --format md
# exit=0: 输出包含 22 条记录的 Markdown 汇总表

java -jar target/java-blast-radius-audit-0.1.0.jar audit examples/vulnerable-monolith.json --policy examples/policy-sample.json --as-of 2026-12-19 --strict
# exit=2: active_findings=21 (errors=10, warnings=11), suppressed=1, expired_suppressions=1

java -jar target/java-blast-radius-audit-0.1.0.jar simulate examples/vulnerable-monolith.json --fault all --format text
# exit=0: key-master 触发 blocked_fallbacks=[core-api->core-api-dr-fake(shares_primary_domain)]；proj-main 影响 100.00% (2/2 core)

java -jar target/java-blast-radius-audit-0.1.0.jar simulate examples/clean-bulkhead.json --fault all --format text
# exit=0: proj-ai-exp 影响 0.00% (0/2 core)；key-core 触发 used_fallbacks=[core-api->core-api-dr]；最高单故障 50.0%

java -jar target/java-blast-radius-audit-0.1.0.jar graph examples/vulnerable-monolith.json --format dot
# exit=0: 输出 digraph blast_radius，伪冗余 fallback_to 标记为橙色虚线

java -jar target/java-blast-radius-audit-0.1.0.jar diff-manifest examples/clean-bulkhead.json examples/vulnerable-monolith.json --strict
# exit=2: verdict=regressed, delta_findings=22, max_core_impact_delta_pct=50.0
```

缺失文件或非法 JSON（含 UTF-8 BOM `\ufeff`）输入均返回退出码 `1`。

## 已知局限性

- 仅执行**离线静态拓扑审计**，依赖手工或外部导出的声明式 JSON 清单，清单与真实云环境之间的漂移无法自动察觉；
- **不调用任何云厂商 API**，不抓取实时 IAM 策略、账单关联、组织层级或配额配置；
- 不解析 Terraform / Pulumi / CloudFormation 等 IaC 源码，也未模拟网络延迟、部分降级或并发概率故障；
- **不能替代**云平台官方安全审计、灾难恢复演练、服务条款解释或法律合规审查。
