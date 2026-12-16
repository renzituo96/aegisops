# 🏗️ AegisOps 技术架构与核心原理精讲（零基础通俗版）

这篇文档用最通俗的语言帮你把项目里的每一个组件、每一行核心设计彻底学懂。**面试时只要把这些原理用自己的话讲顺，哪怕零运维工作经验，也能给面试官留下“工程思维极强”的深刻印象。**

---

## 一、把整个系统类比成“医院急诊科”

如果你对运维术语还不熟，可以把 **AegisOps** 想象成一家高效率的现代医院：

| 运维组件 | 医院类比 | 在项目里的真实职责 |
| :--- | :--- | :--- |
| **模拟业务 (`demo-app` + `demo-nginx`)** | 病人 | 对外提供订单接口，实时暴露生命体征（`/metrics`）和病历（日志），可通过靶场模拟发烧/休克等病症。 |
| **Prometheus（监控采集）** | 心电监护仪 | 每隔 5 秒主动“拉取 (Pull)”一次病人的各项指标（可用性、内存、延迟、磁盘、错误率），并运行 PromQL 规则判断是否异常。 |
| **Alertmanager（告警路由）** | 急诊分诊铃 | 收到 Prometheus 触发的异常后，按组打包并通过 HTTP Webhook 推送给 AegisOps。 |
| **告警收敛器 (`alert_ingestor.py`)** | 分诊台去重 | 同一病人 1 分钟按了 20 次呼叫铃，分诊台合并成 1 张急诊单（抑制 19 次重复噪音），避免把医生累死、避免狂烧大模型 Token。 |
| **Runbook 知识库 (`knowledge_base.py`)** | 临床诊疗指南 (SOP) | 存放标准排障手册和历史病历。先检索相似病例给 AI 参考，显著降低大模型“胡说八道”的概率。 |
| **AI 诊断 Agent (`rca_agent.py`)** | 接诊医生 | **手里只有听诊器和化验单（只读工具）**，不能直接开刀！它自己调用工具查指标、看日志、查磁盘、查发布记录，最后开出结构化诊断书（RCA）。 |
| **安全护栏 (`policy_guard.py`)** | 医院手术审批制度 | **最核心防线！** 独立于 AI 的硬编码规则引擎：检查手术是否在白名单、目标是否合法、是不是高危手术（L3 必须主任签字审批）、是不是刚做过手术还在冷却期、是不是连续失败触发熔断。 |
| **自愈执行器 (`remediator.py`)** | 手术室 + 术后复查 | 严格按流程执行：**先拍照留档（预快照） → 执行受控动作 → 术后复查生命体征（健康验证） → 复查不通过立即恢复原状（自动回滚）**。 |
| **自动复盘 (`postmortem.py`)** | 病历归档与学术总结 | 恢复后自动生成标准 Markdown 复盘报告，并把经验写回知识库，下次遇到同类故障处理更准更快。 |

---

## 二、6 个最核心的工程设计原理解析

### 1. Prometheus + Alertmanager 是怎么协同工作的？
- **拉模式 (Pull)**：`infra/prometheus/prometheus.yml` 配置了 `scrape_interval: 5s`，每隔 5 秒主动请求 `http://demo-app:8001/metrics`。
- **PromQL 规则判定**：`infra/prometheus/alert_rules.yml` 中定义了 `for: 5s`（持续异常 5 秒才告警，过滤瞬时网络毛刺）。
- **Webhook 推送**：`infra/alertmanager/alertmanager.yml` 将告警打包成标准 Alertmanager Webhook v4 JSON，通过 `POST /api/v1/alerts/webhook` 发给 AegisOps。

### 2. 告警降噪（指纹收敛 + 风暴抑制）如何实现？
在 `app/core/alert_ingestor.py` 中：
- **确定性指纹**：对 `alertname | service | instance | category` 做 SHA-256 哈希，生成唯一 `fingerprint`。
- **时间窗口合并**：若在 `ALERT_DEDUP_WINDOW_SECONDS`（默认 300 秒）内已存在同指纹未关闭事件，新告警不会新建 Incident，而是将 `alert_count + 1`、`suppressed_count + 1`，标记 `deduplicated = true`。
- **跨告警风暴关联**：当同一服务在 120 秒内爆发多条衍生警告（例如服务挂了连带引发网关报错）时，将其关联收敛至主事件。
- **业务价值**：既消除了运维值班告警疲劳，又避免同一故障重复调用大模型造成 **Token 费用飙升**。

### 3. 为什么选用轻量 BM25 + 标签混合 RAG，而不是部署重型向量数据库？
在 `app/core/knowledge_base.py` 中，我们用纯 Python 实现了 **中英文分词 + BM25 相关性打分 + 精确 `alertname` 元数据加权**。面试时可以重点讲这个极具含金量的**架构权衡（Trade-off）**：
1. **资源极度友好**：传统向量库 + 本地 Embedding 模型（PyTorch/Sentence-Transformers）动辄占用 1.5GB~3GB 内存，会直接把 2C4G 云服务器打爆；纯 Python BM25 内存开销几乎为 0，毫秒级召回。
2. **运维领域精确匹配优势**：运维告警包含大量精确专有词（如 `DemoAppServiceDown`、`HTTP 502`、`OOMKilled`、`v2.0.0-buggy`），纯语义向量容易丢失精确错误码，BM25 + 标签加权召回率反而更稳定。
3. **闭环学习能力**：每次事件生成 Postmortem 后，关键根因与处置经验会自动写入 `knowledge_entries` 表参与后续检索。

### 4. ReAct Agent 工具调用（Tool Calling）与优雅降级
在 `app/core/rca_agent.py` 中：
- **有界 ReAct 循环**：通过 `AsyncOpenAI` 传入 5 个**严格只读**的 OpenAI Function Calling 工具（`check_service_health`、`query_prometheus_metrics`、`fetch_service_logs`、`inspect_disk_and_logs`、`get_recent_deployments`），限制最多 4 轮工具调用，防止大模型陷入死循环烧 Token。
- **优雅降级（Graceful Degradation）**：生产环境中大模型 API 可能出现超时、限流、欠费或输出畸形 JSON。一旦调用异常，系统会自动无缝降级到内置的**本地确定性专家引擎**（依然调用完全相同的实时只读工具采集真实指标/日志），确保排障链路 **永远可用不崩**。

### 5. 安全护栏 `PolicyGuard` 为什么是面试杀手锏？
在 `app/core/policy_guard.py` 中，系统把 **“AI 的建议权”** 与 **“系统的执行权”** 彻底解耦：
1. **杜绝自由 Shell**：LLM 不能输出任意 bash 命令，只能输出白名单注册表（`ACTION_REGISTRY`）里的结构化 `action_id`（如 `restart_service`、`clean_expired_logs`、`rollback_release`）。
2. **目标白名单 + 路径穿越防线**：只能操作 `ALLOWED_TARGETS` 内的容器/服务；清理日志时通过 `Path.resolve().is_relative_to(safe_root)` 严防 `../../etc/passwd` 类路径穿越攻击。
3. **L3 权威强制提级**：即使大模型发生幻觉，把高危的 `rollback_release` 误标成 `L2` 低危，策略引擎也会按注册表最低风险等级**强制覆盖提级为 `L3`**，必须人工审批！
4. **冷却防抖（Cooldown）**：同一服务同一动作在冷却期内（默认 30 秒）禁止重复自动执行，防止“重启风暴”。
5. **熔断器（Circuit Breaker）**：若 15 分钟内同一目标连续自愈失败达 3 次，自动熔断停止自愈并升级人工，防止陷入无限重启死循环。

### 6. 核心 SRE 度量指标怎么算？
- **告警降噪率 (Noise Reduction Rate)** = `被抑制重复告警数 / 总接收告警数 × 100%`
- **MTTD (Mean Time To Detect / Diagnose)** = `AI 完成根因定位时间 - 告警事件创建时间`
- **MTTR (Mean Time To Recover)** = `自愈执行并通过健康验证时间 - 告警事件创建时间`
- **L2 自动自愈成功率** = `L2 验证通过次数 / L2 执行总次数 × 100%`
