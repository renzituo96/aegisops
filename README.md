# 🛡️ AegisOps — 轻量级 AI 智能诊断与分级自愈运维平台

**AegisOps** 是一个面向生产实践设计的轻量级 **AIOps 闭环运维平台**，完整串联 **Prometheus/Alertmanager 可观测告警 → 指纹收敛降噪 → Runbook RAG 知识检索 → ReAct 只读诊断 Agent → 安全护栏与 L1/L2/L3 分级自愈 → 自动恢复验证与失败回滚 → Postmortem 故障复盘沉淀**。

整套系统针对 **2C4G 轻量 Linux 云服务器** 深度优化（Docker Compose 全栈常驻内存仅约 **500MB**），同时提供零 Docker 的**本机一键调试模式**，开箱即用。

---

## 核心工程亮点

1. **真实可观测底座**：基于 `Prometheus + Alertmanager + Nginx + 模拟业务微服务` 构建完整监控告警链路，支持真实 PromQL 规则触发与指标抓取。
2. **告警收敛与风暴抑制**：基于多维告警指纹与时间窗口聚合重复/衍生告警，在 20x 告警风暴压测中实现 **95% 告警降噪率**，有效避免大模型 Token 浪费与值班轰炸。
3. **只读 ReAct 诊断 Agent + 轻量 RAG**：
   - 兼容所有 OpenAI 格式大模型（DeepSeek、通义千问、硅基流动、OpenAI 等），并内置**优雅降级机制**（无 API Key 或接口超时时自动切至本地确定性专家引擎，依然执行真实指标/日志探针）。
   - 采用纯 Python **BM25 + 告警标签混合召回**，无重型向量库与 GPU 负担，精准匹配运维 Runbook SOP 与历史复盘案例。
   - **最小权限原则**：AI Agent 仅被授予 5 个严格只读的诊断工具（健康探活、PromQL 指标查询、日志检索、受控磁盘扫描、发布变更关联），严禁自由拼接 Shell 命令。
4. **确定性安全护栏与 L1/L2/L3 分级自愈**：
   - 独立于大模型的 `PolicyGuard` 策略引擎：强制执行**结构化动作白名单、目标白名单、L3 权威风险提级（AI 无法降级高危变更）、冷却防抖保护、连续失败熔断器**。
   - **L1（只读观察）** / **L2（低危自动自愈 + 预快照 + 恢复验证 + 失败自动回滚）** / **L3（高危变更强制拦截 + Web/IM 人工审批 + 全程审计日志）**。
5. **内置 5 大故障演练靶场 + 自动复盘**：Web 控制台一键注入真实可控故障，实时展示 MTTD、MTTR、降噪率与自愈率，并在恢复后自动生成标准 Markdown Postmortem 报告反哺知识库。

---

## 系统闭环架构

```mermaid
flowchart LR
    Chaos["Chaos Lab<br/>5类可控故障注入"] --> Target["模拟业务集群<br/>demo-app + demo-nginx"]
    Target --> Prom["Prometheus + Alertmanager"]
    Prom -->|Webhook v4| Ingest["告警收敛降噪器<br/>指纹去重 / 风暴抑制"]
    Ingest --> RCA["AI 根因诊断 Agent<br/>Runbook RAG + 5个只读工具"]
    RCA --> Guard["安全护栏 PolicyGuard<br/>白名单 / L3强制提级 / 防抖 / 熔断"]
    Guard -->|L1 只读| PM["自动复盘 + 审计 + 知识沉淀"]
    Guard -->|L2 低危| Heal["自愈执行器<br/>快照 -> 执行 -> 验证 -> 失败回滚"]
    Guard -->|L3 高危| Approve["人工审批网关<br/>Web控制台 / 飞书钉钉企微"]
    Approve -->|批准| Heal
    Heal --> PM
```

---

## 内置 5 大故障演练场景

| 场景 | 故障特征 | AI 诊断能力体现 | 安全分级与处置闭环 |
| :--- | :--- | :--- | :--- |
| **1. 服务崩溃 / OOM 503** | 堆内存飙升、`/health` 返回 503 | 关联健康探活 + 指标 + `MemoryError` 日志 | **L2 自动自愈**：优雅重启服务/容器 → 自动验证 200 恢复 |
| **2. 磁盘过期日志暴涨** | 受控目录生成 ~48MB 过期调试日志 | 扫描目录定位 Top 大文件 + 核验磁盘指标 | **L2 自动自愈**：路径穿越校验后清理过期 `.log` → 验证空间释放 |
| **3. Nginx 502 / 上游超时** | 网关 502 激增、后端连接池耗尽 | **跨组件排障**：识别 Nginx 502 为表象、上游连接池阻塞为根因 | **L2 自动自愈**：释放上游阻塞连接池 → 验证延迟回落 <0.5s |
| **4. 缺陷版本 v2.0.0 上线** | 发布新版本后核心接口 500 率达 38% | **变更关联分析**：结合发布记录与错误堆栈锁定缺陷版本 | **L3 高危拦截**：强制挂起等待人工审批 → 批准后安全回滚 `v1.4.2-stable` |
| **5. 告警风暴 20x 压测** | 短时涌入 20 条重复与衍生告警 | 验证多维指纹收敛与风暴抑制能力 | **L1 只读观察**：20 条收敛为 1 个事件（95% 降噪），避免无效变更 |

---

## 快速启动

### 方式一：本机一键启动（Windows / Mac，无需 Docker 与 API Key）
```bash
# 1. 创建虚拟环境并安装依赖
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate
pip install -r requirements.txt

# 2. 复制配置文件（默认内置本地专家引擎，填入 LLM_API_KEY 即可无缝启用真实大模型）
cp .env.example .env

# 3. 一键启动模拟业务靶场 (:8001) 与 AegisOps 控制台 (:8000)
python run_local.py
```
浏览器打开 **http://127.0.0.1:8000** 即可使用！

### 方式二：Linux 云服务器 Docker Compose 完整栈部署（推荐生产演示）
```bash
cp .env.example .env
# 编辑 .env 填入你的 LLM_API_KEY（支持 DeepSeek / 通义千问 / 硅基流动等）
docker compose up -d --build
```
- **AegisOps 控制台**：`http://<服务器IP>:8000`
- **Prometheus 监控**：`http://<服务器IP>:9090`
- **Alertmanager 告警**：`http://<服务器IP>:9093`
- **Nginx 业务网关**：`http://<服务器IP>:8080/api/orders`

---

## 配套文档导航
- 🔌 [企业存量业务非侵入接入指南（轻量 CMDB `services.yaml` + MiniShop 案例）](docs/ONBOARDING.md)
- 📘 [保姆级 Linux 云服务器部署与演练手册](docs/DEPLOYMENT.md)
- 🏗️ [通俗版技术架构与核心原理解析](docs/ARCHITECTURE.md)
- 🎯 [运维求职简历写法模板与 20 道面试高频追问话术](docs/INTERVIEW_GUIDE.md)

## 运行自动化测试
```bash
pytest -v
```
