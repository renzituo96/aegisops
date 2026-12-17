# AegisOps — 轻量级 AI 智能诊断与分级自愈运维平台

**AegisOps** 是一个面向生产实践设计的轻量级 **AIOps 闭环运维平台**，完整串联 **Prometheus File-SD + Blackbox + Alertmanager 可观测告警 → 指纹收敛降噪 → Runbook RAG 知识检索 → ReAct 只读诊断 Agent → 确定性安全护栏（L1/L2/L3） → Docker 自动修复与验证回滚 → Postmortem 故障复盘沉淀**。

整套系统针对 **2C2G 轻量 Linux 云服务器** 深度优化（已实测与真实 Spring Boot 3 + Vue 3 + MySQL 8.0 电商项目 **MiniShop** 同机共 7 容器稳态运行，总内存仅约 **~482 MiB**），同时保留零 Docker 的**本机一键调试模式**。

---

## 核心工程亮点

1. **零侵入、零脚本业务接入（Web 控制台 + Docker Label 自动发现 + Prometheus File-SD）**：
   - **Web 控制台 10 秒点选接入**：在生产大屏点击 `+ 接入服务` 填写服务名、角色与探测地址，后台自动更新轻量 CMDB、原子生成 Prometheus `file_sd_configs` JSON（Prometheus 5 秒内自动热加载，无需重启）并生成默认 Runbook SOP。
   - **Docker Label 自动发现**：新业务容器只需携带 `aegis.enable=true`、`aegis.role`、`aegis.health` 标签，平台后台每 15 秒自动发现并完成全链路纳管。
2. **纯生产 NOC 可视化大屏（与演练完全解耦）**：
   - 前端仅展示真实生产可观测态势、CMDB 纳管服务状态、AI 根因推理链、L3 高危审批网关与复盘知识库；
   - 全部混沌演练与面试演示收敛至独立纯标准库命令行脚本 [`scripts/drill.py`](scripts/drill.py)，零入侵生产界面。
3. **告警收敛与风暴抑制**：
   - 基于多维告警指纹与时间窗口聚合重复/衍生告警，在 20x 告警风暴压测中实现 **95% 告警降噪率**，避免大模型 Token 浪费与告警轰炸。
4. **只读 ReAct 诊断 Agent + 轻量 RAG**：
   - 兼容所有 OpenAI 格式大模型（DeepSeek、通义千问、硅基流动、AMD Radeon Qwen4 等），并内置**优雅降级机制**（无 API Key 或超时时无缝切至本地确定性专家引擎，依然调用真实只读探针）。
   - 纯 Python **BM25 + 告警标签混合召回**，零 GPU 与向量库负担。
   - **最小权限原则**：AI Agent 仅授予 5 个严格只读诊断工具（健康探活、PromQL 查询、容器日志、受控磁盘扫描、发布变更关联），严禁自由拼接 Shell 命令。
5. **确定性安全护栏与 L1/L2/L3 分级自愈**：
   - 独立于大模型的 `PolicyGuard` 策略引擎：强制执行**动作白名单、CMDB 目标白名单、`stateful_db` 有状态库 L3 权威提级（AI 无法绕过）、冷却防抖与失败熔断**。
   - **L1（只读观察）** / **L2（无状态低危自愈 + 预快照 + 验活 + 失败回滚）** / **L3（数据库/版本回滚强制拦截 + 人工审批 + 全程审计）**。

---

## 系统闭环架构

```mermaid
flowchart LR
    Biz["生产业务集群<br/>MiniShop / 任意 Docker 或内网服务"] --> SD["Prometheus File-SD<br/>+ Blackbox + Alertmanager"]
    SD -->|Webhook v4| Ingest["告警收敛降噪器<br/>指纹去重 / 风暴抑制"]
    Ingest --> RCA["AI 根因诊断 Agent<br/>Runbook RAG + 5个只读工具"]
    RCA --> Guard["安全护栏 PolicyGuard<br/>白名单 / stateful_db L3强拦截 / 熔断"]
    Guard -->|L1 只读| PM["自动复盘 + 审计 + 知识沉淀"]
    Guard -->|L2 低危| Heal["Docker 自愈执行器<br/>快照 -> 拉起/清理 -> 验活 -> 失败回滚"]
    Guard -->|L3 高危| Approve["人工审批网关<br/>Web大屏 / 飞书钉钉企微"]
    Approve -->|批准| Heal
    Heal --> PM
```

---

## 快速启动

### 方式一：Linux 云服务器生产部署（推荐，与真实业务联合运行）
完整零基础搭建（含 2C2G Swap、Docker 加速、MiniShop 接入与零脚本接入新业务）请直接查看 [docs/ONBOARDING.md](docs/ONBOARDING.md)：
```bash
docker network create aegis-net
git clone https://github.com/renzituo96/aegisops.git /opt/aegisops
cd /opt/aegisops
cp .env.example .env && chmod 600 .env
# 编辑 .env 填入 LLM_BASE_URL / LLM_API_KEY / LLM_MODEL
docker compose up -d --build
```
- **AegisOps 生产大屏**：`http://<服务器IP>:8000`
- **Prometheus（File-SD 目标）**：`http://<服务器IP>:9090`

命令行故障演示与验证（与前端完全解耦）：
```bash
python3 scripts/drill.py status
python3 scripts/drill.py backend-down
python3 scripts/drill.py mysql-down
python3 scripts/drill.py reset --clear-db
```

### 方式二：本机一键调试（Windows / Mac，无需 Docker 与 API Key）
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run_local.py
```
浏览器打开 **http://127.0.0.1:8000** 即可体验。

---

## 配套文档导航
- [从零搭建 MiniShop + AegisOps 及任意新业务零脚本接入完整手册](docs/ONBOARDING.md)
- [保姆级 Linux 云服务器部署与验证手册](docs/DEPLOYMENT.md)
- [通俗版技术架构与核心原理解析](docs/ARCHITECTURE.md)
- [运维求职简历写法模板与 20 道面试高频追问话术](docs/INTERVIEW_GUIDE.md)

## 运行自动化测试
```bash
pytest -v
```
