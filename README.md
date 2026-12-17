# AegisOps — 轻量级 AI 智能运维与双模式审批平台

**AegisOps** 是一个面向生产实践的轻量级 **AIOps 闭环运维平台**，完整串联 **Prometheus File-SD 实时监测 → 告警降噪收敛 → 运维知识库检索 → AI 根因诊断 → 双模式安全审批（AI 自动审批 / 人工审批） → 自动恢复验证与复盘总结**。

整套系统针对 **2C2G 轻量 Linux 云服务器** 深度优化（已实测与真实 Spring Boot 3 + Vue 3 + MySQL 8.0 电商项目 **MiniShop** 同机共 7 容器稳态运行，总内存仅约 **~500 MiB**），同时保留零 Docker 的本机一键调试模式。

---

## 核心特性

1. **页面一键接入任意新业务（0 脚本、0 重启）**：
   - 在监控大屏点击 **`+ 接入服务`**，仅需填写 **服务名称、审批角色、探测地址** 3 项信息，后台自动更新服务清单、同步 Prometheus `file_sd_configs`（5 秒内自动生效，无需重启监控）并生成默认处理方案。
2. **清晰的双角色安全审批（AI 自动审批 / 人工审批）**：
   - **`AI 自动审批`**：适用于前端、后端接口等无状态服务，AI 定位原因后自动重启/清理并验证服务恢复正常（失败自动回滚与熔断）。
   - **`人工审批`**：适用于数据库、缓存等核心有状态服务，AI 诊断出原因后强制挂起，必须等管理员在页面点「批准执行」才会操作。
3. **纯生产中文监控大屏 + 独立命令行演练脚本**：
   - 大屏页面简洁直观、全中文展示，不含任何演练或删库控件；
   - 运维验证与面试演示通过独立纯标准库脚本 [`scripts/drill.py`](scripts/drill.py) 触发，与生产界面完全解耦。
4. **告警风暴降噪 + 只读诊断 Agent**：
   - 多维指纹收敛抑制重复告警（20x 风暴压测实现 **95% 降噪率**）；
   - 兼容所有 OpenAI 格式大模型（DeepSeek / 通义千问 / 硅基流动 / AMD Radeon 等），仅开放只读排查工具，严禁自由拼接 Shell 命令。

---

## 系统处理闭环

```mermaid
flowchart LR
    Biz["生产业务服务<br/>MiniShop / 页面一键接入"] --> SD["Prometheus File-SD<br/>+ Blackbox + Alertmanager"]
    SD --> Ingest["告警收敛降噪"]
    Ingest --> RCA["AI 根因诊断<br/>知识库检索 + 只读排查工具"]
    RCA --> Guard["安全审批判定<br/>动作白名单 / 熔断保护"]
    Guard -->|AI 自动审批| Heal["执行恢复并自动验活"]
    Guard -->|人工审批| Approve["管理员页面审批<br/>批准执行 / 拒绝操作"]
    Approve -->|批准| Heal
    Heal --> PM["自动复盘总结 + 操作日志"]
```

---

## 快速启动

### 方式一：Linux 云服务器生产部署（推荐）
从零配置 2C2G 服务器、部署 MiniShop 并接入 AegisOps 的完整步骤见 [docs/ONBOARDING.md](docs/ONBOARDING.md)：
```bash
docker network create aegis-net
git clone https://github.com/renzituo96/aegisops.git /opt/aegisops
cd /opt/aegisops
cp .env.example .env && chmod 600 .env
# 编辑 .env 填入 LLM_BASE_URL / LLM_API_KEY / LLM_MODEL
docker compose up -d --build
```
- **AegisOps 监控大屏**：`http://<服务器IP>:8000`
- **Prometheus 监控目标**：`http://<服务器IP>:9090`

命令行演练与面试演示：
```bash
python3 scripts/drill.py status
python3 scripts/drill.py backend-down
python3 scripts/drill.py mysql-down
python3 scripts/drill.py reset --clear-db
```

### 方式二：本机快速调试与自动化测试（无需 Docker）
```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1   # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run_local.py            # 启动后访问 http://127.0.0.1:8000
pytest -v                      # 运行全量自动化测试
```

---

## 配套文档
- [从零搭建 MiniShop + AegisOps 及页面一键接入完整手册](docs/ONBOARDING.md)
- [系统架构与核心原理解析](docs/ARCHITECTURE.md)
- [运维简历写法与高频面试问答指南](docs/INTERVIEW_GUIDE.md)
