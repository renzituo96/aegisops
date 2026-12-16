# 📘 AegisOps 保姆级部署与演示手册（零基础友好）

本手册带你分两阶段跑通 **AegisOps**：
1. **本机 Windows 1 分钟极速体验**（无需 Docker、无需花钱，立刻看到完整界面和 5 大演练闭环）
2. **2C4G Linux 云服务器生产级部署**（接入真实 Prometheus + Alertmanager + Nginx + 国产大模型 API，可直接写进简历与面试现场展示）

---

## 一、本机 Windows 快速启动（开发与调试）

在项目目录 `f:\aiops` 下打开终端（PowerShell）：

```powershell
# 1. 激活项目虚拟环境（如未创建，先执行 python -m venv .venv）
.\.venv\Scripts\Activate.ps1

# 2. 复制配置文件（默认无需填写 API Key 也能跑通本地专家引擎）
Copy-Item .env.example .env -ErrorAction SilentlyContinue

# 3. 一键启动模拟业务靶场 (:8001) 与 AegisOps 控制台 (:8000)
python run_local.py
```

看到启动提示后，打开浏览器访问：
- **AegisOps SRE 控制台**：http://127.0.0.1:8000
- **API 交互文档 (Swagger)**：http://127.0.0.1:8000/docs
- **靶场 Prometheus 原始指标**：http://127.0.0.1:8001/metrics

---

## 二、2C4G Linux 云服务器从零部署（Ubuntu / Debian / CentOS / Alibaba Cloud Linux）

### 第 1 步：SSH 登录服务器并安装 Docker

```bash
# Ubuntu / Debian 系统安装 Docker 与 Docker Compose 插件
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg git
curl -fsSL https://get.docker.com | sudo sh -s -- --mirror Aliyun
sudo systemctl enable --now docker

# 验证安装成功
docker --version
docker compose version
```

> 若服务器在国内拉取 Docker Hub 镜像较慢，可配置镜像加速（编辑 `/etc/docker/daemon.json` 后 `sudo systemctl restart docker`）。

### 第 2 步：上传或拉取项目代码

将本项目推送到你的 GitHub / Gitee 仓库后，在服务器上拉取（或用 `scp` 直接上传）：

```bash
git clone <你的仓库地址> /opt/aegisops
cd /opt/aegisops
```

### 第 3 步：配置 `.env`（接入国产大模型 API）

```bash
cp .env.example .env
vim .env
```

只需重点填写以下 4 行（支持任意 OpenAI 兼容接口，任选其一即可）：

#### 方案 A：DeepSeek（推荐，性价比极高，5 元能演练上百次）
```env
AEGIS_LLM_MODE=auto
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=sk-你的DeepSeek密钥
LLM_MODEL=deepseek-chat
```

#### 方案 B：通义千问 DashScope
```env
AEGIS_LLM_MODE=auto
LLM_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
LLM_API_KEY=sk-你的DashScope密钥
LLM_MODEL=qwen-plus
```

#### 方案 C：硅基流动 SiliconFlow
```env
AEGIS_LLM_MODE=auto
LLM_BASE_URL=https://api.siliconflow.cn/v1
LLM_API_KEY=sk-你的SiliconFlow密钥
LLM_MODEL=Qwen/Qwen2.5-72B-Instruct
```

#### （可选）接入飞书 / 钉钉测试群通知
如果你建了一个测试群自定义机器人，填入 Webhook 即可实时收到告警与 L3 审批提醒：
```env
NOTIFY_WEBHOOK_TYPE=feishu
NOTIFY_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx
```

### 第 4 步：云服务器安全组放行端口
在云厂商控制台（阿里云 / 腾讯云 / 华为云等）的**安全组入方向规则**中放行：
- `8000`：**AegisOps SRE 控制台**（必开）
- `9090`：Prometheus 界面（推荐开放，面试时可展示真实监控曲线与告警规则）
- `9093`：Alertmanager 界面（可选）
- `8080`：Nginx 模拟业务网关（可选）

### 第 5 步：一键构建并拉起 5 容器全栈

```bash
docker compose up -d --build
```

查看运行状态与内存占用（验证 2C4G 极低资源开销）：

```bash
docker compose ps
docker stats --no-stream
```

正常情况下 5 个容器（`aegis-ops`、`aegis-demo-app`、`aegis-demo-nginx`、`aegis-prometheus`、`aegis-alertmanager`）全部为 `Up`，总内存占用仅约 **450MB ~ 600MB**。

---

## 三、面试前 3 分钟标准演练脚本（强烈建议实操一遍！）

打开 `http://<服务器公网IP>:8000`，按以下顺序向面试官演示效果最震撼：

1. **展示真实监控底座**：先顺手打开 `http://<服务器IP>:9090/rules` 给面试官看一眼真实的 4 条 PromQL 告警规则，证明不是纯假数据。
2. **演示 L2 自动自愈（场景 1 或 2）**：
   - 取消勾选“立即推送告警”可以演示**真实 Prometheus 采集 → 10 秒后 Alertmanager 自动 Webhook 触发**；
   - 勾选“立即推送告警”可以**秒级完成演示**，不浪费面试官时间。
   - 点击 **【1. 服务崩溃 / OOM 503】**，打开右侧详情面板，指给面试官看：
     - **ReAct 只读诊断工具轨迹**（AI 自己调了健康探针、PromQL 指标、错误日志）
     - **命中 Runbook 知识库**
     - **L2 自动自愈 → 恢复验证通过**
     - **自动生成的 Markdown Postmortem 故障复盘报告**
3. **演示跨组件排障（场景 3）**：点击 **【3. Nginx 502 / 上游超时】**，强调 AI 能结合 Nginx 与后端日志，区分“网关表象”与“上游数据库连接池根因”。
4. **演示防幻觉安全护栏与 L3 人工审批（场景 4 — 最核心高光时刻！）**：
   - 点击 **【4. 缺陷版本 v2.0.0 上线】**。
   - 指出状态变为 **橙色「待人工审批 (L3)」**，上方靶场依然停留在 `v2.0.0-buggy`，证明 **AI 绝不会未经授权擅自回滚生产版本**！
   - 在审批框输入意见并点击 **【✅ 批准执行并验证】**，立刻观察靶场切回 `v1.4.2-stable`、事件闭环、并切到 **【安全审计日志】** 展示全程审计留痕。
5. **演示告警风暴降噪（场景 5）**：点击 **【5. 告警风暴 20x 压测】**，顶部 KPI 的 **告警降噪收敛率** 瞬间飙升，同时展示所有核心量化指标（MTTD、MTTR、降噪率、L2 自愈率）。

---

## 四、常见排障命令（运维基本功）

```bash
# 查看 AegisOps 引擎实时日志
docker compose logs -f aegisops

# 查看模拟业务靶场日志
docker compose logs -f demo-app

# 修改 .env 后使新配置生效
docker compose up -d --force-recreate aegisops

# 停止并清理容器（保留 SQLite 历史数据卷）
docker compose down

# 彻底重置并清理数据卷
docker compose down -v
```
