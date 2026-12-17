# 从零搭建 MiniShop + AegisOps 全栈及新业务零脚本接入完整手册

本手册适用于**拿到一台全新的空白 Linux 云服务器**后，独立完成以下三件事：
1. **从零搭建生产联合环境**：部署真实电商系统 **MiniShop**（Spring Boot 3 + Vue 3 + MySQL 8.0）并通过 **AegisOps**（Prometheus File-SD + Blackbox + Alertmanager + 大模型 RCA + 安全护栏 + 纯生产大屏）实现非侵入式全自动运维；
2. **零脚本接入任意新业务**：后续接入公司其他项目（Java / Go / Node / Python / Redis / PostgreSQL 等）**无需脚本、无需手改 Prometheus/Alertmanager 配置、无需重启监控**，支持「Web 控制台 10 秒点选接入」与「Docker Label 自动发现」两种零脚本方式；
3. **命令行故障演示与验收**：使用独立脚本 `scripts/drill.py` 完成运维验证或面试现场演示，与生产大屏完全解耦。

---

## 零、前置准备与架构总览

### 1. 服务器与账号准备
- **云服务器配置**：建议 **2C2G 及以上**（已实测 2C2G 稳态运行全部 7 容器仅占 **~482 MiB** 内存），系统推荐 **Debian 12/13** 或 **Ubuntu 22.04/24.04**，磁盘 ≥ 20 GB。
- **大模型 API**：任意兼容 OpenAI 接口的平台（DeepSeek / 通义千问 / 硅基流动 / AMD Radeon 等），准备好 `Base URL`、`API Key`、`Model`。
- **云厂商安全组放行端口（入方向 TCP）**：

| 端口 | 对应服务 | 是否必须对外网开放 | 说明 |
| :--- | :--- | :--- | :--- |
| **`80`** | `minishop-web` | **必开** | MiniShop 电商前端访问入口 |
| **`8000`** | `aegis-ops` | **必开** | AegisOps 纯生产态势感知大屏与服务接入控制台 |
| **`9090`** | `aegis-prometheus` | **推荐** | Prometheus 监控目标（File-SD）与告警规则页面 |
| `9093` / `3306` / `8080` | Alertmanager / MySQL / 后端 | **不要对外开放** | 仅在 Docker 内网 `aegis-net` 通信，最小暴露面 |

### 2. 整体联合架构（双目录解耦，业务零代码修改）
```text
/opt/minishop/          # 业务项目独立目录（完全不改业务源码）
├── docker-compose.yml  # MySQL 8.0 + Spring Boot 3 + Vue3 Nginx（挂入共享网络 aegis-net）
├── .env                # 数据库密码、JWT 密钥、CORS、商城 AI 客服配置 (chmod 600)
└── sql/
    ├── 01_schema.sql   # 建表脚本（必须加 01_ 前缀确保先执行）
    └── 02_data.sql     # 初始商品/账号数据（02_ 前缀确保后执行）

/opt/aegisops/          # 智能运维平台独立目录（直接 git clone）
├── docker-compose.yml  # Blackbox + Prometheus + Alertmanager + AegisOps
├── .env                # 大模型 API、安全护栏参数、可选 IM 群通知 (chmod 600)
├── infra/
│   ├── services.yaml   # 轻量 CMDB 服务档案（由 Web 控制台与 Docker Label 自动维护）
│   ├── blackbox/       # 通用黑盒拨测模块（http_2xx / http_minishop_api / tcp_connect）
│   ├── prometheus/
│   │   ├── prometheus.yml  # 基于 file_sd_configs（5 秒自动感知新服务，无需重启）
│   │   ├── alert_rules.yml # 通用标签驱动告警规则（ServiceDown / DatabaseDown 等）
│   │   └── sd/             # 自动生成的 File-SD JSON 目标文件
│   └── alertmanager/   # 告警分组与 Webhook 路由
├── knowledge/          # 运维 Runbook SOP（新接入服务自动生成基线 SOP）
└── scripts/
    └── drill.py        # 独立命令行演练/面试演示工具（生产大屏零演示按钮）
```

---

## 第一部分：全新 Linux 服务器初始化（从零开始）

SSH 以 `root` 登录新服务器后，按顺序复制执行以下步骤。

### 第 1 步：开启并持久化 2GB Swap（2C2G 服务器必做）
```bash
# 查看当前系统、内存与磁盘
cat /etc/os-release | head -n 4
free -h
df -h /

# 创建 2GB Swap 文件并永久生效
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# 调低 Swap 倾向，优先使用物理内存（兼容 Debian 13 与 Ubuntu 24.04）
mkdir -p /etc/sysctl.d
echo 'vm.swappiness=20' > /etc/sysctl.d/99-aegisops.conf
sysctl -w vm.swappiness=20

# 验证看到 Swap: 2.0Gi
free -h
```

### 第 2 步：安装 Docker + Docker Compose，并配置镜像加速与日志轮转
```bash
# 1. 安装基础工具、Docker 与 Compose v2
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose git curl python3

# 2. 配置国内镜像源 + 容器日志大小上限（10MB × 3 份，严防日志打满宿主机磁盘）
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "registry-mirrors": [
    "https://docker.1ms.run",
    "https://docker.xuanyuan.me",
    "https://docker.m.daocloud.io"
  ],
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF

systemctl enable --now docker
systemctl restart docker

# 3. 验证安装正常
docker --version
docker compose version
```

### 第 3 步：创建跨项目共享观测网络 `aegis-net`
```bash
docker network inspect aegis-net >/dev/null 2>&1 || docker network create aegis-net
```

### 第 4 步：（国内服务器强烈推荐）预拉基础镜像层提速 10 倍
由于 `ghcr.io` 在国内直连速度较慢，先通过国内镜像源预拉基础层，后续拉取 `minishop-backend` 和 `minishop-web` 时 Docker 会自动复用全部基础层（约 10 秒完成）：

```bash
docker pull mysql:8.0
docker pull nginx:1.27-alpine
docker pull eclipse-temurin:21-jre
docker pull prom/blackbox-exporter:v0.25.0
```

---

## 第二部分：独立部署 MiniShop 真实电商全栈（`/opt/minishop`）

### 第 1 步：准备目录与有序初始化 SQL
> **关键避坑**：MySQL 官方镜像按**字母顺序**执行 `/docker-entrypoint-initdb.d/` 里的 SQL 文件。必须重命名为 `01_schema.sql` 和 `02_data.sql`，否则 `data.sql` 会先于 `schema.sql` 执行导致报错。

```bash
mkdir -p /opt/minishop/sql
cd /opt/minishop

# 临时浅克隆 MiniShop 仅提取 SQL 初始化脚本（零改动业务源码）
git clone --depth 1 https://github.com/renzituo96/minishop.git /tmp/minishop-src
cp /tmp/minishop-src/backend/src/main/resources/sql/schema.sql /opt/minishop/sql/01_schema.sql
cp /tmp/minishop-src/backend/src/main/resources/sql/data.sql   /opt/minishop/sql/02_data.sql
rm -rf /tmp/minishop-src
ls -la /opt/minishop/sql/
```

### 第 2 步：编写 `/opt/minishop/docker-compose.yml`（2C2G 低内存调优 + 挂入 `aegis-net`）
```bash
cat > /opt/minishop/docker-compose.yml <<'EOF'
name: minishop

services:
  mysql:
    image: mysql:8.0
    container_name: minishop-mysql
    restart: unless-stopped
    environment:
      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD:?MYSQL_ROOT_PASSWORD is required}
      TZ: Asia/Shanghai
    command:
      - --character-set-server=utf8mb4
      - --collation-server=utf8mb4_unicode_ci
      - --skip-character-set-client-handshake
      - --default-time-zone=+08:00
      - --innodb-buffer-pool-size=96M
      - --performance-schema=OFF
      - --max-connections=100
    ports:
      - "127.0.0.1:3306:3306"
    volumes:
      - mysql-data:/var/lib/mysql
      - ./sql:/docker-entrypoint-initdb.d:ro
    healthcheck:
      test: ["CMD-SHELL", "mysqladmin ping -h 127.0.0.1 -uroot -p$$MYSQL_ROOT_PASSWORD --silent"]
      interval: 10s
      timeout: 5s
      retries: 18
      start_period: 40s
    mem_limit: 420m
    networks:
      - minishop-net
      - aegis-net

  backend:
    image: ghcr.io/renzituo96/minishop-backend:${IMAGE_TAG:-latest}
    container_name: minishop-backend
    restart: unless-stopped
    depends_on:
      mysql:
        condition: service_healthy
    environment:
      TZ: Asia/Shanghai
      SPRING_DATASOURCE_URL: "jdbc:mysql://mysql:3306/shop?useUnicode=true&characterEncoding=UTF-8&serverTimezone=Asia/Shanghai&allowPublicKeyRetrieval=true&useSSL=false"
      SPRING_DATASOURCE_USERNAME: root
      SPRING_DATASOURCE_PASSWORD: ${MYSQL_ROOT_PASSWORD:?MYSQL_ROOT_PASSWORD is required}
      MINISHOP_JWT_SECRET: ${MINISHOP_JWT_SECRET:?MINISHOP_JWT_SECRET is required}
      MINISHOP_CORS_ORIGINS: ${MINISHOP_CORS_ORIGINS:-http://localhost}
      SWAGGER_ENABLED: "false"
      MINISHOP_AI_API_URL: ${MINISHOP_AI_API_URL:-}
      MINISHOP_AI_API_KEY: ${MINISHOP_AI_API_KEY:-}
      MINISHOP_AI_MODEL: ${MINISHOP_AI_MODEL:-}
      MINISHOP_AI_READ_TIMEOUT_MS: "60000"
      JAVA_OPTS: "${JAVA_OPTS:--Xms128m -Xmx300m -XX:+UseSerialGC}"
    expose:
      - "8080"
    volumes:
      - uploads:/app/uploads
    mem_limit: 420m
    networks:
      - minishop-net
      - aegis-net

  web:
    image: ghcr.io/renzituo96/minishop-web:${IMAGE_TAG:-latest}
    container_name: minishop-web
    restart: unless-stopped
    depends_on:
      - backend
    ports:
      - "${WEB_PORT:-80}:80"
    mem_limit: 64m
    networks:
      - minishop-net
      - aegis-net

volumes:
  mysql-data:
  uploads:

networks:
  minishop-net:
    driver: bridge
  aegis-net:
    external: true
EOF
```

### 第 3 步：生成 `/opt/minishop/.env`（自动生成随机强密码）
将下面变量中的占位符替换为真实值：
> **注意**：MiniShop 的 `MINISHOP_AI_API_URL` 需要填**带 `/chat/completions` 的完整路径**，而 AegisOps 的 `LLM_BASE_URL` 只需填到 `/v1`。

```bash
SERVER_IP="<你的服务器公网IP>"
AI_CHAT_URL="https://api.deepseek.com/v1/chat/completions"
AI_KEY="<你的API_KEY>"
AI_MODEL="deepseek-chat"

cat > /opt/minishop/.env <<EOF
MYSQL_ROOT_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(12))')
MINISHOP_JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
MINISHOP_CORS_ORIGINS=http://${SERVER_IP},http://${SERVER_IP}:80,http://localhost
WEB_PORT=80
MINISHOP_AI_API_URL=${AI_CHAT_URL}
MINISHOP_AI_API_KEY=${AI_KEY}
MINISHOP_AI_MODEL=${AI_MODEL}
EOF
chmod 600 /opt/minishop/.env
```

### 第 4 步：启动 MiniShop 并验证业务正常
```bash
cd /opt/minishop
docker compose up -d

# 等待约 30 秒让 MySQL 初始化建表及 Spring Boot 启动完成后验收：
docker compose ps
curl -I http://127.0.0.1:80/                                           # 应返回 HTTP/1.1 200 OK
curl -s http://127.0.0.1:80/api/categories/tree | head -c 200; echo "" # 应包含 "code":200
```

---

## 第三部分：部署 AegisOps 并完成 MiniShop 纳管（`/opt/aegisops`）

### 第 1 步：拉取 AegisOps 仓库
```bash
git clone https://github.com/renzituo96/aegisops.git /opt/aegisops
cd /opt/aegisops
```

### 第 2 步：配置 `/opt/aegisops/.env`
```bash
cp .env.example .env
chmod 600 .env
nano .env
```

重点填写大模型配置（任选兼容 OpenAI 接口的平台；推理模型建议超时设为 `120`）：
```env
AEGIS_LLM_MODE=auto
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=<你的真实API_KEY>
LLM_MODEL=deepseek-chat
LLM_TIMEOUT_SECONDS=120
```
常见平台对照：
- **DeepSeek**：`https://api.deepseek.com/v1` / `deepseek-chat`
- **通义千问**：`https://dashscope.aliyuncs.com/compatible-mode/v1` / `qwen-plus`
- **硅基流动**：`https://api.siliconflow.cn/v1` / `Qwen/Qwen2.5-72B-Instruct`
- **AMD Radeon**：`https://developer.amd.com.cn/radeon/api/v1` / `Qwen4-35B-A3B`

*(可选)* 如需飞书 / 钉钉测试群机器人推送，同步填写：
```env
NOTIFY_WEBHOOK_TYPE=feishu
NOTIFY_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx
```

### 第 3 步：一键构建并拉起 AegisOps 监控自愈全栈
仓库已预置 MiniShop 的 CMDB 档案与 File-SD 目标文件，直接构建启动即可完成纳管：

```bash
cd /opt/aegisops
docker compose up -d --build
```

### 第 4 步：全栈 7 容器验收
```bash
# 1. 查看全部 7 个容器均处于 Up 状态
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'

# 2. 查看内存占用（2C2G 总计约 480~550 MiB）
docker stats --no-stream

# 3. 验证 Prometheus 全部 4 个目标 UP（aegisops + 3 路 File-SD 黑盒探针）
curl -s http://127.0.0.1:9090/api/v1/targets | grep -o '"health":"[^"]*"'

# 4. 验证 Blackbox 3 路探针均返回 probe_success = 1
curl -s 'http://127.0.0.1:9090/api/v1/query?query=probe_success'
```

打开浏览器验收两个入口：
- **MiniShop 真实电商**：`http://<你的服务器IP>`
- **AegisOps 纯生产可视化大屏**：`http://<你的服务器IP>:8000`
  - 顶部状态栏显示 `DOCKER · 7/7 UP | PROM 4/4 UP`；
  - 右中栏 **「CMDB 纳管服务状态」** 实时展示 3 个核心业务服务的延迟、角色与护栏级别（L2 / L3）。

---

## 第四部分：接入任意新业务（零脚本、零改监控配置、零重启）

当你需要把**公司其他业务项目**（例如 Go/Java 支付服务 `pay-service:8090` 和缓存 `pay-redis:6379`）接入 AegisOps 时，**不需要编写任何接入脚本，不需要手动编辑 `prometheus.yml` / `alert_rules.yml` / `knowledge/*.yaml`，也不需要重启任何监控容器**。

### 唯一前置条件：网络互通
- **同机 Docker 业务**：在新业务的 `docker-compose.yml` 中把容器挂入共享网络 `aegis-net`（`networks: [app-net, aegis-net]`，并在文件底部声明 `aegis-net: { external: true }`）。
- **跨服务器 / 物理机业务**：只要 AegisOps 宿主机与业务内网互通，探测地址直接填 `http://<业务内网IP>:<端口>/health` 或 `<业务内网IP>:<端口>` 即可。

随后**任选以下两种零脚本方式之一**完成接入：

---

### 方式一（推荐）：Web 控制台 10 秒点选接入

1. 打开 AegisOps 生产大屏 `http://<服务器IP>:8000`，点击右上角 **`+ 接入服务`**（或右侧 CMDB 卡片上的 **`+ 接入`**）。
2. 在弹窗中仅需填写 3 项核心信息后点击 **「确认接入」**：
   - **服务名称**：例如 `pay-service`（默认与容器名一致，可按需修改容器名）
   - **服务角色（自动决定安全护栏）**：
     - `gateway`（前端/网关）→ **L2 自动自愈**
     - `stateless_app`（无状态应用）→ **L2 自动自愈**
     - `stateful_db`（MySQL / PostgreSQL / Redis / MongoDB）→ **强制 L3 人工审批（AI 无法绕过）**
   - **探测地址**：HTTP 填完整 URL（如 `http://pay-service:8090/health`），数据库/缓存填 `host:port`（如 `pay-redis:6379`）。
3. **后台全自动完成 4 件事（约 5 秒全链路生效）**：
   - 持久化登记至 `infra/services.yaml` 轻量 CMDB；
   - 原子写入 Prometheus `file_sd_configs` 目标文件（`infra/prometheus/sd/sd_*.json`），Prometheus 每 5 秒热加载，**无需 reload / restart**；
   - 通用标签驱动告警规则（`ServiceDown` / `DatabaseDown` / `ServiceLatencyHigh`）自动生效；
   - 自动在 `knowledge/` 生成默认基线 Runbook SOP（若该服务已有手写 SOP 则保留不覆盖）。
4. **一键摘除**：需要下线服务时，直接在「CMDB 纳管服务状态」列表点击对应服务的 **`移除`**，监控目标与自动 SOP 同步清理。

---

### 方式二（适合多容器/IaC）：Docker Label 全自动发现

如果不想点界面，只需在新业务的 `docker-compose.yml` 中给容器加上 3 行标准 `labels:`：

```yaml
services:
  pay-service:
    image: your-registry/pay-service:latest
    container_name: pay-service
    networks: [pay-net, aegis-net]
    labels:
      aegis.enable: "true"
      aegis.role: "stateless_app"               # gateway | stateless_app | stateful_db
      aegis.health: "http://pay-service:8090/health"
      # 以下为可选标签：
      aegis.subtitle: "支付核心微服务"
      aegis.keyword: '"code":200'               # 需要校验响应体时填写
      aegis.project: "PayCenter"

  pay-redis:
    image: redis:7-alpine
    container_name: pay-redis
    networks: [pay-net, aegis-net]
    labels:
      aegis.enable: "true"
      aegis.role: "stateful_db"                 # 强制 L3 人工审批护栏！
      aegis.health: "pay-redis:6379"
      aegis.subtitle: "支付缓存 Redis"

networks:
  pay-net:
    driver: bridge
  aegis-net:
    external: true
```

启动新业务容器（`docker compose up -d`）后：
- AegisOps 后台每 **15 秒** 自动扫描带 `aegis.enable=true` 的容器（也可点击控制台 **「自动发现」** 按钮立即触发）；
- 自动完成 CMDB 登记 → Prometheus File-SD 纳管 → 通用告警规则覆盖 → 基线 SOP 生成，全程 **0 脚本、0 界面点击、0 重启**！

---

## 第五部分：使用独立命令行脚本 `scripts/drill.py` 进行演练与面试演示

生产大屏已保持**纯生产视图**（无任何演练或删库按钮）。需要验证自愈闭环或向面试官现场演示时，在宿主机或本机终端运行纯标准库脚本 `scripts/drill.py`（无需额外依赖）：

```bash
# 在服务器上直接运行（默认连 http://127.0.0.1:8000）
cd /opt/aegisops

# 1. 查看平台状态、纳管服务健康与待审批 L3 工单
python3 scripts/drill.py status

# 2. 演练 L2 无状态后端宕机（停真实 minishop-backend -> Prometheus 探测 -> AI 查日志 -> 自动拉起验活）
python3 scripts/drill.py backend-down

# 3. 演练 L3 有状态数据库中断（停真实 minishop-mysql -> 护栏强制拦截等待审批）
python3 scripts/drill.py mysql-down
# 在大屏点击【批准执行并验证】，或通过命令行审批：
python3 scripts/drill.py approve <工单ID>

# 4. 演练 L2 受控日志目录空间暴涨清理 / 20x 告警风暴降噪压测
python3 scripts/drill.py disk-bloat
python3 scripts/drill.py alert-storm

# 5. 演练结束后复位所有容器并清理过期演练日志（加 --clear-db 可一并清空测试事件历史）
python3 scripts/drill.py reset
python3 scripts/drill.py reset --clear-db
```

> **在自己笔记本电脑上远程演示**：无需 SSH 登录服务器，直接传 `--url` 即可远程触发演示，同时浏览器大屏实时直播整个自愈过程：
> ```bash
> python scripts/drill.py backend-down --url http://<你的服务器IP>:8000
> ```
> 加 `--instant` 参数可跳过等待 Prometheus 12 秒探测周期，立即同步触发 AI 诊断闭环（适合时间紧张的快速面试演示）。

---

## 第六部分：日常运维与高频排障速查

### 1. 常用运维命令
```bash
# 查看 MiniShop 后端 Java 日志 / AegisOps 引擎日志
docker logs -f --tail=100 minishop-backend
docker logs -f --tail=100 aegis-ops

# 拉取 AegisOps 最新代码后秒级热更新（复用依赖缓存）
cd /opt/aegisops && git pull && docker compose up -d --build --no-deps aegisops

# 修改 .env 后让配置生效
cd /opt/aegisops && docker compose up -d --force-recreate aegisops
cd /opt/minishop && docker compose up -d --force-recreate backend

# 彻底重置 MiniShop 数据库（会清空数据并重新导入 01_schema.sql + 02_data.sql）
cd /opt/minishop && docker compose down -v && docker compose up -d
```

### 2. 常见踩坑与排查对照
| 现象 | 常见原因 | 解决方案 |
| :--- | :--- | :--- |
| `minishop-mysql` 启动报错表不存在 | `sql/` 目录下 `data.sql` 先于 `schema.sql` 执行 | 确保命名为 `01_schema.sql`、`02_data.sql`，执行 `docker compose down -v && docker compose up -d` |
| 拉取 `ghcr.io` 镜像极慢或超时 | 国内直连 GHCR 带宽受限 | 先通过国内镜像源预拉 `mysql:8.0`、`eclipse-temurin:21-jre`、`nginx:1.27-alpine` 复用基础层 |
| 新接入的服务在 Prometheus 里显示 DOWN | 新业务容器未加入 `aegis-net` 或端口/路径写错 | 执行 `docker network inspect aegis-net` 确认容器在网内，或用 `docker exec aegis-ops curl -i <URL>` 测试 |
| 公网访问 `:80` 或 `:8000` 超时 | 云服务器安全组未放行端口或系统开启了 `ufw` | 在云厂商安全组放行 TCP `80/8000/9090`；若启用 ufw 则执行 `ufw allow 80,8000,9090/tcp` |
| AI 诊断变成 `local_expert_fallback` | API Key 余额不足/填错，或推理模型响应超时 | 核对 `.env` 并把 `LLM_TIMEOUT_SECONDS` 调至 `120`，执行 `docker compose up -d --force-recreate aegisops` |
