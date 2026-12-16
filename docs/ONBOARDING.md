# 🔌 企业存量业务系统非侵入接入指南（以 MiniShop 电商为例）

在真实生产环境中，业务系统（Java / Go / Node / Python 等）通常已独立运行。**AegisOps** 采用 **「业务零代码侵入 + 轻量 CMDB (`infra/services.yaml`) 配置驱动」** 模式，只需 4 步即可把任意存量公司项目纳管进全自动监控、AI 根因分析与分级自愈闭环，**无需修改业务项目源码，也无需改动 AegisOps 平台代码**。

---

## 接入总览（以 `MiniShop` Spring Boot + Vue3 + MySQL 为例）

| 层次 | 业务侧改动 | AegisOps 运维侧配置 |
| :--- | :--- | :--- |
| **1. 网络互通** | 业务容器额外挂入共享网络 `aegis-net`（零代码改动） | 确保 `docker network create aegis-net` 已创建 |
| **2. 黑盒/白盒采集** | 无需改动（若业务已有 `/actuator/prometheus` 可直接追加采集） | 在 `infra/blackbox/blackbox.yml` 与 `infra/prometheus/prometheus.yml` 配置探活 URL/TCP 与告警规则 |
| **3. 服务档案注册** | 无 | 在 `infra/services.yaml` 声明服务名、容器名、角色（`gateway` / `stateless_app` / `stateful_db`）和健康校验 |
| **4. 经验 SOP 沉淀** | 无 | 在 `knowledge/` 新增对应业务的 YAML Runbook，RAG 自动加载生效 |

---

## 第 1 步：业务侧零侵入挂入共享观测网络

保持业务系统独立目录（例如 `/opt/minishop`）和独立生命周期。仅在业务 `docker-compose.yml` 中声明外部网络 `aegis-net` 并挂给需要纳管的容器：

```yaml
services:
  mysql:
    container_name: minishop-mysql
    networks: [minishop-net, aegis-net]
  backend:
    container_name: minishop-backend
    networks: [minishop-net, aegis-net]
  web:
    container_name: minishop-web
    networks: [minishop-net, aegis-net]

networks:
  minishop-net:
    driver: bridge
  aegis-net:
    external: true
```

启动前先在宿主机创建一次共享网络：`docker network create aegis-net`。

---

## 第 2 步：在 `infra/services.yaml` 登记轻量 CMDB 服务档案

```yaml
project:
  name: MiniShop
  display_name: "MiniShop 真实电商系统"
  entry_port: 80
  entry_label: "打开 MiniShop 商城"

services:
  - name: minishop-web
    container: minishop-web
    role: gateway                 # 网关层 -> 允许 L2 自动重启恢复
    probe_type: http
    health_url: http://minishop-web:80/
    expect_keyword: "<html"
    upstream: minishop-backend

  - name: minishop-backend
    container: minishop-backend
    role: stateless_app           # 无状态应用 -> 允许 L2 自动重启 + 业务正文校验
    probe_type: http
    health_url: http://minishop-backend:8080/api/categories/tree
    expect_keyword: '"code":200'
    upstream: minishop-mysql

  - name: minishop-mysql
    container: minishop-mysql
    role: stateful_db             # 有状态数据库 -> PolicyGuard 自动强制提级为 L3 人工审批！
    probe_type: tcp
    host: minishop-mysql
    port: 3306
```

**关键安全机制**：
- 任何在 CMDB 中标记为 `role: stateful_db` 的有状态组件（如 MySQL / PostgreSQL / Redis），无论大模型建议什么动作，都会被 `PolicyGuard` **强制拦截提级为 L3 人工审批**，从机制上杜绝 AI 擅自重启数据库的风险。

---

## 第 3 步：配置 Blackbox 拨测与 Prometheus 告警规则

1. 在 `infra/blackbox/blackbox.yml` 定义业务级拨测模块（例如校验 Spring Boot JSON 返回 `"code":200`）；
2. 在 `infra/prometheus/prometheus.yml` 添加各服务的探测 Job；
3. 在 `infra/prometheus/alert_rules.yml` 编写对应 `probe_success == 0` 或延迟超阈值的告警规则，由 Alertmanager 自动推送至 `http://aegisops:8000/api/v1/alerts/webhook`。

---

## 第 4 步：补充业务 Runbook SOP 与上线验收

1. 在 `knowledge/` 下新增 YAML SOP（参考 `rb_minishop_backend_down.yaml`、`rb_minishop_mysql_down.yaml`），无需重启即可通过知识库接口刷新加载。
2. 验收检查项：
   - Prometheus `Targets` 页面确认所有新增业务探针为 `UP`；
   - AegisOps 大屏自动显示新接入业务的 6 节点拓扑、容器内存水位和实时接口延迟曲线；
   - 执行一次可控停服演练（先测无状态应用 L2 自动拉起，再测数据库 L3 拦截审批），验证全链路自愈与复盘报告生成。
