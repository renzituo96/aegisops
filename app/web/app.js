const appState = {
  selectedIncidentId: null,
  activeCmdTab: "rca",
  showRawPostmortem: false,
  incidents: [],
  auditLogs: [],
  knowledgeItems: [],
  cmdbServices: [],
  telemetry: null,
  systemInfo: null,
  modalType: null,
};

const STATUS_META = {
  open: { label: "新建告警", color: "#38bdf8" },
  diagnosing: { label: "AI 诊断中", color: "#38bdf8" },
  awaiting_approval: { label: "待 L3 审批", color: "#f59e0b" },
  remediating: { label: "自愈执行中", color: "#38bdf8" },
  verifying: { label: "恢复验证中", color: "#38bdf8" },
  resolved: { label: "已闭环", color: "#10b981" },
  failed: { label: "失败/拦截", color: "#f43f5e" },
  rejected: { label: "已拒绝", color: "#f43f5e" },
};

const AUDIT_EVENT_LABELS = {
  incident_created: "新建告警事件",
  alerts_deduplicated: "告警指纹收敛抑制",
  alert_auto_resolved: "告警自动恢复关闭",
  policy_evaluated: "护栏策略判定",
  remediation_started: "启动受控自愈",
  remediation_verified: "自愈恢复验证通过",
  remediation_failed_and_rolled_back: "执行失败并已回滚",
  verification_failed_auto_rollback: "验证未过自动回滚",
  l3_approval_granted: "L3 人工审批通过",
  l3_approval_rejected: "L3 人工拒绝变更",
  postmortem_generated: "生成复盘并沉淀KB",
  notification_sent: "IM 群通知推送成功",
  notification_recorded_console_only: "控制台通知已记录",
  notification_failed: "外部通知推送异常",
  service_onboarded: "接入新业务服务",
  service_removed: "下线移除纳管服务",
  services_auto_discovered: "Docker 标签自动发现",
};

const ROLE_LABELS = {
  gateway: "GW · L2",
  stateless_app: "APP · L2",
  stateful_db: "DB · L3",
};

function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatInlineMarkdown(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
}

function showToast(msg, isError = false) {
  const el = document.getElementById("noc-toast");
  el.textContent = msg;
  el.classList.toggle("err", isError);
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 4000);
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

function updateClock() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  document.getElementById("live-clock").textContent =
    `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function formatShortTime(iso) {
  if (!iso) return "--:--:--";
  const m = iso.match(/T(\d{2}:\d{2}:\d{2})/);
  return m ? m[1] : iso.slice(11, 19);
}

/* ================= 1. HEADER & SYSTEM INFO ================= */
function renderSystemInfo(info, telemetry) {
  const up = telemetry ? telemetry.containers_up : 0;
  const total = telemetry ? telemetry.containers_total : 0;
  const mode = (info.runtime_mode || "local").toUpperCase();
  document.getElementById("hdr-cluster-text").textContent = `${mode} · ${up}/${total} UP`;
  document.getElementById("hdr-llm-text").textContent = `LLM: ${info.llm_model}`;

  const prom = telemetry?.prometheus || { targets_up: 0, targets_total: 0 };
  document.getElementById("hdr-prom-text").textContent =
    prom.targets_total > 0 ? `FILE-SD ${prom.targets_up}/${prom.targets_total} UP` : "FILE-SD 5s";

  const shopBtn = document.getElementById("btn-open-shop");
  if (shopBtn) {
    const entryPort = info.cmdb?.project?.entry_port || 80;
    const host = window.location.hostname || "127.0.0.1";
    shopBtn.href = entryPort === 80 ? `http://${host}/` : `http://${host}:${entryPort}/`;
    const rawLabel = info.cmdb?.project?.entry_label || "业务前台";
    shopBtn.textContent = rawLabel.replace(/^打开\s*/, "");
  }

  const g = info.guardrails || {};
  document.getElementById("guard-actions").textContent = `${(g.whitelisted_actions || []).length} 动作`;
  document.getElementById("guard-cooldown").textContent = `${g.cooldown_seconds || 30}s`;
  document.getElementById("guard-cb").textContent = `${g.circuit_breaker_max_failures || 3}次/15m`;
}

/* ================= 2. KPI RIBBON & DONUT ================= */
function renderMetrics(m) {
  const noise = Number(m.noise_reduction_rate || 0);
  document.getElementById("kpi-noise").textContent = `${noise.toFixed(1)}%`;
  document.getElementById("kpi-noise-sub").textContent = `已抑制 ${m.deduplicated_alerts} / ${m.total_alerts_received} 条`;
  const noiseDash = Math.round((noise / 100) * 120);
  document.getElementById("ring-noise").setAttribute("stroke-dasharray", `${noiseDash} 120`);
  document.getElementById("ring-noise-txt").textContent = `${Math.round(noise)}`;

  document.getElementById("kpi-mttd").innerHTML = `${Number(m.avg_mttd_seconds || 0).toFixed(1)}<span class="kpi-unit">s</span>`;
  document.getElementById("kpi-mttr").innerHTML = `${Number(m.avg_mttr_seconds || 0).toFixed(1)}<span class="kpi-unit">s</span>`;
  document.getElementById("kpi-mttr-sub").textContent = `已闭环 ${m.resolved_incidents} / ${m.total_incidents} 事件`;

  const autoRate = Number(m.auto_remediation_rate || 0);
  document.getElementById("kpi-auto-rate").innerHTML = `${Math.round(autoRate)}<span class="kpi-unit">%</span>`;
  document.getElementById("kpi-auto-sub").textContent = `成功 ${m.auto_remediation_successes} / 尝试 ${m.auto_remediation_attempts}`;
  const autoDash = m.auto_remediation_attempts > 0 ? Math.round((autoRate / 100) * 120) : 120;
  document.getElementById("ring-auto").setAttribute("stroke-dasharray", `${autoDash} 120`);
  document.getElementById("ring-auto-txt").textContent = m.auto_remediation_attempts > 0 ? `${Math.round(autoRate)}` : "OK";

  const pending = Number(m.pending_approvals || 0);
  document.getElementById("kpi-pending").textContent = String(pending);
  document.getElementById("kpi-l3-sub").textContent =
    pending > 0 ? `需人工复核 · 累计拦截 ${m.l3_blocked_count} 次` : `累计拦截高危变更 ${m.l3_blocked_count} 次`;
  const l3Card = document.getElementById("kpi-l3-card");
  l3Card.classList.toggle("l3-alert", pending > 0);
  const ringL3 = document.getElementById("ring-l3");
  const txtL3 = document.getElementById("ring-l3-txt");
  if (pending > 0) {
    ringL3.setAttribute("stroke", "#f59e0b");
    ringL3.setAttribute("stroke-dasharray", "85 120");
    txtL3.textContent = "L3";
    txtL3.setAttribute("fill", "#fcd34d");
  } else {
    ringL3.setAttribute("stroke", "#10b981");
    ringL3.setAttribute("stroke-dasharray", "120 120");
    txtL3.textContent = "0";
    txtL3.setAttribute("fill", "#6ee7b7");
  }

  const dist = m.risk_distribution || { L1: 0, L2: 0, L3: 0 };
  const sum = dist.L1 + dist.L2 + dist.L3;
  const p2 = sum ? Math.round((dist.L2 / sum) * 100) : 0;
  const p3 = sum ? Math.round((dist.L3 / sum) * 100) : 0;
  const p1 = sum ? Math.max(0, 100 - p2 - p3) : 0;
  document.getElementById("dist-l2").textContent = `${p2}% (${dist.L2})`;
  document.getElementById("dist-l3").textContent = `${p3}% (${dist.L3})`;
  document.getElementById("dist-l1").textContent = `${p1}% (${dist.L1})`;

  const C = 207;
  const d2 = sum ? (dist.L2 / sum) * C : 0;
  const d3 = sum ? (dist.L3 / sum) * C : 0;
  const d1 = sum ? (dist.L1 / sum) * C : 0;
  document.getElementById("donut-l2").setAttribute("stroke-dasharray", `${d2.toFixed(1)} ${C}`);
  document.getElementById("donut-l3").setAttribute("stroke-dasharray", `${d3.toFixed(1)} ${C}`);
  document.getElementById("donut-l3").setAttribute("stroke-dashoffset", `${(-d2).toFixed(1)}`);
  document.getElementById("donut-l1").setAttribute("stroke-dasharray", `${d1.toFixed(1)} ${C}`);
  document.getElementById("donut-l1").setAttribute("stroke-dashoffset", `${(-(d2 + d3)).toFixed(1)}`);
}

/* ================= 3. LIVE TELEMETRY CHART & CONTAINERS ================= */
function drawTelemetryChart(series) {
  const canvas = document.getElementById("telemetry-chart");
  if (!canvas || !series || !series.length) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 300;
  const h = 112;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);

  const latencies = series.map((p) => Number(p.latency_ms || 0));
  const errors = series.map((p) => Number(p.error_pct || 0));
  const maxLat = Math.max(500, ...latencies.map((v) => Math.ceil(v / 100) * 100));

  const padL = 34, padR = 8, padT = 8, padB = 16;
  const cw = w - padL - padR;
  const ch = h - padT - padB;

  ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
  ctx.lineWidth = 1;
  ctx.font = "10.5px monospace";
  ctx.fillStyle = "#64748b";
  [0, 0.5, 1].forEach((r) => {
    const y = padT + ch * (1 - r);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(String(Math.round(r * maxLat)), 0, y + 4);
  });

  const plot = (data, ceiling, color, fill) => {
    const step = cw / Math.max(data.length - 1, 1);
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = padL + i * step;
      const y = padT + ch * (1 - Math.min(v, ceiling) / ceiling);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(padL + (data.length - 1) * step, padT + ch);
    ctx.lineTo(padL, padT + ch);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padT, 0, padT + ch);
    grad.addColorStop(0, fill);
    grad.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = grad;
    ctx.fill();
  };

  plot(latencies, maxLat, "#38bdf8", "rgba(56, 189, 248, 0.22)");
  plot(errors, 100, "#f43f5e", "rgba(244, 63, 94, 0.22)");

  const last = series[series.length - 1];
  document.getElementById("chart-live-readout").textContent =
    `${Math.round(last.latency_ms)}ms · ${Number(last.error_pct).toFixed(0)}%`;
}

function renderContainers(telemetry) {
  const containers = telemetry.containers || [];
  document.getElementById("containers-total-mem").textContent = `${telemetry.containers_mem_total_mb || 0} MiB`;
  const box = document.getElementById("container-bars");
  box.innerHTML = containers
    .map((c) => {
      const pct = Math.min(100, Math.round((c.mem_used_mb / Math.max(c.mem_limit_mb, 1)) * 100));
      const color = c.status !== "running" ? "#f43f5e" : pct > 75 ? "#f59e0b" : "#38bdf8";
      const rightText =
        c.status !== "running"
          ? `${c.status.toUpperCase()}`
          : `${c.mem_used_mb.toFixed(1)}M / ${Math.round(c.mem_limit_mb)}M · ${c.cpu_pct}%`;
      return `
        <div>
          <div class="cbar-head">
            <span class="cbar-name">${esc(c.name)}</span>
            <span class="cbar-val tabular">${esc(rightText)}</span>
          </div>
          <div class="cbar-track">
            <div class="cbar-fill" style="width:${c.status !== "running" ? 100 : pct}%;background:${color};"></div>
          </div>
        </div>
      `;
    })
    .join("");

  const hm = telemetry.host_memory || {};
  const availGb = hm.available_mb ? `${(hm.available_mb / 1024).toFixed(2)} GiB` : "--";
  document.getElementById("host-avail-ram").textContent = availGb;
  document.getElementById("host-swap-pct").textContent = `${Number(hm.swap_used_pct || 0).toFixed(1)}%`;
}

/* ================= 4. DYNAMIC 2x3 CMDB TOPOLOGY & MANAGED SERVICES ================= */
function updateTopology(telemetry, incidents, services) {
  const svcs = telemetry?.services_health || {};
  const prom = telemetry?.prometheus || {};
  const pendingL3 = incidents.find((i) => i.status === "awaiting_approval");
  const diagnosing = incidents.find((i) => ["diagnosing", "remediating", "verifying"].includes(i.status));

  const gwSvc = services.find((s) => s.role === "gateway") || services[0];
  const appSvc = services.find((s) => s.role === "stateless_app") || services[1] || gwSvc;
  const dbSvc = services.find((s) => s.role === "stateful_db") || services[2];

  const getHealth = (svc) => {
    if (!svc) return { healthy: true, latency_ms: 0, detail: "未配置" };
    return svcs[svc.name] || { healthy: true, latency_ms: 10, detail: "监控中" };
  };

  const setNode = (prefix, svc, colorDown) => {
    const h = getHealth(svc);
    const ok = h.healthy;
    const col = ok ? "#10b981" : colorDown;
    const textCol = ok ? "#6ee7b7" : colorDown === "#f59e0b" ? "#fcd34d" : "#fda4af";
    const nameEl = document.getElementById(`node-${prefix}-name`);
    const portEl = document.getElementById(`node-${prefix}-port`);
    const subEl = document.getElementById(`node-${prefix}-sub`);
    const box = document.getElementById(`node-${prefix}-box`);
    const dot = document.getElementById(`node-${prefix}-dot`);
    const pulse = document.getElementById(`node-${prefix}-pulse`);
    const stat = document.getElementById(`node-${prefix}-stat`);

    if (svc) {
      if (nameEl) nameEl.textContent = svc.name;
      if (portEl) portEl.textContent = svc.role === "stateful_db" ? "L3 DB" : `:${svc.port || 80}`;
      if (subEl) subEl.textContent = svc.subtitle || svc.role;
    }
    const statText = !svc
      ? "待接入"
      : ok
        ? `${h.detail} · ${Math.round(h.latency_ms)}ms`
        : svc.role === "stateful_db"
          ? "中断 · L3 拦截"
          : "不可达 · DOWN";

    if (box) box.setAttribute("stroke", col);
    if (dot) dot.setAttribute("fill", col);
    if (stat) {
      stat.textContent = statText;
      stat.setAttribute("fill", textCol);
    }
    if (pulse) {
      pulse.setAttribute("stroke", col);
      pulse.setAttribute("opacity", ok ? "0" : "1");
      if (!ok) pulse.classList.add("pulse-ring");
      else if (prefix !== "app") pulse.classList.remove("pulse-ring");
    }
    return ok;
  };

  const gwOk = setNode("web", gwSvc, "#f43f5e");
  const appOk = setNode("app", appSvc, "#f43f5e");
  const dbOk = setNode("db", dbSvc, "#f59e0b");

  const extraCount = Math.max(0, services.length - 3);
  const projName = appState.systemInfo?.cmdb?.project?.name || "生产集群";
  document.getElementById("topo-panel-title").textContent =
    extraCount > 0
      ? `${projName} 生产架构与 AI 自愈拓扑 (+${extraCount} 扩展服务)`
      : `${projName} 生产架构与 AI 自愈闭环拓扑`;

  const promStat = document.getElementById("node-prom-stat");
  const aiStat = document.getElementById("node-ai-stat");
  if (promStat && prom.targets_total > 0) {
    promStat.textContent = `File-SD ${prom.targets_up}/${prom.targets_total} UP`;
  }
  if (aiStat) {
    aiStat.textContent = appState.systemInfo
      ? `${appState.systemInfo.llm_model} · 5 探针`
      : "5 只读探针就绪";
  }

  const remBox = document.getElementById("node-rem-box");
  const remDot = document.getElementById("node-rem-dot");
  const remStat = document.getElementById("node-rem-stat");
  const guardStat = document.getElementById("node-guard-stat");
  const topoLabel = document.getElementById("topo-state-label");
  const guardEdge = document.getElementById("label-guard-edge");
  const healEdge = document.getElementById("label-heal-edge");
  const links = ["link-12", "link-23", "link-65", "link-54", "link-42"].map((id) =>
    document.getElementById(id)
  );

  const anyDbDown = services.some((s) => s.role === "stateful_db" && svcs[s.name] && !svcs[s.name].healthy);
  const downApps = services
    .filter((s) => s.role !== "stateful_db" && svcs[s.name] && !svcs[s.name].healthy)
    .map((s) => s.name);

  if (pendingL3 || !dbOk || anyDbDown) {
    const col = "#f59e0b";
    remBox.setAttribute("stroke", col); remDot.setAttribute("fill", col);
    remStat.textContent = "等待 L3 人工签批"; remStat.setAttribute("fill", "#fcd34d");
    guardStat.textContent = "有状态库强制 L3 拦截"; guardStat.setAttribute("fill", "#fcd34d");
    topoLabel.textContent = "● 核心数据层异常 · L3 审批拦截"; topoLabel.style.color = col;
    guardEdge.textContent = "L3 拦截"; guardEdge.setAttribute("fill", "#fcd34d");
    healEdge.textContent = "待人工审批拉起数据库"; healEdge.setAttribute("fill", "#fcd34d");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  } else if (!appOk || !gwOk || downApps.length > 0 || diagnosing) {
    const col = "#f43f5e";
    remBox.setAttribute("stroke", "#38bdf8"); remDot.setAttribute("fill", "#38bdf8");
    remStat.textContent = "Docker 自动拉起与验活"; remStat.setAttribute("fill", "#7dd3fc");
    guardStat.textContent = "L2 无状态白名单放行"; guardStat.setAttribute("fill", "#7dd3fc");
    topoLabel.textContent = `● 检测到服务异常 (${downApps.join(",") || "处置中"})`; topoLabel.style.color = col;
    guardEdge.textContent = "L2 放行"; guardEdge.setAttribute("fill", "#7dd3fc");
    healEdge.textContent = "自动拉起容器并验活"; healEdge.setAttribute("fill", "#7dd3fc");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  } else {
    const col = "#10b981";
    remBox.setAttribute("stroke", col); remDot.setAttribute("fill", col);
    remStat.textContent = "健康验证正常 · 就绪"; remStat.setAttribute("fill", "#6ee7b7");
    guardStat.textContent = "确定性安全拦截开启"; guardStat.setAttribute("fill", "#6ee7b7");
    topoLabel.textContent = `● 全链路健康运行 (${services.length} 项业务纳管)`; topoLabel.style.color = col;
    guardEdge.textContent = "护栏就绪"; guardEdge.setAttribute("fill", "#6ee7b7");
    healEdge.textContent = "Docker 受控自愈与业务验活"; healEdge.setAttribute("fill", "#6ee7b7");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  }
}

function renderCmdbServicesPanel() {
  const box = document.getElementById("cmdb-service-list");
  const list = appState.cmdbServices || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty-box">暂未纳管业务服务，点击右上角「+ 接入」添加</div>`;
    return;
  }
  box.innerHTML = list
    .map((svc) => {
      const h = svc.live_health || { healthy: true, latency_ms: 0, detail: "File-SD" };
      const dotCol = h.healthy ? "#10b981" : svc.role === "stateful_db" ? "#f59e0b" : "#f43f5e";
      const roleLabel = ROLE_LABELS[svc.role] || svc.role;
      const endpoint =
        svc.probe_type === "tcp"
          ? `${svc.host || svc.container}:${svc.port}`
          : (svc.health_url || "").replace(/^https?:\/\//, "");
      const statusText = h.healthy ? `${h.detail} · ${Math.round(h.latency_ms)}ms` : h.detail || "DOWN";
      return `
        <div class="svc-item">
          <div class="svc-item-top">
            <span class="svc-item-name">
              <span class="dot" style="background:${dotCol};width:6px;height:6px;"></span>
              <span>${esc(svc.name)}</span>
            </span>
            <span class="role-tag role-${esc(svc.role)}">${esc(roleLabel)}</span>
          </div>
          <div class="svc-item-bottom">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:58%;" title="${esc(endpoint)}">${esc(endpoint)}</span>
            <span style="color:${dotCol};flex-shrink:0;">${esc(statusText)}</span>
          </div>
        </div>
      `;
    })
    .join("");
}

/* ================= 5. INCIDENT FEED & COMMAND CONSOLE ================= */
function renderFeed() {
  const box = document.getElementById("live-feed");
  document.getElementById("feed-count").textContent = `${appState.incidents.length} 条事件`;
  if (!appState.incidents.length) {
    box.innerHTML = `<div class="empty-box">当前集群平稳运行，暂无告警事件。</div>`;
    return;
  }

  box.innerHTML = appState.incidents
    .map((inc) => {
      const sel = inc.id === appState.selectedIncidentId ? "selected" : "";
      const st = STATUS_META[inc.status] || { label: inc.status, color: "#94a3b8" };
      const risk = (inc.risk_level || "L1").toUpperCase();
      const rightMeta =
        inc.suppressed_count > 0
          ? `抑制 ${inc.suppressed_count}/${inc.alert_count}`
          : inc.mttr_seconds
            ? `MTTR ${inc.mttr_seconds}s`
            : st.label;
      return `
        <div class="feed-row ${sel}" data-id="${inc.id}">
          <div class="feed-top mono">
            <span class="text-cyan">#${inc.id} ${esc(inc.alertname)}</span>
            <span class="risk-pill risk-${esc(risk)}">${esc(risk)}</span>
          </div>
          <div class="feed-title">${esc(inc.title)}</div>
          <div class="feed-bottom mono">
            <span style="color:${st.color}">● ${esc(st.label)}</span>
            <span class="text-muted">${esc(rightMeta)}</span>
          </div>
        </div>
      `;
    })
    .join("");

  box.querySelectorAll(".feed-row").forEach((el) => {
    el.onclick = () => selectIncident(Number(el.dataset.id));
  });
}

async function selectIncident(id) {
  appState.selectedIncidentId = id;
  renderFeed();
  await loadSelectedIncidentDetail();
}

async function loadSelectedIncidentDetail() {
  const body = document.getElementById("cmd-console-body");
  if (!appState.selectedIncidentId) {
    document.getElementById("cmd-inc-header").textContent = "AI 根因指挥台 · 监控值守中";
    document.getElementById("tab-trace-btn").textContent = "ReAct 工具链";
    body.innerHTML = `<div class="empty-box">所有纳管服务运行正常。一旦 Prometheus 捕获异常告警，AI 将在此实时展示只读诊断轨迹、根因结论与分级处置结果。</div>`;
    return;
  }
  try {
    const inc = await apiFetch(`/api/v1/incidents/${appState.selectedIncidentId}`);
    renderCommandConsole(inc);
  } catch (err) {
    body.innerHTML = `<div class="empty-box">加载事件详情失败：${esc(err.message)}</div>`;
  }
}

function renderCommandConsole(inc) {
  const rca = inc.rca || null;
  const trace = inc.diagnostic_trace || [];
  const actions = inc.actions || [];
  const pendingAction = actions.find((a) => a.status === "pending_approval");
  const latestAction = actions[0] || null;
  const engineLabel = rca?.engine ? ` (${rca.engine})` : "";

  document.getElementById("cmd-inc-header").textContent =
    `AI 根因指挥台 · INC-${String(inc.id).padStart(4, "0")}${engineLabel}`;
  document.getElementById("tab-trace-btn").textContent = `ReAct 工具链 (${trace.length})`;

  const body = document.getElementById("cmd-console-body");

  if (appState.activeCmdTab === "rca") {
    const approvalHtml = pendingAction
      ? `
        <div class="l3-approval-box">
          <div class="l3-approval-top">
            <strong class="text-amber">L3 高危变更审批门禁 · ${esc(pendingAction.action_id)} → ${esc(pendingAction.target)}</strong>
            <span class="l3-diff-pill mono">Action #${pendingAction.id} · 需人工签批</span>
          </div>
          <div style="font-size:12px;color:#cbd5e1;">${esc(pendingAction.policy_reason)}</div>
          <div class="l3-form">
            <input id="inp-operator" class="noc-input mono" value="sre-admin" style="width:115px;" placeholder="审批人" />
            <input id="inp-comment" class="noc-input noc-input-grow" placeholder="填写审批意见（如：确认磁盘与数据卷正常，批准拉起）" />
            <button id="btn-l3-approve" class="noc-btn noc-btn-approve">批准执行并验证</button>
            <button id="btn-l3-reject" class="noc-btn noc-btn-reject">拒绝</button>
          </div>
        </div>
      `
      : "";

    const rcaHtml = rca
      ? `
        <div class="rca-card">
          <div class="rca-card-head mono">
            <span class="text-cyan">AI 根因定位结论</span>
            <span class="text-muted">置信度 ${Math.round((rca.confidence || 0) * 100)}% · MTTD ${inc.mttd_seconds ?? "-"}s · MTTR ${inc.mttr_seconds ?? "-"}s</span>
          </div>
          <div class="rca-title">${esc(rca.root_cause)}</div>
          <div class="evidence-stack mono">
            ${(rca.evidence || []).slice(0, 4).map((e) => `<div class="evidence-row">${esc(e)}</div>`).join("")}
          </div>
        </div>
      `
      : `<div class="rca-card"><div class="text-muted">AI Agent 正在调用只读工具分析根因，请稍候...</div></div>`;

    let bottomHtml = "";
    if (latestAction && (latestAction.execution_output || latestAction.verification_output)) {
      const verifyCls = latestAction.status === "verified" ? "verified" : latestAction.status === "rolled_back" ? "rolled-back" : "";
      bottomHtml = `
        <div class="exec-grid mono">
          <div class="exec-box">
            <div class="exec-box-label">受控自愈执行输出 (${esc(latestAction.action_id)})</div>
            <div>${esc(latestAction.execution_output || latestAction.policy_reason)}</div>
          </div>
          <div class="exec-box ${verifyCls}">
            <div class="exec-box-label">自动健康验证 / 护栏审计</div>
            <div>${esc(latestAction.verification_output || latestAction.rollback_output || latestAction.status)}</div>
          </div>
        </div>
      `;
    } else {
      bottomHtml = `
        <div class="triple-meta mono">
          <div class="meta-tile"><small>推荐白名单动作</small><strong class="text-cyan">${esc(inc.recommended_action || "observe_only")}</strong></div>
          <div class="meta-tile"><small>受影响目标服务</small><strong>${esc(inc.service)}</strong></div>
          <div class="meta-tile"><small>告警收敛统计</small><strong>合并 ${inc.alert_count} / 抑制 ${inc.suppressed_count}</strong></div>
        </div>
      `;
    }

    body.innerHTML = `${approvalHtml}${rcaHtml}${bottomHtml}`;

    if (pendingAction) {
      document.getElementById("btn-l3-approve").onclick = () => submitL3Decision(pendingAction.id, true);
      document.getElementById("btn-l3-reject").onclick = () => submitL3Decision(pendingAction.id, false);
    }
  } else if (appState.activeCmdTab === "trace") {
    if (!trace.length) {
      body.innerHTML = `<div class="empty-box">暂无只读工具调用记录</div>`;
      return;
    }
    body.innerHTML = `
      <div class="trace-grid mono">
        ${trace
          .map(
            (s) => `
            <div class="trace-card">
              <div class="trace-top">
                <span class="trace-tool">0${s.step} · ${esc(s.tool)}</span>
                <span class="trace-ms tabular">${s.duration_ms || 0} ms</span>
              </div>
              <div class="trace-summary">${esc(s.summary)}</div>
            </div>
          `
          )
          .join("")}
      </div>
    `;
  } else {
    const md = inc.postmortem_md || "事件尚未闭环，完成处置后将自动生成标准 Postmortem 故障复盘报告。";
    const renderedHtml = renderSimpleMarkdown(md);
    body.innerHTML = `
      <div class="pm-box">
        <div class="pm-head">
          <strong style="color:#f8fafc;">故障复盘报告 (Postmortem) — INC-${String(inc.id).padStart(4, "0")}</strong>
          <div style="display:flex;gap:6px;">
            <button id="btn-toggle-pm" class="noc-btn">${appState.showRawPostmortem ? "查看排版版" : "查看源码"}</button>
            <button id="btn-copy-pm" class="noc-btn">复制 Markdown</button>
          </div>
        </div>
        <div class="pm-meta-grid mono">
          <div class="meta-tile"><small>告警规则</small><strong>${esc(inc.alertname)}</strong></div>
          <div class="meta-tile"><small>风险分级</small><strong class="text-cyan">${esc(inc.risk_level || "L1")}</strong></div>
          <div class="meta-tile"><small>MTTD</small><strong>${inc.mttd_seconds ?? "-"}s</strong></div>
          <div class="meta-tile"><small>MTTR</small><strong class="text-green">${inc.mttr_seconds ?? "-"}s</strong></div>
        </div>
        ${appState.showRawPostmortem ? `<pre class="pm-pre mono">${esc(md)}</pre>` : `<div class="pm-rendered">${renderedHtml}</div>`}
      </div>
    `;
    document.getElementById("btn-toggle-pm").onclick = () => {
      appState.showRawPostmortem = !appState.showRawPostmortem;
      renderCommandConsole(inc);
    };
    document.getElementById("btn-copy-pm").onclick = async () => {
      try {
        await navigator.clipboard.writeText(md);
        showToast("已复制复盘报告 Markdown 到剪贴板");
      } catch {
        showToast("当前浏览器限制剪贴板访问，请切换源码手动复制", true);
      }
    };
  }
}

function renderSimpleMarkdown(md) {
  const lines = String(md).split("\n");
  const out = [];
  let inList = false;
  const closeList = () => {
    if (inList) { out.push("</ul>"); inList = false; }
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("|")) continue;
    if (line.startsWith("## 1. 故障概览")) continue;
    if (line.startsWith("## ") || line.startsWith("### ")) {
      closeList();
      out.push(`<h5>${formatInlineMarkdown(line.replace(/^#+\s*/, ""))}</h5>`);
    } else if (line.startsWith("# ")) {
      continue;
    } else if (line.startsWith("- [ ] ")) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li><label style="display:flex;gap:6px;align-items:center;"><input type="checkbox" style="accent-color:#38bdf8;" /><span>${formatInlineMarkdown(line.slice(6))}</span></label></li>`);
    } else if (line.startsWith("- ") || /^\d+\.\s/.test(line)) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${formatInlineMarkdown(line.replace(/^(-|\d+\.)\s*/, ""))}</li>`);
    } else {
      closeList();
      out.push(`<p>${formatInlineMarkdown(line)}</p>`);
    }
  }
  closeList();
  return out.join("");
}

/* ================= 6. AUDIT STREAM & MODALS (SERVICES / KB / AUDIT) ================= */
function renderMiniAudit() {
  const box = document.getElementById("mini-audit");
  const items = appState.auditLogs.slice(0, 6);
  if (!items.length) {
    box.innerHTML = `<div class="empty-box">暂无安全审计流水</div>`;
    return;
  }
  box.innerHTML = items
    .map((row) => {
      const rl = row.risk_level || "SYS";
      const color = rl === "L3" ? "#f59e0b" : rl === "L2" ? "#10b981" : rl === "L1" ? "#38bdf8" : "#94a3b8";
      const incTag = row.incident_id ? `#${row.incident_id} ` : "";
      const label = AUDIT_EVENT_LABELS[row.event_type] || row.event_type;
      const summary = `${incTag}${label} (${row.actor})`;
      return `
        <div class="audit-line">
          <span class="audit-ts">${esc(formatShortTime(row.created_at))}</span>
          <span class="audit-tag" style="color:${color}">${esc(rl)}</span>
          <span class="audit-msg" title="${esc(JSON.stringify(row.detail))}">${esc(summary)}</span>
        </div>
      `;
    })
    .join("");
}

function openModal(type) {
  appState.modalType = type;
  const backdrop = document.getElementById("modal-backdrop");
  const search = document.getElementById("modal-search");
  search.value = "";
  search.classList.toggle("hidden", type === "services");
  renderModalContent("");
  backdrop.classList.remove("hidden");
}

function renderModalContent(filterText) {
  const kw = filterText.trim().toLowerCase();
  const titleEl = document.getElementById("modal-title");
  const bodyEl = document.getElementById("modal-body");

  if (appState.modalType === "services") {
    titleEl.textContent = `零脚本业务纳管与 CMDB 管理 (${appState.cmdbServices.length} 项在管)`;
    bodyEl.innerHTML = `
      <form id="form-onboard" class="onboard-form">
        <div class="form-field">
          <label>服务名 / 容器名 *</label>
          <input id="f-name" class="noc-input mono" required placeholder="例如 pay-service 或 pay-redis" />
        </div>
        <div class="form-field">
          <label>服务角色（自动决定安全护栏级别）*</label>
          <select id="f-role" class="noc-input">
            <option value="stateless_app">无状态应用 (stateless_app → L2 自动自愈)</option>
            <option value="gateway">前端 / 网关代理 (gateway → L2 自动自愈)</option>
            <option value="stateful_db">有状态数据库/缓存 (stateful_db → L3 强制人工审批)</option>
          </select>
        </div>
        <div class="form-field full">
          <label>探活地址 *（HTTP 填 URL，TCP 填 主机:端口 — 自动同步 Prometheus File-SD）</label>
          <input id="f-target" class="noc-input mono" required placeholder="HTTP: http://pay-service:8090/health   或   TCP: pay-redis:6379" />
        </div>
        <div class="form-field">
          <label>响应正文关键字校验（可选，防假活）</label>
          <input id="f-keyword" class="noc-input mono" placeholder='例如 ok 或 "code":200' />
        </div>
        <div class="form-field">
          <label>服务说明（可选）</label>
          <input id="f-subtitle" class="noc-input" placeholder="例如 Go 支付微服务 / Redis 7 缓存" />
        </div>
        <div class="form-actions">
          <button type="button" id="btn-modal-discover" class="noc-btn">扫描 Docker Label 自动发现</button>
          <button type="submit" id="btn-submit-service" class="noc-btn noc-btn-approve">保存并自动接入 Prometheus (5s 生效)</button>
        </div>
      </form>

      <div class="label-tip mono">
        <div><strong>零配置方式二（Docker Label 自动发现）：</strong>新业务容器加入 <code>aegis-net</code> 并加上 3 行标签即可免点界面自动纳管：</div>
        <div style="margin-top:4px;color:#7dd3fc;">aegis.enable=true &nbsp;|&nbsp; aegis.role=stateless_app &nbsp;|&nbsp; aegis.health=http://服务名:端口/health</div>
      </div>

      <div style="font-size:12px;color:#94a3b8;margin-top:4px;">当前 CMDB 已纳管服务清单</div>
      ${appState.cmdbServices
        .map((svc) => {
          const ep = svc.probe_type === "tcp" ? `${svc.host || svc.container}:${svc.port}` : svc.health_url;
          return `
            <div class="modal-item mono" style="display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:11.5px;">
              <div>
                <div style="display:flex;align-items:center;gap:8px;">
                  <strong style="color:#f8fafc;">${esc(svc.name)}</strong>
                  <span class="role-tag role-${esc(svc.role)}">${esc(ROLE_LABELS[svc.role] || svc.role)}</span>
                  <span class="text-muted">${esc(svc.subtitle || "")}</span>
                </div>
                <div class="text-cyan" style="margin-top:3px;">${esc(ep)} ${svc.expect_keyword ? `· keyword=${esc(svc.expect_keyword)}` : ""}</div>
              </div>
              <button class="noc-btn noc-btn-reject btn-remove-svc" data-name="${esc(svc.name)}">下线移除</button>
            </div>
          `;
        })
        .join("")}
    `;

    document.getElementById("form-onboard").onsubmit = async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-submit-service");
      btn.disabled = true;
      try {
        const payload = {
          name: document.getElementById("f-name").value.trim(),
          role: document.getElementById("f-role").value,
          target: document.getElementById("f-target").value.trim(),
          expect_keyword: document.getElementById("f-keyword").value.trim(),
          subtitle: document.getElementById("f-subtitle").value.trim(),
        };
        await apiFetch("/api/v1/services", { method: "POST", body: JSON.stringify(payload) });
        showToast(`已接入 [${payload.name}]：CMDB、Prometheus File-SD 与默认 SOP 已自动生效`);
        await refreshAll();
        renderModalContent("");
      } catch (err) {
        showToast(`接入失败：${err.message}`, true);
      } finally {
        btn.disabled = false;
      }
    };

    document.getElementById("btn-modal-discover").onclick = () => runDockerDiscovery(true);

    bodyEl.querySelectorAll(".btn-remove-svc").forEach((btn) => {
      btn.onclick = async () => {
        const svcName = btn.dataset.name;
        if (!confirm(`确认从 CMDB 与 Prometheus 监控中移除服务 [${svcName}]？`)) return;
        try {
          await apiFetch(`/api/v1/services/${encodeURIComponent(svcName)}`, { method: "DELETE" });
          showToast(`已从监控与 CMDB 中移除 [${svcName}]`);
          await refreshAll();
          renderModalContent("");
        } catch (err) {
          showToast(`移除失败：${err.message}`, true);
        }
      };
    });
    return;
  }

  if (appState.modalType === "kb") {
    titleEl.textContent = `Runbook 运维知识库与历史复盘沉淀 (${appState.knowledgeItems.length})`;
    const items = appState.knowledgeItems.filter(
      (k) => !kw || JSON.stringify(k).toLowerCase().includes(kw)
    );
    bodyEl.innerHTML = items.length
      ? items
          .map(
            (kb) => `
            <div class="modal-item">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;">
                <strong style="color:#f8fafc;">${esc(kb.title)}</strong>
                <span class="risk-pill risk-${esc(kb.risk_level || "L1")} mono">${esc(kb.risk_level || "L1")}</span>
              </div>
              <div class="mono text-cyan" style="font-size:11px;margin-bottom:6px;">
                ID: ${esc(kb.id)} · action: ${esc(kb.remediation_action_id)} · 来源: ${esc(kb.source)}
              </div>
              <div style="font-size:12px;color:#94a3b8;white-space:pre-wrap;">${esc((kb.sop_markdown || "").trim())}</div>
            </div>
          `
          )
          .join("")
      : `<div class="empty-box">未检索到匹配的知识库条目</div>`;
  } else {
    titleEl.textContent = `全链路安全审计日志 (${appState.auditLogs.length})`;
    const items = appState.auditLogs.filter(
      (a) => !kw || JSON.stringify(a).toLowerCase().includes(kw)
    );
    bodyEl.innerHTML = items.length
      ? items
          .map(
            (a) => `
            <div class="modal-item mono" style="font-size:11.5px;">
              <div style="display:flex;justify-content:space-between;gap:8px;margin-bottom:4px;">
                <span class="text-cyan">${a.incident_id ? `INC-#${a.incident_id}` : "SYSTEM"} · ${esc(a.actor)} · ${esc(AUDIT_EVENT_LABELS[a.event_type] || a.event_type)}</span>
                <span class="text-muted">${esc(a.created_at.replace("T", " ").slice(0, 19))}</span>
              </div>
              <div style="color:#cbd5e1;word-break:break-all;">${esc(JSON.stringify(a.detail))}</div>
            </div>
          `
          )
          .join("")
      : `<div class="empty-box">未检索到匹配的审计记录</div>`;
  }
}

/* ================= 7. ACTIONS (L3 APPROVAL & AUTO-DISCOVERY) ================= */
async function runDockerDiscovery(refreshModal = false) {
  try {
    const res = await apiFetch("/api/v1/services/discover", { method: "POST" });
    if (res.discovered && res.discovered.length > 0) {
      showToast(`自动发现并纳管新服务：${res.discovered.join(", ")}`);
    } else {
      showToast("扫描完成：未发现新的带 aegis.enable=true 标签的容器");
    }
    await refreshAll();
    if (refreshModal && appState.modalType === "services") renderModalContent("");
  } catch (err) {
    showToast(`自动发现失败：${err.message}`, true);
  }
}

async function submitL3Decision(actionId, approved) {
  const operator = document.getElementById("inp-operator")?.value?.trim() || "sre-admin";
  const comment = document.getElementById("inp-comment")?.value?.trim() || "";
  try {
    showToast(approved ? "正在执行 L3 审批变更并做健康验证..." : "正在记录审批拒绝...");
    const res = await apiFetch(`/api/v1/approvals/${actionId}/decision`, {
      method: "POST",
      body: JSON.stringify({ approved, operator, comment }),
    });
    if (res.incident?.id) appState.selectedIncidentId = res.incident.id;
    showToast(approved ? "L3 高危变更已批准执行并通过健康验证！" : "已拒绝该高危变更并留存审计日志");
    await refreshAll();
  } catch (err) {
    showToast(`审批提交失败：${err.message}`, true);
  }
}

/* ================= 8. REFRESH LOOP & BINDINGS ================= */
async function refreshAll() {
  try {
    const [info, metrics, telemetry, svcRes, incRes, auditRes, kbRes] = await Promise.all([
      apiFetch("/api/v1/system/info"),
      apiFetch("/api/v1/dashboard/metrics"),
      apiFetch("/api/v1/telemetry/live"),
      apiFetch("/api/v1/services"),
      apiFetch("/api/v1/incidents?limit=40"),
      apiFetch("/api/v1/audit?limit=80"),
      apiFetch("/api/v1/knowledge"),
    ]);

    appState.systemInfo = info;
    appState.telemetry = telemetry;
    appState.cmdbServices = svcRes.items || [];
    appState.incidents = incRes.items || [];
    appState.auditLogs = auditRes.items || [];
    appState.knowledgeItems = kbRes.items || [];

    document.getElementById("kb-count-badge").textContent = String(appState.knowledgeItems.length);
    renderSystemInfo(info, telemetry);
    renderMetrics(metrics);
    drawTelemetryChart(telemetry.series || []);
    renderContainers(telemetry);
    updateTopology(telemetry, appState.incidents, appState.cmdbServices);
    renderCmdbServicesPanel();

    if (!appState.selectedIncidentId && appState.incidents.length > 0) {
      appState.selectedIncidentId = appState.incidents[0].id;
    } else if (
      appState.selectedIncidentId &&
      !appState.incidents.some((i) => i.id === appState.selectedIncidentId)
    ) {
      appState.selectedIncidentId = appState.incidents[0]?.id || null;
    }

    renderFeed();
    await loadSelectedIncidentDetail();
    renderMiniAudit();
  } catch (err) {
    console.error("refresh error", err);
  }
}

function bindEvents() {
  document.querySelectorAll(".cmd-tab").forEach((btn) => {
    btn.onclick = () => {
      appState.activeCmdTab = btn.dataset.ctab;
      document.querySelectorAll(".cmd-tab").forEach((b) => b.classList.toggle("active", b === btn));
      loadSelectedIncidentDetail();
    };
  });

  document.getElementById("btn-open-services").onclick = () => openModal("services");
  document.getElementById("btn-add-inline").onclick = () => openModal("services");
  document.getElementById("btn-discover-inline").onclick = () => runDockerDiscovery(false);
  document.getElementById("btn-open-kb").onclick = () => openModal("kb");
  document.getElementById("btn-open-audit").onclick = () => openModal("audit");
  document.getElementById("btn-close-modal").onclick = () => {
    document.getElementById("modal-backdrop").classList.add("hidden");
  };
  document.getElementById("modal-backdrop").onclick = (e) => {
    if (e.target.id === "modal-backdrop") {
      document.getElementById("modal-backdrop").classList.add("hidden");
    }
  };
  document.getElementById("modal-search").oninput = (e) => renderModalContent(e.target.value);

  window.addEventListener("resize", () => {
    if (appState.telemetry?.series) drawTelemetryChart(appState.telemetry.series);
  });
}

bindEvents();
updateClock();
setInterval(updateClock, 1000);
refreshAll();
setInterval(refreshAll, 5000);
