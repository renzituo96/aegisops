const state = {
  selectedIncidentId: null,
  activeTab: "rca",
  showRawPm: false,
  incidents: [],
  auditLogs: [],
  kbItems: [],
  services: [],
  telemetry: null,
  info: null,
  modalType: null,
};

const STATUS_META = {
  open: { label: "新告警", color: "#38bdf8" },
  diagnosing: { label: "AI 诊断中", color: "#38bdf8" },
  awaiting_approval: { label: "待人工审批", color: "#f59e0b" },
  remediating: { label: "正在修复", color: "#38bdf8" },
  verifying: { label: "恢复验证中", color: "#38bdf8" },
  resolved: { label: "已解决", color: "#10b981" },
  failed: { label: "处理失败", color: "#f43f5e" },
  rejected: { label: "已拒绝", color: "#f43f5e" },
};

const ACTION_LABELS = {
  observe_only: "仅记录观察（无需操作）",
  restart_service: "重启异常服务",
  restart_database: "恢复/重启数据库",
  clean_expired_logs: "清理过期大日志",
  clear_upstream_fault: "释放阻塞连接池",
  rollback_release: "回滚至上一稳定版本",
  scale_service: "调整服务实例数",
};

const AUDIT_LABELS = {
  incident_created: "发现异常事件",
  alerts_deduplicated: "合并重复告警",
  alert_auto_resolved: "服务恢复自动关闭",
  policy_evaluated: "审批模式判定",
  remediation_started: "开始执行修复",
  remediation_verified: "修复并验证通过",
  remediation_failed_and_rolled_back: "执行失败已回滚",
  verification_failed_auto_rollback: "验证未过已回滚",
  l3_approval_granted: "人工批准执行",
  l3_approval_rejected: "人工拒绝操作",
  postmortem_generated: "生成复盘总结",
  notification_sent: "已发送群通知",
  notification_recorded_console_only: "记录页面通知",
  notification_failed: "外部通知发送失败",
  service_onboarded: "接入新服务",
  service_removed: "移除服务",
};

const isManualRole = (r) => r === "manual" || r === "stateful_db";
const isManualRisk = (r) => String(r || "").toUpperCase() === "L3";
const roleLabel = (r) => (isManualRole(r) ? "人工审批" : "AI 自动");
const roleClass = (r) => (isManualRole(r) ? "manual" : "auto");

function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtInlineMd(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
}

function showToast(msg, isErr = false) {
  const el = document.getElementById("noc-toast");
  el.textContent = msg;
  el.classList.toggle("err", isErr);
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 3800);
}

async function apiFetch(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || `请求失败 (${resp.status})`);
  return data;
}

function updateClock() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  document.getElementById("live-clock").textContent =
    `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function shortTime(iso) {
  if (!iso) return "--:--:--";
  const m = iso.match(/T(\d{2}:\d{2}:\d{2})/);
  return m ? m[1] : iso.slice(11, 19);
}

function shortenEvidence(text) {
  const s = String(text || "").trim();
  return s.length > 110 ? `${s.slice(0, 108)}…` : s;
}

/* ================= 1. 顶部状态栏 ================= */
function renderHeader(info, tel) {
  const up = tel?.containers_up || 0;
  const total = tel?.containers_total || 0;
  document.getElementById("hdr-cluster-text").textContent = `服务 ${up}/${total} 正常`;
  document.getElementById("hdr-llm-text").textContent = `AI: ${info.llm_model}`;

  const prom = tel?.prometheus || { targets_up: 0, targets_total: 0 };
  document.getElementById("hdr-prom-text").textContent =
    prom.targets_total > 0 ? `探针 ${prom.targets_up}/${prom.targets_total} 正常` : "探针运行中";

  const shopBtn = document.getElementById("btn-open-shop");
  if (shopBtn) {
    const port = info.cmdb?.project?.entry_port || 80;
    const host = window.location.hostname || "127.0.0.1";
    shopBtn.href = port === 80 ? `http://${host}/` : `http://${host}:${port}/`;
    shopBtn.textContent = info.cmdb?.project?.entry_label || "打开商城";
  }
}

/* ================= 2. 顶部指标卡与审批分布 ================= */
function renderMetrics(m) {
  const noise = Number(m.noise_reduction_rate || 0);
  document.getElementById("kpi-noise").textContent = `${noise.toFixed(1)}%`;
  document.getElementById("kpi-noise-sub").textContent =
    `已过滤 ${m.deduplicated_alerts} / ${m.total_alerts_received} 条重复告警`;
  document.getElementById("ring-noise").setAttribute("stroke-dasharray", `${Math.round((noise / 100) * 120)} 120`);
  document.getElementById("ring-noise-txt").textContent = `${Math.round(noise)}`;

  document.getElementById("kpi-mttd").innerHTML = `${Number(m.avg_mttd_seconds || 0).toFixed(1)}<span class="kpi-unit">s</span>`;
  document.getElementById("kpi-mttr").innerHTML = `${Number(m.avg_mttr_seconds || 0).toFixed(1)}<span class="kpi-unit">s</span>`;
  document.getElementById("kpi-mttr-sub").textContent = `已解决 ${m.resolved_incidents} / ${m.total_incidents} 起`;

  const autoRate = Number(m.auto_remediation_rate || 0);
  document.getElementById("kpi-auto-rate").innerHTML = `${Math.round(autoRate)}<span class="kpi-unit">%</span>`;
  document.getElementById("kpi-auto-sub").textContent =
    `成功 ${m.auto_remediation_successes} / 尝试 ${m.auto_remediation_attempts} 次`;
  const autoDash = m.auto_remediation_attempts > 0 ? Math.round((autoRate / 100) * 120) : 120;
  document.getElementById("ring-auto").setAttribute("stroke-dasharray", `${autoDash} 120`);
  document.getElementById("ring-auto-txt").textContent =
    m.auto_remediation_attempts > 0 ? `${Math.round(autoRate)}` : "OK";

  const pending = Number(m.pending_approvals || 0);
  document.getElementById("kpi-pending").textContent = String(pending);
  document.getElementById("kpi-l3-sub").textContent =
    pending > 0 ? `请及时审批 · 累计拦截 ${m.l3_blocked_count} 次` : `累计拦截人工确认 ${m.l3_blocked_count} 次`;
  document.getElementById("kpi-l3-card").classList.toggle("l3-alert", pending > 0);
  const ring = document.getElementById("ring-l3");
  const txt = document.getElementById("ring-l3-txt");
  ring.setAttribute("stroke", pending > 0 ? "#f59e0b" : "#10b981");
  ring.setAttribute("stroke-dasharray", pending > 0 ? "85 120" : "120 120");
  txt.textContent = pending > 0 ? String(pending) : "0";
  txt.setAttribute("fill", pending > 0 ? "#fcd34d" : "#6ee7b7");

  // 合并为 2 类展示：AI 自动审批 (L1+L2) vs 人工审批 (L3)
  const dist = m.risk_distribution || { L1: 0, L2: 0, L3: 0 };
  const autoCount = (dist.L1 || 0) + (dist.L2 || 0);
  const manualCount = dist.L3 || 0;
  const total = autoCount + manualCount;
  const pAuto = total ? Math.round((autoCount / total) * 100) : 0;
  const pManual = total ? 100 - pAuto : 0;
  document.getElementById("dist-auto").textContent = `${pAuto}% (${autoCount})`;
  document.getElementById("dist-manual").textContent = `${pManual}% (${manualCount})`;

  const C = 207;
  const dAuto = total ? (autoCount / total) * C : 0;
  const dManual = total ? (manualCount / total) * C : 0;
  document.getElementById("donut-auto").setAttribute("stroke-dasharray", `${dAuto.toFixed(1)} ${C}`);
  document.getElementById("donut-manual").setAttribute("stroke-dasharray", `${dManual.toFixed(1)} ${C}`);
  document.getElementById("donut-manual").setAttribute("stroke-dashoffset", `${(-dAuto).toFixed(1)}`);
}

/* ================= 3. 实时曲线与容器资源 ================= */
function drawChart(series) {
  const canvas = document.getElementById("telemetry-chart");
  if (!canvas || !series?.length) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 300;
  const h = 112;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);

  const lats = series.map((p) => Number(p.latency_ms || 0));
  const errs = series.map((p) => Number(p.error_pct || 0));
  const maxLat = Math.max(500, ...lats.map((v) => Math.ceil(v / 100) * 100));
  const padL = 34, padR = 8, padT = 8, padB = 16;
  const cw = w - padL - padR;
  const ch = h - padT - padB;

  ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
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

  const plot = (data, maxVal, color, fill) => {
    const step = cw / Math.max(data.length - 1, 1);
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = padL + i * step;
      const y = padT + ch * (1 - Math.min(v, maxVal) / maxVal);
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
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

  plot(lats, maxLat, "#38bdf8", "rgba(56, 189, 248, 0.22)");
  plot(errs, 100, "#f43f5e", "rgba(244, 63, 94, 0.22)");

  const last = series[series.length - 1];
  document.getElementById("chart-live-readout").textContent =
    `${Math.round(last.latency_ms)}ms · ${Number(last.error_pct).toFixed(0)}%`;
}

function renderContainers(tel) {
  const list = tel.containers || [];
  document.getElementById("containers-total-mem").textContent = `${tel.containers_mem_total_mb || 0} MiB`;
  document.getElementById("container-bars").innerHTML = list
    .map((c) => {
      const pct = Math.min(100, Math.round((c.mem_used_mb / Math.max(c.mem_limit_mb, 1)) * 100));
      const color = c.status !== "running" ? "#f43f5e" : pct > 75 ? "#f59e0b" : "#38bdf8";
      const val = c.status !== "running" ? "已停止" : `${c.mem_used_mb.toFixed(1)}M / ${Math.round(c.mem_limit_mb)}M`;
      return `
        <div>
          <div class="cbar-head">
            <span class="cbar-name">${esc(c.name)}</span>
            <span class="cbar-val tabular">${esc(val)}</span>
          </div>
          <div class="cbar-track">
            <div class="cbar-fill" style="width:${c.status !== "running" ? 100 : pct}%;background:${color};"></div>
          </div>
        </div>
      `;
    })
    .join("");

  const hm = tel.host_memory || {};
  document.getElementById("host-avail-ram").textContent = hm.available_mb
    ? `${(hm.available_mb / 1024).toFixed(2)} GiB`
    : "--";
  document.getElementById("host-swap-pct").textContent = `${Number(hm.swap_used_pct || 0).toFixed(1)}%`;
}

/* ================= 4. 动态拓扑与已接入服务 ================= */
function updateTopology(tel, incidents, services) {
  const hMap = tel?.services_health || {};
  const prom = tel?.prometheus || {};
  const pendingManual = incidents.find((i) => i.status === "awaiting_approval");
  const busy = incidents.find((i) => ["diagnosing", "remediating", "verifying"].includes(i.status));

  const autoSvcs = services.filter((s) => !isManualRole(s.role));
  const manualSvcs = services.filter((s) => isManualRole(s.role));
  const slot1 = autoSvcs[0] || services[0];
  const slot2 = autoSvcs[1] || services[1] || slot1;
  const slot3 = manualSvcs[0] || services[2];

  const paintNode = (prefix, svc) => {
    const h = svc ? hMap[svc.name] || { healthy: true, latency_ms: 0 } : { healthy: true, latency_ms: 0 };
    const manual = svc && isManualRole(svc.role);
    const ok = h.healthy;
    const col = ok ? "#10b981" : manual ? "#f59e0b" : "#f43f5e";
    const textCol = ok ? "#6ee7b7" : manual ? "#fcd34d" : "#fda4af";

    if (svc) {
      document.getElementById(`node-${prefix}-name`).textContent = svc.name;
      const rEl = document.getElementById(`node-${prefix}-role`);
      rEl.textContent = roleLabel(svc.role);
      rEl.setAttribute("fill", manual ? "#fcd34d" : "#6ee7b7");
      document.getElementById(`node-${prefix}-sub`).textContent = svc.subtitle || roleLabel(svc.role);
    }

    const statEl = document.getElementById(`node-${prefix}-stat`);
    statEl.textContent = !svc
      ? "未接入"
      : ok
        ? `正常 · ${Math.round(h.latency_ms)}ms`
        : manual
          ? "异常 · 待人工审批"
          : "异常 · AI 修复中";
    statEl.setAttribute("fill", textCol);
    document.getElementById(`node-${prefix}-box`).setAttribute("stroke", col);
    document.getElementById(`node-${prefix}-dot`).setAttribute("fill", col);
    const pulse = document.getElementById(`node-${prefix}-pulse`);
    pulse.setAttribute("stroke", col);
    pulse.setAttribute("opacity", ok ? "0" : "1");
    if (!ok) pulse.classList.add("pulse-ring");
    else if (prefix !== "app") pulse.classList.remove("pulse-ring");
    return ok;
  };

  const ok1 = paintNode("web", slot1);
  const ok2 = paintNode("app", slot2);
  const ok3 = paintNode("db", slot3);

  const proj = state.info?.cmdb?.project?.display_name || "业务系统";
  const extra = Math.max(0, services.length - 3);
  document.getElementById("topo-panel-title").textContent =
    extra > 0 ? `${proj} 服务状态与智能处理闭环 (+${extra} 项)` : `${proj} 服务状态与智能处理闭环`;
  if (prom.targets_total > 0) {
    document.getElementById("node-prom-stat").textContent = `探针 ${prom.targets_up}/${prom.targets_total} 正常`;
  }
  if (state.info) {
    document.getElementById("node-ai-stat").textContent = `${state.info.llm_model}`;
  }

  const anyManualDown = services.some((s) => isManualRole(s.role) && hMap[s.name] && !hMap[s.name].healthy);
  const downAuto = services.filter((s) => !isManualRole(s.role) && hMap[s.name] && !hMap[s.name].healthy).map((s) => s.name);

  const remBox = document.getElementById("node-rem-box");
  const remDot = document.getElementById("node-rem-dot");
  const remStat = document.getElementById("node-rem-stat");
  const guardStat = document.getElementById("node-guard-stat");
  const topoLabel = document.getElementById("topo-state-label");
  const guardEdge = document.getElementById("label-guard-edge");
  const healEdge = document.getElementById("label-heal-edge");
  const links = ["link-12", "link-23", "link-65", "link-54", "link-42"].map((id) => document.getElementById(id));

  if (pendingManual || !ok3 || anyManualDown) {
    const col = "#f59e0b";
    remBox.setAttribute("stroke", col); remDot.setAttribute("fill", col);
    remStat.textContent = "暂停 · 等待人工批准"; remStat.setAttribute("fill", "#fcd34d");
    guardStat.textContent = "已拦截 · 等人工审批"; guardStat.setAttribute("fill", "#fcd34d");
    topoLabel.textContent = "● 存在待人工审批事件"; topoLabel.style.color = col;
    guardEdge.textContent = "人工拦截"; guardEdge.setAttribute("fill", "#fcd34d");
    healEdge.textContent = "批准后执行恢复并验证"; healEdge.setAttribute("fill", "#fcd34d");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  } else if (!ok1 || !ok2 || downAuto.length > 0 || busy) {
    const col = "#f43f5e";
    remBox.setAttribute("stroke", "#38bdf8"); remDot.setAttribute("fill", "#38bdf8");
    remStat.textContent = "AI 自动恢复与验活中"; remStat.setAttribute("fill", "#7dd3fc");
    guardStat.textContent = "AI 自动审批已放行"; guardStat.setAttribute("fill", "#7dd3fc");
    topoLabel.textContent = `● 正在自动处理 (${downAuto.join(",") || "诊断中"})`; topoLabel.style.color = col;
    guardEdge.textContent = "自动放行"; guardEdge.setAttribute("fill", "#7dd3fc");
    healEdge.textContent = "自动拉起服务并验证"; healEdge.setAttribute("fill", "#7dd3fc");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  } else {
    const col = "#10b981";
    remBox.setAttribute("stroke", col); remDot.setAttribute("fill", col);
    remStat.textContent = "服务健康 · 待命中"; remStat.setAttribute("fill", "#6ee7b7");
    guardStat.textContent = "安全白名单保护中"; guardStat.setAttribute("fill", "#6ee7b7");
    topoLabel.textContent = `● 全部正常（共 ${services.length} 项服务）`; topoLabel.style.color = col;
    guardEdge.textContent = "规则就绪"; guardEdge.setAttribute("fill", "#6ee7b7");
    healEdge.textContent = "执行恢复并自动验活"; healEdge.setAttribute("fill", "#6ee7b7");
    links.forEach((l) => l && l.setAttribute("stroke", col));
  }
}

function renderServicesPanel() {
  const box = document.getElementById("cmdb-service-list");
  const list = state.services || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty-box">暂未接入服务，点击「+ 接入服务」添加</div>`;
    return;
  }
  box.innerHTML = list
    .map((svc) => {
      const h = svc.live_health || { healthy: true, latency_ms: 0 };
      const manual = isManualRole(svc.role);
      const dotCol = h.healthy ? "#10b981" : manual ? "#f59e0b" : "#f43f5e";
      const ep = svc.probe_type === "tcp"
        ? `${svc.host || svc.container}:${svc.port}`
        : (svc.health_url || "").replace(/^https?:\/\//, "");
      const stText = h.healthy ? `正常 · ${Math.round(h.latency_ms)}ms` : "异常";
      return `
        <div class="svc-item">
          <div class="svc-item-top">
            <span class="svc-item-name">
              <span class="dot" style="background:${dotCol};width:6px;height:6px;"></span>
              <span>${esc(svc.name)}</span>
            </span>
            <span class="role-tag role-${roleClass(svc.role)}">${roleLabel(svc.role)}</span>
          </div>
          <div class="svc-item-bottom">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:64%;" title="${esc(ep)}">${esc(ep)}</span>
            <span style="color:${dotCol};flex-shrink:0;">${esc(stText)}</span>
          </div>
        </div>
      `;
    })
    .join("");
}

/* ================= 5. 事件列表与诊断审批台 ================= */
function renderFeed() {
  const box = document.getElementById("live-feed");
  document.getElementById("feed-count").textContent = `${state.incidents.length} 条`;
  if (!state.incidents.length) {
    box.innerHTML = `<div class="empty-box">系统运行平稳，暂无告警事件</div>`;
    return;
  }
  box.innerHTML = state.incidents
    .map((inc) => {
      const sel = inc.id === state.selectedIncidentId ? "selected" : "";
      const st = STATUS_META[inc.status] || { label: inc.status, color: "#94a3b8" };
      const manual = isManualRisk(inc.risk_level);
      const pillText = manual ? "人工审批" : "AI 自动";
      const pillCls = manual ? "manual" : "auto";
      const rightMeta = inc.suppressed_count > 0
        ? `过滤 ${inc.suppressed_count}/${inc.alert_count} 条`
        : inc.mttr_seconds
          ? `耗时 ${inc.mttr_seconds}s`
          : st.label;
      return `
        <div class="feed-row ${sel}" data-id="${inc.id}">
          <div class="feed-top">
            <span class="text-cyan mono">#${inc.id} ${esc(inc.service)}</span>
            <span class="risk-pill risk-${pillCls}">${pillText}</span>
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
    el.onclick = () => {
      state.selectedIncidentId = Number(el.dataset.id);
      renderFeed();
      loadIncidentDetail();
    };
  });
}

async function loadIncidentDetail() {
  const body = document.getElementById("cmd-console-body");
  if (!state.selectedIncidentId) {
    document.getElementById("cmd-inc-header").textContent = "AI 诊断与审批台 · 监控值守中";
    document.getElementById("tab-trace-btn").textContent = "排查步骤";
    body.innerHTML = `<div class="empty-box">所有已接入服务运行正常。一旦检测到异常，AI 将在此实时展示原因分析、处理建议与审批操作。</div>`;
    return;
  }
  try {
    const inc = await apiFetch(`/api/v1/incidents/${state.selectedIncidentId}`);
    renderConsole(inc);
  } catch (err) {
    body.innerHTML = `<div class="empty-box">加载事件详情失败：${esc(err.message)}</div>`;
  }
}

function renderConsole(inc) {
  const rca = inc.rca || null;
  const trace = inc.diagnostic_trace || [];
  const actions = inc.actions || [];
  const pending = actions.find((a) => a.status === "pending_approval");
  const latest = actions[0] || null;
  const manual = isManualRisk(inc.risk_level);

  document.getElementById("cmd-inc-header").textContent =
    `AI 诊断与审批台 · 事件 #${inc.id}（${manual ? "人工审批" : "AI 自动"}）`;
  document.getElementById("tab-trace-btn").textContent = `排查步骤 (${trace.length})`;

  const body = document.getElementById("cmd-console-body");

  if (state.activeTab === "rca") {
    const approveBox = pending
      ? `
        <div class="l3-approval-box">
          <div class="l3-approval-top">
            <strong class="text-amber">需要人工审批 · ${esc(ACTION_LABELS[pending.action_id] || pending.action_id)}（${esc(pending.target)}）</strong>
            <span class="l3-diff-pill">工单 #${pending.id}</span>
          </div>
          <div style="font-size:12px;color:#cbd5e1;">${esc(pending.policy_reason)}</div>
          <div class="l3-form">
            <input id="inp-operator" class="noc-input" value="管理员" style="width:96px;" placeholder="审批人" />
            <input id="inp-comment" class="noc-input noc-input-grow" placeholder="审批备注（可选，例如：确认状态正常，同意恢复）" />
            <button id="btn-l3-approve" class="noc-btn noc-btn-approve">批准执行</button>
            <button id="btn-l3-reject" class="noc-btn noc-btn-reject">拒绝操作</button>
          </div>
        </div>
      `
      : "";

    const rcaCard = rca
      ? `
        <div class="rca-card">
          <div class="rca-card-head">
            <span class="text-cyan">AI 故障诊断结论</span>
            <span class="text-muted mono">可信度 ${Math.round((rca.confidence || 0) * 100)}% · 诊断 ${inc.mttd_seconds ?? "-"}s · 恢复 ${inc.mttr_seconds ?? "-"}s</span>
          </div>
          <div class="rca-title">${esc(rca.root_cause)}</div>
          ${rca.impact ? `<div style="font-size:12px;color:#94a3b8;">影响说明：${esc(rca.impact)}</div>` : ""}
          <div class="evidence-stack">
            ${(rca.evidence || [])
              .slice(0, 3)
              .map((e) => `<div class="evidence-row">${esc(shortenEvidence(e))}</div>`)
              .join("")}
          </div>
        </div>
      `
      : `<div class="rca-card"><div class="text-muted">AI 正在排查原因，请稍候...</div></div>`;

    const actionText = ACTION_LABELS[inc.recommended_action] || inc.recommended_action || "仅记录观察";
    let footer = "";
    if (latest && (latest.execution_output || latest.verification_output)) {
      const cls = latest.status === "verified" ? "verified" : latest.status === "rolled_back" ? "rolled-back" : "";
      footer = `
        <div class="exec-grid">
          <div class="exec-box">
            <div class="exec-box-label">执行动作（${esc(ACTION_LABELS[latest.action_id] || latest.action_id)}）</div>
            <div>${esc(latest.execution_output || latest.policy_reason)}</div>
          </div>
          <div class="exec-box ${cls}">
            <div class="exec-box-label">恢复验证结果</div>
            <div>${esc(latest.verification_output || latest.rollback_output || latest.status)}</div>
          </div>
        </div>
      `;
    } else {
      footer = `
        <div class="triple-meta">
          <div class="meta-tile"><small>建议处理动作</small><strong class="text-cyan">${esc(actionText)}</strong></div>
          <div class="meta-tile"><small>受影响服务</small><strong class="mono">${esc(inc.service)}</strong></div>
          <div class="meta-tile"><small>审批模式</small><strong class="${manual ? "text-amber" : "text-green"}">${manual ? "人工审批" : "AI 自动审批"}</strong></div>
        </div>
      `;
    }

    body.innerHTML = `${approveBox}${rcaCard}${footer}`;
    if (pending) {
      document.getElementById("btn-l3-approve").onclick = () => submitDecision(pending.id, true);
      document.getElementById("btn-l3-reject").onclick = () => submitDecision(pending.id, false);
    }
  } else if (state.activeTab === "trace") {
    body.innerHTML = trace.length
      ? `
        <div class="trace-grid mono">
          ${trace
            .map(
              (s) => `
              <div class="trace-card">
                <div class="trace-top">
                  <span class="trace-tool">步骤 ${s.step} · ${esc(s.tool)}</span>
                  <span class="trace-ms tabular">${s.duration_ms || 0} ms</span>
                </div>
                <div class="trace-summary">${esc(s.summary)}</div>
              </div>
            `
            )
            .join("")}
        </div>
      `
      : `<div class="empty-box">暂无排查步骤记录</div>`;
  } else {
    const md = inc.postmortem_md || "事件处理完成后将自动生成复盘总结。";
    body.innerHTML = `
      <div class="pm-box">
        <div class="pm-head">
          <strong style="color:#f8fafc;">故障复盘总结 — 事件 #${inc.id}</strong>
          <div style="display:flex;gap:6px;">
            <button id="btn-toggle-pm" class="noc-btn">${state.showRawPm ? "排版视图" : "原文"}</button>
            <button id="btn-copy-pm" class="noc-btn">复制总结</button>
          </div>
        </div>
        <div class="pm-meta-grid mono">
          <div class="meta-tile"><small>受影响服务</small><strong>${esc(inc.service)}</strong></div>
          <div class="meta-tile"><small>审批方式</small><strong class="${manual ? "text-amber" : "text-green"}">${manual ? "人工审批" : "AI 自动"}</strong></div>
          <div class="meta-tile"><small>诊断耗时</small><strong>${inc.mttd_seconds ?? "-"}s</strong></div>
          <div class="meta-tile"><small>恢复耗时</small><strong class="text-green">${inc.mttr_seconds ?? "-"}s</strong></div>
        </div>
        ${state.showRawPm ? `<pre class="pm-pre mono">${esc(md)}</pre>` : `<div class="pm-rendered">${renderMd(md)}</div>`}
      </div>
    `;
    document.getElementById("btn-toggle-pm").onclick = () => {
      state.showRawPm = !state.showRawPm;
      renderConsole(inc);
    };
    document.getElementById("btn-copy-pm").onclick = async () => {
      try {
        await navigator.clipboard.writeText(md);
        showToast("已复制复盘总结");
      } catch {
        showToast("请切换原文手动复制", true);
      }
    };
  }
}

function renderMd(md) {
  const out = [];
  let inList = false;
  const close = () => { if (inList) { out.push("</ul>"); inList = false; } };
  for (const raw of String(md).split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("|") || line.startsWith("# ") || line.startsWith("## 1. 故障概览")) continue;
    if (line.startsWith("## ") || line.startsWith("### ")) {
      close();
      out.push(`<h5>${fmtInlineMd(line.replace(/^#+\s*/, ""))}</h5>`);
    } else if (line.startsWith("- [ ] ")) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${fmtInlineMd(line.slice(6))}</li>`);
    } else if (line.startsWith("- ") || /^\d+\.\s/.test(line)) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${fmtInlineMd(line.replace(/^(-|\d+\.)\s*/, ""))}</li>`);
    } else {
      close();
      out.push(`<p>${fmtInlineMd(line)}</p>`);
    }
  }
  close();
  return out.join("");
}

/* ================= 6. 操作日志与弹窗 ================= */
function renderMiniAudit() {
  const box = document.getElementById("mini-audit");
  const items = state.auditLogs.slice(0, 6);
  if (!items.length) {
    box.innerHTML = `<div class="empty-box">暂无操作日志</div>`;
    return;
  }
  box.innerHTML = items
    .map((row) => {
      const manual = isManualRisk(row.risk_level);
      const tag = manual ? "人工" : "自动";
      const color = manual ? "#f59e0b" : "#10b981";
      const prefix = row.incident_id ? `#${row.incident_id} ` : "";
      const label = AUDIT_LABELS[row.event_type] || row.event_type;
      return `
        <div class="audit-line">
          <span class="audit-ts">${esc(shortTime(row.created_at))}</span>
          <span class="audit-tag" style="color:${color}">${tag}</span>
          <span class="audit-msg">${esc(`${prefix}${label}`)}</span>
        </div>
      `;
    })
    .join("");
}

function openModal(type) {
  state.modalType = type;
  const search = document.getElementById("modal-search");
  search.value = "";
  search.classList.toggle("hidden", type === "services");
  renderModal("");
  document.getElementById("modal-backdrop").classList.remove("hidden");
}

function renderModal(filterText) {
  const kw = filterText.trim().toLowerCase();
  const titleEl = document.getElementById("modal-title");
  const bodyEl = document.getElementById("modal-body");

  if (state.modalType === "services") {
    titleEl.textContent = `接入与管理服务（已接入 ${state.services.length} 项）`;
    bodyEl.innerHTML = `
      <form id="form-onboard" class="onboard-form">
        <div class="form-field">
          <label>服务名称 *</label>
          <input id="f-name" class="noc-input mono" required placeholder="例如 order-api 或 order-mysql" />
        </div>
        <div class="form-field">
          <label>审批角色 *</label>
          <select id="f-role" class="noc-input">
            <option value="auto">AI 自动审批（故障时 AI 自动修复并验证）</option>
            <option value="manual">人工审批（故障时 AI 诊断后挂起，等人工批准）</option>
          </select>
        </div>
        <div class="form-field full">
          <label>探测地址 *（网页/接口填 http://服务名:端口/路径，数据库填 主机:端口）</label>
          <input id="f-target" class="noc-input mono" required placeholder="例如 http://order-api:8080/health  或  order-mysql:3306" />
        </div>
        <div class="form-field full">
          <label>备注说明（可选）</label>
          <input id="f-subtitle" class="noc-input" placeholder="例如 订单后端服务 / 核心数据库" />
        </div>
        <div class="form-actions">
          <button type="submit" id="btn-submit-service" class="noc-btn noc-btn-approve">确认接入（5 秒自动生效）</button>
        </div>
      </form>

      <div style="font-size:12px;color:#94a3b8;margin-top:4px;">已接入服务列表</div>
      ${state.services
        .map((svc) => {
          const ep = svc.probe_type === "tcp" ? `${svc.host || svc.container}:${svc.port}` : svc.health_url;
          return `
            <div class="modal-item mono" style="display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:11.5px;">
              <div>
                <div style="display:flex;align-items:center;gap:8px;">
                  <strong style="color:#f8fafc;">${esc(svc.name)}</strong>
                  <span class="role-tag role-${roleClass(svc.role)}">${roleLabel(svc.role)}</span>
                  <span class="text-muted">${esc(svc.subtitle || "")}</span>
                </div>
                <div class="text-cyan" style="margin-top:3px;">${esc(ep)}</div>
              </div>
              <button class="noc-btn noc-btn-reject btn-remove-svc" data-name="${esc(svc.name)}">移除</button>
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
          subtitle: document.getElementById("f-subtitle").value.trim(),
        };
        await apiFetch("/api/v1/services", { method: "POST", body: JSON.stringify(payload) });
        showToast(`已接入 [${payload.name}]，监控将在 5 秒内自动生效`);
        await refreshAll();
        renderModal("");
      } catch (err) {
        showToast(`接入失败：${err.message}`, true);
      } finally {
        btn.disabled = false;
      }
    };

    bodyEl.querySelectorAll(".btn-remove-svc").forEach((btn) => {
      btn.onclick = async () => {
        const name = btn.dataset.name;
        if (!confirm(`确认移除服务 [${name}]？`)) return;
        try {
          await apiFetch(`/api/v1/services/${encodeURIComponent(name)}`, { method: "DELETE" });
          showToast(`已移除服务 [${name}]`);
          await refreshAll();
          renderModal("");
        } catch (err) {
          showToast(`移除失败：${err.message}`, true);
        }
      };
    });
    return;
  }

  if (state.modalType === "kb") {
    titleEl.textContent = `运维知识库 (${state.kbItems.length})`;
    const items = state.kbItems.filter((k) => !kw || JSON.stringify(k).toLowerCase().includes(kw));
    bodyEl.innerHTML = items.length
      ? items
          .map((kb) => {
            const manual = isManualRisk(kb.risk_level);
            return `
              <div class="modal-item">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;">
                  <strong style="color:#f8fafc;">${esc(kb.title)}</strong>
                  <span class="risk-pill risk-${manual ? "manual" : "auto"}">${manual ? "人工审批" : "AI 自动"}</span>
                </div>
                <div style="font-size:12px;color:#94a3b8;white-space:pre-wrap;">${esc((kb.sop_markdown || "").trim())}</div>
              </div>
            `;
          })
          .join("")
      : `<div class="empty-box">未找到相关知识条目</div>`;
    return;
  }

  titleEl.textContent = `操作日志 (${state.auditLogs.length})`;
  const items = state.auditLogs.filter((a) => !kw || JSON.stringify(a).toLowerCase().includes(kw));
  bodyEl.innerHTML = items.length
    ? items
        .map(
          (a) => `
          <div class="modal-item mono" style="font-size:11.5px;">
            <div style="display:flex;justify-content:space-between;gap:8px;margin-bottom:4px;">
              <span class="text-cyan">${a.incident_id ? `事件 #${a.incident_id}` : "系统"} · ${esc(AUDIT_LABELS[a.event_type] || a.event_type)}</span>
              <span class="text-muted">${esc(a.created_at.replace("T", " ").slice(0, 19))}</span>
            </div>
            <div style="color:#cbd5e1;word-break:break-all;">${esc(JSON.stringify(a.detail))}</div>
          </div>
        `
        )
        .join("")
    : `<div class="empty-box">暂无匹配日志</div>`;
}

/* ================= 7. 审批与主刷新 ================= */
async function submitDecision(actionId, approved) {
  const operator = document.getElementById("inp-operator")?.value?.trim() || "管理员";
  const comment = document.getElementById("inp-comment")?.value?.trim() || "";
  try {
    showToast(approved ? "已批准，正在执行恢复并验证..." : "已记录拒绝决定");
    const res = await apiFetch(`/api/v1/approvals/${actionId}/decision`, {
      method: "POST",
      body: JSON.stringify({ approved, operator, comment }),
    });
    if (res.incident?.id) state.selectedIncidentId = res.incident.id;
    showToast(approved ? "操作已执行并通过验证！" : "已拒绝本次操作");
    await refreshAll();
  } catch (err) {
    showToast(`提交失败：${err.message}`, true);
  }
}

async function refreshAll() {
  try {
    const [info, metrics, tel, svcRes, incRes, auditRes, kbRes] = await Promise.all([
      apiFetch("/api/v1/system/info"),
      apiFetch("/api/v1/dashboard/metrics"),
      apiFetch("/api/v1/telemetry/live"),
      apiFetch("/api/v1/services"),
      apiFetch("/api/v1/incidents?limit=40"),
      apiFetch("/api/v1/audit?limit=80"),
      apiFetch("/api/v1/knowledge"),
    ]);
    state.info = info;
    state.telemetry = tel;
    state.services = svcRes.items || [];
    state.incidents = incRes.items || [];
    state.auditLogs = auditRes.items || [];
    state.kbItems = kbRes.items || [];

    document.getElementById("kb-count-badge").textContent = String(state.kbItems.length);
    renderHeader(info, tel);
    renderMetrics(metrics);
    drawChart(tel.series || []);
    renderContainers(tel);
    updateTopology(tel, state.incidents, state.services);
    renderServicesPanel();

    if (!state.selectedIncidentId && state.incidents.length) {
      state.selectedIncidentId = state.incidents[0].id;
    } else if (state.selectedIncidentId && !state.incidents.some((i) => i.id === state.selectedIncidentId)) {
      state.selectedIncidentId = state.incidents[0]?.id || null;
    }
    renderFeed();
    await loadIncidentDetail();
    renderMiniAudit();
  } catch (err) {
    console.error("refresh error", err);
  }
}

function init() {
  document.querySelectorAll(".cmd-tab").forEach((btn) => {
    btn.onclick = () => {
      state.activeTab = btn.dataset.ctab;
      document.querySelectorAll(".cmd-tab").forEach((b) => b.classList.toggle("active", b === btn));
      loadIncidentDetail();
    };
  });
  document.getElementById("btn-open-services").onclick = () => openModal("services");
  document.getElementById("btn-add-inline").onclick = () => openModal("services");
  document.getElementById("btn-open-kb").onclick = () => openModal("kb");
  document.getElementById("btn-open-audit").onclick = () => openModal("audit");
  document.getElementById("btn-close-modal").onclick = () =>
    document.getElementById("modal-backdrop").classList.add("hidden");
  document.getElementById("modal-backdrop").onclick = (e) => {
    if (e.target.id === "modal-backdrop") e.target.classList.add("hidden");
  };
  document.getElementById("modal-search").oninput = (e) => renderModal(e.target.value);
  window.addEventListener("resize", () => {
    if (state.telemetry?.series) drawChart(state.telemetry.series);
  });

  updateClock();
  setInterval(updateClock, 1000);
  refreshAll();
  setInterval(refreshAll, 5000);
}

init();
