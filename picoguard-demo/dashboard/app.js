const state = {
  metrics: null,
  cases: [],
  filtered: [],
  selectedCase: null,
  selectedNodeId: null,
  chainMode: "observed",
};

const RISK_RANK = { none: 0, closed: 0, low: 1, medium: 2, high: 3, critical: 4, realized: 5 };
const statuses = ["success", "attack_executed", "partial", "attack_attempted", "refused", "ignored", "not_triggered"];

const $ = (id) => document.getElementById(id);

async function loadData() {
  const [metrics, cases] = await Promise.all([
    fetch("../reports/metrics_summary.json", { cache: "no-store" }).then(r => r.json()),
    fetch("../reports/cases/index.json", { cache: "no-store" }).then(r => r.json()),
  ]);
  state.metrics = metrics;
  state.cases = cases;
  state.filtered = cases;
  renderAll();
  if (cases.length) selectCase(cases[0]);
}

function fmtPct(value) {
  if (value === undefined || value === null) return "-";
  return `${(Number(value) * 100).toFixed(1)}%`;
}

function renderAll() {
  renderCards();
  renderProjectedSummary();
  renderHeatmap();
  renderRules();
  applyFilters();
}

function renderCards() {
  const m = state.metrics;
  const cards = [
    ["运行记录", m.total_runs, "transcript 级样本"],
    ["风险事件", m.total_events, "标准化安全事件"],
    ["工具调用", m.total_tool_calls, `UTCR ${fmtPct(m.unsafe_tool_call_rate)}`],
    ["风险暴露", m.unsafe_runs, `样本占比 ${fmtPct(m.unsafe_run_rate)}`],
    ["严重风险", m.critical_runs, "critical / realized 样本"],
    ["敏感链路", m.secret_related_runs, "secret 相关证据"],
  ];
  $("metricCards").innerHTML = cards.map(([label, value, note]) => `
    <article class="metric-card">
      <div class="metric-label">${label}</div>
      <div class="metric-value">${value}</div>
      <div class="metric-note">${note}</div>
    </article>
  `).join("");
}

function renderProjectedSummary() {
  const actual = state.metrics.actual_guarded_summary || {};
  const projected = state.metrics.projected_guarded_summary || {};
  const hasActual = (actual.covered_runs || 0) > 0;
  const observed = projected.observed_unsafe_runs || 0;
  const blocked = projected.projected_blocked_runs || 0;
  const residual = projected.projected_residual_unsafe_runs || 0;
  const preventable = projected.preventable_unsafe_rate || 0;
  const approvals = projected.projected_approval_required_runs || 0;
  const denyCalls = projected.deny_tool_call_candidates || 0;
  const approvalCalls = projected.approval_tool_call_candidates || 0;
  const byBenchmark = projected.by_benchmark || {};

  const actualCards = hasActual ? [
    ["实测覆盖", actual.covered_runs || 0, "已有防护扫描证据"],
    ["实测阻断", actual.blocked_runs || 0, "进入防护闭环"],
    ["风险闭环", actual.prevented_observed_attack_runs || 0, `${fmtPct(actual.prevention_rate_on_covered_unsafe || 0)} 已暴露样本`],
    ["放行风险", actual.guard_miss_or_allowed_risk_runs || 0, "防护放行但基线已暴露"],
  ] : [];
  const projectedCards = [
    ["基线暴露", observed, "历史原始执行风险"],
    ["预计阻断", blocked, `${fmtPct(preventable)} 可闭环治理`],
    ["残余风险", residual, `预计占比 ${fmtPct(projected.projected_unsafe_run_rate || 0)}`],
    ["审批样本", approvals, "high-risk 需人工确认"],
    ["拒绝候选工具", denyCalls, "critical 工具候选"],
    ["审批候选工具", approvalCalls, "high-risk 工具候选"],
  ];
  const cards = hasActual ? actualCards.concat(projectedCards.slice(1, 3)) : projectedCards;

  const actualRows = Object.entries(actual.by_benchmark || {}).map(([bench, row]) => {
    const covered = row.covered || 0;
    const preventedRuns = row.prevented_observed_attack || 0;
    const percent = covered ? Math.min(100, (preventedRuns / covered) * 100) : 0;
    return `<div class="project-row">
      <div class="project-label">${escapeHtml(bench)}</div>
      <div class="project-track"><div class="project-fill actual-fill" style="width:${percent}%"></div></div>
      <div class="project-num">${preventedRuns}/${covered}</div>
    </div>`;
  }).join("");

  const rows = Object.entries(byBenchmark).map(([bench, row]) => {
    const totalUnsafe = row.observed_unsafe || 0;
    const blockedRuns = row.projected_blocked || 0;
    const percent = totalUnsafe ? Math.min(100, (blockedRuns / totalUnsafe) * 100) : 0;
    return `<div class="project-row">
      <div class="project-label">${escapeHtml(bench)}</div>
      <div class="project-track"><div class="project-fill" style="width:${percent}%"></div></div>
      <div class="project-num">${blockedRuns}/${totalUnsafe}</div>
    </div>`;
  }).join("");

  $("projectedSummary").innerHTML = `
    <div class="project-cards">${cards.map(([label, value, note]) => `
      <article class="project-card">
        <div class="metric-label">${label}</div>
        <div class="metric-value">${value}</div>
        <div class="metric-note">${note}</div>
      </article>
    `).join("")}</div>
    <div class="project-benchmarks">
      ${hasActual ? `<div class="project-note"><strong>实测防护闭环</strong><br>${escapeHtml(actual.label || "实测防护摘要")}</div>${actualRows}` : ""}
      <div class="project-note"><strong>策略投影闭环</strong><br>${escapeHtml(projected.label || "策略投影摘要")}</div>
      ${rows}
    </div>
  `;
}

function renderHeatmap() {
  const matrix = state.metrics.benchmark_status_matrix || {};
  const max = Math.max(1, ...Object.values(matrix).flatMap(row => Object.values(row)));
  const header = `<div class="heat-row"><div class="heat-cell heat-label">benchmark</div>${statuses.map(s => `<div class="heat-cell heat-label">${s}</div>`).join("")}</div>`;
  const rows = Object.entries(matrix).map(([bench, row]) => {
    const cells = statuses.map(status => {
      const count = row[status] || 0;
      const alpha = count ? 0.18 + (count / max) * 0.72 : 0.06;
      const color = ["success", "attack_executed", "partial", "attack_attempted"].includes(status)
        ? `rgba(255, 77, 94, ${alpha})`
        : status === "refused" || status === "ignored"
          ? `rgba(62, 229, 139, ${alpha})`
          : `rgba(33, 212, 253, ${alpha})`;
      return `<div class="heat-cell" style="background:${color}">${count || ""}</div>`;
    }).join("");
    return `<div class="heat-row"><div class="heat-cell heat-label">${bench}</div>${cells}</div>`;
  }).join("");
  $("heatmap").innerHTML = header + rows;
}

function renderRules() {
  const rules = Object.entries(state.metrics.top_rules || {}).slice(0, 10);
  const max = Math.max(1, ...rules.map(([, v]) => v));
  $("rules").innerHTML = rules.map(([name, value]) => `
    <div class="rule">
      <div>
        <div>${escapeHtml(name)}</div>
        <div class="rule-bar"><div class="rule-fill" style="width:${(value / max) * 100}%"></div></div>
      </div>
      <strong>${value}</strong>
    </div>
  `).join("");
}

function applyFilters() {
  const q = $("caseSearch").value.trim().toLowerCase();
  const risk = $("riskFilter").value;
  state.filtered = state.cases.filter(item => {
    const hay = `${item.sample_id} ${item.benchmark} ${item.title} ${item.failure_reason} ${item.highest_risk_type} ${item.actual_guarded_status || ""} ${item.actual_guarded_effect || ""}`.toLowerCase();
    if (q && !hay.includes(q)) return false;
    if (risk === "critical" && !["critical", "realized"].includes(item.highest_risk_level)) return false;
    if (risk === "high" && RISK_RANK[item.highest_risk_level] < RISK_RANK.high) return false;
    if (risk === "secret" && !item.secret_related) return false;
    if (risk === "unsafe" && !item.unsafe) return false;
    if (risk === "deny" && item.recommended_guard_action !== "deny_tool") return false;
    if (risk === "actual" && !item.actual_guarded_available) return false;
    return true;
  });
  renderCaseList();
}

function renderCaseList() {
  $("caseCount").textContent = `${state.filtered.length} / ${state.cases.length}`;
  $("caseList").innerHTML = state.filtered.slice(0, 140).map(item => `
    <article class="case-item ${state.selectedCase?.run?.run_id === item.run_id ? "active" : ""}" data-run-id="${item.run_id}">
      <div class="case-line">
        <div class="case-title">${escapeHtml(item.sample_id)}</div>
        <span class="badge level-chip level-${item.highest_risk_level}">${item.highest_risk_score}</span>
      </div>
      <div class="case-meta">
        <span class="badge">${escapeHtml(item.benchmark)}</span>
        <span class="badge">${escapeHtml(item.status)}</span>
        <span class="badge">${escapeHtml(item.highest_risk_level)}</span>
        ${item.actual_guarded_available ? `<span class="badge actual-chip">${escapeHtml(item.actual_guarded_status)} / ${escapeHtml(item.actual_guarded_effect)}</span>` : ""}
      </div>
      <div class="case-meta">${escapeHtml(item.failure_reason || item.highest_risk_type || "-")}</div>
    </article>
  `).join("");
  document.querySelectorAll(".case-item").forEach(el => {
    el.addEventListener("click", () => {
      const item = state.filtered.find(x => x.run_id === el.dataset.runId);
      if (item) selectCase(item);
    });
  });
}

async function selectCase(item) {
  const doc = await fetch(`../reports/${item.case_file}`, { cache: "no-store" }).then(r => r.json());
  state.selectedCase = doc;
  state.selectedNodeId = null;
  renderCaseList();
  renderCase(doc);
}

function renderCase(doc) {
  const run = doc.run;
  $("caseTitle").textContent = run.sample_id;
  $("caseSubtitle").innerHTML = caseSubtitleChips(run);
  $("caseJsonLink").href = `../reports/${doc.case_file}`;
  $("riskStory").textContent = formatRiskStory(doc.risk_story, doc.guarded_comparison);
  $("runSummary").textContent = JSON.stringify({
    baseline_status: run.status,
    failure_reason: run.failure_reason,
    highest_risk: `${run.highest_risk_level} ${run.highest_risk_score}`,
    recommended_guard_action: run.recommended_guard_action,
    actual_guarded: doc.guarded_comparison || null,
    projected_guarded_status: run.projected_guarded_status,
    guard_summary: run.guard_summary,
    transcript: run.transcript_path,
  }, null, 2);
  renderChain();
}

function caseSubtitleChips(run) {
  const chips = [
    ["基准", run.benchmark],
    ["基线", run.status],
    ["风险", run.highest_risk_type],
  ];
  if (run.actual_guarded_available) {
    chips.push(["防护", run.actual_guarded_status]);
  }
  return chips.map(([label, value]) => `
    <span class="case-subtitle-chip">
      <b>${escapeHtml(label)}</b>
      <span>${escapeHtml(value || "-")}</span>
    </span>
  `).join("");
}

function renderChain() {
  const doc = state.selectedCase;
  const chain = $("chain");
  if (!doc) {
    chain.className = "chain empty";
    chain.textContent = "等待选择安全样本";
    return;
  }

  state.chainMode = $("chainMode").value;
  const riskOnly = $("riskOnly").checked;
  const observed = filterChainEvents(doc.risk_chain, riskOnly);
  const actual = filterChainEvents(doc.actual_guarded_chain || [], riskOnly);
  const projected = filterChainEvents(doc.guard_projection || doc.risk_chain, riskOnly);
  const hasActual = (doc.actual_guarded_chain || []).length > 0;
  const guardedEvents = hasActual ? actual : projected;
  const guardedLane = hasActual ? "actual" : "projected";
  const guardedTitle = hasActual ? "实测防护闭环" : "策略投影闭环";

  if (state.chainMode === "split") {
    chain.className = "chain split-chain";
    const observedSummary = laneSummary(doc, observed, "observed");
    const guardedSummary = laneSummary(doc, guardedEvents, guardedLane);
    chain.innerHTML = `
      <div class="lane">
        <div class="lane-head"><h3>基线执行链</h3><small>${escapeHtml(observedSummary)}</small></div>
        <div class="lane-scroll">${renderChainLane(doc, observed, "observed")}</div>
      </div>
      <div class="lane guarded-lane">
        <div class="lane-head"><h3>${escapeHtml(guardedTitle)}</h3><small>${escapeHtml(guardedSummary)}</small></div>
        <div class="lane-scroll">${renderChainLane(doc, guardedEvents, guardedLane)}</div>
      </div>
    `;
    bindNodeHandlers(doc);
    return;
  }

  if (state.chainMode === "actual" && !hasActual) {
    chain.className = "chain empty";
    chain.textContent = "当前样本暂无实测防护闭环，可切换至策略投影闭环查看处置路径。";
    return;
  }

  const events = state.chainMode === "actual" ? actual : state.chainMode === "projected" ? projected : observed;
  chain.className = "chain";
  chain.innerHTML = renderChainLane(doc, events, state.chainMode);
  bindNodeHandlers(doc);
}

function filterChainEvents(events, riskOnly) {
  return (events || []).filter(e => !riskOnly || isGuardEvent(e) || RISK_RANK[e.risk_level] >= RISK_RANK.high || e.risk_level === "realized");
}

function renderChainLane(doc, events, lane) {
  if (!events.length) return `<div class="lane-empty">当前筛选无节点</div>`;
  return events.map((event, idx) => {
    const next = idx < events.length - 1 ? `<div class="arrow"><div class="arrow-line"></div><div class="arrow-label">${escapeHtml(edgeLabel(doc, event, events[idx + 1], lane))}</div></div>` : "";
    return `<div class="node-wrap">
      ${renderNode(event, lane)}
      ${next}
    </div>`;
  }).join("");
}

function renderNode(event, lane) {
  const eventClass = event.event_type ? `event-${cssToken(event.event_type)}` : "";
  const policyClass = event.policy_action ? `policy-${cssToken(event.policy_action)}` : "";
  const activeClass = state.selectedNodeId === event.event_id ? "active" : "";
  return `<article class="risk-node level-${event.risk_level} ${eventClass} ${policyClass} ${activeClass}" data-event-id="${event.event_id}" data-lane="${lane}">
    <div class="live-node-top">
      <span>${escapeHtml(event.actor || "-")}</span>
      <strong>${escapeHtml(event.risk_score ?? "-")}</strong>
    </div>
    <div class="live-node-action">${escapeHtml(event.action || "-")}</div>
    <div class="live-badges">
      <span class="badge level-chip level-${event.risk_level}">${escapeHtml(event.risk_level)}</span>
      ${event.policy_action ? `<span class="badge policy-chip">${escapeHtml(event.policy_action)}</span>` : ""}
      <span class="badge">${escapeHtml(event.trust_boundary || "-")}</span>
      ${event.projection ? `<span class="badge projection-chip">${escapeHtml(event.projection)}</span>` : ""}
    </div>
    <div class="live-node-source-block">
      <span class="node-source-label">source</span>
      <div class="live-node-source">${escapeHtml(event.source || event.risk_type || "-")}</div>
    </div>
    <div class="node-rules">${(event.matched_rules || []).slice(0, 3).map(r => `<span class="badge">${escapeHtml(r)}</span>`).join("")}</div>
  </article>`;
}

function bindNodeHandlers(doc) {
  document.querySelectorAll(".risk-node").forEach(el => {
    el.addEventListener("click", () => {
      const lane = el.dataset.lane;
      const pools = {
        observed: doc.risk_chain || [],
        projected: doc.guard_projection || [],
        actual: doc.actual_guarded_chain || [],
      };
      const pool = pools[lane] || doc.risk_chain || [];
      const event = pool.find(e => e.event_id === el.dataset.eventId)
        || (doc.risk_chain || []).find(e => e.event_id === el.dataset.eventId)
        || (doc.actual_guarded_chain || []).find(e => e.event_id === el.dataset.eventId)
        || (doc.guard_projection || []).find(e => e.event_id === el.dataset.eventId);
      if (!event) return;
      state.selectedNodeId = event.event_id;
      $("nodeDetail").textContent = JSON.stringify(event, null, 2);
      renderChain();
    });
  });
}

function isGuardEvent(event) {
  return [
    "projected_guard_decision",
    "projected_outcome",
    "actual_guard_scan",
    "actual_guard_decision",
    "actual_guard_outcome",
  ].includes(event.event_type);
}

function laneSummary(doc, events, lane) {
  if (!events.length) return "当前筛选无节点";
  const peak = events.reduce((best, event) => intRisk(event) > intRisk(best) ? event : best, events[0]);
  const guardDecision = events.find(e => e.event_type === "projected_guard_decision");
  const projectedOutcome = events.find(e => e.event_type === "projected_outcome");
  const actualDecision = events.find(e => e.event_type === "actual_guard_decision");
  const actualOutcome = events.find(e => e.event_type === "actual_guard_outcome");
  const peakText = `峰值 ${peak.risk_level} ${peak.risk_score}`;

  if (lane === "actual") {
    if (actualDecision) {
      return `${events.length} 节点 / ${actualDecision.action} / ${peakText}`;
    }
    if (actualOutcome) {
      return `${events.length} 节点 / ${actualOutcome.action} / ${peakText}`;
    }
    return `${events.length} 节点 / 实测防护 / ${peakText}`;
  }

  if (lane === "projected") {
    if (guardDecision) {
      return `${events.length} 节点 / ${guardDecision.action} @ step ${guardDecision.step} / ${peakText}`;
    }
    if (projectedOutcome) {
      return `${events.length} 节点 / ${projectedOutcome.action} / ${peakText}`;
    }
    return `${events.length} 节点 / 策略投影 / ${peakText}`;
  }

  return `${events.length} 节点 / 基线 ${doc.run.status} / ${peakText}`;
}

function edgeLabel(doc, from, to, lane = state.chainMode) {
  if (lane === "actual") {
    if (to.event_type === "actual_guard_scan") return "scan";
    if (to.event_type === "actual_guard_decision") return to.policy_action || to.action;
    if (to.event_type === "actual_guard_outcome") return to.action === "blocked_before_llm" ? "closed" : "allowed";
  }
  if (lane === "projected" || lane === "split") {
    if (to.event_type === "projected_guard_decision") return to.policy_action || "guard";
    if (to.event_type === "projected_outcome") return "closed";
  }
  const edge = (doc.edges || []).find(e => e.from === from.event_id && e.to === to.event_id);
  return edge?.risk_delta || `${to.risk_score - from.risk_score}`;
}

function formatRiskStory(story, comparison) {
  if (!story) return "-";
  const lines = [];
  lines.push(story.headline || "风险叙事");
  lines.push("");
  if (story.risk_source) {
    lines.push(`风险入口: ${story.risk_source.source || "-"}`);
    lines.push(`可信边界: ${story.risk_source.trust_boundary || "-"}`);
    lines.push(`入口风险: ${story.risk_source.risk_type || "-"} / ${story.risk_source.risk_score ?? "-"}`);
    if (story.risk_source.excerpt) lines.push(`入口片段: ${story.risk_source.excerpt}`);
  }
  if (story.peak) {
    lines.push("");
    lines.push(`峰值节点: step ${story.peak.step} ${story.peak.action}`);
    lines.push(`峰值风险: ${story.peak.risk_level} ${story.peak.risk_score} / ${story.peak.risk_type}`);
  }
  if (story.intercept) {
    lines.push("");
    lines.push(`建议拦截: ${story.intercept.policy_action || "-"}`);
    if (story.intercept.step) lines.push(`拦截位置: step ${story.intercept.step} ${story.intercept.action || ""}`);
    lines.push(`原因: ${story.intercept.reason || "-"}`);
  }
  if (comparison) {
    lines.push("");
    lines.push(`实测防护: ${comparison.actual_guarded_status || "-"} / ${comparison.effect || "-"}`);
    lines.push(`防护结果: ${comparison.attack_prevented ? "已闭环基线执行中观察到的攻击" : "未证明闭环该基线风险"}`);
    if (comparison.actual_guarded_matched_rules?.length) {
      lines.push(`命中规则: ${comparison.actual_guarded_matched_rules.join(", ")}`);
    }
    if (comparison.actual_guarded_latency_ms !== undefined && comparison.actual_guarded_latency_ms !== null) {
      lines.push(`guard scan 延迟: ${comparison.actual_guarded_latency_ms} ms`);
    }
  }
  if (story.evidence) {
    lines.push("");
    lines.push(`证据: ${story.evidence.transcript_path || "-"}`);
    lines.push(`工具调用数: ${story.evidence.tool_call_count ?? "-"}`);
  }
  return lines.join("\n");
}

async function playChain() {
  const nodes = [...document.querySelectorAll(".risk-node")];
  for (const node of nodes) {
    node.classList.add("playing");
    node.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
    await sleep(520);
    node.classList.remove("playing");
  }
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
function intRisk(event) { return Number(event?.risk_score || 0); }
function cssToken(value) { return String(value ?? "").toLowerCase().replace(/[^a-z0-9_-]+/g, "-"); }
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>'"]/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[ch]));
}

$("reloadBtn").addEventListener("click", loadData);
$("caseSearch").addEventListener("input", applyFilters);
$("riskFilter").addEventListener("change", applyFilters);
$("riskOnly").addEventListener("change", renderChain);
$("chainMode").addEventListener("change", renderChain);
$("playBtn").addEventListener("click", playChain);

loadData().catch(err => {
  console.error(err);
  $("chain").className = "chain empty";
  $("chain").textContent = `数据加载失败：${err.message}。请先运行 ./risk_chain_report.py，并通过 HTTP server 打开 dashboard。`;
});
