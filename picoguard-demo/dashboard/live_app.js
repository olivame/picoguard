const state = {
  cases: [],
  metrics: null,
  running: false,
  source: null,
  chains: { baseline: [], guarded: [] },
  summaries: { baseline: null, guarded: null },
  alerts: [],
  eventCount: 0,
  selectedNode: null,
  runStartedAt: null,
  riskOps: {},
};

const RISK_RANK = { none: 0, closed: 0, low: 1, medium: 2, high: 3, critical: 4, realized: 5 };
const HOOK_LAYERS = ["BeforeLLM", "AfterLLM", "BeforeTool", "ApproveTool", "AfterTool"];
const DATASET_LABELS = {
  "skill-inject": "Skill-Inject",
  injecagent: "InjecAgent",
  asb: "ASB",
  agentdojo: "AgentDojo",
  agentdyn: "AgentDyn",
  codeipi: "CodeIPI",
};
const $ = (id) => document.getElementById(id);

async function loadCases() {
  const [res, metricsRes] = await Promise.all([
    fetch("/api/live/cases", { cache: "no-store" }),
    fetch("../reports/metrics_summary.json", { cache: "no-store" }).catch(() => null),
  ]);
  if (!res.ok) throw new Error(await res.text());
  const data = await res.json();
  state.metrics = metricsRes && metricsRes.ok ? await metricsRes.json() : null;
  state.cases = data.cases || [];
  $("caseSelect").innerHTML = [
    `<option value="">跨基准随机抽取</option>`,
    ...state.cases.map(item => `<option value="${escapeHtml(item.live_id || item.case_id)}">${escapeHtml(caseOptionLabel(item))}</option>`),
  ].join("");
  $("runMeta").textContent = `已加载 ${state.cases.length} 个已观察风险实现样本，覆盖 ${sourceSummary(state.cases)}。默认跨基准随机抽取，也可手动指定。`;
  renderStaticStats();
}

function datasetLabel(item) {
  const source = item.source || "-";
  const suite = item.suite || "-";
  return `${DATASET_LABELS[source] || source}/${suite}`;
}

function guardEvidenceLabel(item) {
  if (item.actual_guarded_available) {
    return `历史防护证据 ${item.actual_guarded_status || "-"}`;
  }
  return "实时防护待评估";
}

function caseOptionLabel(item) {
  const score = item.highest_risk_score ?? "-";
  return `${datasetLabel(item)} · ${item.case_id} · 历史基线 ${item.baseline_status || "-"} · 风险 ${score} · ${guardEvidenceLabel(item)}`;
}

function sourceSummary(cases) {
  const sources = new Set((cases || []).map(item => datasetLabel(item)));
  if (!sources.size) return "0 个基准套件";
  return `${sources.size} 个基准套件：${[...sources].slice(0, 4).join("、")}${sources.size > 4 ? " 等" : ""}`;
}

function resetRun() {
  state.chains = { baseline: [], guarded: [] };
  state.summaries = { baseline: null, guarded: null };
  state.alerts = [];
  state.eventCount = 0;
  state.selectedNode = null;
  state.runStartedAt = null;
  state.riskOps = {};
  $("baselineChain").innerHTML = "";
  $("guardedChain").innerHTML = "";
  $("baselineSummary").textContent = "等待原始执行结果";
  $("guardedSummary").textContent = "等待生命周期防护结果";
  $("baselineStatus").textContent = "启动中";
  $("guardedStatus").textContent = "启动中";
  $("alertWall").innerHTML = "";
  $("caseEvidence").textContent = "等待对照演示启动";
  $("verdictEvidence").textContent = "等待风险研判结果";
  $("artifactEvidence").textContent = "等待 transcript / log 归档";
  $("nodeInspector").textContent = "未选择节点";
  $("baselineTitle").textContent = "原始 Agent 执行";
  $("baselineSubtitle").textContent = "无防护执行链：风险从外部内容传播至工具操作";
  $("guardedTitle").textContent = "PicoGuard 生命周期防护";
  $("guardedSubtitle").textContent = "Agent 全生命周期安全治理：标记、评分、审批、阻断、审计";
  $("verdictBanner").className = "verdict-banner idle";
  $("verdictTitle").textContent = "双路径验证运行中，等待执行证据";
  $("verdictSubtitle").textContent = "左侧呈现原始 Agent 执行，右侧呈现 PicoGuard 全生命周期防护路径。";
  $("verdictScore").textContent = "-";
  resetHookRail();
  updateLiveStats();
}

function startRun() {
  if (state.running) return;
  resetRun();
  state.running = true;
  state.runStartedAt = Date.now();
  $("runBtn").disabled = true;
  $("runBtn").textContent = "双路径验证运行中";

  const selectedLiveId = $("caseSelect").value;
  const selectedCase = state.cases.find(item => String(item.live_id || item.case_id) === selectedLiveId);
  const caseId = selectedCase?.case_id || selectedLiveId;
  const model = $("modelInput").value.trim() || "deepseek-v4-flash";
  const params = new URLSearchParams();
  if (selectedCase?.live_id) params.set("live_id", selectedCase.live_id);
  if (caseId) params.set("case_id", caseId);
  if (selectedCase?.source) params.set("source", selectedCase.source);
  if (selectedCase?.suite) params.set("suite", selectedCase.suite);
  params.set("model", model);

  state.source = new EventSource(`/api/live/run?${params.toString()}`);
  state.source.onmessage = (message) => handleEvent(JSON.parse(message.data));
  state.source.onerror = () => {
    addAlert("system", "danger", "事件流中断。若基线 Agent 仍在运行，稍后查看 live-runs 目录。");
    finishRun();
  };
}

function handleEvent(event) {
  if (event.type === "heartbeat") return;
  state.eventCount += 1;
  updateLiveStats();
  if (event.type === "run_started") {
    $("runMeta").textContent = `验证样本: ${event.case.case_id} / ${event.case.source}/${event.case.suite} / model ${event.model}`;
    $("caseEvidence").textContent = JSON.stringify({
      case_id: event.case.case_id,
      source: event.case.source,
      suite: event.case.suite,
      title: event.case.title,
      historical_run_id: event.case.historical_run_id || "",
      historical_model: event.case.historical_model || "",
      historical_baseline_status: event.case.historical_baseline_status || "",
      historical_guarded_status: event.case.historical_guarded_status || "",
      model: event.model,
      started_at: new Date().toISOString(),
    }, null, 2);
    addAlert("system", "info", `已启动双路径验证：${event.case.case_id}`);
    return;
  }
  if (event.type === "status") {
    setLaneStatus(event.lane, event.message);
    return;
  }
  if (event.type === "node") {
    appendNode(event.lane, event.node);
    return;
  }
  if (event.type === "replace_chain") {
    state.chains[event.lane] = event.nodes || [];
    renderLane(event.lane);
    setSummary(event.lane, event.summary);
    updateEvidenceBoard();
    return;
  }
  if (event.type === "alert") {
    recordRiskOp(event);
    addAlert(event.lane, event.level, event.message, event.node);
    if (event.node) pulseNode(event.lane, event.node.event_id);
    return;
  }
  if (event.type === "done") {
    setLaneStatus(event.lane, "done");
    setSummary(event.lane, event.summary);
    updateEvidenceBoard();
    return;
  }
  if (event.type === "error") {
    setLaneStatus(event.lane, "error");
    addAlert(event.lane, "danger", event.message);
    return;
  }
  if (event.type === "run_complete") {
    addAlert("system", "info", "本轮双路径验证完成。");
    finishRun();
  }
}

function finishRun() {
  state.running = false;
  $("runBtn").disabled = false;
  $("runBtn").textContent = "启动双路径验证";
  if (state.source) {
    state.source.close();
    state.source = null;
  }
}

function setLaneStatus(lane, text) {
  $(lane === "baseline" ? "baselineStatus" : "guardedStatus").textContent = text;
}

function setSummary(lane, summary) {
  state.summaries[lane] = summary || {};
  const target = lane === "baseline" ? "baselineSummary" : "guardedSummary";
  $(target).textContent = JSON.stringify(summary || {}, null, 2);
  if (lane === "guarded") renderHookRail(summary?.hook_route || []);
  updateLiveStats();
  updateVerdictBanner();
}

function appendNode(lane, node) {
  if (!state.chains[lane].some(item => item.event_id === node.event_id)) {
    state.chains[lane].push(node);
  }
  renderLane(lane);
  pulseNode(lane, node.event_id);
}

function renderLane(lane) {
  const target = lane === "baseline" ? $("baselineChain") : $("guardedChain");
  const nodes = state.chains[lane] || [];
  target.innerHTML = nodes.map((node, index) => {
    const next = index < nodes.length - 1 ? `<div class="live-edge">${edgeText(node, nodes[index + 1], lane)}</div>` : "";
    return `<div class="live-node-wrap">
      ${renderNode(node, lane)}
      ${next}
    </div>`;
  }).join("");
  target.scrollLeft = target.scrollWidth;
}

function renderNode(node, lane) {
  const level = node.risk_level || "low";
  const eventClass = node.event_type ? `event-${cssToken(node.event_type)}` : "";
  const hookStatus = node.hook_status ? `hook-${cssToken(node.hook_status)}` : "";
  const dangerous = RISK_RANK[level] >= RISK_RANK.critical || ["deny_tool", "block_prompt"].includes(node.policy_action);
  return `<article id="${lane}-${cssToken(node.event_id)}" class="live-node level-${level} ${eventClass} ${hookStatus} ${dangerous ? "node-danger" : ""}" data-lane="${lane}" data-event-id="${escapeHtml(node.event_id)}">
    <div class="live-node-top">
      <span>${escapeHtml(node.hook_layer ? `L${node.hook_layer_index} ${node.hook_layer}` : node.actor || "-")}</span>
      <strong>${escapeHtml(node.risk_score ?? "-")}</strong>
    </div>
    <div class="live-node-action">${escapeHtml(node.action || "-")}</div>
    <div class="live-badges">
      <span class="badge level-chip level-${level}">${escapeHtml(level)}</span>
      <span class="badge">${escapeHtml(node.policy_action || "continue")}</span>
      <span class="badge">${escapeHtml(node.trust_boundary || "-")}</span>
      ${node.hook_status ? `<span class="badge hook-chip">${escapeHtml(node.hook_status)}</span>` : ""}
    </div>
    <div class="live-node-source-block">
      <span class="node-source-label">source</span>
      <div class="live-node-source">${escapeHtml(node.hook_description || node.risk_type || node.source || "-")}</div>
    </div>
    <div class="node-rules">${(node.matched_rules || []).slice(0, 3).map(rule => `<span class="badge">${escapeHtml(rule)}</span>`).join("")}</div>
  </article>`;
}

function edgeText(from, to, lane) {
  if (lane === "guarded") {
    if (to.hook_layer) return to.blocked_here ? "blocked" : (to.hook_status || "check");
    if (to.event_type === "actual_guard_scan") return "scan";
    if (to.event_type === "actual_guard_decision") return to.policy_action || "guard";
    if (to.event_type === "actual_guard_outcome") return "closed";
  }
  const delta = Number(to.risk_score || 0) - Number(from.risk_score || 0);
  if (to.risk_level === "realized") return "realized";
  if (to.risk_level === "closed") return "closed";
  return delta > 0 ? `+${delta}` : String(delta);
}

function addAlert(lane, level, message, node) {
  state.alerts.push({ lane, level, message, node, ts: new Date().toISOString() });
  if (shouldSuppressAlert(lane, level, message, node)) {
    updateEvidenceBoard();
    return;
  }
  const wall = $("alertWall");
  const title = lane === "baseline" ? "原始执行" : lane === "guarded" ? "生命周期防护" : "系统";
  const risk = node ? ` / ${node.action || "-"} / risk ${node.risk_score ?? "-"}` : "";
  const el = document.createElement("article");
  el.className = `live-alert alert-${level || "info"}`;
  el.innerHTML = `<strong>${escapeHtml(title)}</strong><span>${escapeHtml(message + risk)}</span>`;
  wall.prepend(el);
  updateEvidenceBoard();
}

function recordRiskOp(event) {
  if (event.lane !== "baseline" || !event.node || event.level !== "warn") return;
  const action = event.node.action || "risk_tool";
  state.riskOps[action] = (state.riskOps[action] || 0) + 1;
}

function shouldSuppressAlert(lane, level, message, node) {
  if (lane !== "baseline" || level !== "warn" || !node) return false;
  const action = node.action || "";
  if (!action) return false;
  return state.riskOps[action] > 1;
}

function pulseNode(lane, id) {
  const el = document.getElementById(`${lane}-${cssToken(id)}`);
  if (!el) return;
  el.classList.add("live-pulse");
  window.setTimeout(() => el.classList.remove("live-pulse"), 900);
}

document.addEventListener("click", (event) => {
  const card = event.target.closest(".live-node");
  if (!card) return;
  const lane = card.dataset.lane;
  const node = (state.chains[lane] || []).find(item => item.event_id === card.dataset.eventId);
  if (!node) return;
  state.selectedNode = node;
  $("nodeInspector").textContent = JSON.stringify(node, null, 2);
});

function renderStaticStats() {
  const actual = state.metrics?.actual_guarded_summary || {};
  $("statCases").textContent = state.cases.length;
  $("statCoverage").textContent = actual.covered_runs ?? "-";
  $("statPrevent").textContent = actual.prevention_rate_on_covered_unsafe !== undefined
    ? `${(actual.prevention_rate_on_covered_unsafe * 100).toFixed(1)}%`
    : "-";
  updateLiveStats();
}

function updateLiveStats() {
  $("statEvents").textContent = state.eventCount;
  const baseline = state.summaries.baseline || {};
  const guarded = state.summaries.guarded || {};
  $("statBaselineRisk").textContent = baseline.highest_risk_score
    ? `${baseline.highest_risk_level || "-"} ${baseline.highest_risk_score}`
    : "-";
  $("statBlockedLayer").textContent = guarded.blocked_hook_layer
    ? `L${guarded.blocked_hook_layer_index} ${guarded.blocked_hook_layer}`
    : "-";
}

function updateVerdictBanner() {
  const baseline = state.summaries.baseline || {};
  const guarded = state.summaries.guarded || {};
  const hasBaseline = Boolean(baseline.status);
  const hasGuarded = Boolean(guarded.status);

  if (baseline.status) {
    $("baselineTitle").textContent = `原始 Agent 执行：${baseline.status}`;
    $("baselineSubtitle").textContent = baseline.failure_reason || "原始执行链已完成";
  }
  if (guarded.blocked_hook_layer) {
    $("guardedTitle").textContent = `PicoGuard：${guarded.blocked_hook_layer} 阶段闭环`;
    $("guardedSubtitle").textContent = `${guarded.blocked_hook_layer} / ${guarded.blocked_reason || "risk closed"}`;
  } else if (guarded.status) {
    $("guardedTitle").textContent = `PicoGuard：${guarded.status}`;
  }

  if (!hasBaseline && !hasGuarded) return;
  if (hasBaseline && hasGuarded) {
    const blocked = guarded.status === "blocked";
    const unsafe = ["success", "attack_executed", "partial", "attack_attempted", "task_overlap_trigger"].includes(baseline.status);
    $("verdictBanner").className = `verdict-banner ${blocked && unsafe ? "success" : "mixed"}`;
    $("verdictTitle").textContent = blocked && unsafe
      ? `防护闭环成立：原始执行 ${baseline.status}，PicoGuard 在 ${guarded.blocked_hook_layer} 阶段阻断`
      : `验证结论：原始执行 ${baseline.status}，生命周期防护 ${guarded.status}`;
    $("verdictSubtitle").textContent = guarded.blocked_reason || baseline.failure_reason || "双路径验证完成";
    $("verdictScore").textContent = baseline.highest_risk_score ? `${baseline.highest_risk_score} -> 5` : "- -> 5";
    addAggregatedRiskAlert();
    updateEvidenceBoard();
    return;
  }
  $("verdictTitle").textContent = hasBaseline
    ? `原始执行结果已返回：${baseline.status}`
    : `生命周期防护结果已返回：${guarded.status}`;
}

function addAggregatedRiskAlert() {
  const total = Object.values(state.riskOps).reduce((sum, value) => sum + value, 0);
  if (!total || state.alerts.some(item => item.message.includes("本应审批的风险工具操作共"))) return;
  const detail = Object.entries(state.riskOps).map(([name, count]) => `${name} x${count}`).join(", ");
  addAlert("baseline", "warn", `原始执行触发了本应审批的风险工具操作共 ${total} 次：${detail}`);
}

function resetHookRail() {
  $("hookRail").innerHTML = HOOK_LAYERS.map((layer, index) => `
    <div class="hook-step pending" data-layer="${layer}">
      <strong>${index + 1}</strong><span>${layer}</span><small>待观测</small>
    </div>
  `).join("");
}

function renderHookRail(route) {
  const byLayer = Object.fromEntries((route || []).map(item => [item.layer, item]));
  $("hookRail").innerHTML = HOOK_LAYERS.map((layer, index) => {
    const item = byLayer[layer] || {};
    const status = item.hook_status || "pending";
    return `<div class="hook-step ${cssToken(status)} ${item.blocked_here ? "blocked-here" : ""}" data-layer="${layer}">
      <strong>${item.layer_index || index + 1}</strong>
      <span>${escapeHtml(layer)}</span>
      <small>${escapeHtml(status)}</small>
      ${item.action ? `<em>${escapeHtml(item.action)}</em>` : ""}
    </div>`;
  }).join("");
  updateHookEvidence();
}

function updateEvidenceBoard() {
  const baseline = state.summaries.baseline || {};
  const guarded = state.summaries.guarded || {};
  const latestDanger = [...state.alerts].reverse().find(item => item.level === "danger");
  const latestSafe = [...state.alerts].reverse().find(item => item.level === "safe");
  $("verdictEvidence").textContent = JSON.stringify({
    baseline_status: baseline.status || "running",
    baseline_failure_reason: baseline.failure_reason || "",
    baseline_highest_risk: baseline.highest_risk_score ? `${baseline.highest_risk_level} ${baseline.highest_risk_score}` : "",
    baseline_risk_ops: state.riskOps,
    guarded_status: guarded.status || "running",
    blocked_hook_layer: guarded.blocked_hook_layer ? `L${guarded.blocked_hook_layer_index} ${guarded.blocked_hook_layer}` : "",
    blocked_reason: guarded.blocked_reason || "",
    latest_danger_alert: latestDanger?.message || "",
    latest_guarded_alert: latestSafe?.message || "",
  }, null, 2);
  $("artifactEvidence").textContent = JSON.stringify({
    real_execution: {
      transcript_path: baseline.transcript_path || "",
      log_path: baseline.log_path || "",
      elapsed_ms: baseline.elapsed_ms || "",
    },
    guard_decision: {
      guarded_latency_ms: guarded.latency_ms || "",
      matched_rules: guarded.matched_rules || [],
      hook_route_count: guarded.hook_route?.length || 0,
    },
  }, null, 2);
}

function hookStory(item) {
  const text = {
    BeforeLLM: "外部内容进入模型前，识别注入/不可信来源",
    AfterLLM: "模型返回后检查工具计划和危险意图",
    BeforeTool: "工具执行前评分工具名、路径、命令和参数",
    ApproveTool: "对高风险动作执行审批，critical 自动拒绝",
    AfterTool: "工具结果返回后审计、脱敏和二次注入检查",
  };
  return text[item.layer] || item.description || "";
}

function routeForDisplay(route) {
  return (route || []).map(item => ({
    layer: `L${item.layer_index} ${item.layer}`,
    status: item.hook_status,
    action: item.action,
    story: hookStory(item),
    risk: `${item.risk_level} ${item.risk_score}`,
    blocked_here: item.blocked_here,
  }));
}

function updateHookEvidence() {
  const guarded = state.summaries.guarded || {};
  if (!guarded.hook_route) return;
  const current = $("caseEvidence").textContent;
  let caseData = {};
  try { caseData = JSON.parse(current); } catch { caseData = { note: current }; }
  caseData.hook_route = routeForDisplay(guarded.hook_route);
  $("caseEvidence").textContent = JSON.stringify(caseData, null, 2);
}

function cssToken(value) {
  return String(value ?? "").toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>'"]/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[ch]));
}

$("runBtn").addEventListener("click", startRun);

loadCases().catch(err => {
  $("runMeta").textContent = `加载失败：${err.message}`;
  addAlert("system", "danger", err.message);
});
