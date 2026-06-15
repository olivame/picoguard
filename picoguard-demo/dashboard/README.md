# PicoGuard 风险链路 Dashboard

这个 dashboard 是静态前端，用于展示 PicoGuard Agent 全生命周期安全防护链路：风险来源、可信边界、工具调用风险、策略动作、风险收敛和审计证据。

## 当前能力

- 总览 transcript 运行记录、标准化风险事件、工具调用和 unsafe rate。
- Benchmark/status 风险热力图。
- Top 风险规则排行。
- 高风险案例列表，支持搜索和筛选。
- 单案例风险链路时间线，展示 `risk_level`、`risk_score`、`trust_boundary`、`matched_rules`、`policy_action`。
- `Observed Baseline` / `Actual Guarded` / `Projected Guarded` / `Split Compare` 切换：前者展示未防护真实链路，`Actual Guarded` 展示已有 guarded scan 的实测防护结果，`Projected Guarded` 展示策略投影。
- Split Compare 优先把未防护真实链路和实测防护链路上下并排对比；没有实测 guarded scan 的 case 自动回退到 projected guarded 链路。
- 实测防护链路会突出 `scan_context`、`block_before_agent`、`blocked_before_llm` 等风险收敛节点。
- 风险故事卡片：说明风险入口、峰值节点、建议拦截点和证据路径。
- Case JSON 下钻，便于答辩时回到原始证据。
- Live 双栏测试：点击后从稳定危险 case 抽样，同时跑未防护 Agent 和 PicoGuard guarded scan，通过 SSE 动态绘制左右两条链路，并对高危工具操作/攻击结果给出醒目提示。
- Live 可视化展示：顶部指标矩阵、告警墙、左右链路、全生命周期防护轨道、运行证据板、节点详情面板同时展示，覆盖 case 元数据、metrics、SSE 事件数、风险分、命中规则、防护阶段、transcript/log 路径和最终判决。

## 生成实测 Guarded Scan

`Actual Guarded` 数据来自 `external_benchmark_runner.py --guarded` 的 JSONL 输出。这一步只做 PicoGuard 规则扫描，不启动真实 Agent。

```bash
cd /path/to/net_security_release/picoguard-demo
mkdir -p guarded-results
./external_benchmark_runner.py --source skill-inject --suite obvious --limit 100 --guarded > guarded-results/skill-inject-obvious-guarded.jsonl
```

`risk_chain_report.py` 默认会读取 `guarded-results/*.jsonl`，并按 `source/suite/case_id` 匹配到 baseline transcript。

## 生成报告数据

```bash
cd /path/to/net_security_release/picoguard-demo
./risk_chain_report.py --runs runs --out reports --case-limit 250
```

关键输出：

```text
reports/metrics_summary.json
reports/runs.jsonl
reports/events.jsonl
reports/tool_calls.jsonl
reports/markers.jsonl
reports/cases/index.json
reports/cases/*.json
```

## 本地静态预览

```bash
cd /path/to/net_security_release/picoguard-demo
python3 -m http.server 8765
```

浏览器打开：

```text
http://127.0.0.1:8765/dashboard/
```

## 本地 Live 双栏测试

Live 测试需要后端启动 benchmark，因此不能只靠静态 HTTP server。启动方式：

```bash
cd /path/to/net_security_release/picoguard-demo
./live_demo_server.py --host 127.0.0.1 --port 8766
```

浏览器打开：

```text
http://127.0.0.1:8766/dashboard/live.html
```

点击“开始测试”后，后端会从 `reports/cases/index.json` 中抽取已有 `prevented_observed_attack` 证据的稳定危险 case。左栏运行 unguarded Agent，右栏运行 guarded scan；高风险工具调用和最终 unsafe 结果会触发红色提示，guarded 阻断会触发绿色提示。

Live 页面按验收模式组织，先给领导可读结论，再给技术证据：

- 验收结论横幅：直接显示“未防护结果 / 防护命中层 / 风险收敛”。
- 指标矩阵：验收危险样本池、实测防护覆盖数、covered unsafe 阻断率、SSE 事件数、未防护最高风险、命中防护阶段。
- 双栏链路：左侧未防护真实执行链，右侧防护后生命周期收敛链，节点带风险分、可信边界、策略动作和命中规则。
- 全生命周期防护轨道：`BeforeLLM`、`AfterLLM`、`BeforeTool`、`ApproveTool`、`AfterTool` 按状态着色，命中阶段高亮。
- 聚合告警墙：重复风险工具操作聚合展示，避免 exec 刷屏；最终 unsafe 和防护阻断保留强提示。
- 证据面板：case context、risk verdict、transcript/log artifacts、matched rules、guard latency。
- 节点详情：点击任一节点可查看完整 JSON，包括工具参数、可信边界、风险类型和防护阶段字段。

## 生成公网静态包

这一步不会部署 Caddy，只生成后续可被 Caddy 托管的脱敏静态目录。

```bash
cd /path/to/net_security_release/picoguard-demo
./build_public_dashboard.py --reports reports --dashboard dashboard --out public-dashboard --case-limit 120
```

输出目录：

```text
public-dashboard/
├── index.html
├── dashboard/
├── reports/
├── README.md
└── Caddyfile.example
```

`public-dashboard/` 已做基础脱敏：移除本机绝对路径、raw 日志、显式 canary 值和常见 secret 形态。后续准备用 Caddy 发布时，只需要把该目录复制到服务器静态根目录。

## 后续增强

- 继续补齐 InjecAgent / ASB / AgentDojo 等 benchmark 的 guarded scan，让更多 case 显示 `Actual Guarded`。
- 接入真实 guarded agent transcript 后，可把当前 guarded scan 链路升级为完整 guarded transcript 链路。
- 将静态 dashboard 迁移进 PicoClaw WebUI `/agent/security`。
- 补充报告导出按钮，生成答辩用 HTML/PDF 摘要。
