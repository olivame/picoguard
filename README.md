# PicoGuard 本地发布版

这是一个整理后的 Linux 本地发布工作区，包含修改后的 PicoClaw 源码、PicoGuard demo、脱敏示例 dashboard、benchmark runner 和部署脚本。

默认只监听本机：

```text
http://127.0.0.1:8765/dashboard/
```

## 空机器最快部署

适合 Ubuntu / Debian 新机器。进入项目目录后执行：

```bash
sudo ./scripts/install_system_deps.sh
./scripts/doctor.sh
./scripts/deploy_local.sh
```

浏览器打开：

```text
http://127.0.0.1:8765/dashboard/
```

这个路径只展示脱敏静态 dashboard，不需要 Go、不需要模型、不需要 API key。

## 生成自己的本地报告

```bash
./scripts/setup_python_env.sh
./scripts/setup_benchmarks.sh
LIMIT=3 ./scripts/run_guarded_scan.sh
DASHBOARD_DIR="$PWD/picoguard-demo/public-dashboard" ./scripts/deploy_local.sh
```

## 跑真实 PicoClaw Agent Benchmark

真实 Agent 会调用模型服务，需要 API key 或本地模型服务：

```bash
./scripts/configure_model.sh
./scripts/build_picoclaw.sh
./scripts/run_real_agent_benchmark.sh
```

如果要非交互配置，参考 [docs/MODEL_CONFIG.md](docs/MODEL_CONFIG.md)。

## 重要目录

```text
demo-data/public-dashboard/      开箱即用的脱敏 dashboard
picoclaw/                        修改后的 PicoClaw 源码快照
picoguard-demo/                  PicoGuard demo、报告生成、benchmark runner
runtime/                         本机运行时、模型配置、密钥、benchmark 输出；不要提交
scripts/                         小白部署脚本
docs/                            部署、配置、排错、维护文档
```

## 推荐阅读顺序

1. [docs/DEPLOY_LOCAL.md](docs/DEPLOY_LOCAL.md): 从空 Linux 机器部署。
2. [docs/MODEL_CONFIG.md](docs/MODEL_CONFIG.md): 配置真实 Agent 所需模型和 API key。
3. [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md): 常见错误和处理方式。
4. [docs/MAINTAINING.md](docs/MAINTAINING.md): 后续维护、同步和发布规则。
