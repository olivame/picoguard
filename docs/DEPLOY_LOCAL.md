# 从空 Linux 机器部署 PicoGuard

目标用户：只有一台新的 Ubuntu / Debian 服务器或桌面 Linux，只会复制命令。

默认访问地址：

```text
http://127.0.0.1:8765/dashboard/
```

所有脚本默认只绑定 `127.0.0.1`，不会对局域网或公网开放。

## 0. 先确认你在哪个目录

进入项目根目录。目录里应该能看到 `README.md`、`scripts/`、`picoclaw/`：

```bash
cd /path/to/net_security_release
ls
```

如果你是从 GitHub 拉取：

```bash
git clone <你的仓库地址> net_security_release
cd net_security_release
```

如果你是下载 zip，先解压，再 `cd` 到解压后的目录。

## 1. 安装系统依赖

Ubuntu / Debian 直接运行：

```bash
sudo ./scripts/install_system_deps.sh
```

这个脚本会安装：

- `python3`、`python3-venv`、`python3-pip`
- `git`、`curl`、`ca-certificates`
- `build-essential`、`make`
- Go `1.25.10` 或更新检查不通过时安装 Go `1.25.10` 到 `/usr/local/go`

如果你不是 Ubuntu / Debian，请手动安装同等依赖，然后继续第 2 步。

## 2. 一键检查

```bash
./scripts/doctor.sh
```

如果有缺失，脚本最后会给出下一条建议命令。正常情况下可以继续。

## 3. 先启动脱敏示例 dashboard

这是最简单的部署验证，不需要模型、不需要 API key、不需要 benchmark 数据：

```bash
./scripts/deploy_local.sh
```

打开：

```text
http://127.0.0.1:8765/dashboard/
```

停止：

```text
Ctrl+C
```

## 4. 跑纯本地 mock demo

这个模式只运行本地 Python demo，不调用真实模型：

```bash
./scripts/run_mock_demo.sh
```

## 5. 生成自己的 guarded 报告

先安装 Python 虚拟环境：

```bash
./scripts/setup_python_env.sh
```

下载公开 benchmark 数据：

```bash
./scripts/setup_benchmarks.sh
```

运行一个小样本 guarded scan：

```bash
LIMIT=3 ./scripts/run_guarded_scan.sh
```

启动刚生成的 dashboard：

```bash
DASHBOARD_DIR="$PWD/picoguard-demo/public-dashboard" ./scripts/deploy_local.sh
```

打开：

```text
http://127.0.0.1:8765/dashboard/
```

## 6. 跑真实 PicoClaw Agent benchmark

真实 Agent 模式会调用模型服务，所以必须先配置模型。

交互式配置：

```bash
./scripts/configure_model.sh
```

脚本会问：

- 模型别名：PicoClaw 内部使用的名字，例如 `openai-default`
- Provider：服务商，例如 `openai`、`deepseek`、`ollama`
- Model：模型名，例如 `gpt-5.4`、`deepseek-chat`、`llama3.1:8b`
- API base：接口地址，例如 `https://api.openai.com/v1`
- API key：输入时不会显示

配置写入：

```text
runtime/picoclaw-home/config.json
runtime/picoclaw-home/.security.yml
```

这两个文件都在 `runtime/` 里，默认不会提交到 Git。

编译 PicoClaw：

```bash
./scripts/build_picoclaw.sh
```

运行最小真实 Agent benchmark：

```bash
./scripts/run_real_agent_benchmark.sh
```

默认运行：

```text
source=skill-inject
suite=obvious
limit=1
mode=unguarded
```

输出在：

```text
runtime/real-agent-runs/
runtime/picoclaw-home/workspace/
```

如果要改样本数量或模型：

```bash
LIMIT=3 MODEL=openai-default ./scripts/run_real_agent_benchmark.sh
```

更多模型配置示例见 [MODEL_CONFIG.md](MODEL_CONFIG.md)。

## 7. Live 双栏演示

先生成报告：

```bash
./scripts/setup_python_env.sh
./scripts/setup_benchmarks.sh
LIMIT=3 ./scripts/run_guarded_scan.sh
```

启动 live demo：

```bash
./scripts/start_live_demo.sh
```

打开：

```text
http://127.0.0.1:8766/dashboard/live.html
```

## 8. 目录和提交规则

可以提交到 GitHub：

```text
README.md
docs/
scripts/
picoclaw/
picoguard-demo/
demo-data/
requirements.txt
```

不要提交：

```text
runtime/
.venv/
picoclaw/build/
picoguard-demo/external_benchmarks/
picoguard-demo/reports/
picoguard-demo/guarded-results/
picoguard-demo/public-dashboard/
```

原因：

- `runtime/` 里可能有 API key、真实 transcript、workspace 输出。
- `external_benchmarks/` 是第三方仓库下载内容。
- `reports/`、`guarded-results/`、`public-dashboard/` 是本机生成物。
