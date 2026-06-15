# 排错指南

先运行：

```bash
./scripts/doctor.sh
```

脚本最后会给出推荐的下一条命令。

## 没有 Python / Git / Go

Ubuntu / Debian 直接运行：

```bash
sudo ./scripts/install_system_deps.sh
```

然后重新检查：

```bash
./scripts/doctor.sh
```

## sudo 脚本提示不是 Ubuntu / Debian

`install_system_deps.sh` 只自动支持 `apt-get`。其他发行版请手动安装：

```text
python3 python3-venv python3-pip git curl ca-certificates build-essential make
Go 1.25.10 或更新
```

然后继续：

```bash
./scripts/doctor.sh
```

## Go 版本不够

现象：

```text
Go 1.25.10+ is required by picoclaw/go.mod
```

Ubuntu / Debian：

```bash
sudo ./scripts/install_system_deps.sh
```

然后：

```bash
./scripts/build_picoclaw.sh
```

## 端口被占用

现象：

```text
OSError: [Errno 98] Address already in use
```

换一个端口：

```bash
PORT=8877 ./scripts/deploy_local.sh
```

打开：

```text
http://127.0.0.1:8877/dashboard/
```

## 缺少 PyYAML

现象：

```text
Missing PyYAML
```

运行：

```bash
./scripts/setup_python_env.sh
```

## 缺少 benchmark 数据

现象：

```text
Missing benchmark data
```

运行：

```bash
./scripts/setup_benchmarks.sh
```

这一步需要能访问 GitHub。

## 真实 Agent 提示缺少 PicoClaw binary

现象：

```text
Missing PicoClaw binary
```

运行：

```bash
./scripts/build_picoclaw.sh
```

## 真实 Agent 提示缺少 config

现象：

```text
Missing PicoClaw config
```

运行：

```bash
./scripts/configure_model.sh
```

然后：

```bash
./scripts/run_real_agent_benchmark.sh
```

## API key 配错或模型不可用

先查看 PicoClaw 状态：

```bash
PICOCLAW_HOME="$PWD/runtime/picoclaw-home" \
PICOCLAW_CONFIG="$PWD/runtime/picoclaw-home/config.json" \
./picoclaw/build/picoclaw status --no-color
```

常见原因：

- API key 写错。
- `MODEL_NAME` 和运行时的 `MODEL` 不一致。
- `PROVIDER`、`MODEL`、`API_BASE` 和你的服务商不匹配。
- 服务商账号余额不足或模型没有权限。

重新配置：

```bash
./scripts/configure_model.sh
```

## dashboard 能打开但没有 live 数据

静态 dashboard 使用 `demo-data/public-dashboard`，不需要 live 后端。

Live 页面需要先生成报告：

```bash
./scripts/setup_python_env.sh
./scripts/setup_benchmarks.sh
LIMIT=3 ./scripts/run_guarded_scan.sh
./scripts/start_live_demo.sh
```

打开：

```text
http://127.0.0.1:8766/dashboard/live.html
```

## 不想写入用户主目录

默认不会写入用户主目录。运行数据在：

```text
runtime/picoclaw-home/
```

如果你想改到别的位置，复制 `.env.example`：

```bash
cp .env.example .env
```

然后编辑 `.env` 里的 `PICOCLAW_HOME`、`PICOCLAW_CONFIG`、`PICOCLAW_WORKSPACE`。
