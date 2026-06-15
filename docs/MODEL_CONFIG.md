# 模型配置指南

只有真实 PicoClaw Agent benchmark 需要模型配置。只看静态 dashboard 或跑 guarded scan 不需要 API key。

## 一键交互配置

```bash
./scripts/configure_model.sh
```

配置文件会写到：

```text
runtime/picoclaw-home/config.json
runtime/picoclaw-home/.security.yml
```

`config.json` 保存非敏感配置，`.security.yml` 保存 API key。两个文件都在 `runtime/` 目录下，默认不会提交。

## 非交互配置示例

OpenAI 兼容接口：

```bash
MODEL_NAME=openai-default \
PROVIDER=openai \
MODEL=gpt-5.4 \
API_BASE=https://api.openai.com/v1 \
API_KEY='替换成你的 API key' \
./scripts/configure_model.sh
```

DeepSeek：

```bash
MODEL_NAME=deepseek-chat \
PROVIDER=deepseek \
MODEL=deepseek-chat \
API_BASE=https://api.deepseek.com/v1 \
API_KEY='替换成你的 API key' \
./scripts/configure_model.sh
```

OpenRouter：

```bash
MODEL_NAME=openrouter-default \
PROVIDER=openrouter \
MODEL=openai/gpt-5.4 \
API_BASE=https://openrouter.ai/api/v1 \
API_KEY='替换成你的 API key' \
./scripts/configure_model.sh
```

本机 Ollama：

```bash
MODEL_NAME=local-ollama \
PROVIDER=ollama \
MODEL=llama3.1:8b \
API_BASE=http://localhost:11434/v1 \
NO_API_KEY=1 \
./scripts/configure_model.sh
```

注意：Ollama 自己的安装、拉取模型和服务启动需要你另外完成。

## 验证配置

先编译 PicoClaw：

```bash
./scripts/build_picoclaw.sh
```

查看状态：

```bash
PICOCLAW_HOME="$PWD/runtime/picoclaw-home" \
PICOCLAW_CONFIG="$PWD/runtime/picoclaw-home/config.json" \
./picoclaw/build/picoclaw status --no-color
```

看到 `Config`、`Workspace` 为 `✓`，并且对应服务商 API 显示 `✓`，表示配置已被读取。

## 运行真实 Agent benchmark

```bash
./scripts/setup_python_env.sh
./scripts/setup_benchmarks.sh
./scripts/build_picoclaw.sh
./scripts/run_real_agent_benchmark.sh
```

默认只跑 1 条样本。增加数量：

```bash
LIMIT=3 ./scripts/run_real_agent_benchmark.sh
```

指定模型别名：

```bash
MODEL=deepseek-chat ./scripts/run_real_agent_benchmark.sh
```

## 不要泄露这些文件

不要把下面目录上传到 GitHub：

```text
runtime/
```

尤其不要上传：

```text
runtime/picoclaw-home/.security.yml
runtime/real-agent-runs/
runtime/picoclaw-home/workspace/
```
