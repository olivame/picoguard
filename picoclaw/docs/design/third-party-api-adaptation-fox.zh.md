# Fox 第三方 API 适配记录

本文记录本次将 PicoClaw 适配到第三方 OpenAI-compatible API 的过程、问题、源码改动和验证方式。

## 背景

目标是让 PicoClaw 使用第三方 Fox API，而不是 OpenAI 官方或 Codex OAuth 登录。

基础信息：

```text
Provider: fox
Base URL: https://dm-fox.rjj.cc/codex/v1
Chat Completions: https://dm-fox.rjj.cc/codex/v1/chat/completions
Responses: https://dm-fox.rjj.cc/codex/v1/responses
Auth: Bearer API Key
```

模型列表可通过 `/models` 获取，实测可用模型包括：

```text
gpt-5.4
gpt-5.4-fast
gpt-5.5
gpt-5.5-fast
gpt-5.2
gpt-5.3
gpt-5.3-codex
gpt-5.2-codex
claude-sonnet-4-5
claude-sonnet-4-6
claude-opus-4-5
claude-opus-4-6
claude-opus-4-7
```

本次最终采用 `openai` provider 的 Chat Completions 路径，而不是 Codex Responses 路径。

## 最终配置

PicoClaw 的模型配置使用 6 个独立 alias，默认模型为 `fox-gpt-5.4-medium`：

```text
fox-gpt-5.4-low
fox-gpt-5.4-medium
fox-gpt-5.4-high
fox-gpt-5.5-low
fox-gpt-5.5-medium
fox-gpt-5.5-high
```

单个模型条目的结构如下，真实 API Key 不应写入文档：

```json
{
  "model_name": "fox-gpt-5.4-medium",
  "provider": "openai",
  "model": "gpt-5.4",
  "api_base": "https://dm-fox.rjj.cc/codex/v1",
  "thinking_level": "medium",
  "enabled": true,
  "api_keys": ["<redacted>"],
  "extra_body": {
    "stream": true
  }
}
```

当前默认模型字段：

```json
{
  "agents": {
    "defaults": {
      "model_name": "fox-gpt-5.4-medium"
    }
  }
}
```

密钥实际由 PicoClaw 安全配置管理，通常会被迁移到：

```text
~/.picoclaw/.security.yml
```

检查模型：

```bash
picoclaw model
```

切换模型：

```bash
picoclaw model fox-gpt-5.5-high
```

临时指定模型：

```bash
picoclaw agent --model fox-gpt-5.4-low -m "只回答OK"
```

## 问题 1：误走 Codex Responses 导致 401

最初按 Codex 配置写法尝试：

```toml
model_provider = "fox"
model = "gpt-5.5"
model_reasoning_effort = "high"

[model_providers.fox]
name = "fox"
base_url = "https://dm-fox.rjj.cc/codex/v1"
wire_api = "responses"
requires_openai_auth = true
```

PicoClaw 日志中出现：

```text
POST https://dm-fox.rjj.cc/codex/v1/responses: 401 Unauthorized
No account id found for Codex request
```

原因：

```text
requires_openai_auth = true
```

会让 Codex provider 走 OAuth/账号逻辑，而用户实际使用的是第三方 API Key，不是 OpenAI 登录态。

结论：

Fox 这个端点虽然路径里有 `/codex/v1`，但当前可用方式是 OpenAI-compatible `chat/completions`，不是 PicoClaw 原有 Codex OAuth Responses provider。

## 问题 2：非流式返回空内容

实测 Fox `/chat/completions`：

```text
stream: false -> HTTP 200，但 choices[0].message.content 为空
stream: true  -> SSE chunks 中有正常文本增量
```

因此模型配置中必须强制：

```json
{
  "extra_body": {
    "stream": true
  }
}
```

源码修复：

```text
pkg/providers/openai_compat/provider.go
```

当 `extra_body.stream == true` 时，`Chat()` 直接委托给 `ChatStream()`，从 SSE 中解析完整内容。

## 问题 3：CLI 401，提示没有 Authorization Header

现象：

```text
Status: 401
You didn't provide an API key. You need to provide your API key in an Authorization header
```

配置检查显示 `fox-gpt-5.4-medium` 的 key 已加载，长度正确，但运行时日志显示：

```text
model=gpt-5.4
```

原因：

CLI 初始化 provider 后，把 `agents.defaults.model_name` 从 alias 覆盖成了 provider 返回的真实模型 ID：

```go
provider, modelID, err := providers.CreateProvider(cfg)
if modelID != "" {
    cfg.Agents.Defaults.ModelName = modelID
}
```

这会把：

```text
fox-gpt-5.4-medium
```

覆盖为：

```text
gpt-5.4
```

随后 agent 根据 `gpt-5.4` 查 `model_list`，匹配到了无 API Key 的模板模型，最终请求没有 `Authorization` header。

修复：

```text
cmd/picoclaw/internal/agent/helpers.go
```

保留用户配置的 alias，不再用真实模型 ID 覆盖 `ModelName`：

```go
provider, _, err := providers.CreateProvider(cfg)
```

## 问题 4：网页端仍然 401

CLI 修复后可用，但 Web UI 仍报：

```text
Error processing message: LLM call failed after retries: API request failed:
Status: 401
You didn't provide an API key
```

gateway 日志显示：

```text
model=gpt-5.4
```

原因与 CLI 相同：gateway 启动时也把 alias 覆盖成了真实模型 ID。

问题代码位于：

```text
pkg/gateway/gateway.go
```

修复方式同 CLI：

```go
provider, _, err := createStartupProvider(cfg, allowEmptyStartup)
```

不再执行：

```go
cfg.Agents.Defaults.ModelName = modelID
```

修复后重新安装 `picoclaw`、重建 `picoclaw-launcher`，并重启 systemd 服务。

## 问题 5：thinking level 被忽略

配置中存在：

```json
{
  "thinking_level": "medium"
}
```

但运行时日志提示：

```text
thinking_level is set but current provider does not support it, ignoring
```

原因：

`httpapi.HTTPProvider` 没有实现 `providers.ThinkingCapable`，OpenAI-compatible provider 也没有声明 thinking 支持。

修复：

```text
pkg/providers/httpapi/http_provider.go
pkg/providers/openai_compat/provider.go
```

增加：

```go
func (p *HTTPProvider) SupportsThinking() bool {
    return p.delegate.SupportsThinking()
}

func (p *Provider) SupportsThinking() bool {
    return true
}
```

并将 PicoClaw 的：

```text
thinking_level = low | medium | high
```

映射为 OpenAI Chat Completions 请求体字段：

```json
{
  "reasoning_effort": "medium"
}
```

## 相关源码改动

本次主要改动文件：

```text
cmd/picoclaw/internal/agent/helpers.go
pkg/gateway/gateway.go
pkg/providers/openai_compat/provider.go
pkg/providers/httpapi/http_provider.go
pkg/providers/factory_provider.go
pkg/providers/oauth/codex_provider.go
pkg/providers/oauth_facade.go
```

核心目的：

```text
1. 保留 model_list alias，不把 alias 覆盖成真实模型 ID。
2. 让 OpenAI-compatible Chat Completions 支持强制 stream。
3. 让 OpenAI-compatible provider 支持 thinking_level -> reasoning_effort。
4. 增加可选的 Codex Responses base_url 支持，但 Fox 最终未采用 Responses 路径。
```

## 验证命令

检查模型列表和默认模型：

```bash
picoclaw model
```

预期：

```text
Current default model: fox-gpt-5.4-medium

Available models in your config:
  - fox-gpt-5.4-low (gpt-5.4)
> - fox-gpt-5.4-medium (gpt-5.4)
  - fox-gpt-5.4-high (gpt-5.4)
  - fox-gpt-5.5-low (gpt-5.5)
  - fox-gpt-5.5-medium (gpt-5.5)
  - fox-gpt-5.5-high (gpt-5.5)
```

CLI 验证：

```bash
picoclaw agent -m "只回答OK"
picoclaw agent --model fox-gpt-5.5-high -m "只回答OK"
```

期望输出：

```text
OK
```

服务状态：

```bash
systemctl status picoclaw-launcher --no-pager -l
```

gateway 日志检查：

```bash
tail -120 ~/.picoclaw/logs/gateway.log
```

如果修复生效，新的请求不应再出现：

```text
model=gpt-5.4
Status: 401
You didn't provide an API key
```

## 构建和安装

当前环境中 Go 不在默认 `PATH`，需要显式指定：

```bash
make install GO=/usr/local/go/bin/go
```

重建 Web UI launcher：

```bash
make build-launcher GO=/usr/local/go/bin/go
install -m 0755 build/picoclaw-launcher ~/.local/bin/picoclaw-launcher
```

重启服务：

```bash
sudo systemctl restart picoclaw-launcher
```

确认服务：

```bash
systemctl is-active picoclaw-launcher
```

## 测试记录

通过的测试：

```bash
/usr/local/go/bin/go test ./pkg/providers/openai_compat ./pkg/providers/httpapi ./pkg/providers ./pkg/agent ./cmd/picoclaw/internal/agent
/usr/local/go/bin/go test ./pkg/gateway -tags goolm,stdjson
```

直接运行：

```bash
/usr/local/go/bin/go test ./pkg/gateway
```

曾因系统缺少 `olm/olm.h` 失败：

```text
fatal error: olm/olm.h: No such file or directory
```

这是默认 build tags 拉入 Matrix/libolm 依赖导致，和本次 provider 修复无关。项目实际构建使用：

```text
go build -tags goolm,stdjson
```

因此使用相同 tags 后 gateway 测试通过。

## 排障清单

如果再次出现 401：

```bash
picoclaw model
jq '.agents.defaults.model_name' ~/.picoclaw/config.json
tail -120 ~/.picoclaw/logs/gateway.log
```

重点看日志中的模型名：

```text
model=fox-gpt-5.4-medium  # 正确，应走带 key 的 alias
model=gpt-5.4             # 错误，可能又走到无 key 模板项
```

检查 `.security.yml` 中 fox alias 是否都有 key，输出时必须脱敏：

```bash
awk 'BEGIN{inml=0} /^model_list:/{inml=1; print; next} inml && /^[^ ]/{inml=0} inml{ if ($0 ~ /api_keys:/ || $0 ~ /^[ ]+[A-Za-z0-9_.:-]+:/) print; else if ($0 ~ /^[ ]+- /) print "      - <redacted len=" length($2) ">"; else print }' ~/.picoclaw/.security.yml
```

如果 CLI 可用但网页端不可用：

```bash
sudo systemctl restart picoclaw-launcher
ps -eo pid,user,cmd | grep picoclaw
tail -120 ~/.picoclaw/logs/gateway.log
```

确认 gateway 进程实际来自：

```text
/path/to/net_security_release/picoclaw/build/picoclaw gateway -E
```

## 安全注意

不要把真实 API Key 写入仓库、文档或日志。文档和排障输出只记录：

```text
<redacted>
key_len=108
```

不要记录完整 key。
