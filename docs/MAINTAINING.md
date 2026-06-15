# 维护说明

## 发布原则

这个目录是发布用 monorepo。目标是让用户 clone 后能在 Linux 本机启动，而不是复刻开发机的所有缓存和历史运行数据。

应该提交：

- `picoclaw/` 源码
- `picoguard-demo/` 源码
- `demo-data/public-dashboard/` 脱敏示例 dashboard
- `scripts/` 部署脚本
- `docs/` 文档
- `requirements.txt`
- `.env.example`

不应该提交：

- `runtime/`
- `.venv/`
- `picoclaw/.cache/`
- `picoclaw/build/`
- `picoclaw/web/frontend/node_modules/`
- `picoguard-demo/external_benchmarks/`
- `picoguard-demo/runs/`
- `picoguard-demo/reports/`
- `picoguard-demo/live-runs/`
- `picoguard-demo/public-dashboard/` 运行后生成版本

## 当前来源

`picoclaw/` 来自本机源码快照：

```text
source: ../net_security/picoclaw
branch: dyz
commit: b63e5f09aa3b385184b18d90eba8dcbf402e538d
remote: https://github.com/sipeed/picoclaw.git
```

最初尝试使用 `git subtree` 导入历史，但源仓库历史在当前环境中触发了 `invalid path './.dockerignore'`。因此本发布目录采用源码快照加来源记录的方式。后续如果需要完整历史，可以先在单独 fork 中清理历史路径，再重新导入。

## 更新 PicoClaw 源码

从原工作区重新导出源码快照：

```bash
git -C ../net_security/picoclaw status --short
git -C ../net_security/picoclaw rev-parse HEAD
git -C ../net_security/picoclaw archive --format=tar --output=/tmp/picoclaw-release.tar dyz
rm -rf picoclaw
mkdir -p picoclaw
tar -xf /tmp/picoclaw-release.tar -C picoclaw
```

更新后修改本文件中的 commit 记录。

## 更新示例 dashboard

从原工作区或当前工作区重新生成脱敏包后，只复制静态文件：

```bash
rm -rf demo-data/public-dashboard
mkdir -p demo-data/public-dashboard
cp -a picoguard-demo/public-dashboard/index.html demo-data/public-dashboard/
cp -a picoguard-demo/public-dashboard/dashboard demo-data/public-dashboard/
cp -a picoguard-demo/public-dashboard/reports demo-data/public-dashboard/
```

不要复制公网 Caddy 配置。

## 发布前检查

```bash
./scripts/doctor.sh
./scripts/run_mock_demo.sh
./scripts/deploy_local.sh
```

启动 dashboard 后访问：

```text
http://127.0.0.1:8765/dashboard/
```

确认没有提交大目录：

```bash
du -sh .
git status --short
git status --ignored --short
```
