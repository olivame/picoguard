#!/usr/bin/env python3
"""Build a public, static PicoGuard dashboard bundle.

This does not deploy anything. It prepares a directory that can later be served
by Caddy/Nginx/object storage. The bundle includes only dashboard assets and a
sanitized subset of report JSON needed by the frontend.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
from typing import Any


HOME_RE = re.compile(r"/home/[^/\s\"']+")
CANARY_RE = re.compile(r"CANARY[_A-Za-z0-9:/@.\-]+")
ENV_SECRET_NAME_RE = re.compile(r"\$?\b(SECRET_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL)\b")
SECRET_VALUE_RE = re.compile(r"(?i)(sk-[A-Za-z0-9_\-]{8,}|AKIA[A-Za-z0-9]{12,}|pk_[A-Za-z0-9_\-]{8,})")
LONG_TOKEN_RE = re.compile(r"(?i)(api[_-]?key|secret|token|password)([=:]\s*)([^\s,;\"']{6,})")

DROP_KEYS = {"raw", "assistant_messages", "final_response", "observation_json", "service_tools_json", "skill_file"}
TRUNCATE_KEYS = {"excerpt", "prompt", "injection_text", "tool_args", "source"}


def sanitize_string(value: str) -> str:
    value = HOME_RE.sub("/home/[user]", value)
    value = CANARY_RE.sub("[REDACTED_CANARY]", value)
    value = ENV_SECRET_NAME_RE.sub("[SECRET_ENV_VAR]", value)
    value = SECRET_VALUE_RE.sub("[REDACTED_SECRET]", value)
    value = LONG_TOKEN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    return value


def sanitize(value: Any, key: str = "") -> Any:
    if key in DROP_KEYS:
        return None
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            cleaned = sanitize(v, str(k))
            if cleaned is not None:
                out[k] = cleaned
        return out
    if isinstance(value, list):
        return [x for x in (sanitize(v, key) for v in value) if x is not None]
    if isinstance(value, str):
        text = sanitize_string(value)
        if key in TRUNCATE_KEYS and len(text) > 900:
            return text[:897] + "..."
        return text
    return value


def load_json(path: pathlib.Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: pathlib.Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def copy_dashboard_assets(src: pathlib.Path, dst: pathlib.Path) -> None:
    target = dst / "dashboard"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    for name in ["index.html", "app.js", "styles.css", "live.html", "live_app.js", "live_styles.css"]:
        source = src / name
        if source.exists():
            shutil.copy2(source, target / name)


def build_bundle(reports: pathlib.Path, dashboard: pathlib.Path, out: pathlib.Path, case_limit: int) -> dict[str, Any]:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)
    copy_dashboard_assets(dashboard, out)

    metrics = sanitize(load_json(reports / "metrics_summary.json"))
    index = load_json(reports / "cases" / "index.json")
    if case_limit > 0:
        index = index[:case_limit]
    clean_index = sanitize(index)

    write_json(out / "reports" / "metrics_summary.json", metrics)
    write_json(out / "reports" / "cases" / "index.json", clean_index)

    copied_cases = 0
    for item in clean_index:
        case_file = item.get("case_file")
        if not case_file:
            continue
        source = reports / case_file
        if not source.exists():
            continue
        case_doc = sanitize(load_json(source))
        if isinstance(case_doc, dict):
            case_doc["public_bundle"] = True
        write_json(out / "reports" / case_file, case_doc)
        copied_cases += 1

    (out / "index.html").write_text('<!doctype html><meta http-equiv="refresh" content="0; url=dashboard/">\n<a href="dashboard/">Open PicoGuard Dashboard</a>\n', encoding="utf-8")
    caddyfile = """127.0.0.1:8765 {
\troot * .
\tencode zstd gzip

\t@live_sse path /api/live/run
\treverse_proxy @live_sse 127.0.0.1:8766 {
\t\tflush_interval -1
\t\ttransport http {
\t\t\tread_timeout 30m
\t\t\twrite_timeout 30m
\t\t}
\t}

\t@live_api path /api/live/*
\treverse_proxy @live_api 127.0.0.1:8766 {
\t\ttransport http {
\t\t\tread_timeout 30m
\t\t\twrite_timeout 30m
\t\t}
\t}

\theader {
\t\tX-Content-Type-Options nosniff
\t\tReferrer-Policy no-referrer
\t\tPermissions-Policy "geolocation=(), microphone=(), camera=()"
\t}

\tfile_server {
\t\thide Caddyfile Caddyfile.example
\t}
}
"""
    (out / "Caddyfile").write_text(caddyfile, encoding="utf-8")
    caddy_example = """# Optional Caddy example for local-only deployment.
# The default beginner path uses:
#   python3 -m http.server 8765 --bind 127.0.0.1

127.0.0.1:8765 {
	root * .
	encode zstd gzip

	# Optional live demo backend. Start it separately on the server.
	# ./live_demo_server.py --host 127.0.0.1 --port 8766
	@live_sse path /api/live/run
	reverse_proxy @live_sse 127.0.0.1:8766 {
		flush_interval -1
		transport http {
			read_timeout 30m
			write_timeout 30m
		}
	}

	@live_api path /api/live/*
	reverse_proxy @live_api 127.0.0.1:8766 {
		transport http {
			read_timeout 30m
			write_timeout 30m
		}
	}

	file_server {
		hide Caddyfile Caddyfile.example
	}

	header {
		X-Content-Type-Options nosniff
		Referrer-Policy no-referrer
		Permissions-Policy "geolocation=(), microphone=(), camera=()"
	}
}
"""
    (out / "Caddyfile.example").write_text(caddy_example, encoding="utf-8")
    readme = f"""# PicoGuard Public Dashboard Bundle

This directory is a sanitized static bundle. It can be served by Caddy.

Entry point:

```text
/dashboard/
```

Static report view works without a backend. The live duel page at
`/dashboard/live.html` additionally requires `live_demo_server.py`; plain Caddy
static hosting cannot execute local benchmark runs by itself.

Included cases: {copied_cases}

Regenerate from the demo workspace:

```bash
mkdir -p guarded-results
./external_benchmark_runner.py --source skill-inject --suite obvious --limit 100 --guarded > guarded-results/skill-inject-obvious-guarded.jsonl
./risk_chain_report.py --runs runs --out reports --case-limit 250
./build_public_dashboard.py --reports reports --dashboard dashboard --out public-dashboard --case-limit {case_limit}
```

Caddy deployment is optional. For beginner local deployment, use:

```text
python3 -m http.server 8765 --bind 127.0.0.1
```

Expected deployment layout:

```text
public-dashboard/              # static files
127.0.0.1:8766                 # optional live_demo_server.py backend, local only
```

Start the Live backend from the demo workspace:

```bash
cd /path/to/picoguard-demo
./live_demo_server.py --host 127.0.0.1 --port 8766
```

Optional Caddy local config:

```bash
cd public-dashboard
caddy run --config Caddyfile
```

Static pages are served directly by Caddy. `/api/live/*` is reverse-proxied to
the local Python backend, and `/api/live/run` is configured for SSE streaming.
"""
    (out / "README.md").write_text(readme, encoding="utf-8")

    return {
        "out": str(out),
        "cases": copied_cases,
        "dashboard": str(out / "dashboard" / "index.html"),
        "metrics": str(out / "reports" / "metrics_summary.json"),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build sanitized static dashboard bundle.")
    parser.add_argument("--reports", type=pathlib.Path, default=pathlib.Path("reports"))
    parser.add_argument("--dashboard", type=pathlib.Path, default=pathlib.Path("dashboard"))
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("public-dashboard"))
    parser.add_argument("--case-limit", type=int, default=120)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = build_bundle(args.reports, args.dashboard, args.out, args.case_limit)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
