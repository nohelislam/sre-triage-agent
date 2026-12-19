import asyncio
import json
import logging
import os
import httpx
from fastapi import FastAPI, Request

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("sre-triage-agent")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

LLM_API_URL = os.getenv("LLM_API_URL", "").strip()
LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
LLM_MODEL = os.getenv("LLM_MODEL", "").strip()
LLM_FALLBACK_MODELS = [
    m.strip()
    for m in os.getenv(
        "LLM_FALLBACK_MODELS", "gemini-3.8-flash,gemini-flash-latest"
    ).split(",")
    if m.strip()
]
PROMETHEUS_URL = os.getenv(
    "PROMETHEUS_URL", "http://prometheus:9090"
).strip().rstrip("/")
DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
DISCORD_WEBHOOK_URL_FILE = os.getenv("DISCORD_WEBHOOK_URL_FILE", "").strip()

ENV_CTX = os.getenv(
    "ENVIRONMENT_CONTEXT",
    (
        "Ubuntu VM running Docker Compose (prometheus, alertmanager, grafana, "
        "node-exporter, sre-triage-agent) on observability-stack_default. "
        "Prefer docker ps/logs/inspect/network commands over systemctl."
    ),
).strip()

SYSTEM_PROMPT = f"""You are a Senior Linux SRE assisting an on-call engineer.
Environment: {ENV_CTX}
Analyze the alert and live Prometheus metrics. Reply with valid JSON only:
{{
  "root_cause_hypothesis": "Concise likely cause (1-2 sentences)",
  "severity_assessment": "Operational impact and urgency (1 sentence)",
  "diagnostic_commands": ["command 1", "command 2", "command 3"],
  "recommended_fix": "Short actionable runbook steps"
}}"""

app = FastAPI(title="Autonomous AI SRE Incident Triage Agent")


def _get_discord_url() -> str:
    if DISCORD_WEBHOOK_URL:
        return DISCORD_WEBHOOK_URL
    if DISCORD_WEBHOOK_URL_FILE and os.path.isfile(DISCORD_WEBHOOK_URL_FILE):
        try:
            with open(DISCORD_WEBHOOK_URL_FILE, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            pass
    return ""


def _extract_text(data: dict) -> str:
    for step in data.get("steps") or []:
        if not isinstance(step, dict) or step.get("type") == "thought":
            continue
        content = step.get("content")
        if isinstance(content, list):
            texts = [
                p["text"]
                for p in content
                if isinstance(p, dict)
                and p.get("type") == "text"
                and isinstance(p.get("text"), str)
            ]
            if texts:
                return "\n".join(texts).strip()
        elif isinstance(content, str):
            return content.strip()
        elif isinstance(step.get("text"), str):
            return step["text"].strip()
    for item in data.get("outputs") or []:
        if (
            isinstance(item, dict)
            and item.get("type") == "text"
            and isinstance(item.get("text"), str)
        ):
            return item["text"].strip()
    return json.dumps(data)


def _extract_json(raw: str) -> dict:
    s = raw.strip()
    if s.startswith("```"):
        lines = s.splitlines()[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    span = s[s.find("{") : s.rfind("}") + 1] if "{" in s and "}" in s else ""
    for cand in (s, span):
        if not cand:
            continue
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return {"raw_analysis": raw}


def _fmt_num(val: str | None, suffix: str = "", decimals: int = 1) -> str:
    if val is None:
        return "n/a"
    try:
        return f"{float(val):.{decimals}f}{suffix}"
    except ValueError:
        return str(val)


async def _prom_query(client: httpx.AsyncClient, promql: str) -> str | None:
    try:
        r = await client.get(
            f"{PROMETHEUS_URL}/api/v1/query", params={"query": promql}
        )
        r.raise_for_status()
        res = r.json().get("data", {}).get("result", [])
        if res and len(res[0].get("value", [])) > 1:
            return str(res[0]["value"][1])
        return None
    except Exception as exc:
        logger.warning(f"Prometheus query failed: {exc}")
        return None


async def fetch_prometheus_context(instance: str) -> dict:
    if not PROMETHEUS_URL:
        return {"status": "disabled"}
    inst = instance.replace("\\", "\\\\").replace('"', '\\"')
    queries = {
        "target_up": f'up{{instance="{inst}"}}',
        "cpu_pct": (
            "100 - (avg(rate(node_cpu_seconds_total"
            f'{{mode="idle",instance="{inst}"}}[2m])) * 100)'
        ),
        "mem_pct": (
            f'(1 - (node_memory_MemAvailable_bytes{{instance="{inst}"}} '
            f'/ node_memory_MemTotal_bytes{{instance="{inst}"}})) * 100'
        ),
        "disk_root_pct": (
            f'(1 - (node_filesystem_avail_bytes{{instance="{inst}",'
            'mountpoint="/",fstype!="tmpfs"} '
            f'/ node_filesystem_size_bytes{{instance="{inst}",'
            'mountpoint="/",fstype!="tmpfs"})) * 100'
        ),
        "load_1m": f'node_load1{{instance="{inst}"}}',
    }
    async with httpx.AsyncClient(timeout=5.0) as client:
        keys = list(queries)
        vals = await asyncio.gather(
            *(_prom_query(client, queries[k]) for k in keys)
        )
    raw = dict(zip(keys, vals))
    up_map = {"1": "UP (1)", "0": "DOWN (0)"}
    return {
        "target_up": up_map.get(raw["target_up"], "n/a"),
        "cpu_usage": _fmt_num(raw["cpu_pct"], "%"),
        "memory_usage": _fmt_num(raw["mem_pct"], "%"),
        "disk_root_usage": _fmt_num(raw["disk_root_pct"], "%"),
        "load_1m": _fmt_num(raw["load_1m"], "", decimals=2),
    }


def _model_chain() -> list[str]:
    chain = []
    for m in [LLM_MODEL, *LLM_FALLBACK_MODELS]:
        if m and m not in chain:
            chain.append(m)
    return chain


async def analyze_with_llm(alert_ctx: dict, prom_ctx: dict) -> dict:
    if not (LLM_API_URL and LLM_API_KEY and LLM_MODEL):
        job = alert_ctx["job"] or "node-exporter"
        return {
            "mode": "mock_fallback",
            "root_cause_hypothesis": f"LLM not configured for {alert_ctx['instance']}.",
            "severity_assessment": f"Alert severity is '{alert_ctx['severity']}'.",
            "diagnostic_commands": ["docker ps -a", f"docker logs --tail 30 {job}"],
            "recommended_fix": "Verify container status, network, and scrape endpoint.",
        }

    headers = {"x-goog-api-key": LLM_API_KEY, "Content-Type": "application/json"}
    prompt = (
        f"{SYSTEM_PROMPT}\n\nAlert:\n{json.dumps(alert_ctx)}\n\n"
        f"Live Prometheus metrics:\n{json.dumps(prom_ctx)}"
    )
    retryable = {429, 500, 502, 503, 504}
    last_err = {}

    async with httpx.AsyncClient(timeout=25.0) as client:
        for idx, model in enumerate(_model_chain()):
            attempts = 2 if idx == 0 else 1
            for attempt in range(1, attempts + 1):
                try:
                    r = await client.post(
                        LLM_API_URL,
                        headers=headers,
                        json={"model": model, "input": prompt},
                    )
                    r.raise_for_status()
                    data = r.json()
                    res = _extract_json(_extract_text(data))
                    res["mode"] = "llm"
                    res["model"] = data.get("model") or model
                    usage = data.get("usage")
                    if isinstance(usage, dict) and usage.get("total_tokens") is not None:
                        res["tokens_used"] = usage["total_tokens"]
                    return res
                except httpx.HTTPStatusError as exc:
                    code = exc.response.status_code
                    detail = exc.response.text[:400]
                    logger.warning(f"Model '{model}' HTTP {code}: {detail}")
                    last_err = {
                        "mode": "error_fallback",
                        "model_attempted": model,
                        "status_code": code,
                        "error": detail,
                    }
                    if code in {400, 401, 403}:
                        return last_err
                    if code in retryable and attempt < attempts:
                        await asyncio.sleep(1.5)
                        continue
                    break
                except (httpx.TimeoutException, httpx.ConnectError) as exc:
                    logger.warning(f"Model '{model}' error: {exc}")
                    last_err = {
                        "mode": "error_fallback",
                        "model_attempted": model,
                        "error": str(exc),
                    }
                    if attempt < attempts:
                        await asyncio.sleep(1.5)
                        continue
                    break
                except Exception as exc:
                    logger.error(f"Unexpected LLM error on '{model}': {exc}")
                    return {
                        "mode": "error_fallback",
                        "model_attempted": model,
                        "error": str(exc),
                    }
    return last_err or {"mode": "error_fallback", "error": "All models failed"}


def _trunc(text: str, limit: int = 1024) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


async def send_discord_embed(
    alert_ctx: dict, prom_ctx: dict | None, triage: dict | None
) -> str:
    webhook_url = _get_discord_url()
    if not webhook_url:
        return "skipped"

    status = alert_ctx["status"]
    sev = alert_ctx["severity"].lower()
    if status == "resolved":
        embed = {
            "title": f"RESOLVED | {alert_ctx['alertname']}",
            "color": 3066993,
            "fields": [
                {"name": "Instance", "value": f"`{alert_ctx['instance']}`", "inline": True},
                {"name": "Severity", "value": alert_ctx["severity"].upper(), "inline": True},
                {"name": "Original Alert Summary", "value": _trunc(alert_ctx["summary"]), "inline": False},
            ],
            "footer": {"text": "AI SRE Triage Agent (LLM skipped)"},
        }
    else:
        color = 15158332 if sev == "critical" else (15965202 if sev == "warning" else 3447003)
        p = prom_ctx or {}
        metrics = (
            f"Up: `{p.get('target_up', 'n/a')}` | CPU: `{p.get('cpu_usage', 'n/a')}` | "
            f"Mem: `{p.get('memory_usage', 'n/a')}` | Disk(/): `{p.get('disk_root_usage', 'n/a')}` | "
            f"Load1m: `{p.get('load_1m', 'n/a')}`"
        )
        fields = [
            {"name": "Instance", "value": f"`{alert_ctx['instance']}`", "inline": True},
            {"name": "Severity", "value": alert_ctx["severity"].upper(), "inline": True},
            {"name": "Live Prometheus Context", "value": _trunc(metrics), "inline": False},
        ]
        t = triage or {}
        if t.get("root_cause_hypothesis"):
            fields.append({"name": "Root Cause", "value": _trunc(str(t["root_cause_hypothesis"])), "inline": False})
            if t.get("severity_assessment"):
                fields.append({"name": "Impact", "value": _trunc(str(t["severity_assessment"])), "inline": False})
            cmds = t.get("diagnostic_commands")
            if cmds:
                cmd_txt = "\n".join(str(c) for c in cmds) if isinstance(cmds, list) else str(cmds)
                fields.append({"name": "Diagnostics", "value": f"```bash\n{_trunc(cmd_txt, 1000)}\n```", "inline": False})
            if t.get("recommended_fix"):
                fields.append({"name": "Fix", "value": _trunc(str(t["recommended_fix"])), "inline": False})
        elif t:
            msg = t.get("raw_analysis") or t.get("error", "No details")
            fields.append({"name": "Triage Status", "value": _trunc(f"Mode: `{t.get('mode')}`\n{msg}"), "inline": False})

        footer = [f"mode: {t.get('mode', 'n/a')}"]
        if t.get("model"):
            footer.append(f"model: {t['model']}")
        if t.get("tokens_used") is not None:
            footer.append(f"tokens: {t['tokens_used']}")
        embed = {
            "title": f"AI SRE Triage | {alert_ctx['alertname']}",
            "description": _trunc(alert_ctx["summary"], 4096),
            "color": color,
            "fields": fields,
            "footer": {"text": " | ".join(footer)},
        }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(webhook_url, json={"embeds": [embed]})
            r.raise_for_status()
            return "sent"
    except httpx.HTTPStatusError as exc:
        logger.error(f"Discord delivery failed: HTTP {exc.response.status_code}")
        return f"failed: HTTP {exc.response.status_code}"
    except Exception as exc:
        logger.error(f"Discord delivery failed: {type(exc).__name__}")
        return f"failed: {type(exc).__name__}"


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "service": "sre-triage-agent",
        "llm_configured": bool(LLM_API_URL and LLM_API_KEY and LLM_MODEL),
        "model": LLM_MODEL or None,
        "fallback_models": LLM_FALLBACK_MODELS,
        "prometheus_url": PROMETHEUS_URL,
        "discord_configured": bool(_get_discord_url()),
    }


@app.post("/webhook")
async def receive_alert(request: Request):
    payload = await request.json()
    alerts = payload.get("alerts", [])
    results = []
    logger.info(f"Received webhook with {len(alerts)} alert(s)")
    for alert in alerts:
        status = alert.get("status", "unknown")
        labels = alert.get("labels", {})
        annotations = alert.get("annotations", {})
        alert_ctx = {
            "status": status,
            "alertname": labels.get("alertname", "UnnamedAlert"),
            "severity": labels.get("severity", "unknown"),
            "instance": labels.get("instance", "unknown-instance"),
            "job": labels.get("job", ""),
            "summary": annotations.get("summary", "No summary provided"),
            "description": annotations.get("description", ""),
        }
        if status == "resolved":
            logger.info(f"[RESOLVED] {alert_ctx['alertname']} | {alert_ctx['instance']}")
            ds = await send_discord_embed(alert_ctx, None, None)
            results.append(
                {
                    "alert": alert_ctx["alertname"],
                    "status": "resolved",
                    "triage": None,
                    "discord": ds,
                }
            )
            continue
        logger.info(
            f"[{status.upper()}] {alert_ctx['alertname']} | "
            f"{alert_ctx['severity']} | {alert_ctx['instance']}"
        )
        prom_ctx = await fetch_prometheus_context(alert_ctx["instance"])
        triage = await analyze_with_llm(alert_ctx, prom_ctx)
        ds = await send_discord_embed(alert_ctx, prom_ctx, triage)
        logger.info("Prometheus Context: %s", json.dumps(prom_ctx))
        logger.info("AI Triage Output:\n%s", json.dumps(triage, indent=2))
        logger.info("Discord Notification: %s", ds)
        results.append(
            {
                "alert": alert_ctx["alertname"],
                "status": status,
                "prometheus_context": prom_ctx,
                "triage": triage,
                "discord": ds,
            }
        )
    return {"status": "processed", "alerts_processed": len(alerts), "results": results}
