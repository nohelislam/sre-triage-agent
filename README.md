# Autonomous AI SRE Incident Triage Agent

A FastAPI webhook service that connects **Prometheus Alertmanager** to **Google Gemini** (Interactions API) and **Discord** to automate first-pass incident triage for Dockerized Linux infrastructure.

## Flow

```text
Prometheus -> Alertmanager -> SRE Triage Agent (FastAPI)
                                 |-- Queries live metrics from Prometheus
                                 |-- Calls Gemini Interactions API (retry + fallback)
                                 `-- Posts Rich Embed runbook to Discord
```

## Sample Output (Discord Rich Embeds)

| Firing Alert (AI Root-Cause Analysis) | Resolved Alert (Zero-Token Fast Path) |
| :---: | :---: |
| ![Firing Alert](docs/images/firing-alert.jpg) | ![Resolved Alert](docs/images/resolved-alert.jpg) |



## Key Features

- **End-to-end Alert Lifecycle:** Enriches `firing` alerts with LLM root-cause analysis and skips LLM calls on `resolved` alerts to save tokens.
- **Live Prometheus Context:** Queries `up`, CPU (`2m` rate), memory, root disk usage, and `1m` load average at alert time.
- **Container-Aware Diagnostics:** Prompt tuned for Docker Compose environments (`docker ps`, `docker logs`, `docker inspect`) instead of assuming `systemd`.
- **Resilient Model Chain:** Retries transient HTTP (`429`/`5xx`) or timeout failures and falls back across configured Gemini models (`gemini-flash-lite-latest` -> `gemini-3.8-flash` -> `gemini-flash-latest`).
- **Discord Rich Embeds:** Color-coded incident cards with root cause, impact, diagnostic commands, recommended fix, model name, and token usage (verified ~439-459 tokens per enriched incident).
- **Secret Hygiene:** `.env` gitignored, `httpx`/`httpcore` `INFO` logs silenced, and Discord HTTP errors masked to avoid leaking webhook URLs in logs.

## Configuration

Copy `.env.example` to `.env` and fill in your credentials:

```bash
cp .env.example .env
```

| Variable | Description |
| :--- | :--- |
| `LLM_API_URL` | Gemini Interactions API endpoint |
| `LLM_API_KEY` | Gemini API key (keep secret) |
| `LLM_MODEL` | Primary model (e.g., `gemini-flash-lite-latest`) |
| `LLM_FALLBACK_MODELS` | Comma-separated fallback models |
| `PROMETHEUS_URL` | Internal Prometheus base URL (`http://prometheus:9090`) |
| `DISCORD_WEBHOOK_URL` | Target Discord webhook URL |

Optional: `DISCORD_WEBHOOK_URL_FILE` (read webhook from a mounted file) and `ENVIRONMENT_CONTEXT` (override host/container context in the prompt).

## Run & Verify

```bash
docker compose up -d --build
curl -s http://localhost:8000/health | python3 -m json.tool
```

Point Alertmanager's `webhook_configs` receiver to `http://sre-triage-agent:8000/webhook` on the shared Docker network.

## Security Notes

- Never commit `.env` or share raw terminal logs containing Discord webhook URLs or API keys.
- Rotate API keys and webhooks immediately if exposed in screenshots or logs.
