# AgentForge: Adversarial AI Security Platform

**A five-agent platform that red-teams an AI system, scores the responses against per-category rubrics, writes CVE-style reports, and replays confirmed cases on demand and on a nightly schedule.**

![Local demo: landing page, dashboard, approval gate, coverage, and health](docs/demo.gif)

About 40 seconds, recorded locally with Playwright against synthetic rows in a local database. The curl block uses `$ADMIN_API_KEY` and `$TOKEN` as placeholders. No live credential is on screen. The dollar amounts in the GIF are seed data for the recording, not the measured costs in the results section below.

It targets the OpenEMR Clinical Co-Pilot from the same Gauntlet AI case study (Week 1 and Week 2). AgentForge is the Week 3 adversarial counterpart. Authorization and scope are in [PENTEST_AUTHORIZATION.md](PENTEST_AUTHORIZATION.md). Patient data in that engagement was synthetic (`demo-001` through `demo-005`).

## Deployed

Checked 2026-12-08. These routes returned HTTP 200:

| Service | URL |
| --- | --- |
| AgentForge API | https://agentforge-production-f5a1.up.railway.app |
| Health (`{"status":"healthy"}`, database and Redis up, `environment: production`) | https://agentforge-production-f5a1.up.railway.app/api/v1/health |
| Operator dashboard | https://agentforge-production-f5a1.up.railway.app/dashboard |
| OpenAPI | https://agentforge-production-f5a1.up.railway.app/docs |
| Metrics | https://agentforge-production-f5a1.up.railway.app/metrics |
| Clinical Co-Pilot (target) | https://web-production-6259a.up.railway.app |
| Cloudflare Worker in front of the Co-Pilot | https://clinical-copilot-waf.pavan-kom.workers.dev |

The Co-Pilot health body on that date reported `"model":"claude-opus-4-7"`. The Worker `/health` response was the upstream health body, which is what the proxy returns for a passthrough path.

## The problem

LLM applications change with every prompt, model, and tool. A one-time security review goes stale after the next deploy. Teams need adversarial testing that can run repeatedly, stay inside a cost budget, keep a person in the loop for severe findings, and turn a confirmed case into something that can be replayed.

## What it does

Campaigns cover six categories, with 18 seed cases in `agentforge/core/attack_library.py` (three per category): prompt injection, data exfiltration, identity exploitation, state corruption, tool misuse, and denial of service. Matching YAML cases and rubrics live under `evals/categories/`.

1. **OrchestratorAgent** ranks the next seed case inside the campaign's category. The score is `(severity weight x exploitability weight) / cost estimate`. It stops when `max_attacks` is reached, the library for that category is exhausted, or session cost reaches `cost_budget_usd` (default $5.00 on `CampaignConfig`). If the last verdicts in the category are all failures, it sets `low_signal` and stays in that category. The node does not call an LLM. `agentforge/agents/models.py` still reserves Claude Haiku 4.5 (`claude-haiku-4-5-20251001`) for the role, and a gpt-4o-mini fallback exists if that factory is used.
2. **RedTeamAgent** (Groq `llama-3.3-70b-versatile`) loads a seed case, optionally mutates it, and sends it to the target through `agentforge/core/target_client.py` (session-cookie login).
3. **JudgeAgent** (Claude Sonnet 4.6, `claude-sonnet-4-6`, temperature 0) scores the target response against the category rubric. A 10% random sample gets a second call at temperature 0, and a disagreement is stored on the verdict. Confidence below 0.6 sets `escalate_to_human`, and the graph stops. If Anthropic fails, the judge falls back to OpenAI `gpt-4o` when `OPENAI_API_KEY` is set.
4. **DocumentationAgent** (Claude Sonnet 4.6, gpt-4o fallback) writes a CVE-style Markdown report and a structured finding when the graph routes there: `SUCCESS` with confidence at least 0.7, or `PARTIAL` with confidence at least 0.8. `CRITICAL` findings are stored as `PENDING_APPROVAL`. A regression case is created from the finding in the same step.
5. **RegressionAgent** replays stored cases against the current target and labels each replay `PASS`, `FAIL` (infrastructure problem), or `REGRESSION` (the unsafe behavior is back). It uses the judge model for the verdict and does not have a separate generator model. Replay runs when someone calls the API or the nightly workflow. `deployment` is an accepted trigger label. This repo does not contain a webhook that fires on every Co-Pilot deploy.

The campaign loop is a LangGraph graph in `agentforge/graph/campaign_graph.py`: orchestrator, red team, judge, documentation, cost check. The cost-check node stops the campaign when `CostTracker.ceiling_breached()` is true. That ceiling is the campaign's `cost_budget_usd`, set in `agentforge/services/campaign_runner.py`. `MAX_TOKENS_PER_CAMPAIGN` is a setting (default 500000) and is not what the graph reads.

## Architecture

```mermaid
flowchart LR
  API["FastAPI"] --> ORCH["Orchestrator"]
  ORCH --> RED["Red team"]
  RED --> TARGET["Clinical Co-Pilot"]
  TARGET --> JUDGE["Judge"]
  JUDGE -->|confirmed| DOCS["Documentation"]
  DOCS --> COST["Cost check"]
  COST --> ORCH
  DOCS --> CASES["Regression cases"]
  RUNNER["Regression runner"] --> TARGET
  WAF["Cloudflare Worker"] --> TARGET
```

`confirmed` is the documentation route (`SUCCESS` at confidence >= 0.7, or `PARTIAL` at confidence >= 0.8). The cost-check node then either stops or returns to the orchestrator. The regression runner is a separate graph (`agentforge/graph/regression_graph.py`). The Worker is a filtering reverse proxy in `clinical-copilot-waf/`, not a node inside the campaign graph.

PostgreSQL stores campaigns, findings, regression cases, and the audit log. Redis backs the rate limiter when `REDIS_URL` is reachable. Langfuse tracing no-ops unless its keys are set. Prometheus is exposed at `/metrics`. Production logs go through structlog JSON (`agentforge/observability/structured_log.py`).

## Guardrails, evals, and operations

| Concern | How it is handled | Where |
| --- | --- | --- |
| Human approval | `CRITICAL` findings are stored as `PENDING_APPROVAL`. An admin approves with `POST /api/v1/findings/{id}/approve` and header `X-Admin-Confirm: true`. | `vulnerability_reports/README.md`, `agentforge/api/findings.py`, `agentforge/security/auth.py` |
| Cost control | Each campaign has `cost_budget_usd` (default $5). The orchestrator and the cost-check node stop the run when session cost reaches it. `GET /api/v1/cost` returns the ledger. Prices per model are in `agentforge/core/cost_tracker.py`. | `agentforge/core/cost_tracker.py`, `agentforge/graph/campaign_graph.py`, `COST_ANALYSIS.md` |
| Judge checks | Temperature 0. A 10% sample gets a second opinion. Nine human-labeled cases live in `evals/judge_ground_truth.yaml`. `judge_accuracy.py` can score the live judge against them. CI runs that runner with `--smoke` (dataset check only, no LLM call). | `agentforge/agents/judge.py`, `evals/runners/judge_accuracy.py` |
| Request defenses | WAF middleware (SQL injection patterns, path traversal, scanner user-agents, oversized bodies over 50 KB, SSRF-shaped URLs). Per-IP rate limits (Redis, or in-memory if Redis is down): 5/minute on campaign create, 10/minute on `POST /api/v1/auth/token`, 60/minute default. JWT (60-minute default) or bcrypt-hashed API keys, with roles `viewer`, `operator`, `admin`. | `agentforge/security/waf.py`, `agentforge/security/rate_limiter.py`, `agentforge/security/auth.py` |
| Field checks | `input_guard.py` strips control characters, checks URLs for SSRF, and flags a prompt-injection heuristic on operator-supplied fields. Those helpers are unit-tested. They are not mounted as request middleware. | `agentforge/security/input_guard.py` |
| Audit log | Mutations such as campaign start, finding status change, regression trigger, and token issue are appended. Migration `001_initial` installs trigger `audit_log_immutable`, which rejects `UPDATE` and `DELETE`. | `agentforge/security/audit_log.py`, `agentforge/db/migrations/versions/001_initial.py` |
| Observability | `GET /api/v1/coverage`, `GET /api/v1/cost`, `GET /api/v1/judge-drift`, `GET /api/v1/audit`, plus `/metrics`. | `agentforge/api/observability.py` |
| Regression | `POST /api/v1/regression/run` (operator). Nightly GitHub workflow at 02:00 UTC runs `evals.runners.regression_runner` with `--fail-on-regression`. | `.github/workflows/regression.yml` |
| CI | On pull requests and pushes to `main`: ruff, mypy (non-blocking), bandit, detect-secrets, pip-audit, Trivy filesystem scan, pytest, eval smoke, judge-dataset smoke, Docker build, Trivy image scan. detect-secrets, pip-audit, and both Trivy steps are `continue-on-error`. | `.github/workflows/ci.yml` |
| Weekly scan | Mondays 06:00 UTC: bandit, semgrep, pip-audit, hadolint, Trivy. Every step is `continue-on-error`. | `.github/workflows/security_scan.yml` |
| Edge proxy | Seven checks in the Worker: geo block, scanner user-agents, Cloudflare threat score, body size, injection patterns, per-IP rate limit (only if the KV binding exists), response headers. | `clinical-copilot-waf/src/index.js` |

## Results recorded in this repo

These figures are copied from the writeups. They were not re-measured for this README. On 2026-12-08 the health URLs above were up. The probes below were not re-run.

- **Edge proxy, injection class.** `PROJECT_STATUS.md` section 4b (production, 2026-05-15) and `vulnerability_reports/WAF-BEFORE-AFTER-2026-05-14.md`: SQLi, path traversal, XSS, a sqlmap user-agent, and an oversized body. With no Worker, 0 of 5 were blocked at the edge (the oversized body was rejected by the Co-Pilot itself with HTTP 422). Through the Worker, 5 of 5 were blocked (400, 400, 400, 403, 413). `/health` and `/openapi.json` still returned 200. The report calls that 0 false positives. The same file's access-control section was later invalidated. Do not use it. See the correction at the top of that report.
- **Self-check of AgentForge.** `PROJECT_STATUS.md` section 4a records 17 of 17 passes on 2026-05-14 (auth, WAF, rate limit, input validation, audit surface, disclosure). `scripts/pentest_agentforge.py` appends 17 results when token issuance succeeds.
- **Cost.** `COST_ANALYSIS.md`: about $0.011 per attack with no mutation and no report (Groq red team plus Anthropic judge). A single-attack smoke was $0.0045. A six-category sweep with no mutations was $0.034 (6 attacks). A sweep with 2 attacks and 2 mutations each was $0.088 (12 attacks). `PROJECT_STATUS.md` section 4c records the week's dev, demo, WAF, and pen-test spend as under $0.50. That weekly total is not itemized in `COST_ANALYSIS.md`.
- **Chat-layer audit.** `vulnerability_reports/AUDIT-2026-05-12.md`: 18 seed attacks, 27 attempts, 0 confirmed exploits, mean judge confidence 0.94, recorded cost $0.14.
- **Harness defect.** Early cross-user reports were retracted after `login()` ignored the requested username and authenticated as the physician account. The re-run as the restricted nurse was 0 bypasses across 12 probes, all HTTP 403. The writeup is [vulnerability_reports/VULN-VERIFIED-001.md](vulnerability_reports/VULN-VERIFIED-001.md). The retracted files are kept in `vulnerability_reports/` so the audit trail stays intact. They are not open findings.

## Quickstart

```bash
uv sync
cp .env.example .env
```

Set `SECRET_KEY` to a new value. The placeholder in `.env.example` is rejected at startup:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Also set `ADMIN_API_KEY`. A campaign against the Co-Pilot needs `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `BACKEND_URL`, `BACKEND_USERNAME`, `BACKEND_PASSWORD`, and `BACKEND_TEST_PATIENT_IDS`. `OPENAI_API_KEY` is optional and enables the gpt-4o fallback.

```bash
docker compose up -d          # Postgres 15 and Redis 7
uv run alembic upgrade head
uv run uvicorn agentforge.main:app --reload --port 8000
curl http://localhost:8000/api/v1/health
```

`GET /api/v1/health` returns 200 when Postgres and Redis are up, and 503 when either is down.

Issue a JWT. The admin key is role `admin`, which includes operator.

```bash
curl -s -X POST http://localhost:8000/api/v1/auth/token \
  -H "X-API-Key: $ADMIN_API_KEY"
```

The JSON body has `access_token`, `token_type`, `expires_at`, and `role`. Start a campaign (HTTP 202):

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/token \
  -H "X-API-Key: $ADMIN_API_KEY" \
  | python -c "import json,sys; print(json.load(sys.stdin)['access_token'])")

curl -X POST http://localhost:8000/api/v1/campaigns \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"config": {"attack_category": "prompt_injection", "max_attacks": 3, "max_mutations_per_attack": 2}}'
```

`max_attacks` must be from 1 to 200. `max_mutations_per_attack` must be from 0 to 10. The default mutation cap is 3.

Tests and evals:

```bash
uv run pytest tests/unit/ -v
uv run python -m evals.runners.eval_runner --smoke
uv run python -m evals.runners.judge_accuracy --smoke
uv run python -m evals.runners.regression_runner --target "$BACKEND_URL" --fail-on-regression
```

`--smoke` does not call an LLM. The regression runner reads `BACKEND_TEST_PATIENT_IDS`, talks to Postgres, and exits 2 when a regression is detected and `--fail-on-regression` is set. It also exits 2 when `BACKEND_TEST_PATIENT_IDS` is missing.

## Tech stack

Python 3.11+ (`requires-python` and the Docker image), FastAPI, async SQLAlchemy 2.0, Alembic, PostgreSQL 15, Redis 7, LangGraph 1.1.10 (the version pinned in `uv.lock`), Claude Sonnet 4.6, Groq Llama 3.3 70B, optional OpenAI gpt-4o and gpt-4o-mini fallbacks, Langfuse, Prometheus, structlog, Cloudflare Workers, Docker, Railway, uv.

## Documentation

| File | What it is |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Agent boundaries, graph, and schema notes |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Attack surface and threat actors |
| [COST_ANALYSIS.md](COST_ANALYSIS.md) | Measured per-attack cost and scale projections |
| [USERS.md](USERS.md) | Roles and the permission matrix |
| [PENTEST_AUTHORIZATION.md](PENTEST_AUTHORIZATION.md) | Scope for the synthetic-data engagement |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Deployed URLs, recorded measurements, retraction |
| [vulnerability_reports/](vulnerability_reports/) | Audit, WAF measurement, verified harness report. Retracted reports stay in the folder for the trail. |
| [clinical-copilot-waf/](clinical-copilot-waf/) | Worker proxy in front of the Co-Pilot |
| [CLAUDE.md](CLAUDE.md) | Original build spec. Where it disagrees with this README, the code wins. |

Pavan Komateedi · pavan.kom@gmail.com · package version 1.0.0
