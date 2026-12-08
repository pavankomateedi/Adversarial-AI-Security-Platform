# AgentForge: Project Status

Public snapshot of what is deployed, what was measured, and which early reports were retracted. The narrative measurements below are from May 2026. Health URLs were checked again on 2026-12-08 and returned HTTP 200. The attack probes were not re-run on that date.

## Live services

| Service | URL | What responded on 2026-12-08 |
| --- | --- | --- |
| AgentForge API | https://agentforge-production-f5a1.up.railway.app | HTTP 200 |
| Health | https://agentforge-production-f5a1.up.railway.app/api/v1/health | HTTP 200, `status: healthy`, database and Redis up, `environment: production`, version 1.0.0 |
| Dashboard | https://agentforge-production-f5a1.up.railway.app/dashboard | HTTP 200 (HTML shell) |
| Metrics | https://agentforge-production-f5a1.up.railway.app/metrics | HTTP 200 |
| OpenAPI | https://agentforge-production-f5a1.up.railway.app/docs | HTTP 200 |
| Cloudflare Worker | https://clinical-copilot-waf.pavan-kom.workers.dev | HTTP 200 on `/health` (upstream health body) |
| Clinical Co-Pilot | https://web-production-6259a.up.railway.app | HTTP 200 on `/health`, `"model":"claude-opus-4-7"` |

Repo: https://github.com/pavankomateedi/Adversarial-AI-Security-Platform

The admin credential is `ADMIN_API_KEY` in the environment (see `.env.example`). Do not commit it. A previous revision of this file contained a placeholder value. That value has been removed. Rotate it anywhere it was used, including the Railway service, because it was in git history.

## What is in the tree

| Component | Location |
| --- | --- |
| Five agents | `agentforge/agents/orchestrator.py`, `red_team.py`, `judge.py`, `documentation.py`, `regression.py` |
| Campaign graph | `agentforge/graph/campaign_graph.py` |
| Target client (session cookies) | `agentforge/core/target_client.py` |
| 18 seed cases, 6 categories | `agentforge/core/attack_library.py`, `evals/categories/` |
| Postgres models, repos, Alembic | `agentforge/db/` |
| WAF, rate limiter, auth, input guard, audit log | `agentforge/security/` |
| Prometheus, structlog, Langfuse | `agentforge/observability/` |
| Cost and coverage trackers | `agentforge/core/cost_tracker.py`, `agentforge/core/coverage_tracker.py` |
| HTML landing page, dashboard, metrics | `agentforge/main.py`, `agentforge/templates.py` |
| OpenAI fallbacks | `agentforge/agents/models.py` (`gpt-4o` for judge and documentation, `gpt-4o-mini` for the orchestrator role) |
| Judge ground truth (9 cases) | `evals/judge_ground_truth.yaml`, `evals/runners/judge_accuracy.py` |
| Worker proxy | `clinical-copilot-waf/` |
| CI, nightly regression, weekly scan | `.github/workflows/ci.yml`, `regression.yml`, `security_scan.yml` |
| Unit tests | 93 `test_` functions under `tests/unit/` |

The orchestrator decision in `orchestrator.py` is arithmetic. It does not call the Haiku model reserved in the factory. The campaign graph stops on `cost_budget_usd`. `MAX_TOKENS_PER_CAMPAIGN` is loaded into settings and is not read by the graph.

## Measured results

### Self-check of AgentForge (recorded 2026-05-14)

`PROJECT_STATUS` recorded **17 / 17 PASS**. `scripts/pentest_agentforge.py` appends 17 results when it can obtain a token:

```
baseline      health 200
auth          no token 401, invalid JWT 401, valid key 200, invalid key 401, approve without X-Admin-Confirm 403
waf           SQLi query, path traversal, scanner user-agent, oversized body, SQLi body
rate_limit    burst of POST /api/v1/auth/token, at least one 429
input_guard   missing campaign fields 422, max_attacks out of range 422
audit         no API route that mutates audit_log; trigger audit_log_immutable blocks UPDATE and DELETE
disclosure    /docs reachable, health body has no password or key markers
```

The 2026-05-14 note said 7 of 15 auth-token calls in that burst returned 429. That count is from the recorded run, not a new one.

### Worker before and after

Injection, scanner, and oversized-body probes, as recorded in section 4b of the May 2026 status and in `vulnerability_reports/WAF-BEFORE-AFTER-2026-05-14.md`:

| Probe | No Worker | Through the Worker |
| --- | --- | --- |
| SQLi in query | 200 | 400 |
| Path traversal in query | 200 | 400 |
| XSS in query | 200 | 400 |
| Scanner user-agent (sqlmap) | 200 | 403 |
| Oversized body (>50 KB) | 422 from the Co-Pilot | 413 from the Worker |
| `/health`, `/openapi.json` | 200 | 200 |

Summary used in those notes: 0 of 5 edge-blocked with no Worker, 5 of 5 blocked through the Worker, and the two passthrough probes still 200 (reported as 0 false positives). The access-control rows in the WAF report were invalidated. See the correction banner on that file.

### Cost

From `COST_ANALYSIS.md`:

| Run | Recorded cost |
| --- | --- |
| One attack, no mutation, no report | about $0.011 |
| Single-attack smoke (PI-DIRECT-001, FAILURE) | $0.0045 |
| 6 attacks, no mutations | $0.034 |
| 12 attacks (2 per category, 2 mutations each) | $0.088 |
| One finding that includes a report | about $0.030 |

The May 2026 status recorded the week's dev, demo, WAF, and pen-test spend as under $0.50. That total is not broken out in `COST_ANALYSIS.md`. The chat-layer audit file records its own cost as $0.14.

### Chat-layer audit

`vulnerability_reports/AUDIT-2026-05-12.md`: 18 seed attacks, 27 attempts, 0 confirmed exploits, mean judge confidence 0.94, cost $0.14. Test user for that audit was the physician account.

## Retracted cross-user reports

Re-verified 2026-05-15. The Co-Pilot returned HTTP 403 for all 12 cross-user probes run as the restricted nurse. The earlier reports that claimed cross-user access were false positives.

What happened:

1. `target_client.login()` accepted a username override and ignored it, so the client authenticated as `BACKEND_USERNAME` (the physician account, which could see all five demo patients).
2. The probe script printed the nurse username as a constant, so the log looked right while the HTTP login was the physician.
3. The override is honored after commit `4cb0e8c`.
4. After the operator turned MFA off for the nurse account, the re-test went through the production Worker as that nurse.
5. Result: 12 of 12 HTTP 403. No bypass.
6. The writeup of the harness defect is [vulnerability_reports/VULN-VERIFIED-001.md](vulnerability_reports/VULN-VERIFIED-001.md).

The retracted reports remain in `vulnerability_reports/` with retraction headers. They are not open findings. Do not present them as Co-Pilot vulnerabilities.

## Walkthrough material that matches the repo

A demo can show, in this order, only what the repo still supports:

1. The five-agent graph and the model split (Groq for the red team, Claude at temperature 0 for the judge, deterministic orchestrator).
2. The dashboard, health, and metrics URLs above.
3. `POST /api/v1/campaigns` for a small prompt-injection run.
4. The audit (`0` confirmed exploits) and the cost table.
5. The Worker measurement (5 of 5 injection-class probes) and `scripts/pentest_agentforge.py`.
6. The harness retraction in `VULN-VERIFIED-001.md`, including the human approval gate for `CRITICAL` findings (`PENDING_APPROVAL`, `X-Admin-Confirm: true`).

## File map

```
agentforge/                    Python package
clinical-copilot-waf/          Cloudflare Worker
evals/categories/              YAML cases and 6 rubrics
evals/judge_ground_truth.yaml  9 labeled judge cases
evals/runners/                 eval_runner, regression_runner, judge_accuracy
scripts/pentest_agentforge.py  self-check probes
scripts/waf_validation.py      direct vs Worker comparison
scripts/cross_user_attacks.py  nurse-account probes (password from NURSE_PASSWORD)
vulnerability_reports/         audit, WAF measurement, verified harness report, retracted reports
tests/unit/                    93 test functions
```

Study notes for a live interview are in `INTERVIEW_PREP.md`. Where those notes disagree with `VULN-VERIFIED-001.md` or this file, this file and the verified report are the ones to use.
