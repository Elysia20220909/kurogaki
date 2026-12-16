# AegisLoop Operational Guide

[日本語](aegisloop.md) · English

AegisLoop connects Liminwall vulnerability verification with real audit/alert log evidence so candidate detection rules can be refined and compared on real rerun logs alongside independent defensive incident cases.

See also [aegisloop-source-analysis.md](aegisloop-source-analysis.md) (Japanese) and the [RFC Summary Index](../rfcs/README.en.md).

## Unified Views & Endpoints

- **Aegis Overview (`GET /api/aegis/overview`)**: Counts of offensive tasks/findings/assets, defensive cases/runs/events, and closed-loop cycles in one consistent PostgreSQL MVCC snapshot. Note that counts represent recorded work, not detection precision metrics.
- **Defensive Cases (`GET /api/defensive/cases`, `POST /api/defensive/cases`)**: Standalone log investigations from uploaded JSONL/JSON/CSV files or read-only Splunk queries without requiring a prior offensive vulnerability.
- **Live Closed-Loop Cycles (`GET/POST /api/closed-loop/live-cycles`)**: Baseline and rerun verification cycles (`/collect`, `/suggest`, `/candidate`, `/rerun`, `/stop`, `/export`), enforcing optimistic concurrency via revision checks.

## Important Distinctions

1. **Native alert vs. candidate shadow match:** Shadow evaluation computes rule conditions against collected audit logs; it does not imply a production SIEM alert fired or a rule was deployed.
2. **Non-attribution by default:** Candidate native-alert attribution requires an explicit rule ID and matching candidate SHA-256 on a freshly collected alert; otherwise state remains `not_attributed`.
3. **Rule deployment safety:** Standard AegisLoop APIs never mutate production SIEM or firewall rules automatically.
4. **Investigation bounds:** AI defensive investigation enforces hard step, model-call, query, and time budgets, marking interrupted runs safely across restarts rather than silently re-invoking LLMs.

For synthetic offline verification without external Splunk dependencies, load [`incident.jsonl`](../examples/aegisloop/incident.jsonl).
