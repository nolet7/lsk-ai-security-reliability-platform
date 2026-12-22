# Live demonstration guide

About 15 minutes. Prepare: `make reset dev`, then `make portal` in a second terminal. Get the password with `jq -r .KC_DEMO_USER_PASSWORD .stack/env.json`.

**Say first:** models, business data and the outage are synthetic; identity, policy, approvals, database, metrics, alerts and MCP are the real software.

| Step | Do | Point out |
| --- | --- | --- |
| 1 | Run `make demo` and narrate A and B | Same question, two outcomes, decided by policy and not by a model |
| 2 | C: refund | The changed amount is refused although an approval exists |
| 3 | D: versions v2 and v3 | The gate is arithmetic. Nobody can argue with it, and nobody can borrow another version's run |
| 4 | E: wait about half a minute | Clients saw no failure, yet the team was alerted |
| 5 | F: hypothesis and proposal | Evidence, limits, dry run, and nothing changed before approval |
| 6 | Sign in as `sam` | Incident timeline, SLOs, provider routes |
| 7 | Sign in as `grace`, Evidence page | Verify integrity, export |
| 8 | Sign in as `dana` | Only acme-health is visible, and no incident page |

**If someone asks to see it break:** `python scripts/stack.py stop opa`. Every request returns 503. Start it again and service resumes.

**Approve by hand:** the demo approves for itself. To do it live, create a refund as in `tests/e2e/test_portal.py` and approve it as `dana`.

**Do not claim** that this stops all prompt injection, meets a regulation, or that the timings apply elsewhere.
