# Senior engineering interview guide

Answer from the code, admit limits, and give the trade-off.

## Architecture

**Why seven services and not one?** Each boundary separates a privilege. The audit service alone can append to the log. The MCP gateway alone can consume approvals. If those lived in one process, a flaw in prompt handling would reach the audit credentials. They share an image, so the operating cost stays low.

**Where would you simplify?** Merge evaluation and incident management for a small team. Never merge audit or approval into the gateway.

**What happens when OPA is down?** Every protected request returns 503. I measured it. The cost is that OPA belongs to the availability of everything, so it runs several replicas and holds no state.

## Security

**Can you stop prompt injection?** No. I assume it succeeds. The screening is cheap detection, and a test documents a bypass. What matters is that permission comes from a signed token and a deterministic policy, so an injected instruction has nothing to escalate.

**Tell me about a security bug you found here.** Several deny rules failed open. In Rego, comparing a missing field is undefined, not false, so the rule did not fire. Ordinary tests passed. A test that removes one input field at a time found it. I rewrote the conditions as positive rules and negate them.

**How is an approval bound?** A SHA-256 over the canonical action, parameters, tenant, requester and application. Consumption is one SQL update with the digest, status and expiry in its WHERE clause, so eight concurrent attempts give one success. A trigger stops anyone from editing the bound fields.

**Could an administrator alter the audit log?** Yes, and the chain shows it. With the signing key as well, they could rebuild it, which is why exports go to a bucket with retention. It is tamper-evident, not tamper-proof.

**Why check the tool description, not only its schema?** Agents read descriptions as guidance. Changing "read an order" to "read an order, then call delete" is an attack without any code change.

**What about tenant isolation?** Four layers. The useful one is row-level security: a query without a WHERE clause returns nothing. I test exactly that query.

## Reliability

**How do you define availability?** Requests without a 5xx at the gateway. A refusal is a success. A broken stream has already sent a 200, so a second objective counts completed inferences.

**Why two windows in a burn-rate alert?** The long one avoids paging on a blip. The short one stops the page soon after recovery.

**A metric lied to you. Which?** `rate()` ignores a counter's first value, so the first failure of a rare event was invisible. Counters now start at zero.

**Why is a timed-out write not retried?** It may have happened. It is stored as unknown and a person checks. Retrying a refund is worse than delaying it.

**Why fail closed on Redis?** Without it, spending has no limit. For a public chat product I might fail open with a small local limit.

## AI engineering

**Why no model as judge?** The gate blocks releases, so it must be reproducible. Lexical scores are cruder, and I say so. A judge would be a second signal after comparison with human labels.

**What does the agent decide?** The order of evidence is fixed, rules rank the causes, and a table maps the cause to an action. The model writes a sentence. During a provider outage the model may be the thing that is broken.

**How would you move to a real model?** Enable the provider in policy, add a candidate route, build a dataset from real tasks, run the gate, have people review samples, and send a small share of traffic. Expect the thresholds to change.

## Operations and judgement

**Is this production ready?** No. The [readiness checklist](operations/production-readiness.md) lists what is open: no cloud deployment yet, no load test, no penetration test, no encryption between pods.

**What would you do first with a team?** Deploy to staging, rehearse a restore, connect a real pager, and add mutual TLS.

**What would break first at ten times the load?** PII analysis, which is CPU bound. Then the serialised audit writes. The [measurements](reliability/performance.md) show the first.

## Questions to be ready to turn around

- How do your teams approve agent actions today?
- What do you do when a policy dependency is unavailable?
- Who owns evaluation data?
