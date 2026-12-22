# AI governance framework

A working method for this platform, organised by the four functions of the NIST AI Risk Management Framework. It is not a certification.

## Govern: who decides

| Decision | Proposes | Approves | Record |
| --- | --- | --- | --- |
| Register an application | Application owner | Security engineering | Pull request to `security/policies/data.json` |
| Approve a provider or model | AI quality | Security engineering and data owner | Pull request |
| Grant a tool to an agent | Application owner | Security engineering | Pull request and tool digest |
| Promote a model version | AI quality | Release manager, only after the gate | Promotion record and audit event |
| Consequential agent action | Agent | Person with the approver role, same tenant, not the requester | Approval record |
| Vulnerability exception | Engineer | Security engineering | `security/exceptions.yaml` |

## Map: before an application goes live

1. Purpose, owner and affected people written down.
2. Highest data classification and tenants listed.
3. Tools listed, each with a risk class.
4. Evaluation cases added for its real tasks, including things it must refuse.
5. Threat model reviewed for anything new.

## Measure

Evaluation before promotion and daily after it, human review of samples, service levels, and the weekly numbers of denials and security events.

## Manage

Incidents follow the runbooks. Applications without an active owner are suspended (see `legacy-chatbot`). Access and grants are reviewed each quarter.

## Limits

The platform records what happened and enforces rules it can evaluate. It cannot judge whether a use of AI is fair, lawful or wise. Those reviews need people.
