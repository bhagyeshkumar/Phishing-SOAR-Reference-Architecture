# Orchestration Blueprint Templates

These lightweight `.template.json` files illustrate the event-driven orchestration patterns behind the SOAR architecture without bundling environment-specific connectors, tenant IDs, or internal queries:

- `triage-orchestration.template.json`: Shared-mailbox intake → `/api/triage` parsing & PII scrubbing → parallel fan-out across LLM classification, threat intelligence (`/api/enrich`), and sandbox detonation → `/api/score` fusion → audit persistence & notification.
- `hunt-approval.template.json`: Campaign correlation query → human-in-the-loop approval card → Graph remediation action.
- `ioc-containment.template.json`: IOC enrichment → malicious verdict filtering → EDR indicator blocking.

Replace all `<...>` parameters and bind your platform's API connections or Managed Identity scopes before deploying to Azure Logic Apps (Standard), Durable Functions, or Power Automate.
