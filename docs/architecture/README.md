# Architecture index

The normative description is the whitepaper: [`../whitepaper-v6.0.pdf`](../whitepaper-v6.0.pdf). This page only points at it.

## Three parts, one system

| Piece | What the paper says it is |
| --- | --- |
| Dédalo™ | Constitutional architecture: separation of powers, the Deterministic Cage (six bounds), Runtime Assurance with a PDP/PEP outside the model. |
| DGOM™ | Lifecycle: PLAN → BUILD → DEPLOY → MONITOR, including boundary expiry and the red-team loop. |
| Dual-Key Protocol | High-criticality specialization of Runtime Assurance: local EBM evidence, an auditor agent with no write permission, two human keys, fail-closed execution. |

The model proposes. It does not authorise. Policy lives outside the model.

## Evidence labels

The paper uses three labels. Do not promote one into another.

| Label | Meaning in v6.0 | Where |
| --- | --- | --- |
| LIVE DEMO | Recorded demonstration on synthetic data | Case 1, HR Copilot |
| ILLUSTRATIVE | Scenario informed by public reference material | Cases 2 and 3 |
| REFERENCE ARCHITECTURE | Pattern to be validated in each deployment | Cases 4–6 and the Dual-Key acceptance matrix |

## What is executable here

Only `policies/dualkey_illustrative.rego`. It is the stateless PDP check printed in the technical appendix. It does not verify signatures, reserve nonces, or call a tool. Those steps are outside Rego, as the paper says.

## Companion code

| Repository | What it is | What it is not |
| --- | --- | --- |
| [enterprise-ai-risk](https://github.com/tshapedconsultant/enterprise-ai-risk) | Public runnable PoC: YAML profiles, Jira HITL gates, hash-chained ledger | A production Dual-Key deployment, and not the HR Copilot demo |
| [porto-seguro-compliance-hub](https://github.com/tshapedconsultant/porto-seguro-compliance-hub) | Public reference for Case 6's insurance governance material | A motor-pricing production gate or an EU AI Act conformity decision |
