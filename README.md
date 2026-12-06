# Dédalo™ Unified Edition v6.0

Dédalo™ is a governance architecture for probabilistic AI. The model stays probabilistic. The system around it does not have to be.

Author: Andrés Lage Freire. The whitepaper in this repository is the corrected Unified Edition v6.0 (November 2026).

This repository is not a product build and not a certification. It publishes the paper, the illustrative policy printed in its appendix, and tests of that policy.

## The problem

Foundation models, RAG systems, and agents produce likely outputs, not certain ones. Enterprise failures show up outside the model: in data, tools, permissions, and business processes. Once an agent can call a tool, uncertainty becomes an action.

Dédalo™ answers a narrower question than "how do we make the model safe?": what is the model allowed to cause, and who else must agree before that happens?

## Three names

| Name | Role |
| --- | --- |
| **Dédalo™** | The architecture. Separation of powers (mandate, action, independent check). A Deterministic Cage bounds authority, data, actions, time, financial impact, and reversibility. Runtime Assurance inspects context before inference and evaluates proposed actions after it, through a policy decision point and a policy enforcement point that sit outside the model. |
| **DGOM™** | The operating cycle. PLAN → BUILD → DEPLOY → MONITOR. Boundaries have an owner, a trigger, evidence, a re-test, and an expiry. |
| **Dual-Key Protocol** | The high-criticality case of Runtime Assurance. A local explainable model produces inspectable contributions. An auditor agent may draft a review and may not write. Two different people, a technical owner and a business owner, approve one payload. An independent service rechecks the hash, the versions, and the deadline, then fails closed. |

The agent assists and drafts. It does not execute.

## How to read the paper

[`docs/whitepaper-v6.0.pdf`](docs/whitepaper-v6.0.pdf) is the full corrected PDF. Its design and text are unchanged.

[`docs/architecture/README.md`](docs/architecture/README.md) is an index of that paper, not a second specification.

The paper's own evidence labels matter:

- **LIVE DEMO** — Case 1, a recorded HR Copilot demonstration on synthetic data.
- **ILLUSTRATIVE** — Cases 2 and 3.
- **REFERENCE ARCHITECTURE** — Cases 4–6 (operational technology, creditworthiness, insurance) and the Dual-Key acceptance matrix. These are designs to validate in a real deployment. They are not measured production results.

## Policy you can run

[`policies/dualkey_illustrative.rego`](policies/dualkey_illustrative.rego) is the policy printed in the technical appendix. The paper says it was checked with `opa check --strict` on OPA 1.22.4.

It decides `dual_key_ok` only. It does not check cryptographic signatures, reserve nonces, or call a tool. The paper's trusted-input contract — who may build the input, who verifies signatures, who hashes the payload — sits outside this file.

The paper also says a reference test suite is available on request. That suite is **not** in the PDF and is **not** in this tag. [`tests/dualkey_illustrative_test.rego`](tests/dualkey_illustrative_test.rego) was written for this publication to exercise the printed rule: two keys, payload binding, model and policy versions, the role registry, expiry, clock skew, and TTL. It is not the requested suite. A passing run is not coverage of nonce reservation, cryptographic verification, or tool execution. Those steps stay outside this policy.

```bash
opa check --strict policies/dualkey_illustrative.rego
opa test policies tests -v
```

CI installs OPA 1.22.4 and runs those two commands. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Companion implementations

These are separate repositories. They are not this framework, and they are not a Dual-Key production system.

| Repository | Paper's label | What it actually is |
| --- | --- | --- |
| [enterprise-ai-risk](https://github.com/tshapedconsultant/enterprise-ai-risk) | Public runnable PoC | FastAPI, YAML policy profiles, Jira human-approval gates, a hash-chained ledger. The paper says it is distinct from the HR Copilot demo and is not a full Dual-Key implementation. Live demo: https://enterprise-ai-risk.onrender.com/ |
| [porto-seguro-compliance-hub](https://github.com/tshapedconsultant/porto-seguro-compliance-hub) | Complementary public reference for Case 6 | Responsible-AI reference architecture on a public anonymized insurance dataset. Not an insurer's production gate and not an EU AI Act conformity decision. |

## Rights

Read [`LICENSE`](LICENSE). The whitepaper and the names Dédalo™ and DGOM™ are not under the MIT license. The illustrative Rego and its tests may be copied for evaluation. That permission does not include the trademarks or the paper.

## Changes from the previous edition

See [`CHANGELOG.md`](CHANGELOG.md). The comparison is against the local PDF whose filename says v5.5 and whose title page says v5.4.

## Contact

Andrés Lage Freire — [tshapedconsultant.com/whitepaper](https://tshapedconsultant.com/whitepaper) — andreslage@tshapedconsultant.com
