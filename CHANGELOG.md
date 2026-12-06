# Changelog

## Unreleased

Repository tests of the printed policy now also cover a changed model or policy version, a role outside the registry, a repeated role, `signature_verified == false`, an empty nonce, a TTL above `max_ttl_ns`, a future `issued_at`, a passed deadline, and a non-zero clock skew that still allows. These tests are not the reference suite named in the paper. Nonce reservation, cryptographic verification, and tool execution remain outside the Rego file.

## v6.0.0 — 2026-11 (published from the corrected PDF)

Source document: `docs/whitepaper-v6.0.pdf`, file *Dédalo™ Unified Edition v6.0 (Corrected)*, 15 pages. The PDF bytes are the corrected file. They were not regenerated.

Compared with the local file named `Dedalo-Unified-Edition-v5.5.pdf`. That file's own title page says **Unified Edition v5.4**, not v5.5. The notes below are differences read from those two PDFs. They are not a claim that a separate document titled v5.5 was reviewed.

What v6.0 states that the v5.4 text does not, or states differently:

- The edition label is v6.0. The three-part figure (Dédalo™, DGOM™, Dual-Key) is the front architecture map.
- Evidence labels are defined up front: **LIVE DEMO**, **ILLUSTRATIVE**, and **REFERENCE ARCHITECTURE**, with a reading path by role.
- A complementary public PoC is named: [enterprise-ai-risk](https://github.com/tshapedconsultant/enterprise-ai-risk). The paper says it demonstrates runtime control mechanics, is distinct from the HR Copilot demo, and is not a production Dual-Key implementation.
- Case 6 points at [porto-seguro-compliance-hub](https://github.com/tshapedconsultant/porto-seguro-compliance-hub) as a complementary public reference for insurance underwriting governance. Cases 4–6 remain reference architectures.
- The Dual-Key acceptance matrix is printed as expected results: one execution for two distinct keys; deny on a missing or shared identity, a changed payload, expiry, a changed model or policy version, a consumed nonce, a revoked delegation, an MCP write or raw-data read, and fail-closed when the PDP, verifier, identity, or nonce store is unavailable.
- Distillation from a teacher model to an EBM is no longer treated as automatic fidelity. The paper lists five facts a deployment must document.
- MCP is described as transport, not a security guarantee.
- The printed Rego keeps the same decision rule and shortens the comments. The v6 paper says the reference test suite is available on request. The v5.4 paper said `opa check --strict` and an allow/deny matrix. This tag adds tests in `tests/` and labels them as tests of the printed policy, not as that requested suite.

The rule body — two approvals, distinct ids, the two roles, payload and version binding, clock skew, and TTL — is the same rule that both PDFs print.
