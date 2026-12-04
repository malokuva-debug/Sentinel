# SENTINEL R17.23 DEV1 — Evidence-Led Offensive Assessment Planning

## What is implemented

- A bounded offensive research mapper turns exact-asset findings and signed advisory matches into research questions, prerequisites and impact hypotheses. It does not fetch or execute exploit code.
- A safe validation playbook covers web transport/header issues, CORS, candidate SQL injection, SSRF, IDOR, authorization-boundary issues and component advisories. Test plans explicitly require operator-controlled test accounts, synthetic objects, isolated clones or operator-owned callback sinks where applicable.
- Candidate attack-path analysis now correlates API authorization evidence, exposed-service observations and registered cloud identity relationships / broad-permission findings. Paths are hypotheses, not proof of reachability or effective access.
- A cryptographic lab-canary challenge/receipt verifier supports an isolated, preinstalled agent. Receipts are Ed25519-verified and bound to the exact asset, job, target reference and one-time nonce. A receipt proves only the signed lab-agent assertion; it does not establish arbitrary code execution or production access.
- Assessment report previews include methodology, scope, limitations and integrity hash. Existing R15 reporting approval/publishing remains a separate reviewer-controlled workflow.
- The R17.23 plan is integrated into the per-asset autonomous coordinator. The acceptance profile advanced to `r17.autonomous_infrastructure_assessment:v7`, so existing v6 acceptances require a fresh preview and explicit acceptance.

## What is deliberately not implemented

- No exploit payload execution, credential guessing, brute force, authentication bypass, arbitrary command execution, shell deployment, persistence, stealth, evasion, lateral movement, destructive testing or data extraction.
- No autonomous exploitation of arbitrary targets. The safe playbooks are plans; they do not silently run tests.
- No provider-native effective-permission simulation was added in this milestone. Cloud paths are evidence-led hypotheses only.
- No live external targets or cloud tenants were contacted during verification.

## Verification

Focused regression: see `BUILD_STATUS.md` for exact test command and result. Production certification remains NO-GO pending live isolated integration tests, frontend/Windows validation and independent security review.
