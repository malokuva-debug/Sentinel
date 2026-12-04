# R13 — Purple Team and Forensics (DEV1)

## Delivered
- Project-scoped incident cases, normalized event ingestion, event-set history and timeline API.
- Parsers for JSONL and common syslog/ISO-timestamp text, including authentication/web/application/network log lines. Secret-like values are masked before persistence.
- Heuristic MITRE ATT&CK candidate mappings with technique ID, tactic, source evidence, confidence and explicit `verified=false` state.
- SIEM-oriented normalized exports: Sentinel JSON, ECS-like JSON and Splunk JSONL. Live vendor API connectors are not configured.
- Manual EDR outcome records (`detected`, `not_detected`, `partial`, `not_tested`). They are operator assertions, not live EDR verification.
- Draft detection rules and sample-log validation. A match never claims that a production SIEM/EDR detected an event.
- Forensic evidence acquisition: preserve submitted bytes as an application-read-only original, create a separate working copy, SHA-256 both, compare before accepting, and retain custody actions for acquisition, verification, access and working-copy export.
- R6 finding linkage for remediation tracking.
- Purple Team & Forensics workspace: dashboard, ATT&CK mapping, event explorer, timeline, evidence locker, case management and detection validation.

## Evidence handling and trust limits
- The application never analyzes or modifies the original after acquisition. Analysis/export is from the working copy only.
- The original file is chmod 0400 on POSIX. This is not immutable storage: a host administrator, filesystem owner or offline attacker can alter files or the SQLite database. Use externally controlled WORM storage and signed custody exports for evidentiary-grade retention.
- SHA-256 detects changes relative to the recorded digest; it does not prove acquisition provenance or authenticity by itself.
- Every export and custody-log read is audited. Audit chain is tamper-evident, not immutable against a host administrator.

## Parser and integration limits
- Windows EVTX binary parsing is not implemented. Export events to JSON, CSV or XML from a trusted collector before ingestion.
- Native Windows Event Log, journald, Splunk, Microsoft Sentinel, Elastic and EDR APIs are not connected in this release. The current import path accepts operator-supplied exported logs; SIEM exports are structured formats.
- Timeline sorts supplied timestamp strings and does not infer timezone, clock skew or causal ordering. Preserve source timezone externally.
- ATT&CK mapping is a small heuristic candidate map, not a full ATT&CK STIX ingestion or analytic detection engine.
- Detection validation uses supplied sample events only. It does not execute attack simulations or query an EDR/SIEM.
- Case/event correlation is project and case scoped. Automated entity resolution, cross-source deduplication and advanced correlation rules remain future work.

## Security
- Every API route checks active project authorization via the existing R6 project authorization gate.
- No remote connections, account changes, evidence-original writes, or offensive execution are performed by R13.
- Inputs are bounded; log secrets are redacted before event persistence; evidence file names are reduced to basenames.

## Verification
See `R13_TEST_RESULTS.txt`. The test suite includes parser, secret redaction, candidate mapping, detection rule validation, migration, API scope, evidence-copy hash checks, tamper detection, export denial, custody logging, SIEM export and manual EDR outcomes.
