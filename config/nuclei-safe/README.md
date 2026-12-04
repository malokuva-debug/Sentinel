# Curated Nuclei templates

SENTINEL invokes Nuclei only with this explicitly configured template directory, a
2 request/second rate limit, one worker, short timeout and no retries. This folder ships two small first-party, GET-only informational templates for
missing HTTP hardening headers. They do not exploit, fuzz, brute-force or mutate
target state. They are not a comprehensive vulnerability pack. Do not copy exploit, fuzzing, brute-force,
DoS, credential, takeover or intrusive templates into this directory.

Template provenance, version, SHA-256, reviewer and review date should be recorded
in the engagement evidence before use. Template updates are manual in this release.
