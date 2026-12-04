# R17.23 DEV1 Test Report

Date: 2026-12-03

- Focused regression command covering R17.23 offensive assessment, R17.22 cloud connector binding, R17.21 trusted artifacts, R17.19 evidence validation, R17.2 unified execution and scope: **58 passed, 8 warnings** (15.89s).
- Security boundary suite: **31 passed, 8 warnings** (30.04s), run separately.
- `python -m compileall -q backend tests`: **PASS**.
- `bash -n install.sh`: **PASS**.
- A broader combined invocation including analyst/worker suites exceeded the command time limit and is not claimed as passing.
- Warnings are existing FastAPI `on_event` lifecycle deprecations.
- No live target, cloud provider, database, registry or lab agent was contacted. Canary signature tests use generated local test keys.
