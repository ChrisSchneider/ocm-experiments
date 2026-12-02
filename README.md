# OCM tooling experiments

These are AI-generated experiments, not products. Each one tests a hypothesis about tooling around
[OCM](https://ocm.software) components. Each experiment has its own folder, logic and lifecycle.

| # | Experiment | Details | Outcome |
|---|---|---|---|
| 01 | [ocx-tools](01-ocx-tools/) | Upstream tools (trivy, syft, grype, …) run on OCM components, with one thin Go adapter per tool, results are stored by component, version, resource and digest | `ocx trivy scan ghcr.io/acme//acme.org/app:1.2.3`, then `ocx ls`: `app · trivy · findings · valid (expires in 23h)` |
| 02 | [evidence-store](02-evidence-store/) | A shared HTTP store on Postgres for that evidence: a write-only audit trail of raw documents plus a live view (packages, findings, scoped resolutions) | `ocm-evidence-store query open --component acme.org/app`: `vulnerability · CVE-2025-1234 · HIGH · due 2026-12-20` |
| 03 | [360-view](03-360-view/) | A 360-degree view of an OCM component and its reference tree, built from the evidence and shaped by your own files: policies as CEL on OSCAL controls (deadlines, allowed licenses, support windows), views as Go templates you replace or add, no developer needed to change either. Next actions ranked by effect on the whole component, decisions that carry over to new versions | `ocm360 check acme.org/app 1.2.3`: `vulnerability-deadlines fail: CVE-2025-1234 (11 days overdue)`; edit the `vulnerability-processing-days` param in `controls/software-assurance.oscal.yaml` and the verdict changes on the next request |
