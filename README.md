# OCM tooling experiments

These are AI-generated experiments, not products. Each one tests a hypothesis about tooling around
[OCM](https://ocm.software) components. Each experiment has its own folder, logic and lifecycle.

| # | Experiment | Details | Outcome |
|---|---|---|---|
| 01 | [ocx-tools](01-ocx-tools/) | Upstream tools (trivy, syft, grype, …) run on OCM components, with one thin Go adapter per tool, results are stored by component, version, resource and digest | `ocx trivy scan ghcr.io/acme//acme.org/app:1.2.3`, then `ocx ls`: `app · trivy · findings · valid (expires in 23h)` |
| 02 | [evidence-store](02-evidence-store/) | A shared HTTP store on Postgres for that evidence: a write-only audit trail of raw documents plus a live view (packages, findings, scoped resolutions) | `ocm-evidence-store query open --component acme.org/app`: `vulnerability · CVE-2025-1234 · HIGH · due 2026-12-20` |
| 03 | [360-view](03-360-view/) | A 360-degree view of an OCM component and its reference tree, built from the evidence and shaped by custom policies as CEL, views as Go templates. Next actions ranked by importance | `ocm360 check acme.org/app 1.2.3`: `vulnerability-deadlines fail: CVE-2025-1234 (11 days overdue)`; edit the `vulnerability-processing-days` param in `controls/software-assurance.oscal.yaml` and the verdict changes on the next request |
| 04 | agentic-triage | An agent triages open findings from the store with evidence attached (reachability, fixed version, upstream intel such as OSV, KEV and EPSS) and proposes resolutions and draft PRs; nothing applies until a human approves | TODO |
| 05 | orchestration | Auto-discover OCM components (from registries and repositories, without a hand-kept list), browse them with their reference trees and evidence, and orchestrate the runs: schedule `ocx` on new versions and re-run only what expired. Tests K8s deployment, whether it stays correct and cheap on a real registry, which components it should leave out, and whether it needs state beyond the store | TODO |
| 06 | e2e-flow | One real component from build to decision, scripted: build with run label, scan, store, view, agent proposal, approval, PR, new version with carried-over resolution, new CVE and a re-scan of only what expired. Tests the gaps between 01–04 | TODO |
