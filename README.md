# OCM tooling experiments

These are AI-generated experiments, not products. Each one tests a hypothesis about tooling around
[OCM](https://ocm.software) components. Each experiment has its own folder, logic and lifecycle.

| # | Experiment | Problem / hypothesis |
|---|---|---|
| 01 | [ocx-tools](01-ocx-tools/) | Upstream tools (trivy, syft, grype, …) run unmodified in their official images on OCM components, with one thin Go adapter per tool and a fixed run contract; results are stored as evidence keyed by component, version, resource and digest |
| 02 | [evidence-store](02-evidence-store/) | A shared HTTP store on Postgres for that evidence: a write-only audit trail of raw documents plus an expiring live view (packages, findings, scoped resolutions with SLAs that survive re-pushes and carry over to new versions) |
| 03 | [360-view](03-360-view/) | A 360-degree view of an OCM component and its reference tree: domains correlated from the evidence, next actions ranked by effect on the whole component, decisions that carry over to new versions |

## What it looks like

Abridged, illustrative output.

```console
$ ocx trivy scan ghcr.io/acme//acme.org/app:1.2.3     # 01: upstream tool, results keyed by component and digest
$ ocx ls
COMPONENT           RESOURCE  TOOL   KIND      STATE
acme.org/app:1.2.3  app       trivy  findings  valid (expires in 23h)

$ ocm-evidence-store query open --component acme.org/app        # 02: shared store
KIND           KEY            SEVERITY  DUE
vulnerability  CVE-2025-1234  HIGH      2026-12-20

$ ocm360 check acme.org/app 1.2.3                                # 03: policies over everything
vulnerability-deadlines  fail  CVE-2025-1234 (11 days overdue)
```
