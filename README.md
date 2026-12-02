# OCM tooling experiments

These are AI-generated experiments, not products. Each one tests a hypothesis about tooling around
[OCM](https://ocm.software) components. Each experiment has its own folder, logic and lifecycle.

| # | Experiment | Problem / hypothesis |
|---|---|---|
| 01 | [ocx-tools](01-ocx-tools/) | Upstream tools (trivy, syft, grype, …) run unmodified in their official images on OCM components, with one thin Go adapter per tool and a fixed run contract; results are stored as evidence keyed by component, version, resource and digest |
| 02 | [evidence-store](02-evidence-store/) | A shared HTTP store on Postgres for that evidence: a write-only audit trail of raw documents plus an expiring live view (packages, findings, scoped resolutions with SLAs that survive re-pushes and carry over to new versions) |
| 03 | [360-view](03-360-view/) | A 360-degree view of an OCM component and its reference tree: domains correlated from the evidence, next actions ranked by effect on the whole component, decisions that carry over to new versions |

## What it looks like

Commands are real; output is abridged and hand-trimmed, with illustrative values (CVE ids, counts, dates), not a captured run. Behaviour behind each step is covered by the scenarios in [01](01-ocx-tools/README.md#cross-tool-scenarios).

### 01: run upstream tools on a component, keep the results as evidence

```console
$ ocx add ghcr.io/acme//acme.org/app:1.2.3 --recursive
$ ocx syft sbom && ocx trivy scan --scanners vuln,license
10:02:12 INFO ran tool=syft  resource=app took=4.1s
10:02:19 INFO ran tool=trivy resource=app took=0.5s note="from stored sbom syft.sbom.cdx.json"

$ ocx ls
COMPONENT              RESOURCE  TOOL   KIND      FORMAT     AGE  STATE
acme.org/app:1.2.3     app       syft   bom       cyclonedx  1m   valid
acme.org/app:1.2.3     app       trivy  findings  sarif      1m   valid (expires in 23h)

# a VEX from govulncheck removes unreachable advisories; both inputs are named, nothing is implicit
$ ocx govulncheck vex && ocx vexctl filter --findings trivy --vex govulncheck
```

Evidence lands in `.ocx/evidence/<component>/<version>/<resource>/<tool>.<output>.<ext>`, e.g. `acme.org/app/1.2.3/app/trivy.findings.sarif`.

### 02: share it, ask questions, decide once

```console
$ ocm-evidence-store upload .ocx
$ ocm-evidence-store query open --component acme.org/app --version 1.2.3
KIND           KEY             RESOURCE  SEVERITY  TOOLS        FIRST SEEN  DUE
vulnerability  CVE-2025-1234   app       HIGH      trivy,grype  2026-11-20  2026-12-20
license        GPL-3.0-only    app       -         trivy        2026-11-20  -

$ ocm-evidence-store query packages -q pkg:golang/golang.org/x/net   # where is it used, across all components?

$ ocm-evidence-store resolve --component acme.org/app --kind vulnerability --key CVE-2025-1234 \
    --effect not_affected --reason "function not reachable" --expires 2027-06-01T00:00:00Z
resolution 17 covers 1 findings now
```

The resolution is keyed by component and resource identity, not digest, so it still applies to 1.2.3 after a re-push and to 1.2.4 (`--when` narrows it with CEL, `--pin` ties it to one digest).

### 03: one view per component version

```console
$ ocm360 serve --server http://localhost:8080 --config 03-360-view --registry ghcr.io/acme   # http://localhost:8090
$ ocm360 check acme.org/app 1.2.3
acme.org/app:1.2.3          vulnerability-deadlines  fail          CVE-2025-1234 (HIGH, 11 days overdue)
acme.org/app:1.2.3          allowed-licenses         pass
acme.org/lib:0.9.0          sbom-per-image           not checked   no SBOM evidence
$ echo $?
1
```

Exit code 1 means a policy fails, 2 means something could not be checked; a missing check never reads as *ok*. The web view shows the same per node of the reference tree, plus a ranked list of next actions.
