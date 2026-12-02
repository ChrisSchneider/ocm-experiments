# 03 360-view (`ocm360`)

> **AI-generated experiment.** The prototype, the tests and the numbers below were written by an AI assistant. Treat them as a first signal, not as results.

A 360-degree view of an OCM component: everything known about a component from build time to runtime, in one place.
It reads the evidence that [01](../01-ocx-tools/) produces and [02](../02-evidence-store/) stores.

## Problem
- Teams must follow policies and need a view on how compliant their OCM components are
- Components run in the wild: is the running version still supported, and does anything fail at runtime, e.g. policy violations from the clusters it runs on
- Evidence from 01/02 can only be read through a CLI and JSON
- A real component is a tree: Gardener v1.154.6 is 26 component versions and 186 resources, and there is no tree view on it
- Findings are not only vulnerabilities, and there is no common place to see them together

## Hypothesis
One screen per component version, built only from what 01, 02 and the runtime sensor already hold:
- **Policies** as CEL expressions over the data model (the same CEL as 02's resolutions), in a file: title, `applies` (which components), `condition`, params such as days to fix by severity or how long a release stays supported. Every component shows its state against them, with the failing part of the expression.
- **Areas** side by side for the component and its whole reference tree: vulnerabilities, secrets and misconfigurations, licenses, supply chain, lifecycle, crypto, evidence freshness.
- **Support**: is this version still supported, until when, and which running versions are not.
- **Runtime**: where it runs and what fails there (gathered from a sensor deployed with the component)
- **Next actions**: a short list ordered by effect on the component, with the evidence behind each.
- **Decisions**: reason, reach, expiry

**Fails if** someone cannot find the work for their own component in under a minute, the next-actions list is not what an expert would do first,
a missing check ever reads as *ok*, a runtime signal cannot be traced to the version it belongs to, the sensor being down breaks the page,
a large component tree (Gardener, Kyma) is slow to open, a policy change needs a developer,
a decision does not survive a new version, or the view needs data of its own beyond policies and decisions.

## Experiment
```sh
ocx add <registry>//github.com/gardener/gardener:v1.154.6 --recursive   # 01: load Gardener
ocx gardener import && ocx grype scan
ocm-evidence-store upload .ocx                                          # 02
ocm360 serve --server http://localhost:8080 --config 03-360-view --registry <registry>   # http://localhost:8090
ocm360 check github.com/gardener/gardener v1.154.6                      # exit 1 failing, 2 not checked
```
- **Views** are Go templates with htmx. Defaults are embedded; a file in `<config>/views/` replaces one or adds a view at `/v/<name>`. Read on every request.
- **Policies** are `policies/*.yaml`: an OSCAL control id (title, statement, params), `applies`, `requires`, a CEL `condition` returning the offenders, optional `inconclusive`.
- The **reference tree** comes from the registry, **support windows** from `support.yaml`; **decisions** go to 02. Nothing else is stored.
- Next actions: one transparent scoring rule, numbers shown.

| Feature | Status |
|---|---|
| overview, component 360 (tree, policy state per node), next actions | prototype |
| policies in CEL on OSCAL controls (vulnerability deadlines, licenses, SBOM per image, support) | prototype |
| decide (reason, reach, expiry), views as templates, `check` | prototype |
| runtime signals (Kyverno), item history, policy form, two-person approval | todo |

Performant, yet buggy.
