# 02 evidence-store (`ocm-evidence-store`)

> **AI-generated experiment.** The prototype, the tests and the numbers below were written by an AI assistant. Treat them as a first signal, not as results.

[01 `ocx`](../01-ocx-tools/) is local: evidence lives in `.ocx/`. This experiment adds a shared, queryable store.

## Problem
- Evidence (SBOMs, findings, VEX, rescorings) is spread over CI logs, local folders, registries and spreadsheets.
  Many `ocx` runs and CI jobs need one shared, access-controlled place to write to, keyed by component, version, resource and digest.
- Nobody can answer what is still open for a component version, what is overdue (first seen + days by severity), or which versions a CVE affects.
- A resolution (triage, rescoring with reason, author and expiry) made for 1.2.2 is lost for 1.2.3.
  It must apply to one resource version, a whole component, or a selection of versions (e.g. a CEL rule).
- Components are re-pushed: the same component version and resource name get a new digest. Evidence is bound to a digest, but a resolution must survive a re-push.
- Findings are not only vulnerabilities: secrets, misconfigurations, licenses, end of life, malware, policy violations.
  A raw finding says "tool X reported Y on Z"; teams need more to prioritise (for a CVE: CVSS, CISA KEV, EPSS, fix versions), and that changes after the scan.
- Old scan results are not current truth: a CVE scan is stale after a day, but nobody may lose the record that it ran.
- A scan or SBOM from one pipeline cannot be reused by another.

## Hypothesis
A store on **Postgres**, one service and one database, with two parts:

**Audit trail (write-only).** Every raw document is kept as is (CycloneDX/SPDX, SARIF, OpenVEX, any other format),
with the subject digest, tool, tool version, params and time. Every upload is an entry (a rescan that produced the same bytes still counts as a scan), the documents themselves are stored once per content. Nothing is updated or deleted.

**Live view (derived, expiring).** Rebuilt from the trail:
- `documents`: the current document per subject, kind and tool (an SBOM, a VEX, a scan), pointing into the trail.
- `packages`: what the SBOMs say is inside a subject (purl, version, license, supplier), so "where is log4j 2.14 used" is a query, not a file search.
- `findings`: one per subject, kind (vulnerability, secret, misconfig, license, eol, ...) and key, whichever tool(s) reported it.
  Kind-specific enrichment is optional: vulnerabilities link to a `vulnerabilities` table (CVE, CVSS, CISA KEV, EPSS, fix versions) fed from external sources.
- `resolutions`: keyed by component, version and resource identity (name + extraIdentity), so they survive a re-push.
  A resolution can be pinned to a digest, then it ends with a re-push.
- Every entry has a validity per kind (as in `ocx`): an expired scan drops out of open findings and shows up as "needs re-scan"; an expired resolution stops applying.

First-seen, due date and carry-over are queries over the live view. Scoped suppression is materialised, not evaluated on every read:
a resolution's scope rule (CEL, to be benchmarked) runs only when something changes, and the match is stored (resolution to finding):
- a resolution is created or changed: evaluate it against the findings of its component (prefiltered in SQL);
- findings are ingested: evaluate only the new findings against the rules of their component;
- time passes: expiry is a timestamp check on read, no re-evaluation.

**Fails if** a new format or finding kind needs a schema change, a query needs per-tool code, `download` cannot restore `.ocx/` for another job,
the live view cannot be rebuilt from the trail alone, expired data still shows as current,
the same finding from two tools cannot be merged, a re-push loses or silently re-applies resolutions,
a CISA or EPSS update needs the evidence re-imported, scope rules or `query` take over a second at 100,000s of findings,
or untrusted resolutions cannot be told apart from trusted ones.

## Experiment
- `serve`: HTTP API, append-only. `upload` / `download` are format-checked.
- `sync`: load vulnerability data (CVE, CISA KEV, EPSS) into `vulnerabilities`; findings are enriched on read.
- `rebuild`: drop and recreate the live view from the audit trail; expiry is applied on read.
- `query`: list documents (`--kind bom`), find a package across components, open findings, first-seen, due / overdue, affected-by-CVE, missing or expired evidence.
- `resolve`: triage or rescore, with a scope:
  - `--component` the component
  - `--resource etcd` resource identity (optional);
  - `--when 'version.semver("<1.3.0") && finding.cve == "CVE-2025-1234"'` (CEL over details)
- Load test, aimed at the final state: 100 components, 4,000 component versions, 12,000 resources, ~290k scans in the trail, ~1.8M findings, ~90k resolutions. What was run so far: see Results.
- CEL benchmark: evaluate on read vs materialise on change; also compare with plain scope fields (no CEL).

## Results
First signal from a prototype on Postgres 17 in Docker on one laptop, with synthetic data and everything going through HTTP.
Size at the end: 100 components, ~900 component versions, ~2,500 resources, ~56,000 uploaded scans, ~240,000 findings, ~24,000 resolutions.

Typical times (medians; the query and resolution times are from an idle database after a restart, scans were stored while 8 writers and 2 readers were busy):
- store one scan: ~25 ms
- `open` findings of one component version: ~1 ms; of one component: ~10 ms; of one CVE across all components: ~30 ms
- `open` findings of everything (first 1,000 rows): ~1 s
- while scans were arriving, `open` of one component took ~100 ms
- apply one resolution: ~2 ms, with CEL ~15 ms
- a triage round of ~17,000 resolutions: ~1 minute
- rebuild the live view from the trail: ~5 minutes for the 56,000 scans; it reproduced the live view exactly on a shorter run (20,000 scans), not checked on the longest
- storage: ~1.5 GB for the 56,000 scans

Caveats:
- synthetic data, simulated days, one laptop, a few runs; timings varied by up to 2x between runs
- CEL was only compared with plain scopes when a resolution is created
- not implemented: CISA/EPSS enrichment, trusted authors, history of renewed resolutions
