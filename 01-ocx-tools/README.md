# 01 ocx: running tools on OCM components

> **AI-generated experiment.** The prototype, the tests and the numbers below were written by an AI assistant. Treat them as a first signal, not as results.

run the tools you already use (syft, trivy, grype, govulncheck, cosign, helm, ...) on OCM components. The upstream tool and its official image stay unmodified; `ocx` adds only a small adapter per tool that helps to call it.

## Problem
- Tools take an image ref, a file or a directory. OCM has `<repo>//<component>:<version>` plus a resource identity.
  You resolve access, download blobs and digests by hand.
- Outputs name the image ref that was scanned, not component, version, resource and digest. You map them back by hand.
- Source-based tools need the exact commit. The resource names it in `srcRefs`, but no tool follows that link.

## Hypothesis
Upstream tools can run unmodified on OCM components if `ocx` only provides (1) a thin adapter per tool, a Go function that returns
the command to run, and (2) one fixed run contract: staged inputs in, files out, stored as evidence keyed by component, version,
resource and digest.

**Fails if** Adapters keep needing new `ocx` features, upgrade churn dominates the work, adapters need 100s of lines of code,
the evidence store is tightly coupled to per-tool code or runs on large components (Gardener, Gardenlinux or Kyma) are overly slow.

## Prototype

```sh
# one-shot: every resource trivy understands
ocx trivy scan ghcr.io/acme//acme.org/app:1.2.3

# build a scope (.ocx/), including referenced components
ocx add ghcr.io/acme//acme.org/app:1.2.3 --recursive
ocx trivy scan --scanners vuln,license

# arbitrary tool flags go through unchanged after `--`; we only model the few flags that matter to OCM
ocx trivy scan --scanners vuln -- --severity HIGH,CRITICAL --ignore-unfixed

# SBOM once, scan it repeatedly
ocx syft sbom && ocx grype scan

# View all results, keyed by component, version, resource and digest
ocx ls

# Publish stored evidence as cosign attestations on the image digests
ocx cosign attest --from syft                       # only the syft SBOMs
```

### Example: Gardener

```sh
ocx add europe-docker.pkg.dev/gardener-project/releases//github.com/gardener/gardener:v1.154.6 --recursive
# added github.com/gardener/gardener:v1.154.6 (186 resources) ... 26 component versions in ~11s

ocx gardener import        # ~1.5 min: 57 images had Gardener's sibling SBOM resources, CycloneDX + SPDX each
ocx trivy scan             # ~3 min: 61 runs on stored SBOMs (no image pull), binaries via rootfs, the rest from the registry
ocx ls
# COMPONENT                                  RESOURCE   TOOL      KIND  FORMAT     AGE   STATE
# github.com/gardener/gardener:v1.154.6      etcd       gardener  bom   cyclonedx  4m    valid
# github.com/gardener/gardener:v1.154.6      etcd       trivy     findings  sarif  1m    valid (expires in 23h)
```

Source resources of access type `github` (`main-source`) are not supported yet: they fail per resource and the rest continues.

### Progress and logging

```
10:02:12 INFO running tool=trivy resource=etcd image=aquasec/trivy:0.72.0
10:02:13 INFO ran n=1/4 tool=trivy resource=github.com/gardener/gardener:v1.154.6/etcd took=454ms note="from stored sbom gardener.sbom.cdx.json"
```

```sh
ocx trivy scan --dry-run               # print the container commands, run nothing
```

### Implemented tools

Commands are `ocx <tool> <verb>`: the verb says what the tool does (`trivy scan`, `kube-linter lint`, `vexctl filter`, `cyclonedx merge`). A tool can have several verbs (`cosign attest`, `cosign verify`); each verb is one entry in `pkg/ocx/tools/` and they share the `ocx <tool>` command, evidence naming and image. Each tool is one Go file and runs in its upstream image, pinned. `ocx tools` lists every tool and verb.

| Command | Image | Works on | Writes | Valid for |
|---|---|---|---|---|
| `trivy scan` | `aquasec/trivy:0.72.0` | stored SBOM (vuln, license), image, helm chart / directory / source, executable; `--scanners vuln,secret,misconfig,license` | findings (SARIF) | 1 day |
| `syft sbom` | `anchore/syft:v1.57.2` | image | SBOM (CycloneDX) | never |
| `grype scan` | `anchore/grype:v0.122.1` | stored SBOM, else image | findings (SARIF) | 1 day |
| `osv-scanner scan` | `ghcr.io/google/osv-scanner:v2.7.1` | stored SBOM, directory / source (exit 1 = found) | findings (SARIF) | 1 day |
| `cyclonedx-gomod sbom` | `cyclonedx/cyclonedx-gomod:v1.12.0` | Go module source (a git checkout) | SBOM (CycloneDX) | never |
| `cyclonedx merge` | `cyclonedx/cyclonedx-cli:0.33.1` | a resource's SBOM + the SBOMs of its `srcRefs` sources | SBOM (CycloneDX), derived | never |
| `gardener import` | built in (Go, no container) | an image with an SBOM stored the way Gardener's pipeline does it: a sibling resource of the same name, `sbom-format` in its `extraIdentity` | SBOM (CycloneDX or SPDX), imported | never |
| `govulncheck vex` | `ocx-extras:1` | executable, binary mode | VEX (OpenVEX) | 1 day |
| `vexctl filter` | `ocx-extras:1` | the findings of one tool and the VEX of another, named: `--findings trivy --vex govulncheck` (nothing is picked implicitly) | findings (SARIF), derived | 1 day |
| `cbomkit-theia cbom` | `ocx-extras:1` | helm chart / directory / source | CBOM (CycloneDX 1.6) | never |
| `kube-linter lint` | `stackrox/kube-linter:v0.8.3` | helm chart (exit 1 = found) | findings (SARIF) | never |
| `kubescape scan` | `quay.io/kubescape/kubescape-cli:v4.0.21` | helm chart | findings (SARIF) | 1 day |
| `sarif merge` | built in (Go, no container) | stored findings of all tools | findings (SARIF), derived | 1 day |

`ocx-extras:1` holds the tools without an official image (govulncheck, vexctl, cbomkit-theia), built once from `images/extras.Dockerfile`
(`make images`). A tool is skipped, with no error, for resources it does not handle: `kube-linter` on an image says `skipped`.

### Cross-tool scenarios

Each is one script in `tests/<scenario>.txtar`, run against the real images and a local registry: `make e2e-01` (needs docker and network).

| Scenario | What it shows |
|---|---|
| `smoke` | `syft sbom` once; `grype scan` and `trivy scan` scan the stored SBOM, not the image. Results are cached, a CVE scan expires after a day (`OCX_NOW`), `--force`, `--dry-run`, flags after `--` are part of the run |
| `trivy-secret`, `trivy-config`, `trivy-combined` | secrets in a directory and in an image layer (masked in the finding), Dockerfile and chart misconfigurations, and a combined `vuln,secret,misconfig,license` scan: vuln and license use the SBOM, the rest needs the image; a failing tool leaves the evidence untouched |
| `findings-merge` | `trivy scan` and `osv-scanner scan` scan the same SBOM; `sarif merge` writes one SARIF where each vulnerability is reported once, naming both tools, and the raw evidence is kept |
| `triage-vex` | `trivy scan` reports an advisory in a Go binary's module; `govulncheck vex` (binary mode) says the code is not reachable as OpenVEX; `vexctl filter --findings trivy --vex govulncheck` removes it from the findings. Without both flags it refuses: a VEX decides what counts as a finding, so its origin is always spelled out |
| `cyclonedx merge` | an image's SBOM (`syft --exclude` the binary) and the SBOM of its source (`cyclonedx-gomod`, linked by `srcRefs`) become one SBOM; `grype` then scans the merged SBOM |
| `gardener import` | Gardener stores an image's SBOM as a sibling resource (labels only record its provenance, see cc-utils `sbom/README.md`); `gardener import` imports it, and `grype` scans it without pulling the image |
| `cbom` | `cbomkit-theia cbom` lists the certificates in a directory as a CycloneDX 1.6 CBOM |
| `kube-linter`, `kubescape` | helm charts only: the chart is checked, an image resource in the same component is skipped |
| `scope-and-label` | one-shot runs, `add --recursive` over a referenced component, `run` from the constructor label, `ls`, and a label param that is not a flag failing early |

### How a tool works

A tool is a small Go function in the `ocx` repo: given the resource, it returns the command to run in the upstream container image:

```go
func (Trivy) Plan(r Resource, p Params) (Run, error) {          // Params: a struct with kong tags (enum, default, help)
	switch {
	case r.HasSBOM(CycloneDX, SPDX):                            // a stored SBOM, formats in order of preference
		return Run{Image: "aquasec/trivy:0.72.0", Args: []string{"sbom", "--scanners", p.Scanners, ..., r.SBOM(CycloneDX, SPDX)}}, nil
	case r.Type == "ociImage":
		return Run{Image: "aquasec/trivy:0.72.0", Args: []string{"image", "--scanners", p.Scanners, ..., r.OCIRef}}, nil
	case r.Type == "executable" || r.Type == "blob":            // no registry ref: scan the downloaded file
		return Run{Image: "aquasec/trivy:0.72.0", Args: []string{"rootfs", ..., r.Blob()}}, nil
	}
	return Run{}, ocx.NotApplicable                             // skipped, with a hint
}
```
- `r.Blob()` and `r.SBOM(...)` return placeholders (`${blob}`, `${sbom}`), not paths. After `Plan` returns, `ocx` stages only the placeholders
  that appear in `Args`, so nothing is downloaded unless the chosen branch uses it.
- Everything after `--` lands in `p.Extra`; `ocx` appends it to `Args`, so tools with flags after the target (cobra/pflag) just work.
  Tools that need it elsewhere place `p.Extra` themselves.
- `ocx` runs the returned command in the tool's image with a minimal sandbox: `/in` read-only (staged inputs, `context.json`),
  `/out` writable (everything written there becomes evidence), no network or secrets by default, non-root, read-only root fs.
- Exit codes are mapped per tool (e.g. `grype` and `clamav` exit 1 for "found", not "failed").
- Evidence has one of three kinds: `bom` (any CycloneDX or SPDX document: SBOM, CBOM, ...), `findings` (SARIF), `vex` (OpenVEX). A BOM also records a profile (`sbom`, `cbom`) in its sidecar, so a tool that needs software packages is never handed a crypto BOM.
- Output should be a standard format (CycloneDX, SPDX, SARIF, OpenVEX, PolicyReport) or be converted by a small transformer tool.

### Evidence store and caching
- Stored in `.ocx/evidence/<component>/<version>/<resource>/<tool>.<output>.<ext>`, a built component stays untouched by default.
- Content-addressed: same digest, tool, tool version and params means skip, while the result is still valid.
- Expiry: a tool declares how long its results stay valid. An SBOM depends only on digest and tool version, so it never expires;
  a CVE scan depends on the vuln DB, so it is valid for 1 day (`ValidFor: 24*time.Hour`, fixed in each tool today, see Outlook); OS end-of-life is re-evaluated daily.
  Expired evidence is re-run (`ocx ls` marks it); `--max-age 6h` or `--force` overrides.
- A new CVE re-scans stored SBOMs, not images.
- Containers cache what upstream tools cache: vuln/signature DBs (named volume), scanned layers (trivy cache dir)

## Experiment: Declare tools in the component constructor
A label says which tools run on a resource, so `ocx run` needs no arguments:

```yaml
resources:
  - name: image
    type: ociImage
    access: {type: ociArtifact, imageReference: ghcr.io/acme/app@sha256:…}
    labels:
      - name: tools.ocm.software/run
        value:
          - {tool: syft, verb: scan}                       # the verb can be left out for a tool that has only one
          - {tool: trivy, scanners: [vuln, license]}
          - {tool: cosign, verb: attest, from: ["syft"]}
          - {tool: conftest, policy: ci-gate }
```
```sh
ocm add cv --repository ./ctf --constructor component-constructor.yaml
ocx add ./ctf//acme.org/app:1.2.3 && ocx run
```

## Outlook
- **Configurable validity:** `ValidFor` is a constant in each tool, set when the scan is planned. It should be a default per tool, overridable per resource or by policy, and applied when the evidence is read.
- **Evidence from elsewhere:** import what is attached to a digest or component, not run: SBOMs and VEX as signed attestations or OCI referrers (discover first, load lazily, verify on use), files via `ocx import`, `srcRefs` pointing at git commits, multi-arch indexes.
- **Cross-tool flows:** chaining in the label (`from`, `$ref`), explicit inputs for every derived tool (as `vexctl filter --findings --vex` already does), gating with `--fail-on` and policy checks, merged views over many components in experiments 02 and 03.
- **More scenarios:** publish and verify (`cosign attest`, `cosign verify`: a tool with two verbs), malware, secrets and static analysis of source, OS end of life, external services such as BDBA, deployment checks on rendered charts, a CBOM from several detectors, runtime policy reports.
- **At scale:** a Kubernetes runner with batching, shared DB caches and short-lived credentials provided to tool containers
