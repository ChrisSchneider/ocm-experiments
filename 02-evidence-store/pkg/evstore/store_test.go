package evstore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// Needs Postgres: OCM_EVIDENCE_TEST_DSN=postgres://postgres:pw@localhost:55432/postgres
func openTestStore(t *testing.T) *Store {
	dsn := os.Getenv("OCM_EVIDENCE_TEST_DSN")
	if dsn == "" {
		t.Skip("OCM_EVIDENCE_TEST_DSN not set")
	}
	s, err := Open(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s
}

func testStore(t *testing.T) (*Store, *Client) {
	ctx := context.Background()
	s := openTestStore(t)
	_, err := s.pool.Exec(ctx, `truncate evidence, blobs, packages, findings, first_seen, resolutions, resolution_matches cascade`)
	require.NoError(t, err)
	srv := httptest.NewServer(s.Handler("tok"))
	t.Cleanup(srv.Close)
	return s, &Client{URL: srv.URL, Token: "tok"}
}

func sarif(cves ...string) []byte {
	var results []map[string]any
	for _, c := range cves {
		results = append(results, map[string]any{"ruleId": c, "level": "error",
			"message": map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.1"}})
	}
	b, _ := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{
		"tool":    map[string]any{"driver": map[string]any{"rules": []any{map[string]any{"id": cves[0], "properties": map[string]any{"security-severity": "8.1"}}}}},
		"results": results}}})
	return b
}

func meta(ver, tool, kind, format, digest string, created time.Time) ocx.Meta {
	return ocx.Meta{Component: "acme.org/app", Version: ver, Resource: map[string]string{"name": "image"}, Digest: digest,
		Tool: tool, Kind: kind, Format: format, File: tool + "." + kind + ".json", Created: created}
}

func TestEndToEnd(t *testing.T) {
	_, c := testStore(t)
	ctx := context.Background()
	t0 := time.Now().Add(-48 * time.Hour).UTC()

	// upload: an SBOM and a scan for 1.2.2, a scan for 1.2.3
	sbom := []byte(`{"bomFormat":"CycloneDX","components":[{"name":"openssl","version":"3.0.1","purl":"pkg:deb/openssl@3.0.1"}]}`)
	for _, d := range []Doc{
		{meta("1.2.2", "syft", "bom", "cyclonedx", "sha256:aaa", t0), sbom},
		{meta("1.2.2", "trivy", "findings", "sarif", "sha256:aaa", t0), sarif("CVE-2025-1", "CVE-2025-2")},
		{meta("1.2.3", "trivy", "findings", "sarif", "sha256:bbb", t0.Add(24*time.Hour)), sarif("CVE-2025-1", "CVE-2025-3")},
	} {
		isNew, err := c.Upload(ctx, d)
		require.NoError(t, err)
		require.True(t, isNew)
	}
	isNew, err := c.Upload(ctx, Doc{meta("1.2.2", "syft", "bom", "cyclonedx", "sha256:aaa", t0), sbom})
	require.NoError(t, err)
	require.False(t, isNew, "same document is deduplicated")
	_, err = c.Upload(ctx, Doc{meta("1.2.2", "x", "findings", "sarif", "", t0), []byte(`{"nope":1}`)})
	require.ErrorContains(t, err, "400")

	// queries: packages, documents, open findings with first-seen carried across versions
	r, err := c.Query(ctx, "packages", "", "", "openssl", 100000)
	require.NoError(t, err)
	require.Len(t, r.Rows, 1)
	r, _ = c.Query(ctx, "open", "acme.org/app", "1.2.3", "", 100000)
	require.Len(t, r.Rows, 2)
	r, _ = c.Query(ctx, "open", "acme.org/app", "1.2.3", "CVE-2025-1", 100000)
	require.Len(t, r.Rows, 1)
	seen, err := time.Parse(time.RFC3339Nano, r.Rows[0][8].(string))
	require.NoError(t, err)
	require.WithinDuration(t, t0, seen, time.Millisecond, "CVE-2025-1 was first seen with 1.2.2")
	require.Equal(t, false, r.Rows[0][10], "30 days SLA for high, first seen 2 days ago")
}

func TestResolutions(t *testing.T) {
	s, c := testStore(t)
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour).UTC()
	up := func(ver, digest string, created time.Time, cves ...string) {
		_, err := c.Upload(ctx, Doc{meta(ver, "trivy", "findings", "sarif", digest, created), sarif(cves...)})
		require.NoError(t, err)
	}
	open := func(ver string) int {
		r, err := c.Query(ctx, "open", "acme.org/app", ver, "", 100000)
		require.NoError(t, err)
		return len(r.Rows)
	}
	up("1.2.2", "sha256:a", t0, "CVE-2025-1", "CVE-2025-2")
	require.Equal(t, 2, open("1.2.2"))

	// plain triage: a finding in every version, no CEL involved
	_, n, err := c.Resolve(ctx, Resolution{Component: "acme.org/app", Key: "CVE-2025-1", Effect: "not_affected", Reason: "not reachable", Author: "ann"}, "")
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	require.Equal(t, 1, open("1.2.2"))

	// carry-over without any action: a new version has the same finding, already resolved
	up("1.2.3", "sha256:b", t0.Add(time.Minute), "CVE-2025-1", "CVE-2025-3")
	require.Equal(t, 1, open("1.2.3"))

	// re-push: same version, new digest; the resolution is keyed by component, not digest
	up("1.2.3", "sha256:c", t0.Add(2*time.Minute), "CVE-2025-1", "CVE-2025-3")
	require.Equal(t, 1, open("1.2.3"))

	// a resolution pinned to a digest does not survive a re-push
	_, _, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Version: "1.2.3", Key: "CVE-2025-3", PinnedDigest: "sha256:c", Effect: "accepted", Reason: "r", Author: "ann"}, "")
	require.NoError(t, err)
	require.Equal(t, 0, open("1.2.3"))
	up("1.2.3", "sha256:d", t0.Add(3*time.Minute), "CVE-2025-1", "CVE-2025-3")
	require.Equal(t, 1, open("1.2.3"))

	// CEL is an add-on: a version range, validated when created
	_, _, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Expr: "finding.key", Effect: "accepted", Reason: "r", Author: "ann"}, "")
	require.ErrorContains(t, err, "400")
	_, n, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Key: "CVE-2025-2", Expr: `vercmp(finding.version, "1.3.0") < 0`, Effect: "false_positive", Reason: "r", Author: "ann"}, "")
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	require.Equal(t, 0, open("1.2.2"))

	// an expired resolution stops applying, with no re-evaluation
	_, _, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Key: "CVE-2025-3", Effect: "accepted", Reason: "r", Author: "ann"}, time.Now().Add(-time.Minute).Format(time.RFC3339))
	require.NoError(t, err)
	require.Equal(t, 1, open("1.2.3"))

	// the live view comes back from the trail alone
	_, err = s.Rebuild(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, open("1.2.3"))
	require.Equal(t, 0, open("1.2.2"))

	// a scan past its validity is not current truth: it leaves open findings and shows as stale
	exp := t0.Add(time.Hour)
	m := meta("1.2.4", "trivy", "findings", "sarif", "sha256:e", t0)
	m.Expires = &exp
	_, err = c.Upload(ctx, Doc{m, sarif("CVE-2025-9")})
	require.NoError(t, err)
	require.Equal(t, 0, open("1.2.4"))
	r, _ := c.Query(ctx, "stale", "acme.org/app", "1.2.4", "", 100000)
	require.Len(t, r.Rows, 1)
}

// snapshot is the whole live view as text: what a rebuild has to reproduce exactly.
func snapshot(t *testing.T, s *Store) []string {
	var out []string
	for _, q := range []string{
		`select 'finding', component, version, resource, tool, kind, key, severity, package, subject_digest, valid_until::text from findings order by 2,3,4,5,6,7,9`,
		`select 'first_seen', component, resource, kind, key, first_seen::text from first_seen order by 2,3,4,5`,
		`select 'package', component, version, resource, tool, purl from packages order by 2,3,4,5,6`,
		`select 'match', r.id::text, f.component, f.version, f.resource, f.tool, f.key, f.package from resolution_matches m join resolutions r on r.id=m.resolution_id join findings f on f.id=m.finding_id order by 2,3,4,5,6,7,8`,
	} {
		res, err := s.table(context.Background(), q)
		require.NoError(t, err)
		for _, r := range res.Rows {
			out = append(out, fmt.Sprint(r...))
		}
	}
	return out
}

func TestRebuildEquivalence(t *testing.T) {
	s, c := testStore(t)
	ctx := context.Background()
	t0 := time.Now().Add(-10 * 24 * time.Hour).UTC().Truncate(time.Second)
	up := func(ver, tool, digest string, created time.Time, body []byte) {
		m := meta(ver, tool, "findings", "sarif", digest, created)
		exp := created.Add(24 * time.Hour)
		m.Expires = &exp
		_, err := c.Upload(ctx, Doc{m, body})
		require.NoError(t, err)
	}
	// out of order on purpose: the newest scan arrives first, then older ones, a rescan with the same bytes, a re-push and a second tool
	up("1.0.0", "trivy", "sha256:a", t0.Add(5*24*time.Hour), sarif("CVE-2025-1", "CVE-2025-2"))
	up("1.0.0", "trivy", "sha256:a", t0, sarif("CVE-2025-1", "CVE-2025-7"))
	up("1.0.0", "trivy", "sha256:a", t0.Add(24*time.Hour), sarif("CVE-2025-1", "CVE-2025-7", "CVE-2025-8"))
	up("1.0.0", "trivy", "sha256:a", t0.Add(6*24*time.Hour), sarif("CVE-2025-1", "CVE-2025-2")) // same bytes as the one before
	up("1.0.0", "trivy", "sha256:b", t0.Add(7*24*time.Hour), sarif("CVE-2025-1", "CVE-2025-2")) // re-push
	up("1.0.0", "grype", "sha256:b", t0.Add(2*24*time.Hour), sarif("CVE-2025-2", "CVE-2025-9"))
	up("1.1.0", "trivy", "sha256:c", t0.Add(3*24*time.Hour), sarif("CVE-2025-1", "CVE-2025-3"))
	_, err := c.Upload(ctx, Doc{meta("1.0.0", "syft", "bom", "cyclonedx", "sha256:b", t0), []byte(`{"bomFormat":"CycloneDX","components":[{"name":"openssl","version":"3","purl":"pkg:deb/openssl@3"}]}`)})
	require.NoError(t, err)
	_, _, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Key: "CVE-2025-1", Effect: "not_affected", Reason: "r", Author: "a"}, "")
	require.NoError(t, err)
	_, _, err = c.Resolve(ctx, Resolution{Component: "acme.org/app", Key: "CVE-2025-2", Expr: `vercmp(finding.version, "1.1.0") < 0`, Effect: "accepted", Reason: "r", Author: "a"}, "")
	require.NoError(t, err)

	before := snapshot(t, s)
	require.NotEmpty(t, before)
	_, err = s.Rebuild(ctx)
	require.NoError(t, err)
	require.Equal(t, before, snapshot(t, s), "rebuild must give the same live view as incremental ingest, first-seen included")

	// first-seen is the oldest scan that reported the finding, whichever order the scans arrived in
	r, err := s.table(ctx, `select first_seen from first_seen where key = 'CVE-2025-7'`)
	require.NoError(t, err)
	require.Equal(t, t0, r.Rows[0][0].(time.Time).UTC())
}

func TestRescanAndRenew(t *testing.T) {
	s, c := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	scan := func(created time.Time, digest string) {
		m := meta("1.0.0", "trivy", "findings", "sarif", digest, created)
		exp := created.Add(24 * time.Hour)
		m.Expires = &exp
		_, err := c.Upload(ctx, Doc{m, sarif("CVE-2025-1", "CVE-2025-2")})
		require.NoError(t, err)
	}
	open := func() int { r, _ := c.Query(ctx, "open", "acme.org/app", "", "", 0); return len(r.Rows) }
	ids := func() string {
		var s2 string
		require.NoError(t, s.pool.QueryRow(ctx, `select string_agg(id::text, ',' order by id) from findings`).Scan(&s2))
		return s2
	}

	scan(now.Add(-72*time.Hour), "sha256:a")
	require.Equal(t, 0, open(), "the scan is past its validity")
	before := ids()
	scan(now, "sha256:a") // byte-identical rescan: the same document, a new upload
	require.Equal(t, 2, open(), "a rescan with the same bytes makes the findings current again")
	require.Equal(t, before, ids(), "and does not replace them")
	r, _ := c.Query(ctx, "documents", "acme.org/app", "", "", 0)
	require.Len(t, r.Rows, 1)
	var n int
	require.NoError(t, s.pool.QueryRow(ctx, `select count(*) from evidence`).Scan(&n))
	require.Equal(t, 2, n, "both uploads are in the trail")
	isNew, _ := c.Upload(ctx, Doc{meta("1.0.0", "trivy", "findings", "sarif", "sha256:a", now), sarif("CVE-2025-1", "CVE-2025-2")})
	require.False(t, isNew, "the very same upload twice is one entry")

	// a resolution is renewed by sending its scope again
	past := now.Add(-time.Hour).Format(time.RFC3339)
	res := Resolution{Component: "acme.org/app", Key: "CVE-2025-1", Effect: "accepted", Reason: "r", Author: "a"}
	_, _, err := c.Resolve(ctx, res, past)
	require.NoError(t, err)
	require.Equal(t, 2, open(), "expired")
	res.Reason = "renewed"
	_, _, err = c.Resolve(ctx, res, now.Add(24*time.Hour).Format(time.RFC3339))
	require.NoError(t, err)
	require.Equal(t, 1, open(), "renewed")
	rr, _ := c.Query(ctx, "resolutions", "acme.org/app", "", "", 0)
	require.Len(t, rr.Rows, 1, "renewing does not create a second one")
}

func TestMergeAndDownload(t *testing.T) {
	_, c := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	sbom := []byte(`{"bomFormat":"CycloneDX","components":[{"name":"openssl","version":"3.0.1","purl":"pkg:deb/openssl@3.0.1"}]}`)
	trivy := sarif("CVE-2025-1") // "Package: openssl"
	grypeDoc, _ := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"results": []any{map[string]any{
		"ruleId": "CVE-2025-1", "level": "warning", "message": map[string]any{"text": "A High vulnerability in deb package: OpenSSL, version 3.0.1 was found on /usr"}}}}}})
	exp := now.Add(24 * time.Hour)
	for _, d := range []Doc{{meta("1.0.0", "syft", "bom", "cyclonedx", "sha256:a", now), sbom}, {meta("1.0.0", "trivy", "findings", "sarif", "sha256:a", now), trivy}, {meta("1.0.0", "grype", "findings", "sarif", "sha256:a", now), grypeDoc}} {
		d.Meta.Expires = &exp
		_, err := c.Upload(ctx, d)
		require.NoError(t, err)
	}
	r, err := c.Query(ctx, "open", "acme.org/app", "", "", 0)
	require.NoError(t, err)
	require.Len(t, r.Rows, 1, "the same finding from two tools is one row")
	require.ElementsMatch(t, []any{"grype", "trivy"}, r.Rows[0][7])
	require.Equal(t, "high", r.Rows[0][6], "the higher severity wins")

	docs, err := c.Download(ctx, "acme.org/app", "1.0.0", "")
	require.NoError(t, err)
	require.Len(t, docs, 3)
	docs, err = c.Download(ctx, "acme.org/app", "1.0.0", "bom")
	require.NoError(t, err)
	require.Len(t, docs, 1)
	require.Equal(t, sbom, docs[0].Body, "the document comes back as it went in")
}

func TestConcurrentIngest(t *testing.T) {
	s, c := testStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-time.Hour)
	errs := make(chan error, 12)
	for i := range 12 {
		go func() {
			m := meta("1.0.0", "trivy", "findings", "sarif", "sha256:a", t0.Add(time.Duration(i)*time.Minute))
			_, err := c.Upload(ctx, Doc{m, sarif("CVE-2025-1", "CVE-2025-2", fmt.Sprintf("CVE-2025-%d", 100+i))})
			errs <- err
		}()
	}
	for range 12 {
		require.NoError(t, <-errs)
	}
	var n int
	require.NoError(t, s.pool.QueryRow(ctx, `select count(*) from findings`).Scan(&n))
	require.Equal(t, 3, n, "one current scan: three findings, no duplicates from racing derives")
}
