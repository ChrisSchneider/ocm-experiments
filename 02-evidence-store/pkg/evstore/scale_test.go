package evstore

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// A scale test that tries to look like the real thing: four landscapes with 25 components each (100 components), every
// week a new release of every landscape (80 resources) while the oldest of five active releases retires; every active
// resource is scanned daily by trivy and a quarter of them also by grype; weekend scans see no new CVE data and are
// byte-identical to Friday's; a few images are re-pushed; every other week a triage round: half of what is open is fixed by a dependency bump (and disappears from later scans), most of the rest gets a scoped resolution.
// Uploads go over HTTP with several writers while readers keep asking. The days are simulated: they run back to back.
//
//	OCM_EVIDENCE_SCALE=ingest   LOAD_DAYS (default 7) days of that; empties the database first
//	OCM_EVIDENCE_SCALE=queries  query latencies on what is there (restart Postgres first for a cold cache)
//	OCM_EVIDENCE_SCALE=rebuild  rebuild the live view from the trail and check that it came out the same
//
// Other knobs: LOAD_FINDINGS (150 per scan), LOAD_KEYS (1000, the CVE space), LOAD_WRITERS (8).
const (
	landscapes   = 4
	compsPerLand = 25
	slots        = 80 // resources per landscape and release
	activeRel    = 5
)

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

type subject struct{ land, rel, slot int }

func (s subject) id() int { return (s.land*1000+s.rel)*slots + s.slot }
func (s subject) component() string {
	return fmt.Sprintf("acme.org/l%d-c%d", s.land, s.slot%compsPerLand)
}
func (s subject) version() string  { return fmt.Sprintf("1.%d.0", s.rel) }
func (s subject) resource() string { return fmt.Sprintf("img%d", s.slot/compsPerLand) }

// cveDay is the day whose CVE data a scan sees: weekends see no new data.
func cveDay(day int) int { return day - max(0, day%7-4) }

// findingKey is the CVE number the n-th finding of a scan of sub has on a day.
func findingKey(sub subject, n, day, keys int) int {
	return (sub.land*37 + sub.slot*3 + sub.rel*11 + n + cveDay(day)*3) % keys
}

// bumped records findings that a dependency bump fixed: (component, CVE number) -> first day it is gone from the scans.
var (
	bumpedMu sync.RWMutex
	bumped   = map[[2]any]int{}
)

func isBumped(component string, key, day int) bool {
	bumpedMu.RLock()
	defer bumpedMu.RUnlock()
	d, ok := bumped[[2]any{component, key}]
	return ok && day >= d
}

// scanDoc is one scan of subject on day: the same bytes for the same subject, tool and CVE data (weekends do not change it).
func scanDoc(sub subject, tool string, day, per, keys int, now time.Time, days int) Doc {
	var results, rules []map[string]any
	for n := range per {
		key := findingKey(sub, n, day, keys)
		if isBumped(sub.component(), key, day) {
			continue
		}
		id := fmt.Sprintf("CVE-2025-%d", key)
		rng := rand.New(rand.NewPCG(uint64(sub.id()), uint64(key)))
		txt := func(n int) string {
			b := make([]byte, n/2)
			for i := range b {
				b[i] = byte(rng.UintN(256))
			}
			return fmt.Sprintf("%x", b)
		}
		pkg := fmt.Sprintf("pkg%d", key%40)
		msg := fmt.Sprintf("Package: %s\nInstalled Version: 1.2.%d\nFixed Version: 1.3.0\nVulnerability %s\nSeverity: HIGH\nLink: [%s](https://avd.aquasec.com/nvd/%s)\n%s", pkg, n, id, id, strings.ToLower(id), txt(160))
		if tool == "grype" {
			msg = fmt.Sprintf("A High vulnerability in deb package: %s, version 1.2.%d was found on /usr/lib. %s", strings.ToUpper(pkg), n, txt(120))
		}
		results = append(results, map[string]any{"ruleId": id, "level": "error", "message": map[string]any{"text": msg}})
		rules = append(rules, map[string]any{"id": id, "shortDescription": map[string]any{"text": txt(200)},
			"properties": map[string]any{"security-severity": []string{"4.0", "7.5", "9.1"}[key%3], "tags": []string{"vulnerability", "security"}}})
	}
	body, _ := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{
		"tool": map[string]any{"driver": map[string]any{"name": tool, "rules": rules}}, "results": results}}})
	created := now.Add(-time.Duration(days-1-day) * 24 * time.Hour).Add(time.Duration(sub.id()%3000) * time.Second)
	exp := time.Now().UTC().Add(6 * time.Hour) // valid now: the days are simulated, the clock of the database is real
	digest := fmt.Sprintf("sha256:%d", sub.id())
	if sub.slot%33 == 0 { // a few images are re-pushed now and then
		digest += fmt.Sprintf("-%d", (day+sub.slot)/30)
	}
	return Doc{ocx.Meta{Component: sub.component(), Version: sub.version(), Resource: map[string]string{"name": sub.resource()}, Digest: digest,
		Tool: tool, Kind: "findings", Format: "sarif", File: tool + ".findings.json", Created: created, Expires: &exp}, body}
}

func activeSubjects(day int) []subject {
	var out []subject
	for rel := day / 7; rel < day/7+activeRel; rel++ {
		for land := range landscapes {
			for slot := range slots {
				out = append(out, subject{land, rel, slot})
			}
		}
	}
	return out
}

type latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

func (l *latencies) add(d time.Duration) { l.mu.Lock(); l.d = append(l.d, d); l.mu.Unlock() }
func (l *latencies) report() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.d) == 0 {
		return "none"
	}
	slices.Sort(l.d)
	p := func(q int) time.Duration { return l.d[min(len(l.d)-1, len(l.d)*q/100)].Round(time.Millisecond) }
	s := fmt.Sprintf("n=%d p50 %v p99 %v max %v", len(l.d), p(50), p(99), l.d[len(l.d)-1].Round(time.Millisecond))
	l.d = l.d[:0]
	return s
}

// triage is a round of decisions over what is open: a share `bump` of the open findings is fixed by a dependency bump (it
// vanishes from later scans of the component, no resolution), of the rest a share `resolve` gets a resolution,
// half of them for one version only. The remainder stays open.
func triage(t *testing.T, ctx context.Context, s *Store, c *Client, round, day int, bump, resolve float64) (bumps, resolutions int) {
	rows, err := s.pool.Query(ctx, `select f.component, f.key, array_agg(distinct f.version) from findings f
		where f.valid_until > now() and not exists (select 1 from resolution_matches m join resolutions r on r.id = m.resolution_id where m.finding_id = f.id)
		group by 1, 2`)
	require.NoError(t, err)
	type open struct {
		comp, key string
		vers      []string
	}
	var all []open
	for rows.Next() {
		var o open
		require.NoError(t, rows.Scan(&o.comp, &o.key, &o.vers))
		all = append(all, o)
	}
	rows.Close()
	rng := rand.New(rand.NewPCG(uint64(round), 7))
	for _, o := range all {
		switch x := rng.Float64(); {
		case x < bump:
			var k int
			fmt.Sscanf(o.key, "CVE-2025-%d", &k)
			bumpedMu.Lock()
			bumped[[2]any{o.comp, k}] = day + 1
			bumpedMu.Unlock()
			bumps++
		case rng.Float64() < resolve:
			r := Resolution{Component: o.comp, Key: o.key, Effect: "not_affected", Reason: "r", Author: "team"}
			if rng.IntN(2) == 0 {
				r.Version = o.vers[rng.IntN(len(o.vers))]
			}
			_, _, err := c.Resolve(ctx, r, "")
			require.NoError(t, err)
			resolutions++
		}
	}
	return
}

func TestScale(t *testing.T) {
	mode := os.Getenv("OCM_EVIDENCE_SCALE")
	if mode == "" {
		t.Skip("OCM_EVIDENCE_SCALE not set (ingest, queries, rebuild)")
	}
	s := openTestStore(t)
	srv := httptest.NewServer(s.Handler(""))
	defer srv.Close()
	c := &Client{URL: srv.URL}
	ctx := context.Background()
	per, keys, writers := envInt("LOAD_FINDINGS", 150), envInt("LOAD_KEYS", 1000), envInt("LOAD_WRITERS", 8)

	size := func() {
		var db, trail, live int64
		require.NoError(t, s.pool.QueryRow(ctx, `select pg_database_size(current_database()), pg_total_relation_size('evidence') + pg_total_relation_size('blobs'),
			pg_total_relation_size('findings') + pg_total_relation_size('first_seen') + pg_total_relation_size('resolution_matches') + pg_total_relation_size('resolutions')`).Scan(&db, &trail, &live))
		var docs, blobs, subjects, fnd, res, matched int64
		require.NoError(t, s.pool.QueryRow(ctx, `select (select count(*) from evidence), (select count(*) from blobs), (select count(distinct (component, version, resource)) from findings),
			(select count(*) from findings), (select count(*) from resolutions), (select count(distinct finding_id) from resolution_matches)`).Scan(&docs, &blobs, &subjects, &fnd, &res, &matched))
		t.Logf("  database %d MB: trail %d MB (%d uploads, %d distinct documents), live view %d MB", db>>20, trail>>20, docs, blobs, live>>20)
		t.Logf("  %d subjects, %d findings, %d resolutions covering %d findings (%.0f%%)", subjects, fnd, res, matched, 100*float64(matched)/float64(max(fnd, 1)))
		var cur, curMatched, raw, stored int64
		require.NoError(t, s.pool.QueryRow(ctx, `select count(*), count(m.finding_id) from findings f left join (select distinct finding_id from resolution_matches) m on m.finding_id = f.id where f.valid_until > now()`).Scan(&cur, &curMatched))
		require.NoError(t, s.pool.QueryRow(ctx, `select coalesce(sum(length(body)), 0), pg_total_relation_size('blobs') from blobs`).Scan(&raw, &stored))
		t.Logf("  current findings (not expired): %d, %.0f%% covered by a resolution; documents %d MB raw, %d MB stored", cur, 100*float64(curMatched)/float64(max(cur, 1)), raw>>20, stored>>20)
	}

	if mode == "ingest" {
		_, err := s.pool.Exec(ctx, `truncate evidence, blobs, packages, findings, first_seen, resolutions, resolution_matches cascade`)
		require.NoError(t, err)
		days := envInt("LOAD_DAYS", 7)
		bumped = map[[2]any]int{}
		now := time.Now().UTC()
		var up, reads latencies
		stop := make(chan struct{})
		var readers sync.WaitGroup
		for r := range 2 { // people looking at their components while scans arrive
			readers.Add(1)
			go func() {
				defer readers.Done()
				rng := rand.New(rand.NewPCG(uint64(r), 1))
				for {
					select {
					case <-stop:
						return
					case <-time.After(50 * time.Millisecond):
					}
					t0 := time.Now()
					_, err := c.Query(ctx, "open", fmt.Sprintf("acme.org/l%d-c%d", rng.IntN(landscapes), rng.IntN(compsPerLand)), "", "", 0)
					if err == nil {
						reads.add(time.Since(t0))
					}
				}
			}()
		}
		round := 0
		for day := range days {
			if day > 0 && day%7 == 0 { // the oldest release is no longer scanned: its last scans run out
				_, err := s.pool.Exec(ctx, `update findings set valid_until = now() - interval '1 hour' where version = $1`, fmt.Sprintf("1.%d.0", day/7-1))
				require.NoError(t, err)
			}
			type job struct {
				sub  subject
				tool string
			}
			jobs := make(chan job)
			var wg sync.WaitGroup
			var failed sync.Map
			t0 := time.Now()
			for range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for j := range jobs {
						d := scanDoc(j.sub, j.tool, day, per, keys, now, days)
						t1 := time.Now()
						if _, err := c.Upload(ctx, d); err != nil {
							failed.Store(err.Error(), true)
							continue
						}
						up.add(time.Since(t1))
					}
				}()
			}
			n := 0
			for _, sub := range activeSubjects(day) {
				jobs <- job{sub, "trivy"}
				n++
				if sub.slot%4 == 0 {
					jobs <- job{sub, "grype"}
					n++
				}
			}
			close(jobs)
			wg.Wait()
			failed.Range(func(k, _ any) bool { t.Errorf("upload failed: %v", k); return true })
			took := time.Since(t0)
			t.Logf("day %2d: %d uploads in %v (%d/s)", day, n, took.Round(time.Millisecond), int(float64(n)/took.Seconds()))
			t.Logf("  upload latency %s", up.report())
			t.Logf("  reads during uploads %s", reads.report())
			if day%14 == 6 { // every other Sunday, after the scans: teams triage what is open
				t1 := time.Now()
				bumps, resolved := triage(t, ctx, s, c, round, day, 0.5, float64(envInt("LOAD_RESOLVE_PCT", 95))/100)
				t.Logf("triage round %d: %d findings fixed by a dependency bump, %d resolutions, in %v", round, bumps, resolved, time.Since(t1).Round(time.Millisecond))
				round++
			}
			if day%7 == 6 || day == days-1 {
				size()
			}
		}
		close(stop)
		readers.Wait()
		_, err = s.pool.Exec(ctx, `analyze`)
		require.NoError(t, err)
	}

	if mode == "queries" {
		size()
		var l latencies
		bench := func(what string, f func() error) {
			for range 15 {
				t0 := time.Now()
				require.NoError(t, f())
				l.add(time.Since(t0))
			}
			t.Logf("%-44s %s", what, l.report())
		}
		q := func(name, comp, ver, key string, limit int) func() error {
			return func() error { _, err := c.Query(ctx, name, comp, ver, key, limit); return err }
		}
		bench("open, one component (top 1000)", q("open", "acme.org/l1-c3", "", "", 0))
		bench("open, one component version", q("open", "acme.org/l1-c3", "1.1.0", "", 0))
		bench("open, one CVE across everything", q("open", "", "", "CVE-2025-42", 0))
		bench("open, everything (top 1000)", q("open", "", "", "", 0))
		bench("open, everything (top 100000)", q("open", "", "", "", 100000))
		bench("packages named 'pkg7'", q("packages", "", "", "pkg7", 0))
		i := 0
		bench("new resolution (plain)", func() error {
			i++
			_, _, err := c.Resolve(ctx, Resolution{Component: "acme.org/l1-c3", Key: fmt.Sprintf("CVE-2025-%d", 900+i), Effect: "accepted", Reason: "r", Author: "a"}, "")
			return err
		})
		bench("new resolution (CEL)", func() error {
			i++
			_, _, err := c.Resolve(ctx, Resolution{Component: "acme.org/l1-c3", Expr: fmt.Sprintf(`finding.severity == "critical" && vercmp(finding.version, "1.%d.0") < 0`, i), Effect: "accepted", Reason: "r", Author: "a"}, "")
			return err
		})
		day := envInt("LOAD_DAYS", 7)
		bench("one more scan (HTTP)", func() error {
			i++
			d := scanDoc(subject{1, day/7 + 1, i % slots}, "trivy", day+1, per, keys, time.Now().UTC(), day+2)
			d.Meta.Created = time.Now().UTC()
			exp := d.Meta.Created.Add(24 * time.Hour)
			d.Meta.Expires = &exp
			_, err := c.Upload(ctx, d)
			return err
		})
	}

	if mode == "rebuild" {
		// valid_until is left out: the test expires retired releases with a direct update that the trail does not know about
		hash := func() string {
			var h string
			require.NoError(t, s.pool.QueryRow(ctx, `select md5(concat_ws('|',
				(select string_agg(concat_ws(',', component, version, resource, tool, kind, key, severity, package, subject_digest), ';' order by component, version, resource, tool, kind, key, package) from findings),
				(select string_agg(concat_ws(',', component, resource, kind, key, first_seen), ';' order by component, resource, kind, key) from first_seen),
				(select string_agg(concat_ws(',', m.resolution_id, f.component, f.version, f.resource, f.tool, f.key, f.package), ';' order by m.resolution_id, f.component, f.version, f.resource, f.tool, f.key, f.package)
				   from resolution_matches m join findings f on f.id = m.finding_id)))`).Scan(&h))
			return h
		}
		size()
		before := hash()
		var n int
		took := func() time.Duration {
			t0 := time.Now()
			var err error
			n, err = s.Rebuild(ctx)
			require.NoError(t, err)
			return time.Since(t0)
		}()
		t.Logf("rebuild: %d documents in %v", n, took.Round(time.Millisecond))
		require.Equal(t, before, hash(), "the rebuilt live view is the same as the incremental one")
	}
}
