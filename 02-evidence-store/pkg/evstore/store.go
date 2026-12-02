// Package evstore is the shared evidence store: an insert-only audit trail of raw documents (Postgres),
// plus a live view derived from it (packages, findings, first-seen, resolutions). The HTTP API in api.go is a thin front over Store.
package evstore

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

//go:embed schema.sql
var schema string

// ErrInvalid marks a request the caller has to fix (the HTTP API answers 400).
var ErrInvalid = errors.New("invalid")

type Store struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// Doc is one piece of evidence as ocx wrote it: the sidecar and the raw file.
type Doc struct {
	Meta ocx.Meta `json:"meta"`
	Body []byte   `json:"body"`
}

// ResourceDir is how ocx names a resource on disk: name plus extraIdentity. It is the resource part of the subject key.
func ResourceDir(m ocx.Meta) string {
	return (&ocx.Resource{Name: m.Resource["name"], Identity: m.Resource}).Dir()
}

type ev struct {
	ID                                               int64
	Component, Version, Resource, Tool, Kind, Format string
	Digest, DocDigest                                string
	Created                                          time.Time
	Expires                                          *time.Time
	Body                                             []byte
}

// Ingest appends d to the trail and updates the live view in one transaction. It reports false if exactly this upload
// (same document, subject and time) was already known. A rescan with the same bytes is a new upload: it extends the validity.
func (s *Store) Ingest(ctx context.Context, d Doc) (bool, error) {
	m := d.Meta
	if m.Component == "" || m.Version == "" || m.Tool == "" || m.Kind == "" || m.Resource["name"] == "" {
		return false, fmt.Errorf("%w: meta needs component, version, resource name, tool and kind", ErrInvalid)
	}
	if m.File == "" || m.File != filepath.Base(m.File) || strings.HasPrefix(m.File, ".") {
		return false, fmt.Errorf("%w: bad file name %q", ErrInvalid, m.File)
	}
	if err := ocx.Check(d.Body, m.Format); err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	sum := sha256.Sum256(d.Body)
	meta, _ := json.Marshal(m)
	e := ev{Component: m.Component, Version: m.Version, Resource: ResourceDir(m), Tool: m.Tool, Kind: m.Kind,
		Format: m.Format, Digest: m.Digest, DocDigest: hex.EncodeToString(sum[:]), Created: m.Created, Expires: m.Expires, Body: d.Body}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// one writer per subject and tool: two scans of the same subject must not derive at the same time
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, e.Component+"\n"+e.Version+"\n"+e.Resource+"\n"+e.Tool); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `insert into blobs (doc_digest, body) values ($1, $2) on conflict do nothing`, e.DocDigest, e.Body); err != nil {
		return false, err
	}
	err = tx.QueryRow(ctx, `insert into evidence (doc_digest, component, version, resource, subject_digest, tool, kind, profile, format, file, created, expires, meta)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		on conflict do nothing returning id`,
		e.DocDigest, e.Component, e.Version, e.Resource, e.Digest, e.Tool, e.Kind, m.Profile, e.Format, m.File,
		e.Created, e.Expires, meta).Scan(&e.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := derive(ctx, tx, e); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// derive updates the live view from one document.
//   - first_seen learns from every findings document, current or not, so it never depends on the order of arrival;
//   - packages and findings only follow the newest document of a tool for a subject.
func derive(ctx context.Context, tx pgx.Tx, e ev) error {
	if e.Kind != "bom" && e.Kind != "findings" {
		return nil
	}
	var fs []finding
	if e.Kind == "findings" {
		var err error
		if fs, err = extractFindings(e.Body); err != nil {
			return nil // shortcut: a document we cannot read stays in the trail only
		}
		if err := learnFirstSeen(ctx, tx, e, fs); err != nil {
			return err
		}
	}
	var newer bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from evidence where component=$1 and version=$2 and resource=$3 and tool=$4 and kind=$5 and (created, id) > ($6, $7))`,
		e.Component, e.Version, e.Resource, e.Tool, e.Kind, e.Created, e.ID).Scan(&newer); err != nil || newer {
		return err
	}
	if e.Kind == "bom" {
		return derivePackages(ctx, tx, e)
	}
	return deriveFindings(ctx, tx, e, fs)
}

func learnFirstSeen(ctx context.Context, tx pgx.Tx, e ev, fs []finding) error {
	kinds, keys := make([]string, len(fs)), make([]string, len(fs))
	for i, f := range fs {
		kinds[i], keys[i] = f.Kind, f.Key
	}
	_, err := tx.Exec(ctx, `insert into first_seen select $1, $2, k, key, $3 from unnest($4::text[], $5::text[]) as t(k, key)
		on conflict (component, resource, kind, key) do update set first_seen = least(first_seen.first_seen, excluded.first_seen)`,
		e.Component, e.Resource, e.Created, kinds, keys)
	return err
}

func derivePackages(ctx context.Context, tx pgx.Tx, e ev) error {
	pkgs, err := extractPackages(e.Body, e.Format)
	if err != nil {
		return nil
	}
	if _, err := tx.Exec(ctx, `delete from packages where component=$1 and version=$2 and resource=$3 and tool=$4`, e.Component, e.Version, e.Resource, e.Tool); err != nil {
		return err
	}
	rows := make([][]any, len(pkgs))
	for i, p := range pkgs {
		rows[i] = []any{e.Component, e.Version, e.Resource, e.Tool, p.PURL, p.Name, p.Version, p.License}
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"packages"}, []string{"component", "version", "resource", "tool", "purl", "name", "pkgversion", "license"}, pgx.CopyFromRows(rows))
	return err
}

func deriveFindings(ctx context.Context, tx pgx.Tx, e ev, fs []finding) error {
	// the same bytes for the same digest as the scan before: nothing changes but how long it is valid
	var prevDoc, prevDigest string
	err := tx.QueryRow(ctx, `select doc_digest, subject_digest from evidence where component=$1 and version=$2 and resource=$3 and tool=$4 and kind=$5 and id <> $6 and (created, id) < ($7, $6)
		order by created desc, id desc limit 1`, e.Component, e.Version, e.Resource, e.Tool, e.Kind, e.ID, e.Created).Scan(&prevDoc, &prevDigest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && prevDoc == e.DocDigest && prevDigest == e.Digest {
		tag, err := tx.Exec(ctx, `update findings set valid_until=$5 where component=$1 and version=$2 and resource=$3 and tool=$4`, e.Component, e.Version, e.Resource, e.Tool, e.Expires)
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `delete from findings where component=$1 and version=$2 and resource=$3 and tool=$4`, e.Component, e.Version, e.Resource, e.Tool); err != nil {
		return err
	}
	out := make([][]any, len(fs))
	for i, f := range fs {
		out[i] = []any{e.Component, e.Version, e.Resource, e.Tool, f.Kind, f.Key, f.Severity, f.Package, f.Title, e.Digest, e.Expires}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"findings"},
		[]string{"component", "version", "resource", "tool", "kind", "key", "severity", "package", "title", "subject_digest", "valid_until"}, pgx.CopyFromRows(out)); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `select id from findings where component=$1 and version=$2 and resource=$3 and tool=$4`, e.Component, e.Version, e.Resource, e.Tool)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	return match(ctx, tx, "f.id = any($1)", ids)
}

// Rebuild drops the live view and derives it again from the trail alone. Resolutions are inputs and stay.
// The documents are read one at a time, in the order they were created.
func (s *Store) Rebuild(ctx context.Context) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `truncate packages, findings, first_seen, resolution_matches`); err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `select id, doc_digest, component, version, resource, tool, kind, format, subject_digest, created, expires
		from evidence where kind in ('bom', 'findings') order by created, id`)
	if err != nil {
		return 0, err
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e ev, err error) { // no bodies: they stay in the database until needed
		err = r.Scan(&e.ID, &e.DocDigest, &e.Component, &e.Version, &e.Resource, &e.Tool, &e.Kind, &e.Format, &e.Digest, &e.Created, &e.Expires)
		return
	})
	if err != nil {
		return 0, err
	}
	for _, e := range all {
		if err := tx.QueryRow(ctx, `select body from blobs where doc_digest=$1`, e.DocDigest).Scan(&e.Body); err != nil {
			return 0, err
		}
		if err := derive(ctx, tx, e); err != nil {
			return 0, err
		}
	}
	return len(all), tx.Commit(ctx)
}

// Docs returns the current documents of a component version, optionally of one kind ("bom" or "bom:sbom").
func (s *Store) Docs(ctx context.Context, component, version, kind string) ([]Doc, error) {
	k, p, _ := strings.Cut(kind, ":")
	rows, err := s.pool.Query(ctx, `select meta, body from documents where component=$1 and ($2='' or version=$2) and ($3='' or kind=$3) and ($4='' or profile=$4)`, component, version, k, p)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (d Doc, err error) {
		var meta []byte
		if err = r.Scan(&meta, &d.Body); err == nil {
			err = json.Unmarshal(meta, &d.Meta)
		}
		return
	})
}

// Result is a table: the API returns the same shape for every query.
type Result struct {
	Cols []string `json:"cols"`
	Rows [][]any  `json:"rows"`
}

func (s *Store) table(ctx context.Context, sql string, args ...any) (Result, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return Result{}, err
	}
	defer rows.Close()
	var r Result
	for _, f := range rows.FieldDescriptions() {
		r.Cols = append(r.Cols, f.Name)
	}
	for rows.Next() {
		v, err := rows.Values()
		if err != nil {
			return Result{}, err
		}
		r.Rows = append(r.Rows, v)
	}
	return r, rows.Err()
}

// SLA days by severity: a default, to become policy per scope.
const dueSQL = `case severity when 'critical' then 7 when 'high' then 30 when 'medium' then 90 else 180 end`

const defaultLimit = 1000

// Query runs a named question. component, version and q ("" = any) narrow it; limit caps the rows (0 = 1000).
func (s *Store) Query(ctx context.Context, name, component, version, q string, limit int) (Result, error) {
	if limit <= 0 {
		limit = defaultLimit
	}
	switch name {
	case "open": // findings that are valid and not covered by a live resolution, merged across tools
		return s.table(ctx, `with g as (
			select f.component, f.version, f.resource, f.kind, f.key, f.package,
			  (array_agg(f.severity order by case f.severity when 'critical' then 4 when 'high' then 3 when 'medium' then 2 else 1 end desc))[1] as severity,
			  array_agg(distinct f.tool) as tools, min(s.first_seen) as first_seen, coalesce(bool_or(lm.hit), false) as resolved
			from findings f
			join first_seen s on s.component = f.component and s.resource = f.resource and s.kind = f.kind and s.key = f.key
			left join lateral (select true as hit from resolution_matches m join resolutions r on r.id = m.resolution_id
			  where m.finding_id = f.id and (r.expires is null or r.expires > now()) limit 1) lm on true
			where (f.valid_until is null or f.valid_until > now()) and ($1='' or f.component=$1) and ($2='' or f.version=$2) and ($3='' or f.key=$3)
			group by 1,2,3,4,5,6)
			select component, version, resource, kind, key, package, severity, tools, first_seen,
			  first_seen + (`+dueSQL+`) * interval '1 day' as due, first_seen + (`+dueSQL+`) * interval '1 day' < now() as overdue
			from g where not resolved order by first_seen, key limit $4`, component, version, q, limit)
	case "stale": // scans that ran but are no longer valid: they need a re-scan
		return s.table(ctx, `select component, version, resource, tool, kind, max(valid_until) as expired
			from findings where valid_until <= now() and ($1='' or component=$1) and ($2='' or version=$2) group by 1,2,3,4,5 order by 1,2,3 limit $3`, component, version, limit)
	case "packages":
		return s.table(ctx, `select component, version, resource, tool, purl, pkgversion, license from packages
			where ($1='' or component=$1) and ($2='' or version=$2) and ($3='' or name ilike '%'||$3||'%' or purl ilike '%'||$3||'%') order by 1,2,3,5 limit $4`, component, version, q, limit)
	case "documents":
		return s.table(ctx, `select component, version, resource, kind, profile, tool, format, created, expires, subject_digest from documents
			where ($1='' or component=$1) and ($2='' or version=$2) and ($3='' or kind=$3) order by 1,2,3,4 limit $4`, component, version, q, limit)
	case "resolutions":
		return s.table(ctx, `select id, component, resource, version, kind, key, expr, effect, reason, author, pinned_digest, expires,
			(select count(*) from resolution_matches where resolution_id = r.id) as matches
			from resolutions r where ($1='' or component=$1) order by id limit $2`, component, limit)
	}
	return Result{}, fmt.Errorf("%w: unknown query %q (open, stale, packages, documents, resolutions)", ErrInvalid, name)
}
