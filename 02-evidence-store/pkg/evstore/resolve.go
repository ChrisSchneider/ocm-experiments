package evstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Resolution is a triage decision. Scope: Component, plus any of Resource, Version, Kind, Key ("" = any).
// Expr is an optional CEL rule on top of that scope; most resolutions leave it empty and never touch CEL.
type Resolution struct {
	Component, Resource, Version, Kind, Key string
	Expr                                    string
	Effect, Reason, Author                  string
	PinnedDigest                            string // "" survives a re-push
	Expires                                 *time.Time
}

var effects = map[string]bool{"not_affected": true, "false_positive": true, "accepted": true}

// Resolve stores r and applies it to the findings it covers now. Later findings are matched on ingest.
func (s *Store) Resolve(ctx context.Context, r Resolution) (id, matched int64, err error) {
	if r.Component == "" || r.Reason == "" || r.Author == "" || !effects[r.Effect] {
		return 0, 0, fmt.Errorf("%w: a resolution needs component, reason, author and an effect (not_affected, false_positive, accepted)", ErrInvalid)
	}
	if r.Expr != "" {
		if _, err := compile(r.Expr); err != nil {
			return 0, 0, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	// the same scope again renews the resolution (reason, author, expiry) instead of creating a second one
	if err := tx.QueryRow(ctx, `insert into resolutions (component, resource, version, kind, key, expr, effect, reason, author, pinned_digest, expires)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		on conflict (component, resource, version, kind, key, expr, pinned_digest, effect)
		do update set reason = excluded.reason, author = excluded.author, expires = excluded.expires, updated = now() returning id`,
		r.Component, r.Resource, r.Version, r.Kind, r.Key, r.Expr, r.Effect, r.Reason, r.Author, r.PinnedDigest, r.Expires).Scan(&id); err != nil {
		return 0, 0, err
	}
	if err := match(ctx, tx, "r.id = $1", id); err != nil {
		return 0, 0, err
	}
	if err := tx.QueryRow(ctx, `select count(*) from resolution_matches where resolution_id = $1`, id).Scan(&matched); err != nil {
		return 0, 0, err
	}
	return id, matched, tx.Commit(ctx)
}

// scope is the plain part of a resolution, matched in SQL. Resolutions with a key and without one are two statements,
// so the planner can hash-join on the key instead of comparing every pair.
const scope = `r.component = f.component and r.resource in ('', f.resource) and r.version in ('', f.version)
	and r.kind in ('', f.kind) and r.pinned_digest in ('', f.subject_digest)`

const (
	byKey  = scope + ` and r.key = f.key`
	anyKey = scope + ` and r.key = ''`
)

// match stores which findings which resolutions cover; where picks the findings or resolutions that changed.
// Plain resolutions are one SQL statement; CEL runs only for resolutions with an expression, on the pairs the scope already allows.
func match(ctx context.Context, tx pgx.Tx, where string, arg any) error {
	for _, on := range []string{byKey, anyKey} {
		if _, err := tx.Exec(ctx, `insert into resolution_matches select r.id, f.id from findings f join resolutions r on `+on+`
			where r.expr = '' and `+where+` on conflict do nothing`, arg); err != nil {
			return err
		}
	}
	rows, err := tx.Query(ctx, `select r.id, r.expr, f.id, f.component, f.version, f.resource, f.kind, f.key, f.severity, f.package, f.tool, f.subject_digest
		from findings f join resolutions r on `+scope+` and r.key in ('', f.key) where r.expr <> '' and `+where, arg)
	if err != nil {
		return err
	}
	var rids, fids []int64
	for rows.Next() {
		var rid, fid int64
		var expr string
		var f map[string]any
		var c, v, res, kind, key, sev, pkg, tool, dig string
		if err := rows.Scan(&rid, &expr, &fid, &c, &v, &res, &kind, &key, &sev, &pkg, &tool, &dig); err != nil {
			return err
		}
		f = map[string]any{"component": c, "version": v, "resource": res, "kind": kind, "key": key, "severity": sev, "package": pkg, "tool": tool, "digest": dig}
		if ok, _ := evalCEL(expr, f); ok { // an expression that cannot be evaluated on a finding does not match it
			rids, fids = append(rids, rid), append(fids, fid)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `insert into resolution_matches select * from unnest($1::bigint[], $2::bigint[]) on conflict do nothing`, rids, fids)
	return err
}
