-- Audit trail: insert only. One row per upload (so a rescan that produced the same bytes is still recorded),
-- the raw documents live once per content in blobs.
create table if not exists blobs (
  doc_digest text primary key,
  body bytea not null
);

create table if not exists evidence (
  id bigserial primary key,
  doc_digest text not null references blobs,
  component text not null, version text not null,
  resource text not null,                       -- name plus extraIdentity, as ocx lays it out on disk
  subject_digest text not null default '',
  tool text not null, kind text not null, profile text not null default '', format text not null,
  file text not null,
  created timestamptz not null, expires timestamptz,
  ingested timestamptz not null default now(),
  meta jsonb not null,
  unique (doc_digest, component, version, resource, subject_digest, tool, created)  -- the same upload twice is one row
);
create index if not exists evidence_subject on evidence (component, version, resource, tool, kind, created desc, id desc);
create index if not exists evidence_created on evidence (created, id);

-- Live view: derived from the trail by `rebuild`, replaced when a newer document of the same tool arrives.
create table if not exists packages (
  id bigserial primary key,
  component text not null, version text not null, resource text not null, tool text not null,
  purl text not null, name text not null, pkgversion text not null, license text not null
);
create index if not exists packages_subject on packages (component, version, resource, tool);
create index if not exists packages_name on packages (name);

create table if not exists findings (
  id bigserial primary key,
  component text not null, version text not null, resource text not null, tool text not null,
  kind text not null, key text not null, severity text not null, package text not null, title text not null,
  subject_digest text not null default '',
  valid_until timestamptz                       -- null: never
);
create index if not exists findings_subject on findings (component, version, resource, tool);
create index if not exists findings_component on findings (component);

-- When a finding was first reported for a component's resource, in any version, by any scan, current or not.
-- Derived from every scan in the trail, so it does not depend on which scan is the current one.
create table if not exists first_seen (
  component text not null, resource text not null, kind text not null, key text not null,
  first_seen timestamptz not null,
  primary key (component, resource, kind, key)
);

-- Resolutions are inputs, not derived: keyed by component (and optionally resource, version, finding), never by digest.
-- Plain scope fields cover the usual triage and are matched in SQL; `expr` (CEL) is an optional extra. '' = any.
-- Sending the same scope again renews it (reason, author, expiry).
create table if not exists resolutions (
  id bigserial primary key,
  component text not null,
  resource text not null default '', version text not null default '',
  kind text not null default '', key text not null default '',   -- key: the finding, e.g. CVE-2025-1234
  expr text not null default '',
  effect text not null, reason text not null, author text not null,
  pinned_digest text not null default '',                       -- '' = survives a re-push
  expires timestamptz, created timestamptz not null default now(), updated timestamptz not null default now(),
  unique (component, resource, version, kind, key, expr, pinned_digest, effect)
);

-- Materialised: which finding does which resolution cover. Evaluated on change, never on read.
create table if not exists resolution_matches (
  resolution_id bigint not null references resolutions on delete cascade,
  finding_id bigint not null references findings on delete cascade,
  primary key (resolution_id, finding_id)
);
create index if not exists matches_finding on resolution_matches (finding_id);

-- The current document per subject, kind and tool; expired ones drop out on read.
create or replace view documents as
  select e.*, b.body from (
    select distinct on (component, version, resource, kind, profile, tool) *
    from evidence where expires is null or expires > now()
    order by component, version, resource, kind, profile, tool, created desc, id desc) e
  join blobs b using (doc_digest);
