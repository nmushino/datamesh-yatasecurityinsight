CREATE TABLE IF NOT EXISTS run (
  id             bigserial PRIMARY KEY,
  target         text        NOT NULL,
  mode           text        NOT NULL,
  evaluated_at   timestamptz NOT NULL,
  outcome        text        NOT NULL,
  policy_version text        NOT NULL,
  verdict        jsonb       NOT NULL,
  results        jsonb       NOT NULL
);
ALTER TABLE run ADD COLUMN IF NOT EXISTS diff jsonb;
ALTER TABLE run ADD COLUMN IF NOT EXISTS report text;
ALTER TABLE run ADD COLUMN IF NOT EXISTS name text;
CREATE TABLE IF NOT EXISTS finding (
  target      text        NOT NULL,
  mode        text        NOT NULL,
  engine      text        NOT NULL,
  fingerprint text        NOT NULL,
  status      text        NOT NULL,
  first_run   bigint      NOT NULL REFERENCES run (id),
  last_run    bigint      NOT NULL REFERENCES run (id),
  detail      jsonb       NOT NULL,
  scope       jsonb       NOT NULL,
  PRIMARY KEY (target, mode, engine, fingerprint)
);
ALTER TABLE finding ADD COLUMN IF NOT EXISTS assignee text;
ALTER TABLE finding ADD COLUMN IF NOT EXISTS due date;
-- 指摘を直したという連絡。診断の結果と合否は変えず、表示の時に重ねる
CREATE TABLE IF NOT EXISTS fix_notice (
  target       text        NOT NULL,
  mode         text        NOT NULL,
  engine       text        NOT NULL,
  fingerprint  text        NOT NULL,
  reported_by  text        NOT NULL,
  reported_on  date        NOT NULL,
  note         text        NOT NULL DEFAULT '',
  recorded_by  text        NOT NULL,
  -- 記録した時点で最新だった診断。これより後の診断で確かめる
  recorded_run bigint      NOT NULL,
  PRIMARY KEY (target, mode, engine, fingerprint)
);
CREATE TABLE IF NOT EXISTS target (
  name            text PRIMARY KEY,
  site            text        NOT NULL,
  environment     text        NOT NULL,
  status          text        NOT NULL,
  config          jsonb       NOT NULL,
  ownership_token text        NOT NULL,
  requested_by    text        NOT NULL,
  approved_by     text,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS job (
  id           bigserial PRIMARY KEY,
  target       text        NOT NULL REFERENCES target (name),
  requested_by text        NOT NULL,
  status       text        NOT NULL,
  stage        text,
  message      text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  started_at   timestamptz,
  finished_at  timestamptz,
  run_id       bigint REFERENCES run (id)
);
-- 画面に出す実行の記録。時刻と内容を1行ずつ
ALTER TABLE job ADD COLUMN IF NOT EXISTS log text NOT NULL DEFAULT '';
-- 画面キャプチャ。画面の値が写るので、撮る設定の対象の最新の1回分だけ
CREATE TABLE IF NOT EXISTS screenshot (
  id     bigserial PRIMARY KEY,
  run_id bigint NOT NULL REFERENCES run (id) ON DELETE CASCADE,
  path   text   NOT NULL,
  png    bytea  NOT NULL
);
CREATE TABLE IF NOT EXISTS exclusion (
  id            bigserial PRIMARY KEY,
  target        text        NOT NULL,
  engine        text        NOT NULL,
  fingerprint   text        NOT NULL,
  reason        text        NOT NULL,
  expires       date        NOT NULL,
  status        text        NOT NULL,
  requested_by  text        NOT NULL,
  approved_by   text,
  self_approved boolean     NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS user_site (
  username text NOT NULL,
  site     text NOT NULL,
  PRIMARY KEY (username, site)
);
CREATE TABLE IF NOT EXISTS schedule (
  id         bigserial PRIMARY KEY,
  target     text    NOT NULL REFERENCES target (name),
  weekday    int,
  time       text    NOT NULL,
  enabled    boolean NOT NULL DEFAULT true,
  last_date  date,
  created_by text    NOT NULL
);
CREATE TABLE IF NOT EXISTS setting (
  key   text PRIMARY KEY,
  value text NOT NULL
);
CREATE TABLE IF NOT EXISTS notification (
  id      bigserial PRIMARY KEY,
  at      timestamptz NOT NULL DEFAULT now(),
  target  text NOT NULL,
  message text NOT NULL,
  run_id  bigint
);
-- 操作の記録は追記だけ。表の持ち主は変更できるので、本番では利用者を分ける
CREATE TABLE IF NOT EXISTS audit_log (
  id     bigserial PRIMARY KEY,
  at     timestamptz NOT NULL DEFAULT now(),
  actor  text NOT NULL,
  action text NOT NULL,
  target text,
  detail text
);
CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS
  'BEGIN RAISE EXCEPTION ''audit_log is append only''; END';
CREATE OR REPLACE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
-- 定期実行の内容。all はすべて、parts はコンポーネントの検査だけ
ALTER TABLE schedule ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'all';
ALTER TABLE job ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'all';
-- この回で調べ直さず、前の結果を使ったエンジン
ALTER TABLE run ADD COLUMN IF NOT EXISTS carried jsonb;
-- 巡回だけの回の中身。画面のパスと割合だけ
ALTER TABLE job ADD COLUMN IF NOT EXISTS crawl jsonb;
-- AI の評価。指摘ごと (全体は空文字) に、最後の1回を残す
CREATE TABLE IF NOT EXISTS advice (
  run_id      bigint NOT NULL REFERENCES run(id) ON DELETE CASCADE,
  fingerprint text   NOT NULL,
  value       jsonb  NOT NULL,
  PRIMARY KEY (run_id, fingerprint)
);
-- 診断した時のイメージの SBOM
CREATE TABLE IF NOT EXISTS sbom (
  run_id bigint NOT NULL REFERENCES run(id) ON DELETE CASCADE,
  format text   NOT NULL,
  value  text   NOT NULL,
  PRIMARY KEY (run_id, format)
);
