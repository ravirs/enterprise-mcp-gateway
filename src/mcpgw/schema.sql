-- Applied at start-up under an advisory lock. Every statement is safe to repeat.

CREATE TABLE IF NOT EXISTS config_revision (
    id       int PRIMARY KEY CHECK (id = 1),
    revision bigint NOT NULL
);
INSERT INTO config_revision VALUES (1, 1) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS servers (
    name            text PRIMARY KEY,
    url             text NOT NULL,
    owner           text NOT NULL,
    auth_header     text,
    credential      bytea,
    enabled         boolean NOT NULL DEFAULT true,
    timeout_seconds real NOT NULL DEFAULT 30,
    protocol        text,
    last_checked_at timestamptz,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools (
    server             text NOT NULL REFERENCES servers (name) ON DELETE CASCADE,
    name               text NOT NULL,
    status             text NOT NULL CHECK (status IN ('pending', 'approved', 'blocked')),
    definition         jsonb,
    hash               text,
    pending_definition jsonb,
    pending_hash       text,
    enabled            boolean NOT NULL DEFAULT true,
    present            boolean NOT NULL DEFAULT true,
    calls_per_minute   int CHECK (calls_per_minute > 0),
    audit_fields       text[] NOT NULL DEFAULT '{}',
    approved_by        text,
    approved_at        timestamptz,
    PRIMARY KEY (server, name),
    CHECK (status <> 'approved' OR (definition IS NOT NULL AND hash IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS policy_rules (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role       text NOT NULL,
    server     text NOT NULL,
    tool       text NOT NULL,
    effect     text NOT NULL CHECK (effect IN ('allow', 'deny')),
    conditions jsonb NOT NULL DEFAULT '[]',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id           uuid PRIMARY KEY,
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    caller       text NOT NULL,
    caller_name  text,
    agent        text,
    server       text,
    tool         text NOT NULL,
    decision     text NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason       text NOT NULL,
    rule_id      bigint,
    arguments    jsonb NOT NULL,
    trace_id     text NOT NULL,
    outcome      text,
    duration_ms  real
);
CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events (occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS admin_events (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    action      text NOT NULL,
    target      text NOT NULL,
    detail      jsonb NOT NULL
);

-- Any configuration change moves the revision, which every instance reads before each request.
CREATE OR REPLACE FUNCTION bump_config_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE config_revision SET revision = revision + 1 WHERE id = 1;
    RETURN NULL;
END $$;

CREATE OR REPLACE TRIGGER servers_revision
    AFTER INSERT OR DELETE OR UPDATE OF url, auth_header, credential, enabled, timeout_seconds, protocol
    ON servers FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE OR REPLACE TRIGGER tools_revision
    AFTER INSERT OR UPDATE OR DELETE ON tools FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE OR REPLACE TRIGGER rules_revision
    AFTER INSERT OR UPDATE OR DELETE ON policy_rules FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();

-- Audit rows are written once and completed once. This guards against mistakes, not a database owner.
CREATE OR REPLACE FUNCTION protect_audit_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.outcome IS NULL
       AND to_jsonb(NEW) - 'outcome' - 'duration_ms' = to_jsonb(OLD) - 'outcome' - 'duration_ms' THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit events cannot be changed';
END $$;
CREATE OR REPLACE TRIGGER audit_events_protect
    BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION protect_audit_events();
