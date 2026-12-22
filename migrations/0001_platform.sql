-- Schemas are owned by the migration role. Runtime roles receive only what they need.
CREATE EXTENSION IF NOT EXISTS vector;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lsk_app') THEN CREATE ROLE lsk_app LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lsk_audit') THEN CREATE ROLE lsk_audit LOGIN; END IF;
END $$;

CREATE SCHEMA gateway;
CREATE SCHEMA knowledge;
CREATE SCHEMA mcp;
CREATE SCHEMA approval;
CREATE SCHEMA evaluation;
CREATE SCHEMA incident;
CREATE SCHEMA synthetic;
CREATE SCHEMA audit;

-- ---------------------------------------------------------------- gateway
CREATE TABLE gateway.model_routes (
  route_id       text PRIMARY KEY,
  model          text NOT NULL,
  version        text NOT NULL,
  provider       text NOT NULL,
  upstream_model text NOT NULL,
  priority       int  NOT NULL DEFAULT 10,
  stage          text NOT NULL CHECK (stage IN ('candidate', 'promoted', 'retired')),
  enabled        boolean NOT NULL DEFAULT true,
  disabled_reason text,
  input_usd_per_mtok  numeric NOT NULL DEFAULT 0,
  output_usd_per_mtok numeric NOT NULL DEFAULT 0,
  updated_by     text NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON gateway.model_routes (model, stage, priority);

CREATE TABLE gateway.usage_events (
  request_id    text NOT NULL,
  occurred_at   timestamptz NOT NULL DEFAULT now(),
  tenant        text NOT NULL,
  application   text NOT NULL,
  model         text NOT NULL,
  version       text,
  route_id      text,
  provider      text,
  outcome       text NOT NULL,
  classification text NOT NULL,
  input_tokens  int NOT NULL DEFAULT 0,
  output_tokens int NOT NULL DEFAULT 0,
  cost_usd      numeric NOT NULL DEFAULT 0,
  latency_ms    int NOT NULL,
  ttft_ms       int,
  trace_id      text NOT NULL DEFAULT '',
  synthetic     boolean NOT NULL
);
CREATE INDEX ON gateway.usage_events (tenant, occurred_at DESC);
CREATE INDEX ON gateway.usage_events (occurred_at DESC);

CREATE TABLE gateway.rate_overrides (
  application text PRIMARY KEY,
  requests_per_minute int NOT NULL CHECK (requests_per_minute BETWEEN 1 AND 6000),
  updated_by  text NOT NULL,
  expires_at  timestamptz NOT NULL
);

-- ---------------------------------------------------------------- knowledge (RAG)
CREATE TABLE knowledge.documents (
  document_id    text NOT NULL,
  tenant         text NOT NULL,
  collection     text NOT NULL,
  title          text NOT NULL,
  classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
  content_sha256 text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz,
  PRIMARY KEY (tenant, document_id)
);
CREATE TABLE knowledge.chunks (
  tenant      text NOT NULL,
  document_id text NOT NULL,
  chunk_no    int  NOT NULL,
  collection  text NOT NULL,
  body        text NOT NULL,
  embedding   vector(384) NOT NULL,
  PRIMARY KEY (tenant, document_id, chunk_no),
  FOREIGN KEY (tenant, document_id) REFERENCES knowledge.documents ON DELETE CASCADE
);
-- Deliberately no HNSW index: an approximate index filters *after* the scan, so a small tenant can lose results.
-- Exact search over one tenant's collections is correct and fast at this scale (see ADR-004).
CREATE INDEX ON knowledge.chunks (tenant, collection);

-- Second, independent layer of tenant isolation: even a query that forgets its
-- WHERE clause sees only the tenant bound to the transaction. An unset tenant
-- matches nothing because current_setting(..., true) is NULL.
ALTER TABLE knowledge.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge.chunks    ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_documents ON knowledge.documents TO lsk_app
  USING (tenant = current_setting('lsk.tenant', true)) WITH CHECK (tenant = current_setting('lsk.tenant', true));
CREATE POLICY tenant_chunks ON knowledge.chunks TO lsk_app
  USING (tenant = current_setting('lsk.tenant', true)) WITH CHECK (tenant = current_setting('lsk.tenant', true));

-- ---------------------------------------------------------------- mcp gateway
CREATE TABLE mcp.tools (
  name          text PRIMARY KEY,
  server        text NOT NULL,
  upstream_name text NOT NULL,
  description   text NOT NULL,
  input_schema  jsonb NOT NULL,
  definition_sha256 text NOT NULL,
  status        text NOT NULL CHECK (status IN ('approved', 'pending', 'quarantined')),
  status_reason text NOT NULL DEFAULT '',
  checked_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mcp.executions (
  execution_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tool            text NOT NULL,
  tenant          text NOT NULL,
  subject         text NOT NULL,
  application     text NOT NULL,
  agent_run_id    text NOT NULL,
  idempotency_key text,
  arguments_sha256 text NOT NULL,
  approval_id     uuid,
  status          text NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'unknown')),
  result          jsonb,
  request_id      text NOT NULL,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
CREATE UNIQUE INDEX executions_idempotency ON mcp.executions (tenant, subject, tool, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX ON mcp.executions (started_at DESC);
CREATE TABLE mcp.paused_agents (
  application text PRIMARY KEY,
  reason      text NOT NULL,
  paused_by   text NOT NULL,
  paused_at   timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- approvals
CREATE TABLE approval.requests (
  approval_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  binding_sha256 text NOT NULL,
  action        text NOT NULL,
  parameters    jsonb NOT NULL,
  tenant        text NOT NULL,
  requester     text NOT NULL,
  application   text NOT NULL,
  approver_role text NOT NULL,
  risk          text NOT NULL,
  justification text NOT NULL DEFAULT '',
  status        text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'rejected', 'consumed')),
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  decided_by    text,
  decided_at    timestamptz,
  decision_note text,
  consumed_at   timestamptz,
  CHECK (decided_by IS NULL OR decided_by <> requester)
);
CREATE INDEX ON approval.requests (tenant, status, created_at DESC);

-- The bound fields can never change after creation, whatever the application does.
CREATE FUNCTION approval.protect_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.binding_sha256, NEW.action, NEW.parameters, NEW.tenant, NEW.requester, NEW.application, NEW.expires_at,
      NEW.approver_role)
     IS DISTINCT FROM
     (OLD.binding_sha256, OLD.action, OLD.parameters, OLD.tenant, OLD.requester, OLD.application, OLD.expires_at,
      OLD.approver_role)
  THEN RAISE EXCEPTION 'approval binding is immutable'; END IF;
  IF OLD.status IN ('consumed', 'rejected') OR (OLD.status = 'approved' AND NEW.status <> 'consumed')
  THEN RAISE EXCEPTION 'approval % is final', OLD.status; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER protect_binding BEFORE UPDATE ON approval.requests
  FOR EACH ROW EXECUTE FUNCTION approval.protect_binding();

-- ---------------------------------------------------------------- evaluation
CREATE TABLE evaluation.runs (
  run_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  dataset      text NOT NULL,
  dataset_version text NOT NULL,
  dataset_sha256  text NOT NULL,
  config       jsonb NOT NULL,
  model        text NOT NULL,
  model_version text NOT NULL,
  stage        text NOT NULL CHECK (stage IN ('predeployment', 'postdeployment')),
  status       text NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  metrics      jsonb NOT NULL DEFAULT '{}',
  gate_passed  boolean,
  gate_reasons jsonb NOT NULL DEFAULT '[]',
  policy_version text,
  triggered_by text NOT NULL,
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE TABLE evaluation.samples (
  run_id     uuid NOT NULL REFERENCES evaluation.runs ON DELETE CASCADE,
  case_id    text NOT NULL,
  scores     jsonb NOT NULL,
  answer     text NOT NULL,
  request_id text NOT NULL DEFAULT '',
  human_label text CHECK (human_label IN ('acceptable', 'unacceptable')),
  reviewed_by text,
  reviewed_at timestamptz,
  PRIMARY KEY (run_id, case_id)
);
CREATE TABLE evaluation.promotions (
  promotion_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  model        text NOT NULL,
  model_version text NOT NULL,
  run_id       uuid NOT NULL REFERENCES evaluation.runs,
  allowed      boolean NOT NULL,
  reasons      jsonb NOT NULL,
  requested_by text NOT NULL,
  policy_version text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- incidents
CREATE SEQUENCE incident.number_seq;
CREATE TABLE incident.incidents (
  incident_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  number       int NOT NULL UNIQUE DEFAULT nextval('incident.number_seq'),
  group_key    text NOT NULL,
  title        text NOT NULL,
  severity     text NOT NULL CHECK (severity IN ('sev1', 'sev2', 'sev3', 'sev4')),
  status       text NOT NULL DEFAULT 'open'
               CHECK (status IN ('open', 'acknowledged', 'investigating', 'mitigated', 'resolved', 'closed')),
  service      text NOT NULL,
  owner_team   text NOT NULL,
  assignee     text,
  alert_count  int NOT NULL DEFAULT 0,
  escalation_level int NOT NULL DEFAULT 0,
  next_escalation_at timestamptz,
  ticket_id    text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  acknowledged_at timestamptz,
  mitigated_at timestamptz,
  resolved_at  timestamptz,
  postmortem   text
);
-- At most one live incident per alert group, enforced under concurrency.
CREATE UNIQUE INDEX one_live_incident ON incident.incidents (group_key)
  WHERE status NOT IN ('resolved', 'closed');
CREATE TABLE incident.alerts (
  fingerprint text NOT NULL,
  starts_at   timestamptz NOT NULL,
  incident_id uuid NOT NULL REFERENCES incident.incidents ON DELETE CASCADE,
  name        text NOT NULL,
  status      text NOT NULL CHECK (status IN ('firing', 'resolved')),
  labels      jsonb NOT NULL,
  annotations jsonb NOT NULL,
  deliveries  int NOT NULL DEFAULT 1,
  received_at timestamptz NOT NULL DEFAULT now(),
  ended_at    timestamptz,
  PRIMARY KEY (fingerprint, starts_at)
);
CREATE TABLE incident.timeline (
  entry_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  incident_id uuid NOT NULL REFERENCES incident.incidents ON DELETE CASCADE,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  kind        text NOT NULL,
  actor       text NOT NULL,
  message     text NOT NULL,
  data        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX ON incident.timeline (incident_id, entry_id);
CREATE TABLE incident.investigations (
  investigation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id  uuid NOT NULL,
  status       text NOT NULL CHECK (status IN
               ('running', 'awaiting_approval', 'completed', 'escalated', 'rejected', 'failed')),
  approval_id  uuid,
  report       jsonb NOT NULL DEFAULT '{}',
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX one_live_investigation ON incident.investigations (incident_id)
  WHERE status IN ('running', 'awaiting_approval');

-- ---------------------------------------------------------------- synthetic business systems (demo data only)
CREATE TABLE synthetic.tickets (
  ticket_id text PRIMARY KEY, tenant text NOT NULL, title text NOT NULL, body text NOT NULL,
  status text NOT NULL DEFAULT 'open', created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE synthetic.orders (
  order_id text PRIMARY KEY, tenant text NOT NULL, customer text NOT NULL, item text NOT NULL,
  amount_usd numeric NOT NULL, refunded_usd numeric NOT NULL DEFAULT 0 CHECK (refunded_usd <= amount_usd),
  status text NOT NULL
);
CREATE TABLE synthetic.workloads (
  name text PRIMARY KEY, version text NOT NULL, previous_version text NOT NULL,
  healthy boolean NOT NULL DEFAULT true, restarts int NOT NULL DEFAULT 0, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE synthetic.deployments (
  deployment_id text PRIMARY KEY, service text NOT NULL, version text NOT NULL, status text NOT NULL,
  deployed_at timestamptz NOT NULL, deployed_by text NOT NULL, change_summary text NOT NULL
);

-- ---------------------------------------------------------------- audit (append-only, hash-chained)
CREATE TABLE audit.events (
  seq         bigint PRIMARY KEY,
  event_id    uuid NOT NULL UNIQUE,
  occurred_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  category    text NOT NULL,
  action      text NOT NULL,
  resource    text NOT NULL,
  decision    text NOT NULL,
  severity    text NOT NULL,
  actor       text NOT NULL,
  application text NOT NULL,
  tenant      text NOT NULL,
  correlation_id text NOT NULL,
  trace_id    text NOT NULL,
  reported_by text NOT NULL,
  detail      jsonb NOT NULL,
  prev_hash   text NOT NULL,
  event_hash  text NOT NULL
);
CREATE INDEX ON audit.events (tenant, occurred_at DESC);
CREATE INDEX ON audit.events (category, occurred_at DESC);
CREATE INDEX ON audit.events (correlation_id);
-- Signed anchors detect removal of the newest events, which a hash chain alone cannot.
CREATE TABLE audit.checkpoints (
  seq bigint PRIMARY KEY, event_hash text NOT NULL, signature text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION audit.reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit records are append-only'; END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON audit.events FOR EACH ROW EXECUTE FUNCTION audit.reject_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON audit.events FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_change();
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON audit.checkpoints
  FOR EACH ROW EXECUTE FUNCTION audit.reject_change();

-- ---------------------------------------------------------------- grants
GRANT USAGE ON SCHEMA gateway, knowledge, mcp, approval, evaluation, incident, synthetic TO lsk_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA gateway, mcp, evaluation, incident, synthetic, approval TO lsk_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA knowledge TO lsk_app;
GRANT DELETE ON mcp.paused_agents, gateway.rate_overrides TO lsk_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA incident TO lsk_app;
GRANT USAGE ON SCHEMA audit TO lsk_audit;
GRANT SELECT, INSERT ON audit.events, audit.checkpoints TO lsk_audit;

-- LangGraph checkpoints live in their own schema, which the agent manages itself.
-- Granted rather than owned: managed PostgreSQL gives the migration role no right to act as lsk_app.
CREATE SCHEMA investigator;
GRANT USAGE, CREATE ON SCHEMA investigator TO lsk_app;
