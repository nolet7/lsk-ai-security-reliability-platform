export interface Me { id: string; tenant: string; roles: string[] }
export interface Filters { tenant: string; application: string; service: string; hours: number }
export interface UsageRow {
  application: string; tenant: string; model: string; requests: number; succeeded: number; denied: number; failed: number;
  input_tokens: number; output_tokens: number; estimated_cost_usd: number; includes_synthetic: boolean; p95_ms: number | null;
}
export interface Usage { totals: UsageRow[]; series: { bucket: string; requests: number; tokens: number; unsuccessful: number }[] }
export interface Application { application: string; owner: string; status: string; tenants: string[]; models: string[]; external_providers: boolean; description: string }
export interface Route {
  route_id: string; model: string; version: string; provider: string; stage: string; enabled: boolean; disabled_reason: string | null;
  requests_1h: number; succeeded_1h: number; circuit_open: boolean; synthetic: boolean;
}
export interface Summary {
  by_category: { category: string; decision: string; events: number }[];
  security_events: { action: string; severity: string; application: string; tenant: string; events: number; last_seen: string }[];
  denial_reasons: { reason: string; events: number }[];
  suspicious_actors: { actor: string; application: string; tenant: string; denied: number; distinct_actions: number; last_seen: string }[];
}
export interface Slo { name: string; description: string; service: string; objective: number; state: string; sli: number | null; budget_consumed: number | null }
export interface Incident {
  incident_id: string; number: number; title: string; severity: string; status: string; service: string; owner_team: string;
  assignee: string | null; alert_count: number; escalation_level: number; created_at: string; investigation_status: string | null;
}
export interface Hypothesis { statement: string; confidence: string; supporting_evidence: string[]; weakening_evidence: string[]; limitations: string[] }
export interface Investigation {
  investigation_id: string; status: string; approval_id: string | null;
  report: {
    summary?: string; hypotheses?: Hypothesis[]; runbooks?: { id: string; title: string }[];
    recommendation?: { tool: string; arguments: Record<string, unknown>; rationale: string } | null;
    verification?: { change_applied: boolean; service_recovered: boolean };
  };
}
export interface IncidentDetails extends Incident {
  timeline: { occurred_at: string; kind: string; actor: string; message: string }[];
  investigations: Investigation[];
  postmortem: string | null;
}
export interface Approval {
  approval_id: string; action: string; parameters: Record<string, unknown>; tenant: string; requester: string; application: string;
  approver_role: string; risk: string; justification: string; status: string; created_at: string; expires_at: string; decided_by: string | null;
}
export interface Run {
  run_id: string; dataset: string; dataset_version: string; model: string; model_version: string; stage: string; status: string;
  metrics: Record<string, number>; gate_passed: boolean | null; gate_reasons: string[]; started_at: string; triggered_by: string;
}
export interface Control {
  id: string; objective: string; mechanism: string; test: string; owner: string; limitations: string; frameworks: string[];
  evidence_events_30d: number; latest_evidence: string | null;
}
export interface AuditEvent { seq: number; occurred_at: string; category: string; action: string; resource: string; decision: string; actor: string; application: string; tenant: string; correlation_id: string }
export interface Tool { name: string; description: string; status: string; status_reason: string; policy: { operation: string; risk: string; approval: boolean } | null }
export interface Component { component: string; ready: boolean }
