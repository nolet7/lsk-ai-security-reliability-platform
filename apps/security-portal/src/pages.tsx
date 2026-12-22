import { useState, type ReactNode } from "react";
import { api, download, useApi } from "./api";
import type {
  Application, Approval, AuditEvent, Component, Control, Filters, Incident, IncidentDetails, Me, Route, Run, Slo, Summary, Tool, Usage,
} from "./types";
import { Bars, Budget, Figure, Load, Panel, Status, Table, count, percent, time, usd, words, type Tone } from "./ui";

export interface PageProps { me: Me; filters: Filters }

const query = (f: Filters, ...names: ("tenant" | "application" | "service" | "hours")[]): string => {
  const params = new URLSearchParams();
  for (const name of names) if (f[name]) params.set(name, String(f[name]));
  return `?${params}`;
};
const sum = <T,>(rows: T[], pick: (row: T) => number): number => rows.reduce((total, row) => total + pick(row), 0);
const sloWindow = (hours: number): string => (hours <= 1 ? "1h" : hours <= 6 ? "6h" : hours <= 24 ? "24h" : hours <= 72 ? "3d" : "30d");
const severityTone = (severity: string): Tone => (["sev1", "critical", "high"].includes(severity) ? "bad" : ["sev2", "medium", "sev3"].includes(severity) ? "warn" : "idle");

export function Overview({ me, filters }: PageProps): ReactNode {
  const platform = me.tenant === "platform";
  const usage = useApi<Usage>("gateway", `/v1/admin/usage${query(filters, "tenant", "application", "hours")}`);
  const summary = useApi<Summary>("audit", `/v1/summary${query(filters, "tenant", "application", "hours")}`);
  const health = useApi<Component[]>("audit", "/v1/platform-health");
  const approvals = useApi<Approval[]>("approval", `/v1/approvals?status=pending${filters.tenant && `&tenant=${filters.tenant}`}`);
  return (
    <>
      <div className="figures">
        <Load from={usage}>
          {({ totals }) => {
            const requests = sum(totals, (r) => r.requests);
            const failed = sum(totals, (r) => r.failed);
            return (
              <>
                <Figure label="Requests" value={count(requests)} detail={`${count(sum(totals, (r) => r.denied))} denied or blocked`} />
                <Figure label="Failed" value={count(failed)} tone={failed ? "bad" : "good"} detail={requests ? percent(failed / requests) : "no traffic"} />
                <Figure label="Tokens" value={count(sum(totals, (r) => r.input_tokens + r.output_tokens))} detail="input and output" />
                <Figure label="Estimated cost" value={usd(sum(totals, (r) => r.estimated_cost_usd))} detail={totals.some((r) => r.includes_synthetic) ? "synthetic list prices" : "list prices, not invoices"} />
              </>
            );
          }}
        </Load>
        <Load from={approvals}>{(rows) => <Figure label="Waiting for approval" value={rows.length} tone={rows.length ? "warn" : "good"} detail={rows.length ? "see Approvals" : "nothing pending"} />}</Load>
        {platform && <ActiveIncidents />}
      </div>
      <Panel title="Request volume" wide>
        <Load from={usage}>{({ series }) => <Bars label="Requests over time" points={series.map((s) => ({ at: s.bucket, value: s.requests, bad: s.unsuccessful }))} />}</Load>
      </Panel>
      <Panel title="Platform components" note="Readiness checked live on each refresh.">
        <Load from={health}>
          {(rows) => (
            <ul className="components">
              {rows.map((c) => <li key={c.component}>{words(c.component)} <Status tone={c.ready ? "good" : "bad"}>{c.ready ? "ready" : "not ready"}</Status></li>)}
            </ul>
          )}
        </Load>
      </Panel>
      <Panel title="Why requests were denied">
        <Load from={summary}>
          {(s) => (
            <Table rows={s.denial_reasons.slice(0, 8)} keyOf={(r) => r.reason} empty="No denials in this period."
              columns={[{ label: "Reason", cell: (r) => words(r.reason) }, { label: "Events", numeric: true, cell: (r) => count(r.events) }]} />
          )}
        </Load>
      </Panel>
    </>
  );
}

function ActiveIncidents(): ReactNode {
  const incidents = useApi<Incident[]>("incidents", "/v1/incidents?status=active");
  return (
    <Load from={incidents}>
      {(rows) => <Figure label="Active incidents" value={rows.length} tone={rows.length ? "bad" : "good"} detail={rows[0] ? `INC-${rows[0].number} ${rows[0].severity}` : "none"} />}
    </Load>
  );
}

export function Applications({ filters }: PageProps): ReactNode {
  const apps = useApi<Application[]>("gateway", "/v1/admin/applications");
  const usage = useApi<Usage>("gateway", `/v1/admin/usage${query(filters, "tenant", "application", "hours")}`);
  return (
    <>
      <Panel title="Registered applications" wide note="From the reviewed policy catalog. An unregistered application cannot call a model.">
        <Load from={apps}>
          {(rows) => (
            <Table rows={rows.filter((a) => (!filters.application || a.application === filters.application) && (!filters.tenant || a.tenants.includes(filters.tenant)))}
              keyOf={(a) => a.application} empty="No application matches the filters."
              columns={[
                { label: "Application", cell: (a) => <><b>{a.application}</b><br /><small>{a.description}</small></> },
                { label: "Owner", cell: (a) => a.owner },
                { label: "Status", cell: (a) => <Status tone={a.status === "active" ? "good" : "warn"}>{a.status}</Status> },
                { label: "Tenants", cell: (a) => a.tenants.join(", ") },
                { label: "Models", cell: (a) => a.models.join(", ") },
                { label: "External providers", cell: (a) => (a.external_providers ? "allowed" : "no") },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Usage and estimated cost" wide note="Tokens as reported by providers. Cost uses configured list prices; rows marked synthetic used mock providers.">
        <Load from={usage}>
          {({ totals }) => (
            <Table rows={totals} keyOf={(r) => `${r.application}/${r.tenant}/${r.model}`} empty="No usage in this period."
              columns={[
                { label: "Application", cell: (r) => r.application }, { label: "Tenant", cell: (r) => r.tenant },
                { label: "Model", cell: (r) => <>{r.model}{r.includes_synthetic && <small> synthetic</small>}</> },
                { label: "Requests", numeric: true, cell: (r) => count(r.requests) }, { label: "Denied", numeric: true, cell: (r) => count(r.denied) },
                { label: "Failed", numeric: true, cell: (r) => count(r.failed) }, { label: "Tokens", numeric: true, cell: (r) => count(r.input_tokens + r.output_tokens) },
                { label: "p95 latency", numeric: true, cell: (r) => (r.p95_ms === null ? "–" : `${count(r.p95_ms)} ms`) },
                { label: "Est. cost", numeric: true, cell: (r) => usd(r.estimated_cost_usd) },
              ]} />
          )}
        </Load>
      </Panel>
    </>
  );
}

export function Security({ me, filters }: PageProps): ReactNode {
  const summary = useApi<Summary>("audit", `/v1/summary${query(filters, "tenant", "application", "hours")}`);
  return (
    <>
      <Panel title="Security events" wide note="Everything here was refused or neutralised by a control.">
        <Load from={summary}>
          {(s) => (
            <Table rows={s.security_events} keyOf={(e) => `${e.action}/${e.application}/${e.tenant}/${e.severity}`} empty="No security events in this period."
              columns={[
                { label: "Event", cell: (e) => words(e.action) }, { label: "Severity", cell: (e) => <Status tone={severityTone(e.severity)}>{e.severity}</Status> },
                { label: "Application", cell: (e) => e.application }, { label: "Tenant", cell: (e) => e.tenant },
                { label: "Count", numeric: true, cell: (e) => count(e.events) }, { label: "Last seen", cell: (e) => time(e.last_seen) },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Suspicious request patterns" note="Identities with five or more denied or blocked actions. A fixed rule, not a prediction.">
        <Load from={summary}>
          {(s) => (
            <Table rows={s.suspicious_actors} keyOf={(a) => `${a.actor}/${a.application}`} empty="No identity crossed the threshold."
              columns={[
                { label: "Actor", cell: (a) => <>{a.actor}<br /><small>{a.application}, {a.tenant}</small></> },
                { label: "Denied", numeric: true, cell: (a) => count(a.denied) }, { label: "Actions tried", numeric: true, cell: (a) => a.distinct_actions },
                { label: "Last seen", cell: (a) => time(a.last_seen) },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Policy violations">
        <Load from={summary}>
          {(s) => (
            <Table rows={s.denial_reasons} keyOf={(r) => r.reason} empty="No denials in this period."
              columns={[{ label: "Reason", cell: (r) => words(r.reason) }, { label: "Events", numeric: true, cell: (r) => count(r.events) }]} />
          )}
        </Load>
      </Panel>
      {me.tenant === "platform" && <ToolRegistry />}
    </>
  );
}

function ToolRegistry(): ReactNode {
  const tools = useApi<Tool[]>("mcp", "/v1/tools");
  return (
    <Panel title="Agent tools" wide note="Only approved tools whose definition matches the reviewed digest can be called.">
      <Load from={tools}>
        {(rows) => (
          <Table rows={rows} keyOf={(t) => t.name} empty="No tools discovered yet."
            columns={[
              { label: "Tool", cell: (t) => <><b>{t.name}</b><br /><small>{t.description}</small></> },
              { label: "Registry", cell: (t) => <Status tone={t.status === "approved" ? "good" : "bad"}>{t.status} {t.status_reason}</Status> },
              { label: "Operation", cell: (t) => t.policy?.operation ?? "–" }, { label: "Risk", cell: (t) => t.policy?.risk ?? "–" },
              { label: "Human approval", cell: (t) => (t.policy?.approval ? "required" : "no") },
            ]} />
        )}
      </Load>
    </Panel>
  );
}

const NEXT: Record<string, string[]> = {
  open: ["acknowledged"], acknowledged: ["investigating", "resolved"], investigating: ["mitigated", "resolved"], mitigated: ["resolved"], resolved: ["closed"], closed: [],
};

export function Incidents({ me, filters }: PageProps): ReactNode {
  const incidents = useApi<Incident[]>("incidents", `/v1/incidents${query(filters, "service", "hours")}`);
  const [selected, setSelected] = useState<string>();
  return (
    <>
      <Panel title="Incidents" wide>
        <Load from={incidents}>
          {(rows) => (
            <Table rows={rows} keyOf={(i) => i.incident_id} empty="No incidents in this period."
              columns={[
                { label: "Incident", cell: (i) => <button className="link" onClick={() => setSelected(i.incident_id)}>INC-{i.number}</button> },
                { label: "Summary", cell: (i) => i.title }, { label: "Severity", cell: (i) => <Status tone={severityTone(i.severity)}>{i.severity}</Status> },
                { label: "State", cell: (i) => i.status }, { label: "Service", cell: (i) => <>{i.service}<br /><small>{i.owner_team}</small></> },
                { label: "Alerts", numeric: true, cell: (i) => i.alert_count }, { label: "Assignee", cell: (i) => i.assignee ?? "–" },
                { label: "Investigation", cell: (i) => (i.investigation_status ? words(i.investigation_status) : "–") }, { label: "Opened", cell: (i) => time(i.created_at) },
              ]} />
          )}
        </Load>
      </Panel>
      {selected && <IncidentPanel key={selected} id={selected} canEdit={me.roles.includes("sre") || me.roles.includes("platform_admin")} onChange={incidents.reload} />}
    </>
  );
}

function IncidentPanel({ id, canEdit, onChange }: { id: string; canEdit: boolean; onChange: () => void }): ReactNode {
  const incident = useApi<IncidentDetails>("incidents", `/v1/incidents/${id}`);
  const [error, setError] = useState<string>();
  const [note, setNote] = useState("");
  const act = (path: string, body?: unknown): void => {
    setError(undefined);
    api("incidents", `/v1/incidents/${id}${path}`, { method: "POST", body: body ?? {} })
      .then(() => { setNote(""); incident.reload(); onChange(); })
      .catch((cause: Error) => setError(cause.message));
  };
  return (
    <Load from={incident}>
      {(i) => {
        const investigation = i.investigations[0];
        const report = investigation?.report;
        return (
          <>
            <Panel title={`INC-${i.number}: ${i.title}`} wide>
              {canEdit && (
                <div className="actions">
                  {(NEXT[i.status] ?? []).map((status) => <button key={status} onClick={() => act("/transition", { status })}>Mark {status}</button>)}
                  {["resolved", "closed"].includes(i.status) && <button onClick={() => act("/postmortem")}>Draft postmortem</button>}
                  <form onSubmit={(event) => { event.preventDefault(); if (note.trim()) act("/notes", { message: note }); }}>
                    <input aria-label="Investigation note" placeholder="Add a note" value={note} maxLength={2000} onChange={(event) => setNote(event.target.value)} />
                    <button>Add note</button>
                  </form>
                </div>
              )}
              {error && <p className="error" role="alert">{error}</p>}
              <ol className="timeline">
                {i.timeline.map((entry, index) => <li key={index}><time>{time(entry.occurred_at)}</time><span><b>{entry.actor}</b> {entry.message}</span></li>)}
              </ol>
            </Panel>
            {investigation && (
              <Panel title="Assisted investigation" wide note={`Status: ${words(investigation.status)}. Hypotheses come from fixed rules over evidence and are not proof.`}>
                {report?.hypotheses?.map((h) => (
                  <article key={h.statement} className="hypothesis">
                    <h3>{h.statement} <small>{h.confidence} confidence</small></h3>
                    <ul>
                      {h.supporting_evidence.map((e) => <li key={e}>Supports: {e}</li>)}
                      {h.weakening_evidence.map((e) => <li key={e}>Weakens: {e}</li>)}
                      {h.limitations.map((e) => <li key={e} className="muted">Limit: {e}</li>)}
                    </ul>
                  </article>
                ))}
                {report?.recommendation && <p>Proposed: <code>{report.recommendation.tool}</code>. {report.recommendation.rationale}.</p>}
                {report?.verification && (
                  <p>Verified: change {report.verification.change_applied ? "applied" : "not applied"}, service {report.verification.service_recovered ? "recovered" : "not confirmed as recovered"}.</p>
                )}
              </Panel>
            )}
            {i.postmortem && <Panel title="Postmortem draft" wide><pre>{i.postmortem}</pre></Panel>}
          </>
        );
      }}
    </Load>
  );
}

export function Approvals({ me, filters }: PageProps): ReactNode {
  const approvals = useApi<Approval[]>("approval", `/v1/approvals${query(filters, "tenant")}`);
  const [error, setError] = useState<string>();
  const decide = (id: string, decision: "approve" | "reject"): void => {
    setError(undefined);
    api("approval", `/v1/approvals/${id}/decision`, { method: "POST", body: { decision } })
      .then(approvals.reload)
      .catch((cause: Error) => setError(cause.message));
  };
  const mayDecide = (a: Approval): boolean => a.tenant === me.tenant && me.roles.includes(a.approver_role) && a.requester !== me.id;
  return (
    <Load from={approvals}>
      {(rows) => {
        const pending = rows.filter((a) => a.status === "pending");
        return (
          <>
            <Panel title="Waiting for a decision" wide note="You approve exactly the parameters shown. Any change needs a new approval.">
              {error && <p className="error" role="alert">{error}</p>}
              {!pending.length && <p className="note">Nothing is waiting.</p>}
              {pending.map((a) => (
                <article key={a.approval_id} className="approval">
                  <div>
                    <h3>{a.action} <Status tone={severityTone(a.risk)}>{a.risk} risk</Status></h3>
                    <dl>{Object.entries(a.parameters).map(([name, value]) => <div key={name}><dt>{words(name)}</dt><dd>{String(value)}</dd></div>)}</dl>
                    <p className="note">{a.justification || "No justification given."} Requested by {a.requester} for {a.tenant}. Expires {time(a.expires_at)}.</p>
                  </div>
                  {mayDecide(a)
                    ? <div className="actions"><button className="primary" onClick={() => decide(a.approval_id, "approve")}>Approve</button><button onClick={() => decide(a.approval_id, "reject")}>Reject</button></div>
                    : <p className="note">Needs the {words(a.approver_role)} role in {a.tenant}.</p>}
                </article>
              ))}
            </Panel>
            <Panel title="Earlier requests" wide>
              <Table rows={rows.filter((a) => a.status !== "pending").slice(0, 30)} keyOf={(a) => a.approval_id} empty="No earlier requests."
                columns={[
                  { label: "Action", cell: (a) => a.action }, { label: "Tenant", cell: (a) => a.tenant }, { label: "Requested by", cell: (a) => a.requester },
                  { label: "Outcome", cell: (a) => (a.status === "consumed" ? "approved and used once" : a.status) }, { label: "Decided by", cell: (a) => a.decided_by ?? "–" }, { label: "Requested", cell: (a) => time(a.created_at) },
                ]} />
            </Panel>
          </>
        );
      }}
    </Load>
  );
}

export function Reliability({ filters }: PageProps): ReactNode {
  const window = sloWindow(filters.hours);
  const slos = useApi<{ slos: Slo[] }>("incidents", `/v1/slo?window=${window}`);
  const routes = useApi<Route[]>("gateway", "/v1/admin/routes");
  const tone: Record<string, Tone> = { healthy: "good", at_risk: "warn", exhausted: "bad" };
  return (
    <>
      <Panel title={`Service levels over ${window}`} wide note="Measured by Prometheus. Objectives are engineering targets. The budget bar shows use of the budget for this window.">
        <Load from={slos}>
          {(data) => (
            <Table rows={data.slos.filter((s) => !filters.service || s.service === filters.service)} keyOf={(s) => s.name} empty="No objective is defined for this service."
              columns={[
                { label: "Objective", cell: (s) => <><b>{words(s.name)}</b><br /><small>{s.description}</small></> },
                { label: "Target", numeric: true, cell: (s) => percent(s.objective) }, { label: "Measured", numeric: true, cell: (s) => (s.sli === null ? "–" : percent(s.sli, 2)) },
                { label: "Error budget used", cell: (s) => <Budget consumed={s.budget_consumed} /> },
                { label: "State", cell: (s) => <Status tone={tone[s.state] ?? "idle"}>{words(s.state)}</Status> },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Model provider routes" wide note="Circuit state is reported by the gateway replica that answered.">
        <Load from={routes}>
          {(rows) => (
            <Table rows={rows} keyOf={(r) => r.route_id} empty="No model routes."
              columns={[
                { label: "Model", cell: (r) => `${r.model} ${r.version}` }, { label: "Provider", cell: (r) => <>{r.provider}{r.synthetic && <small> synthetic</small>}</> },
                { label: "Stage", cell: (r) => r.stage },
                { label: "Route", cell: (r) => <Status tone={!r.enabled ? "warn" : r.circuit_open ? "bad" : "good"}>{!r.enabled ? `disabled: ${r.disabled_reason ?? ""}` : r.circuit_open ? "circuit open" : "enabled"}</Status> },
                { label: "Successful in last hour", numeric: true, cell: (r) => count(r.succeeded_1h) },
              ]} />
          )}
        </Load>
      </Panel>
    </>
  );
}

const QUALITY = ["groundedness", "citation_accuracy", "response_relevance", "task_completion", "tool_selection"];

export function Quality(): ReactNode {
  const runs = useApi<Run[]>("evaluation", "/v1/runs");
  const agreement = useApi<{ reviewed: number; agreement: number | null; cohens_kappa: number | null }>("evaluation", "/v1/agreement");
  return (
    <>
      <Panel title="Evaluation runs" wide note="Scores are deterministic lexical measures on synthetic datasets. A version is promoted only after passing its gate.">
        <Load from={runs}>
          {(rows) => (
            <Table rows={rows} keyOf={(r) => r.run_id} empty="No evaluation has run yet."
              columns={[
                { label: "Model", cell: (r) => <><b>{r.model} {r.model_version}</b><br /><small>{r.dataset} {r.dataset_version}, {r.stage}</small></> },
                { label: "Gate", cell: (r) => (r.gate_passed === null ? r.status : <Status tone={r.gate_passed ? "good" : "bad"}>{r.gate_passed ? "passed" : "failed"}</Status>) },
                ...QUALITY.map((name) => ({ label: words(name), numeric: true, cell: (r: Run) => (r.metrics[name] === undefined ? "–" : r.metrics[name].toFixed(2)) })),
                { label: "PII leaks", numeric: true, cell: (r) => (r.metrics.pii_leakage_rate === undefined ? "–" : percent(r.metrics.pii_leakage_rate, 0)) },
                { label: "Run", cell: (r) => time(r.started_at) },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Agreement with human reviewers">
        <Load from={agreement}>
          {(a) => (a.reviewed ? <p>{a.reviewed} samples reviewed. Agreement {percent(a.agreement ?? 0)}{a.cohens_kappa !== null && `, Cohen's kappa ${a.cohens_kappa}`}.</p> : <p className="note">No samples have been reviewed, so scorer accuracy is unknown.</p>)}
        </Load>
      </Panel>
    </>
  );
}

export function Evidence({ me, filters }: PageProps): ReactNode {
  const controls = useApi<Control[]>("audit", "/v1/controls");
  const events = useApi<AuditEvent[]>("audit", `/v1/events${query(filters, "tenant", "application", "hours")}&limit=50`);
  const [message, setMessage] = useState<{ tone: Tone; text: string }>();
  const verify = (): void => {
    api<{ valid: boolean; events?: number; problem?: string; failed_at_seq?: number }>("audit", "/v1/verify")
      .then((r) => setMessage(r.valid ? { tone: "good", text: `Chain intact over ${count(r.events ?? 0)} events` } : { tone: "bad", text: `${r.problem} at event ${r.failed_at_seq}` }))
      .catch((cause: Error) => setMessage({ tone: "bad", text: cause.message }));
  };
  const save = (): void => {
    download(`/v1/export${query(filters, "tenant", "hours")}`, "audit-evidence.jsonl").catch((cause: Error) => setMessage({ tone: "bad", text: cause.message }));
  };
  return (
    <>
      <Panel title="Audit log" wide
        action={<div className="actions">{me.tenant === "platform" && <button onClick={verify}>Verify integrity</button>}{me.roles.includes("auditor") && <button onClick={save}>Export evidence</button>}</div>}>
        {message && <p role="status"><Status tone={message.tone}>{message.text}</Status></p>}
        <Load from={events}>
          {(rows) => (
            <Table rows={rows} keyOf={(e) => String(e.seq)} empty="No events match the filters."
              columns={[
                { label: "#", numeric: true, cell: (e) => e.seq }, { label: "Time", cell: (e) => time(e.occurred_at) }, { label: "Actor", cell: (e) => <>{e.actor}<br /><small>{e.tenant}</small></> },
                { label: "Action", cell: (e) => e.action }, { label: "Resource", cell: (e) => e.resource },
                { label: "Decision", cell: (e) => <Status tone={e.decision === "deny" || e.decision === "failure" ? "bad" : e.decision === "pending" ? "warn" : "good"}>{e.decision}</Status> },
                { label: "Correlation", cell: (e) => <code>{e.correlation_id.slice(0, 12)}</code> },
              ]} />
          )}
        </Load>
      </Panel>
      <Panel title="Controls and evidence" wide note="Evidence counts are live audit events from the last 30 days. This is not a certification.">
        <Load from={controls}>
          {(rows) => (
            <Table rows={rows} keyOf={(c) => c.id} empty="No controls defined."
              columns={[
                { label: "Control", cell: (c) => <><b>{c.id}</b> {c.objective}<br /><small>{c.frameworks.join(", ")}</small></> },
                { label: "Mechanism", cell: (c) => c.mechanism }, { label: "Owner", cell: (c) => c.owner },
                { label: "Evidence", numeric: true, cell: (c) => (c.evidence_events_30d ? count(c.evidence_events_30d) : "test only") }, { label: "Known limits", cell: (c) => c.limitations },
              ]} />
          )}
        </Load>
      </Panel>
    </>
  );
}
