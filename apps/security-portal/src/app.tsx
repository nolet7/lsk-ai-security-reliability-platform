import { useEffect, useState, type ComponentType, type ReactNode } from "react";
import { pagesFor, type Page } from "./access";
import { api } from "./api";
import { signOut } from "./auth";
import { Applications, Approvals, Evidence, Incidents, Overview, Quality, Reliability, Security, type PageProps } from "./pages";
import type { Application, Filters, Me } from "./types";

const VIEWS: Record<Page, ComponentType<PageProps>> = { Overview, Applications, Security, Incidents, Approvals, Reliability, Quality, Evidence };
const PERIODS = [[1, "Last hour"], [6, "Last 6 hours"], [24, "Last 24 hours"], [72, "Last 3 days"], [720, "Last 30 days"]] as const;
const SERVICES = ["security-gateway", "mcp-gateway", "retrieval", "evaluation", "policy-engine", "audit", "ai-security"];

export function App(): ReactNode {
  const [me, setMe] = useState<Me>();
  const [error, setError] = useState<string>();
  const [apps, setApps] = useState<Application[]>([]);
  const [page, setPage] = useState<Page>();
  const [filters, setFilters] = useState<Filters>({ tenant: "", application: "", service: "", hours: 24 });

  useEffect(() => {
    api<Me>("gateway", "/v1/me").then((value) => { setMe(value); setPage(pagesFor(value)[0]); }).catch((cause: Error) => setError(cause.message));
    api<Application[]>("gateway", "/v1/admin/applications").then(setApps).catch(() => setApps([]));
  }, []);

  if (error) return <main className="message"><p className="error" role="alert">{error}</p></main>;
  if (!me) return <main className="message"><p>Loading your access…</p></main>;
  const pages = pagesFor(me);
  const View = page && VIEWS[page];
  const set = (change: Partial<Filters>): void => setFilters((current) => ({ ...current, ...change }));
  const tenants = [...new Set(apps.flatMap((a) => a.tenants))].sort();
  return (
    <>
      <header className="top">
        <strong className="brand">LSK <span>AI control plane</span></strong>
        <span className="who">{me.id}, {me.tenant}<button className="link" onClick={() => void signOut()}>Sign out</button></span>
      </header>
      <nav aria-label="Pages">
        {pages.map((name) => <button key={name} aria-current={name === page ? "page" : undefined} onClick={() => setPage(name)}>{name}</button>)}
      </nav>
      <div className="filters">
        {me.tenant === "platform" && <Pick label="Tenant" value={filters.tenant} options={tenants} onChange={(tenant) => set({ tenant })} />}
        <Pick label="Application" value={filters.application} options={apps.map((a) => a.application)} onChange={(application) => set({ application })} />
        {me.tenant === "platform" && <Pick label="Service" value={filters.service} options={SERVICES} onChange={(service) => set({ service })} />}
        <label>Period
          <select value={filters.hours} onChange={(event) => set({ hours: Number(event.target.value) })}>
            {PERIODS.map(([hours, label]) => <option key={hours} value={hours}>{label}</option>)}
          </select>
        </label>
      </div>
      <main>{View ? <View me={me} filters={filters} /> : <p className="note">Your roles do not include a dashboard page. Ask a platform administrator for access.</p>}</main>
      <footer>Demonstration environment. Model providers and business data marked synthetic are simulated.</footer>
    </>
  );
}

const Pick = ({ label, value, options, onChange }: { label: string; value: string; options: string[]; onChange: (value: string) => void }): ReactNode => (
  <label>{label}
    <select value={value} onChange={(event) => onChange(event.target.value)}>
      <option value="">All</option>
      {options.map((option) => <option key={option}>{option}</option>)}
    </select>
  </label>
);
