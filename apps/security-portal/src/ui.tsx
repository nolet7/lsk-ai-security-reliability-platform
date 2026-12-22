import type { ReactNode } from "react";
import type { Loaded } from "./api";

export type Tone = "good" | "warn" | "bad" | "idle";
const MARK: Record<Tone, string> = { good: "●", warn: "▲", bad: "■", idle: "○" };

/** Status always has a shape and a word, never colour alone. */
export const Status = ({ tone, children }: { tone: Tone; children: ReactNode }): ReactNode => (
  <span className={`status ${tone}`}>
    <span aria-hidden="true">{MARK[tone]}</span> {children}
  </span>
);

export const Panel = ({ title, note, wide, action, children }: { title: string; note?: string; wide?: boolean; action?: ReactNode; children: ReactNode }): ReactNode => (
  <section className={wide ? "panel wide" : "panel"}>
    <header>
      <h2>{title}</h2>
      {action}
    </header>
    {note && <p className="note">{note}</p>}
    {children}
  </section>
);

export function Load<T>({ from, children }: { from: Loaded<T>; children: (data: T) => ReactNode }): ReactNode {
  if (from.error) return <p className="error" role="alert">{from.error}</p>;
  return from.data === undefined ? <p className="note">Loading…</p> : children(from.data);
}

export interface Column<T> { label: string; numeric?: boolean; cell: (row: T) => ReactNode }

export function Table<T>({ rows, columns, empty, keyOf }: { rows: T[]; columns: Column<T>[]; empty: string; keyOf: (row: T) => string }): ReactNode {
  if (!rows.length) return <p className="note">{empty}</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>{columns.map((c) => <th key={c.label} className={c.numeric ? "num" : undefined}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={keyOf(row)}>{columns.map((c) => <td key={c.label} className={c.numeric ? "num" : undefined}>{c.cell(row)}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export const Figure = ({ label, value, detail, tone }: { label: string; value: ReactNode; detail?: ReactNode; tone?: Tone }): ReactNode => (
  <div className={`figure ${tone ?? ""}`}>
    <span className="label">{label}</span>
    <strong>{value}</strong>
    {detail && <span className="detail">{detail}</span>}
  </div>
);

/** Error budget drawn as a consumed bar. Overrun is capped visually and stated in text. */
export const Budget = ({ consumed }: { consumed: number | null }): ReactNode => {
  if (consumed === null) return <span className="note">no data</span>;
  const tone: Tone = consumed > 1 ? "bad" : consumed > 0.8 ? "warn" : "good";
  return (
    <span className="budget" title={`${percent(consumed)} of the error budget used`}>
      <span className="track"><span className={tone} style={{ width: `${Math.min(consumed, 1) * 100}%` }} /></span>
      {percent(consumed)}
    </span>
  );
};

export function Bars({ points, label }: { points: { at: string; value: number; bad: number }[]; label: string }): ReactNode {
  if (!points.length) return <p className="note">No requests in this period.</p>;
  const peak = Math.max(...points.map((p) => p.value), 1);
  const step = 600 / Math.max(points.length, 24);
  return (
    <figure className="bars">
      <svg viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-label={`${label}, peak ${peak}`}>
        {points.map((p, index) => {
          const height = (p.value / peak) * 108;
          const bad = (p.bad / peak) * 108;
          return (
            <g key={p.at}>
              <title>{`${time(p.at)}: ${p.value} requests, ${p.bad} unsuccessful`}</title>
              <rect className="ok" x={index * step} y={118 - height} width={Math.max(step - 2, 1)} height={height} />
              <rect className="bad" x={index * step} y={118 - bad} width={Math.max(step - 2, 1)} height={bad} />
            </g>
          );
        })}
        <line x1="0" x2="600" y1="118.5" y2="118.5" />
      </svg>
      <figcaption>
        {time(points[0]!.at)} to {time(points.at(-1)!.at)}. Tallest bar: {peak} requests. Red: denied, blocked or failed.
      </figcaption>
    </figure>
  );
}

export const percent = (value: number, digits = 1): string => `${(value * 100).toFixed(digits)}%`;
export const count = (value: number): string => Math.round(value).toLocaleString("en-US");
export const usd = (value: number): string => `$${value.toFixed(value < 1 ? 4 : 2)}`;
export const words = (value: string): string => value.replaceAll("_", " ").replaceAll("-", " ").replace(":", ": ");
export const time = (value: string): string =>
  new Date(value).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
