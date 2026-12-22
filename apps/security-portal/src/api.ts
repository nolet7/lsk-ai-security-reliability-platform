import { useCallback, useEffect, useState } from "react";
import { accessToken } from "./auth";

export type Service = "gateway" | "mcp" | "approval" | "audit" | "evaluation" | "incidents";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function api<T>(service: Service, path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const response = await fetch(`/api/${service}${path}`, {
    method: init.method ?? "GET",
    headers: {
      Authorization: `Bearer ${await accessToken()}`,
      ...(init.body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { error?: { message?: string; details?: { reasons?: string[] } } } | null;
    const reasons = body?.error?.details?.reasons?.join(", ");
    throw new ApiError(response.status, [body?.error?.message ?? `Request failed (${response.status})`, reasons].filter(Boolean).join(": "));
  }
  return (await response.json()) as T;
}

export async function download(path: string, filename: string): Promise<void> {
  const response = await fetch(`/api/audit${path}`, { headers: { Authorization: `Bearer ${await accessToken()}` } });
  if (!response.ok) throw new ApiError(response.status, `Export failed (${response.status})`);
  const url = URL.createObjectURL(await response.blob());
  const link = Object.assign(document.createElement("a"), { href: url, download: filename });
  link.click();
  URL.revokeObjectURL(url);
}

export interface Loaded<T> {
  data: T | undefined;
  error: string | undefined;
  reload: () => void;
}

/** Load, then refresh every 15 seconds. An error replaces stale data instead of hiding behind it. */
export function useApi<T>(service: Service, path: string): Loaded<T> {
  const [state, setState] = useState<{ data?: T; error?: string }>({});
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion((value) => value + 1), []);
  useEffect(() => {
    let active = true;
    const load = (): void => {
      api<T>(service, path)
        .then((data) => active && setState({ data }))
        .catch((error: unknown) => active && setState({ error: error instanceof Error ? error.message : "Request failed" }));
    };
    load();
    const timer = setInterval(load, 15_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [service, path, version]);
  return { data: state.data, error: state.error, reload };
}
