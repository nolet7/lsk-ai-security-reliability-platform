import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { pagesFor } from "./access";
import { Bars, Budget, Load, Status } from "./ui";

afterEach(cleanup);

test("pages follow role and tenant", () => {
  expect(pagesFor({ id: "a", tenant: "acme-health", roles: ["analyst"] })).toEqual([]);
  expect(pagesFor({ id: "d", tenant: "acme-health", roles: ["approver"] })).toEqual(["Approvals"]);
  const tenantAuditor = pagesFor({ id: "d", tenant: "acme-health", roles: ["auditor"] });
  expect(tenantAuditor).toContain("Evidence");
  expect(tenantAuditor).not.toContain("Incidents");
  expect(pagesFor({ id: "s", tenant: "platform", roles: ["sre"] })).toContain("Incidents");
});

test("missing measurements are never shown as healthy", () => {
  render(<Budget consumed={null} />);
  expect(screen.getByText("no data")).toBeTruthy();
});

test("a budget overrun is stated beyond 100%", () => {
  render(<Budget consumed={14.2} />);
  expect(screen.getByText("1420.0%")).toBeTruthy();
});

test("errors replace data and status has words", () => {
  render(<Load from={{ data: 1, error: "forbidden", reload: () => undefined }}>{() => <p>stale</p>}</Load>);
  expect(screen.getByRole("alert").textContent).toBe("forbidden");
  expect(screen.queryByText("stale")).toBeNull();
  render(<Status tone="bad">not ready</Status>);
  expect(screen.getByText(/not ready/)).toBeTruthy();
});

test("text from the platform is rendered as text", () => {
  const { container } = render(<Status tone="idle">{'<img src=x onerror="alert(1)">'}</Status>);
  expect(container.querySelector("img")).toBeNull();
});

test("the chart has an accessible description", () => {
  render(<Bars label="Requests" points={[{ at: "2026-01-01T00:00:00Z", value: 4, bad: 1 }]} />);
  expect(screen.getByRole("img", { name: "Requests, peak 4" })).toBeTruthy();
});
