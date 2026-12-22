import type { Me } from "./types";

export const PAGES = ["Overview", "Applications", "Security", "Incidents", "Approvals", "Reliability", "Quality", "Evidence"] as const;
export type Page = (typeof PAGES)[number];

/** Mirrors policy so people are not shown pages that would only fail. The APIs enforce access, not this map. */
const ROLES: Record<Page, { roles: string[]; platformOnly?: boolean }> = {
  Overview: { roles: ["auditor", "platform_admin", "sre"] },
  Applications: { roles: ["auditor", "platform_admin", "sre"] },
  Security: { roles: ["auditor", "platform_admin", "sre"] },
  Incidents: { roles: ["auditor", "platform_admin", "sre"], platformOnly: true },
  Approvals: { roles: ["approver", "auditor", "platform_admin", "sre"] },
  Reliability: { roles: ["auditor", "platform_admin", "sre"], platformOnly: true },
  Quality: { roles: ["auditor", "platform_admin", "sre", "release_manager", "human_reviewer"], platformOnly: true },
  Evidence: { roles: ["auditor", "platform_admin", "sre"] },
};

export const pagesFor = (me: Me): Page[] =>
  PAGES.filter((page) => {
    const rule = ROLES[page];
    return rule.roles.some((role) => me.roles.includes(role)) && (!rule.platformOnly || me.tenant === "platform");
  });
