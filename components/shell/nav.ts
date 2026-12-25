import type { IconName } from "@/components/ui/Icon";

export type NavItem = { href: string; label: string; icon: IconName; title: string; sub: string };

/** Work first, then the workspace itself. The rail draws a line between the groups. */
export const NAV: NavItem[][] = [
  [
    { href: "/", label: "Dashboard", icon: "home", title: "Dashboard", sub: "Recon workspace" },
    { href: "/console", label: "New scan", icon: "scan", title: "Scan console", sub: "Scan any IP or domain. Active tests only run against your allowlist." },
    { href: "/scans", label: "Scans", icon: "queue", title: "Scans", sub: "What is running, what is waiting, and what finished" },
    { href: "/findings", label: "Findings", icon: "findings", title: "Findings", sub: "Sort, assign and close what the scans found" },
    { href: "/targets", label: "Targets", icon: "target", title: "Targets", sub: "Every engagement, with its hosts and risk" },
    { href: "/pipeline", label: "Pipeline", icon: "pipeline", title: "Pipeline builder", sub: "Choose the modules a scan runs, set their order, and save the result as a profile" },
  ],
  [
    { href: "/notifications", label: "Notifications", icon: "bell", title: "Notifications", sub: "One update per scan, as each finishes" },
    { href: "/audit", label: "Audit log", icon: "audit", title: "Audit log", sub: "Who started, stopped or changed what" },
    { href: "/operations", label: "Server", icon: "server", title: "Server", sub: "Worker, tools and database health" },
  ],
];

export const NAV_ITEMS = NAV.flat();

export function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}
