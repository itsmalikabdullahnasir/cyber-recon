import type { IconName } from "@/components/ui/Icon";

export type NavItem = { href: string; label: string; icon: IconName; title: string; sub: string };

/** The five places people work in, then the ones they need now and then. */
export const NAV: NavItem[][] = [
  [
    { href: "/", label: "Home", icon: "home", title: "Home", sub: "Start a scan and see what needs you" },
    { href: "/console", label: "New scan", icon: "scan", title: "New scan", sub: "Type a domain or IP address, choose how deep to look, and start" },
    { href: "/scans", label: "Scans", icon: "list-checks", title: "Scans", sub: "What is running, what is waiting, and what finished" },
    { href: "/findings", label: "Findings", icon: "findings", title: "Findings", sub: "What the scans found, worst first" },
    { href: "/targets", label: "Targets", icon: "target", title: "Targets", sub: "Everything you scan, with its hosts and risk" },
  ],
  [
    { href: "/pipeline", label: "Workflows", icon: "pipeline", title: "Workflows", sub: "Choose which checks a scan runs and save the set for later" },
    { href: "/audit", label: "Team", icon: "users", title: "Team and activity", sub: "Who can do what, and who did what" },
    { href: "/operations", label: "Server", icon: "server", title: "Server", sub: "Is the scan server healthy?" },
  ],
];

/** Reached from the bell, so it does not take up room in the menu on wide screens. */
const NOTIFICATIONS: NavItem = { href: "/notifications", label: "Notifications", icon: "bell", title: "Notifications", sub: "One update per scan, as each finishes" };

export const NAV_ITEMS = [...NAV.flat(), NOTIFICATIONS];

export function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}
