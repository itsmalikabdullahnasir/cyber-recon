import Link from "next/link";
import type { CSSProperties } from "react";
import { Icon, type IconName } from "@/components/ui/Icon";

const ACTIONS: { href: string; label: string; icon: IconName }[] = [
  { href: "/console", label: "New scan", icon: "scan" },
  { href: "/targets/new", label: "Add target", icon: "target" },
  { href: "/findings", label: "Triage findings", icon: "findings" },
  { href: "/pipeline", label: "Build pipeline", icon: "pipeline" },
  { href: "/operations", label: "Check server", icon: "server" },
];

/** Quick actions at the foot of the dashboard. Phones have the bottom navigation instead. */
export function ActionDock({ refreshing, onRefresh, order }: { refreshing: boolean; onRefresh: () => void; order: number }) {
  const cell = "group flex w-[92px] flex-col items-center gap-2 rounded-2xl px-1 py-2 text-xs text-muted transition-colors hover:text-foreground";
  const tile = "flex h-12 w-12 items-center justify-center rounded-2xl border border-border-strong bg-gradient-to-br from-accent-deep to-surface-raised text-foreground transition-transform group-hover:-translate-y-1";
  return (
    <nav aria-label="Quick actions" className="card rise mx-auto hidden w-fit items-center gap-1 rounded-[26px] px-4 py-2 md:flex" style={{ "--i": order } as CSSProperties}>
      {ACTIONS.map((action) => (
        <Link key={action.href} href={action.href} className={cell}>
          <span className={tile}><Icon name={action.icon} size={21} /></span>{action.label}
        </Link>
      ))}
      <button type="button" onClick={onRefresh} disabled={refreshing} className={cell}>
        <span className={tile}><Icon name="refresh" size={21} className={refreshing ? "animate-spin" : ""} /></span>{refreshing ? "Refreshing…" : "Refresh"}
      </button>
    </nav>
  );
}
