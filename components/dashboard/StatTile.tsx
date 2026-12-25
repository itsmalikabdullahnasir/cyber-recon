import Link from "next/link";
import type { CSSProperties } from "react";
import { Icon, type IconName } from "@/components/ui/Icon";

export function fmt(value: number | null | undefined) {
  return value === null || value === undefined ? "—" : value.toLocaleString();
}

export function StatTile({
  icon, label, value, href, strong, rest, highlight = false, live = false, error, onRetry, order,
}: {
  icon: IconName; label: string; value: number | null; href: string; strong?: string; rest?: string;
  highlight?: boolean; live?: boolean; error?: string | null; onRetry?: () => void; order: number;
}) {
  return (
    <section className={`card rise flex min-w-0 flex-col justify-between gap-5 p-4 sm:p-5 ${highlight ? "card-glow" : ""}`} style={{ "--i": order } as CSSProperties}>
      <div className="flex items-center gap-2.5 max-sm:gap-2">
        <span className="chip"><Icon name={icon} size={16} /></span>
        <h2 className="card-title min-w-0 flex-1 truncate max-sm:text-[15px]">{label}</h2>
        {live && <span className="pulse-dot h-2 w-2 rounded-full bg-warning text-warning" />}
        <Link href={href} aria-label={`Open ${label.toLowerCase()}`} className="btn btn-sm btn-icon max-sm:hidden"><Icon name="arrow-up-right" size={14} /></Link>
      </div>
      <div>
        {error ? (
          <button type="button" onClick={onRetry} title={error} className="btn btn-sm btn-danger">Could not load · retry</button>
        ) : (
          <p className="numeral text-[34px] sm:text-[40px]">{fmt(value)}</p>
        )}
        <p className="mt-2 min-h-4 text-xs text-muted">
          {strong && <span className="font-medium text-accent">{strong}</span>} {rest}
        </p>
      </div>
    </section>
  );
}
