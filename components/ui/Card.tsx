import Link from "next/link";
import type { CSSProperties, ReactNode } from "react";
import { Icon, type IconName } from "@/components/ui/Icon";

/** The standard card. `glow` marks the one card in a group to look at first. */
export function Card({
  children, className = "", glow = false, order, id, ariaLabel,
}: {
  children: ReactNode; className?: string; glow?: boolean; order?: number; id?: string; ariaLabel?: string;
}) {
  return (
    <section
      id={id}
      aria-label={ariaLabel}
      className={`card min-w-0 p-5 ${glow ? "card-glow" : ""} ${order === undefined ? "" : "rise"} ${className}`}
      style={order === undefined ? undefined : ({ "--i": order } as CSSProperties)}
    >
      {children}
    </section>
  );
}

/** Icon chip, title and an optional action on the right. */
export function CardHeader({
  icon, title, sub, action, as: Heading = "h2", className = "",
}: {
  icon?: IconName; title: ReactNode; sub?: ReactNode; action?: ReactNode; as?: "h1" | "h2" | "h3"; className?: string;
}) {
  return (
    <div className={`flex flex-wrap items-center justify-between gap-x-4 gap-y-3 ${className}`}>
      <div className="flex min-w-0 items-center gap-3">
        {icon && <span className="chip"><Icon name={icon} size={16} /></span>}
        <div className="min-w-0">
          <Heading className="card-title">{title}</Heading>
          {sub && <p className="mt-0.5 text-xs text-muted">{sub}</p>}
        </div>
      </div>
      {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
    </div>
  );
}

/** Small pill link for card headers ("View all"). */
export function ViewAll({ href, children = "View all" }: { href: string; children?: ReactNode }) {
  return <Link href={href} className="btn btn-sm">{children}</Link>;
}

/** What to show when there is nothing to list: say why, and offer the next step. */
export function Empty({ icon = "folder", title, children, action, className = "" }: {
  icon?: IconName; title: ReactNode; children?: ReactNode; action?: ReactNode; className?: string;
}) {
  return (
    <div className={`flex flex-col items-center justify-center rounded-2xl border border-dashed border-border-strong px-6 py-10 text-center ${className}`}>
      <Icon name={icon} size={26} className="text-muted-dim" strokeWidth={1.4} />
      <p className="mt-3 text-sm font-medium text-foreground">{title}</p>
      {children && <p className="mt-1 max-w-sm text-xs text-muted">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
