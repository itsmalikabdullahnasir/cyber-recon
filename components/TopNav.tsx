"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ScanProgress } from "@/components/ScanProgress";
import { ProfileMenu } from "@/components/ProfileMenu";
import dynamic from "next/dynamic";

const DeferredNotificationBell = dynamic(
  () => import("@/components/NotificationBell").then((module) => module.NotificationBell),
  { loading: () => null },
);
const DeferredWorkerStatus = dynamic(
  () => import("@/components/WorkerStatus").then((module) => module.WorkerStatus),
  { loading: () => null },
);

const ICONS = {
  dashboard: "M3 3h8v10H3zM13 3h8v6h-8zM13 11h8v10h-8zM3 15h8v6H3z",
  console: "M4 5h16v14H4zM7 9l3 3-3 3M12 15h5",
  pipeline: "M4 6h6v5H4zM14 13h6v5h-6zM10 8.5h4a3 3 0 013 3V13",
  bell: "M6 16V11a6 6 0 1112 0v5l2 2H4zM10 21h4",
  audit: "M6 3h9l4 4v14H6zM9 11h7M9 15h7",
  server: "M4 5h16v5H4zM4 14h16v5H4zM8 7.5h.01M8 16.5h.01",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4",
};

function Icon({ path, size = 14 }: { path: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={path} />
    </svg>
  );
}

const LINKS = [
  { href: "/", label: "Dashboard", icon: ICONS.dashboard },
  { href: "/console", label: "Scans", icon: ICONS.console },
  { href: "/pipeline", label: "Pipeline", icon: ICONS.pipeline },
  { href: "/notifications", label: "Notifications", icon: ICONS.bell },
  { href: "/audit", label: "Audit log", icon: ICONS.audit },
  { href: "/operations", label: "Server", icon: ICONS.server },
];

export function TopNav({ userEmail }: { userEmail: string }) {
  const pathname = usePathname();
  const isActive = (href: string) => (href === "/" ? pathname === "/" : pathname.startsWith(href));

  return (
    <header className="sticky top-0 z-30 border-b border-white/5 bg-background">
      <div className="mx-auto flex w-full max-w-[1200px] flex-wrap items-center gap-x-3 px-4 pt-2 sm:h-14 sm:flex-nowrap sm:px-6 sm:pt-0">
        {/* Brand */}
        <Link href="/" className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-accent to-fuchsia text-white shadow-[0_0_20px_var(--color-accent-glow)]">
            <Icon path={ICONS.shield} size={17} />
          </span>
          <span className="hidden text-sm font-bold tracking-tight sm:block">
            Cyber<span className="gradient-text">Recon</span>
          </span>
        </Link>

        {/* Nav */}
        <nav aria-label="Main" className="order-last -mx-1 flex w-full items-center justify-between py-1 sm:order-none sm:mx-0 sm:ml-2 sm:w-auto sm:justify-start sm:gap-1 sm:py-0">
          {LINKS.map((l) => (
            <Link
              key={l.href}
              href={l.href}
              aria-label={l.label}
              title={l.label}
              aria-current={isActive(l.href) ? "page" : undefined}
              className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2.5 text-xs font-medium transition-all sm:px-2.5 sm:py-1.5 lg:px-3 ${
                isActive(l.href)
                  ? "bg-accent/15 text-accent"
                  : "text-muted-dim hover:bg-surface-hover hover:text-foreground"
              }`}
            >
              <Icon path={l.icon} />
              <span className="hidden whitespace-nowrap lg:block">{l.label}</span>
            </Link>
          ))}
        </nav>

        {/* Right */}
        <div className="ml-auto flex items-center gap-2">
          <ScanProgress />
          <DeferredWorkerStatus />
          <DeferredNotificationBell userEmail={userEmail} />
          <ProfileMenu userEmail={userEmail} />
        </div>
      </div>
    </header>
  );
}
