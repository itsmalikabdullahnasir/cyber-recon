"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Clock, greeting, useMinute } from "@/components/shell/Clock";
import { NAV_ITEMS } from "@/components/shell/nav";
import { SearchPalette } from "@/components/shell/SearchPalette";
import { ProfileMenu } from "@/components/ProfileMenu";
import { ScanProgress } from "@/components/ScanProgress";
import { Icon } from "@/components/ui/Icon";

const NotificationBell = dynamic(
  () => import("@/components/NotificationBell").then((module) => module.NotificationBell),
  { loading: () => <span className="h-[38px] w-[38px]" /> },
);
const WorkerStatus = dynamic(
  () => import("@/components/WorkerStatus").then((module) => module.WorkerStatus),
  { loading: () => null },
);

/** "alex.morgan@example.com" is shown as "Alex". */
export function firstName(email: string) {
  const name = email.split("@")[0].split(/[^\p{L}]+/u).find(Boolean) ?? "there";
  return name.charAt(0).toUpperCase() + name.slice(1);
}

/** Pages about one thing name that thing themselves; the bar only says where you are. */
function trail(pathname: string): { href: string; label: string; here: string } | null {
  const [section, id, sub] = pathname.split("/").filter(Boolean);
  if (section === "scans" && id) return { href: "/scans", label: "Scans", here: "Scan detail" };
  if (section === "targets" && id === "new") return { href: "/targets", label: "Targets", here: "New target" };
  if (section === "targets" && sub === "hosts") return { href: `/targets/${id}`, label: "Target", here: "Host detail" };
  if (section === "targets" && id) return { href: "/targets", label: "Targets", here: "Target detail" };
  return null;
}

export function TopBar({ userEmail }: { userEmail: string }) {
  const pathname = usePathname();
  const now = useMinute();
  const home = pathname === "/";
  const crumb = trail(pathname);
  const page = NAV_ITEMS.find((item) => item.href === pathname);

  return (
    <header className={`relative z-30 flex flex-wrap items-start justify-between gap-x-8 gap-y-4 ${home ? "" : "items-center"}`}>
      {home ? (
        <div className="order-2 w-full min-w-0 md:order-none md:w-auto">
          <h1 className="font-display text-[32px] font-normal leading-[1.12] tracking-tight sm:text-[40px]">
            {greeting(now)}, <br className="hidden sm:block" />
            <span className="text-accent">{firstName(userEmail)}</span>
          </h1>
          <p className="mt-2 text-sm text-muted">Start a scan, or pick up where you left off.</p>
        </div>
      ) : crumb ? (
        <nav aria-label="Breadcrumb" className="order-2 w-full md:order-none md:w-auto">
          <ol className="flex items-center gap-2 text-sm">
            <li>
              <Link href={crumb.href} className="btn btn-sm"><Icon name="arrow-left" size={14} /> {crumb.label}</Link>
            </li>
            <li aria-current="page" className="text-muted">{crumb.here}</li>
          </ol>
        </nav>
      ) : (
        <div className="order-2 w-full min-w-0 md:order-none md:w-auto">
          <h1 className="font-display text-[28px] font-normal leading-tight tracking-tight sm:text-[32px]">{page?.title ?? "Cyber Recon"}</h1>
          {page && <p className="mt-1 max-w-xl text-sm text-muted">{page.sub}</p>}
        </div>
      )}

      <div className="ml-auto flex w-full items-start justify-end gap-8 md:w-auto">
        <div className="flex w-full flex-wrap items-center justify-end gap-2 md:w-auto">
          <Link href="/" aria-label="Cyber Recon, home" className="btn-accent mr-auto flex h-[38px] w-[38px] items-center justify-center rounded-xl md:hidden">
            <Icon name="shield" size={18} />
          </Link>
          <SearchPalette />
          <ScanProgress />
          <WorkerStatus />
          <NotificationBell userEmail={userEmail} />
          <ProfileMenu userEmail={userEmail} name={firstName(userEmail)} />
        </div>
        {home && <div className="hidden xl:block"><Clock now={now} /></div>}
      </div>
    </header>
  );
}
