"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Icon, type IconName } from "@/components/ui/Icon";
import { NAV_ITEMS, isActive } from "@/components/shell/nav";

const DOCK = ["/", "/scans", "/console", "/findings"];

/** Bottom navigation for phones: four main places, and the rest under More. */
export function MobileDock() {
  const pathname = usePathname();
  const [openOn, setOpenOn] = useState<string | null>(null);
  // Going to another page closes the sheet.
  const open = openOn === pathname;
  const rest = NAV_ITEMS.filter((item) => !DOCK.includes(item.href));

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpenOn(null);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  const cell = (active: boolean) =>
    `flex min-h-[52px] flex-1 flex-col items-center justify-center gap-1 rounded-2xl text-[11px] font-medium ${active ? "bg-tint-strong text-foreground" : "text-muted"}`;

  return (
    <div className="md:hidden">
      {open && <div className="fixed inset-0 z-40 bg-black/60" onClick={() => setOpenOn(null)} aria-hidden />}
      <nav aria-label="Main" className="card fixed inset-x-3 bottom-3 z-50 rounded-[24px] p-1.5">
        {open && (
          <ul id="more-pages" className="mb-1.5 grid grid-cols-1 gap-1 border-b border-border-strong pb-1.5">
            {rest.map((item) => (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={isActive(pathname, item.href) ? "page" : undefined}
                  className={`flex min-h-[46px] items-center gap-3 rounded-2xl px-3 text-sm font-medium ${isActive(pathname, item.href) ? "bg-tint-strong text-foreground" : "text-muted"}`}
                >
                  <Icon name={item.icon} size={19} /> {item.label}
                </Link>
              </li>
            ))}
          </ul>
        )}
        <div className="flex items-stretch gap-1">
          {DOCK.map((href) => {
            const item = NAV_ITEMS.find((entry) => entry.href === href)!;
            const active = isActive(pathname, href);
            return (
              <Link key={href} href={href} aria-current={active ? "page" : undefined} className={cell(active)}>
                <Icon name={item.icon as IconName} size={20} />
                {href === "/" ? "Home" : item.label}
              </Link>
            );
          })}
          <button
            type="button"
            aria-expanded={open}
            aria-controls="more-pages"
            onClick={() => setOpenOn(open ? null : pathname)}
            className={cell(open || rest.some((item) => isActive(pathname, item.href)))}
          >
            <Icon name={open ? "x" : "more"} size={20} />
            More
          </button>
        </div>
      </nav>
    </div>
  );
}
