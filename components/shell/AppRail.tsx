"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Icon } from "@/components/ui/Icon";
import { ThemeToggle } from "@/components/ThemeToggle";
import { NAV, isActive } from "@/components/shell/nav";

/** The floating icon rail on larger screens. Small screens use MobileDock. */
export function AppRail() {
  const pathname = usePathname();
  return (
    <aside className="card fixed bottom-5 left-5 top-5 z-40 hidden w-[68px] flex-col items-center rounded-[24px] py-3 md:flex">
      <Link href="/" aria-label="Cyber Recon, dashboard" className="btn-accent flex h-11 w-11 items-center justify-center rounded-2xl">
        <Icon name="shield" size={21} />
      </Link>

      <nav aria-label="Main" className="mt-4 flex min-h-0 flex-1 flex-col items-center">
        {NAV.map((group, index) => (
          <ul key={index} className={`flex flex-col gap-1.5 ${index ? "mt-3 border-t border-border-strong pt-3" : ""}`}>
            {group.map((item) => {
              const active = isActive(pathname, item.href);
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    aria-label={item.label}
                    aria-current={active ? "page" : undefined}
                    className={`rail-item relative flex h-11 w-11 items-center justify-center rounded-2xl border transition-colors [@media(max-height:680px)]:h-9 ${
                      active
                        ? "border-border-strong bg-gradient-to-br from-accent-deep to-surface-raised text-foreground"
                        : "border-transparent text-muted hover:bg-tint hover:text-foreground"
                    }`}
                  >
                    <Icon name={item.icon} size={20} />
                    <span className="rail-tip" aria-hidden>{item.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        ))}
      </nav>

      <ThemeToggle />
    </aside>
  );
}
