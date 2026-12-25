"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import { useNotifications } from "@/lib/useNotifications";
import { LocalTime } from "@/components/LocalTime";
import { Icon, type IconName } from "@/components/ui/Icon";

// The worker says how a scan went at the start of the title. The scanned name comes
// after the dash and is left out: "abandoned.example.com" is not "done".
export function notifIcon(title: string): { icon: IconName; tint: string } {
  const words = title.split(/ [—–-] |: /)[0];
  if (words.includes("❌") || /fail|error/i.test(words)) return { icon: "x", tint: "text-danger" };
  if (words.includes("⏹") || /stop|cancel/i.test(words)) return { icon: "stop", tint: "text-warning" };
  if (words.includes("✅") || /complete|finished|done/i.test(words)) return { icon: "check", tint: "text-success" };
  if (words.includes("🛰️") || /start|running|queued/i.test(words)) return { icon: "play", tint: "text-warning" };
  return { icon: "bell", tint: "text-accent" };
}

export function cleanTitle(title: string): string {
  return title.replace(/^[^\w]+/, "").trim() || title;
}

export function NotificationBell({ userEmail }: { userEmail: string }) {
  const { items: notifications, unread: unreadCount, error, markRead } = useNotifications(userEmail, 15, "notif-bell");
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        aria-label={unreadCount > 0 ? `Notifications, ${unreadCount} unread` : "Notifications"}
        className="btn btn-icon relative"
      >
        <Icon name="bell" size={17} />
        {unreadCount > 0 && (
          <span className="absolute -right-1 -top-1 flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-accent px-1 text-[11px] font-semibold leading-none text-on-accent">
            {unreadCount > 9 ? "9+" : unreadCount}
          </span>
        )}
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-40" onClick={() => setOpen(false)} />
          <div className="card animate-fade-in absolute right-0 top-full z-50 mt-2 w-[22rem] max-w-[calc(100vw-2rem)] overflow-hidden max-sm:fixed max-sm:right-4 max-sm:top-16">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <span className="text-xs font-semibold">
                Notifications {unreadCount > 0 && <span className="ml-1 text-accent">({unreadCount})</span>}
              </span>
              {unreadCount > 0 && (
                <button type="button" onClick={() => void markRead()} className="btn btn-sm btn-ghost">
                  Mark all read
                </button>
              )}
            </div>
            {error && <p role="alert" className="border-b border-border px-4 py-2.5 text-xs text-danger">{error}</p>}
            <div className="max-h-[360px] overflow-y-auto">
              {notifications.length === 0 ? (
                <div className="px-4 py-12 text-center text-xs text-muted-dim">
                  <Icon name="bell" size={24} className="mx-auto mb-2" />
                  You&apos;re all caught up
                </div>
              ) : (
                notifications.map((n) => {
                  const { icon, tint } = notifIcon(n.title);
                  const body = (
                    <>
                      <span className={`mt-0.5 ${tint}`}><Icon name={icon} size={15} /></span>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          {!n.read && <span className="h-1.5 w-1.5 flex-shrink-0 rounded-full bg-accent" />}
                          <span className="truncate text-xs font-medium">{cleanTitle(n.title)}</span>
                        </div>
                        <p className="mt-0.5 line-clamp-2 text-xs text-muted">{n.message}</p>
                        <span className="text-[11px] text-muted-dim"><LocalTime value={n.created_at} /></span>
                      </div>
                    </>
                  );
                  const cls = `flex w-full items-start gap-2.5 border-b border-border px-4 py-2.5 text-left transition-colors hover:bg-surface-hover ${!n.read ? "bg-tint" : ""}`;
                  return n.target_id ? (
                    <Link key={n.id} href={`/targets/${n.target_id}`} onClick={() => { setOpen(false); void markRead(n.id); }} className={cls}>
                      {body}
                    </Link>
                  ) : (
                    <button key={n.id} type="button" onClick={() => void markRead(n.id)} className={cls}>
                      {body}
                    </button>
                  );
                })
              )}
            </div>
            <Link
              href="/notifications"
              onClick={() => setOpen(false)}
              className="block border-t border-border px-4 py-2.5 text-center text-xs font-medium text-accent transition-colors hover:bg-surface-hover"
            >
              View all notifications
            </Link>
          </div>
        </>
      )}
    </div>
  );
}
