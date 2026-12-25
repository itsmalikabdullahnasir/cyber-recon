"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import type { Notification } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { LocalTime } from "@/components/LocalTime";
import { Icon, type IconName } from "@/components/ui/Icon";

// The worker says how a scan went in the title; show that as an icon.
export function notifIcon(title: string): { icon: IconName; tint: string } {
  if (title.includes("✅") || /complete|finished|done/i.test(title)) return { icon: "check", tint: "text-success" };
  if (title.includes("❌") || /fail|error/i.test(title)) return { icon: "x", tint: "text-danger" };
  if (title.includes("🛰️") || /start|running|queued/i.test(title)) return { icon: "play", tint: "text-warning" };
  return { icon: "bell", tint: "text-accent" };
}

export function cleanTitle(title: string): string {
  return title.replace(/^[^\w]+/, "").trim() || title;
}

export function NotificationBell({ userEmail }: { userEmail: string }) {
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [open, setOpen] = useState(false);
  const unreadCount = notifications.filter((n) => !n.read).length;

  useEffect(() => {
    const supabase = createClient();
    supabase
      .from("notifications")
      .select("*")
      .eq("user_email", userEmail)
      .order("created_at", { ascending: false })
      .limit(30)
      .then(({ data }) => {
        if (data) setNotifications(data);
      });

    const channel = supabase
      .channel("notif-bell")
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "notifications", filter: `user_email=eq.${userEmail}` },
        (payload) => {
          if (payload.eventType === "INSERT") {
            setNotifications((prev) => [payload.new as Notification, ...prev].slice(0, 50));
          } else if (payload.eventType === "UPDATE") {
            setNotifications((prev) => prev.map((n) => (n.id === (payload.new as Notification).id ? (payload.new as Notification) : n)));
          }
        },
      )
      .subscribe();
    return () => {
      supabase.removeChannel(channel);
    };
  }, [userEmail]);

  async function markAllRead() {
    const supabase = createClient();
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    await supabase.from("notifications").update({ read: true }).eq("user_email", userEmail).eq("read", false);
  }

  async function markRead(id: string) {
    const supabase = createClient();
    setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, read: true } : n)));
    await supabase.from("notifications").update({ read: true }).eq("id", id);
  }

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
                <button onClick={markAllRead} className="text-[11px] text-accent hover:text-accent-dim">
                  Mark all read
                </button>
              )}
            </div>
            <div className="max-h-[360px] overflow-y-auto">
              {notifications.length === 0 ? (
                <div className="px-4 py-12 text-center text-xs text-muted-dim">
                  <Icon name="bell" size={24} className="mx-auto mb-2" />
                  You&apos;re all caught up
                </div>
              ) : (
                notifications.slice(0, 15).map((n) => {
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
                    <Link key={n.id} href={`/targets/${n.target_id}`} onClick={() => markRead(n.id)} className={cls}>
                      {body}
                    </Link>
                  ) : (
                    <button key={n.id} onClick={() => markRead(n.id)} className={cls}>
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
              View all notifications →
            </Link>
          </div>
        </>
      )}
    </div>
  );
}
