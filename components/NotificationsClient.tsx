"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import type { Notification } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { notifIcon, cleanTitle } from "@/components/NotificationBell";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

export function NotificationsClient({
  userEmail,
  initial,
}: {
  userEmail: string;
  initial: Notification[];
}) {
  const [items, setItems] = useState<Notification[]>(initial);
  const [tab, setTab] = useState<"all" | "unread">("all");
  const hydrated = useHydrated();

  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel("notif-page")
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "notifications", filter: `user_email=eq.${userEmail}` },
        (payload) => {
          if (payload.eventType === "INSERT") {
            setItems((prev) => [payload.new as Notification, ...prev]);
          } else if (payload.eventType === "UPDATE") {
            setItems((prev) => prev.map((n) => (n.id === (payload.new as Notification).id ? (payload.new as Notification) : n)));
          }
        },
      )
      .subscribe();
    return () => {
      supabase.removeChannel(channel);
    };
  }, [userEmail]);

  const unread = items.filter((n) => !n.read).length;
  const shown = tab === "unread" ? items.filter((n) => !n.read) : items;

  // Group by calendar day for a tidy timeline.
  const groups = useMemo(() => {
    const map = new Map<string, Notification[]>();
    for (const n of shown) {
      const key = dayLabel(n.created_at, hydrated);
      map.set(key, [...(map.get(key) ?? []), n]);
    }
    return Array.from(map.entries());
  }, [shown, hydrated]);

  async function markAllRead() {
    const supabase = createClient();
    setItems((prev) => prev.map((n) => ({ ...n, read: true })));
    await supabase.from("notifications").update({ read: true }).eq("user_email", userEmail).eq("read", false);
  }

  async function markRead(id: string) {
    const supabase = createClient();
    setItems((prev) => prev.map((n) => (n.id === id ? { ...n, read: true } : n)));
    await supabase.from("notifications").update({ read: true }).eq("id", id);
  }

  return (
    <Card className="mx-auto w-full max-w-[820px]">
      <CardHeader
        icon="bell"
        title="Scan updates"
        sub={unread > 0 ? `${unread} unread` : "All read"}
        action={unread > 0 && <button type="button" onClick={markAllRead} className="btn btn-sm"><Icon name="check" size={14} /> Mark all read</button>}
      />
      <div className="seg mt-4" role="group" aria-label="Filter notifications">
        {(["all", "unread"] as const).map((id) => {
          const count = id === "all" ? items.length : unread;
          return (
            <button key={id} type="button" aria-pressed={tab === id} data-active={tab === id} onClick={() => setTab(id)} className="seg-item">
              {id === "all" ? "All" : "Unread"} {count > 0 && <span className="text-xs tabular-nums text-muted">{count}</span>}
            </button>
          );
        })}
      </div>

      {shown.length === 0 ? (
        <Empty icon="bell" className="mt-4" title={tab === "unread" ? "No unread notifications" : "No notifications yet"}>
          Each scan sends one update here when it finishes.
        </Empty>
      ) : (
        groups.map(([day, list]) => (
          <section key={day} className="mt-5">
            <h3 className="text-xs text-muted">{day}</h3>
            <ul className="mt-1.5 divide-y divide-border">
              {list.map((n) => <li key={n.id}><Row item={n} onRead={() => markRead(n.id)} /></li>)}
            </ul>
          </section>
        ))
      )}
    </Card>
  );
}

const TILE: Record<string, string> = {
  "text-success": "border-success/25 bg-success/10",
  "text-danger": "border-danger/25 bg-danger/10",
  "text-warning": "border-warning/25 bg-warning/10",
  "text-accent": "border-border-strong bg-tint-strong",
};

function Row({ item, onRead }: { item: Notification; onRead: () => void }) {
  const { icon, tint } = notifIcon(item.title);
  const body = (
    <>
      <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${tint} ${TILE[tint] ?? ""}`}><Icon name={icon} size={17} strokeWidth={2} /></span>
      <span className="min-w-0 flex-1">
        <span className={`flex items-center gap-2 text-sm ${item.read ? "text-muted" : "font-medium"}`}>
          <span className="min-w-0 break-words">{cleanTitle(item.title)}</span>
          {!item.read && <span role="img" aria-label="Unread" title="Unread" className="h-2 w-2 shrink-0 rounded-full bg-accent" />}
        </span>
        <span className="mt-0.5 block text-xs text-muted">{item.message}</span>
        <span className="mt-0.5 block text-xs text-muted-dim sm:hidden"><LocalTime value={item.created_at} /></span>
      </span>
      <span className="shrink-0 text-xs text-muted-dim max-sm:hidden"><LocalTime value={item.created_at} /></span>
      {/* Rows without a target keep the space, so the times line up. */}
      <Icon name="chevron-right" size={15} className={item.target_id ? "text-muted-dim" : "invisible"} />
    </>
  );
  const cls = "-mx-2 flex w-[calc(100%+1rem)] items-center gap-3 rounded-xl px-2 py-2.5 text-left transition-colors hover:bg-tint";
  return item.target_id
    ? <Link href={`/targets/${item.target_id}`} onClick={onRead} className={cls}>{body}</Link>
    : <button type="button" onClick={onRead} className={cls}>{body}</button>;
}

function dayLabel(iso: string, hydrated: boolean): string {
  // The server knows neither the viewer's language nor their "today".
  if (!hydrated) return new Date(iso).toLocaleDateString("en-GB", { month: "long", day: "numeric", timeZone: "UTC" });
  const d = new Date(iso);
  d.setHours(0, 0, 0, 0);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const diff = Math.round((today.getTime() - d.getTime()) / 86400000);
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  if (diff < 7) return `${diff} days ago`;
  return new Date(iso).toLocaleDateString(undefined, { month: "long", day: "numeric" });
}
