"use client";

import { useCallback, useEffect, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import type { Notification } from "@/lib/types";

/**
 * A person's notifications: live when Realtime delivers them, and checked every
 * minute while the tab is visible in case it does not.
 */
export function useNotifications(userEmail: string, limit: number, channelName: string, initial: Notification[] = []) {
  const [items, setItems] = useState(initial);
  const [unread, setUnread] = useState(() => initial.filter((item) => !item.read).length);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const supabase = createClient();
    const [list, count] = await Promise.all([
      supabase.from("notifications").select("*").eq("user_email", userEmail).order("created_at", { ascending: false }).limit(limit),
      supabase.from("notifications").select("id", { count: "exact", head: true }).eq("user_email", userEmail).eq("read", false),
    ]);
    const problem = list.error ?? count.error;
    if (problem) {
      setError(`Could not load notifications: ${problem.message}`);
      return;
    }
    setItems((list.data ?? []) as Notification[]);
    setUnread(count.count ?? 0);
    setError(null);
  }, [userEmail, limit]);

  useEffect(() => {
    const supabase = createClient();
    let pending: ReturnType<typeof setTimeout> | null = null;
    // A bulk scan can finish many at once, so changes are gathered for a second.
    const soon = (delay = 1000) => {
      pending ??= setTimeout(() => {
        pending = null;
        void load();
      }, delay);
    };
    soon(0);
    const channel = supabase
      .channel(channelName)
      .on("postgres_changes", { event: "*", schema: "public", table: "notifications", filter: `user_email=eq.${userEmail}` }, () => soon())
      .subscribe();
    const visible = () => {
      if (document.visibilityState === "visible") soon();
    };
    const timer = setInterval(visible, 60000);
    document.addEventListener("visibilitychange", visible);
    return () => {
      if (pending) clearTimeout(pending);
      clearInterval(timer);
      document.removeEventListener("visibilitychange", visible);
      void supabase.removeChannel(channel);
    };
  }, [userEmail, channelName, load]);

  /** Marks one notification, or all of them, as read. The list shows what the database really has. */
  async function markRead(id?: string) {
    setItems((current) => current.map((item) => (!id || item.id === id ? { ...item, read: true } : item)));
    const update = createClient().from("notifications").update({ read: true }).eq("user_email", userEmail);
    const { error: problem } = await (id ? update.eq("id", id) : update.eq("read", false));
    await load();
    if (problem) setError(`Could not mark as read: ${problem.message}`);
  }

  return { items, unread, error, markRead, reload: load };
}
