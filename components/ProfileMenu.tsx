"use client";

import { useEffect, useRef, useState } from "react";
import { UserAvatar } from "@/components/UserAvatar";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Icon } from "@/components/ui/Icon";
import { signOut } from "@/app/actions";

// The nav user pill — click to open a profile card with a big animated
// blobatar, the signed-in user, a theme toggle and sign-out.
export function ProfileMenu({ userEmail, name }: { userEmail: string; name: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, []);

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-label="Your account"
        className="btn min-w-0 justify-start py-1 pl-1.5 pr-3"
      >
        <UserAvatar name={userEmail || "user"} size={28} animated />
        <span className="hidden sm:block">{name}</span>
        <Icon name="chevron-down" size={14} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div className="card animate-fade-in absolute right-0 top-full z-50 mt-2 w-64 overflow-hidden">
          <div className="card-glow relative flex flex-col items-center gap-2 p-5">
            <div className="relative">
              <UserAvatar name={userEmail || "user"} size={64} animated />
            </div>
            <div className="relative text-center">
              <p className="card-title">{name}</p>
              <p className="max-w-[200px] truncate text-xs text-muted-dim">{userEmail}</p>
            </div>
          </div>

          <div className="flex items-center justify-between border-t border-border px-4 py-2.5">
            <span className="text-xs text-muted">Theme</span>
            <ThemeToggle />
          </div>

          <form action={signOut} className="border-t border-border">
            <button
              type="submit"
              className="flex w-full items-center gap-2 px-4 py-2.5 text-left text-xs text-rose-300 transition-colors hover:bg-rose-500/10"
            >
              <Icon name="logout" size={15} />
              Sign out
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
