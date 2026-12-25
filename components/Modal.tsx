"use client";

import { useEffect, useRef, type ReactNode } from "react";

// Shared modal shell for the app's popup cards (host detail, scan detail, …):
// click-outside / Esc to close, body scroll lock, and focus restored to
// whatever was focused before it opened. Keep ALL modal styling here — do not
// fork a second modal system.
export function Modal({
  onClose,
  ariaLabel,
  children,
}: {
  onClose: () => void;
  ariaLabel: string;
  children: ReactNode;
}) {
  const prevFocus = useRef<HTMLElement | null>(null);
  // Kept in a ref: parents pass a new function on every render, and focus must not jump each time.
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });

  useEffect(() => {
    prevFocus.current = (document.activeElement as HTMLElement) ?? null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close.current();
    };
    document.addEventListener("keydown", onKey);
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = "";
      prevFocus.current?.focus?.();
    };
  }, []);

  return (
    <div
      onClick={(e) => {
        e.stopPropagation();
        onClose();
      }}
      className="fixed inset-0 z-[70] flex items-start justify-center overflow-y-auto bg-black/60 p-4 backdrop-blur-sm sm:p-8"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        onClick={(e) => e.stopPropagation()}
        className="card animate-fade-in my-auto w-full max-w-3xl overflow-hidden border-border-strong"
      >
        {children}
      </div>
    </div>
  );
}
