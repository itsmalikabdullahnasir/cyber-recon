"use client";

import { useEffect, useRef, useState } from "react";
import { Icon } from "@/components/ui/Icon";

export type ExportScope = "selected" | "page" | "all";
export type ExportFormat = "csv" | "json";

/** `exported` counts the findings fetched so far while everything that matches is exported, else null. */
export function ExportMenu({ selected, onPage, total, loading, exported, onExport }: {
  selected: number; onPage: number; total: number; loading: boolean; exported: number | null;
  onExport: (scope: ExportScope, format: ExportFormat) => void;
}) {
  const [open, setOpen] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointer = (event: MouseEvent) => {
      if (!wrapper.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setOpen(false);
      trigger.current?.focus();
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const scopes: { id: ExportScope; label: string; count: number; disabled: boolean }[] = [
    { id: "selected", label: "Selected", count: selected, disabled: !selected },
    { id: "page", label: "This page", count: onPage, disabled: !onPage },
    { id: "all", label: "All that match", count: total, disabled: loading || exported !== null },
  ];

  return (
    // The menu is placed under the whole card header, so it fits on a phone too.
    <div ref={wrapper}>
      <button ref={trigger} type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="btn btn-sm tabular-nums">
        <Icon name="download" size={14} className={exported === null ? "" : "animate-pulse text-accent"} />
        <span aria-live="polite">{exported === null ? "Export" : `Exporting ${exported.toLocaleString()} of ${total.toLocaleString()}`}</span>
        <Icon name="chevron-down" size={13} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <ul
          aria-label="Export findings"
          className="animate-fade-in absolute right-0 top-full z-20 mt-2 w-[300px] max-w-full divide-y divide-border rounded-2xl border border-border-strong bg-surface-raised px-4 py-1 shadow-xl"
        >
          {scopes.map((scope) => (
            <li key={scope.id} className="flex items-center gap-2 py-2.5">
              <span className="min-w-0 flex-1">
                <span className="block text-[13px] font-medium">{scope.label}</span>
                <span className="block text-xs tabular-nums text-muted">{scope.count.toLocaleString()} {scope.count === 1 ? "finding" : "findings"}</span>
              </span>
              {(["csv", "json"] as const).map((format) => (
                <button
                  key={format}
                  type="button"
                  disabled={scope.disabled}
                  aria-label={`${scope.label}, ${format.toUpperCase()}`}
                  onClick={() => {
                    setOpen(false);
                    trigger.current?.focus();
                    onExport(scope.id, format);
                  }}
                  className="btn btn-sm"
                >
                  {format.toUpperCase()}
                </button>
              ))}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
