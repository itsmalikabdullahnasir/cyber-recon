"use client";

import { useState } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";

export type Screenshot = {
  id: string; hostname: string; url: string; page_type: "login" | "dashboard" | "public";
  captured_at: string; byte_size: number | null;
};

const KINDS = [
  { id: "all", label: "All" },
  { id: "login", label: "Login" },
  { id: "dashboard", label: "Dashboard" },
  { id: "public", label: "Public" },
] as const;

export function VisualHistory({ rows }: { rows: Screenshot[] }) {
  const [kind, setKind] = useState<(typeof KINDS)[number]["id"]>("all");
  const visible = rows.filter((row) => kind === "all" || row.page_type === kind);

  return (
    <Card>
      <CardHeader
        icon="camera"
        title="Visual history"
        sub="Screenshots are taken only after an approved public HTTP probe"
        action={
          <div className="seg" role="group" aria-label="Filter screenshots by page type">
            {KINDS.map((item) => (
              <button key={item.id} type="button" aria-pressed={kind === item.id} data-active={kind === item.id} onClick={() => setKind(item.id)} className="seg-item">{item.label}</button>
            ))}
          </div>
        }
      />
      {visible.length === 0 ? (
        <Empty icon="camera" className="mt-4" title={rows.length ? `No ${kind} pages captured` : "No captured pages yet"}>
          {rows.length ? "Choose another page type to see the rest." : "Enable screenshots on the VM to build history."}
        </Empty>
      ) : (
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {visible.slice(0, 12).map((row) => (
            <a key={row.id} href={`/api/screenshots/${row.id}`} target="_blank" className="tile tile-hover overflow-hidden">
              <img src={`/api/screenshots/${row.id}`} alt={`Screenshot of ${row.hostname}`} className="h-32 w-full object-cover object-top" />
              <span className="block border-t border-border px-3 py-2.5">
                <span className="block truncate font-mono text-[13px]">{row.hostname}</span>
                <span className="mt-0.5 block text-xs text-muted"><span className="capitalize">{row.page_type}</span> · <LocalTime value={row.captured_at} /></span>
              </span>
            </a>
          ))}
        </div>
      )}
    </Card>
  );
}
