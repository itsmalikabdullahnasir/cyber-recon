import type { HostStatus } from "@/lib/types";

const colors: Record<HostStatus, { dot: string; ring: string }> = {
  Live: { dot: "bg-success", ring: "ring-success/25" },
  Down: { dot: "bg-danger", ring: "ring-danger/25" },
  Filtered: { dot: "bg-warning", ring: "ring-warning/25" },
};

export function StatusDot({ status }: { status: HostStatus }) {
  const c = colors[status];
  return (
    <span title={status} className="relative inline-flex h-2.5 w-2.5 flex-shrink-0">
      <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ring-2 ${c.dot} ${c.ring}`} />
    </span>
  );
}
