import { Icon } from "@/components/ui/Icon";
import type { Scope } from "@/lib/types";

export function ScopeBanner({ scope }: { scope: Scope }) {
  if (scope === "In Scope") return null;

  return (
    <div role="note" className="card flex items-center gap-3 border-danger/45 bg-danger/12 px-5 py-3.5 text-sm font-medium text-danger">
      <Icon name="findings" size={18} />
      Out of scope: do not test or interact with this target.
    </div>
  );
}
