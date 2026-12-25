import type { Severity } from "@/lib/types";
import { SEVERITY_CHIP, SEVERITY_DOT } from "@/lib/severity";

export function SeverityBadge({ value, className = "" }: { value: Severity; className?: string }) {
  return (
    <span className={`badge ${SEVERITY_CHIP[value]} ${className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[value]}`} />
      {value}
    </span>
  );
}
