import { SeverityBadge } from "@/components/SeverityBadge";
import type { Likelihood } from "@/lib/types";

/** Host risk uses the same words and colours as finding severity. */
export function LikelihoodBadge({ value }: { value: Likelihood }) {
  return <SeverityBadge value={value} />;
}
