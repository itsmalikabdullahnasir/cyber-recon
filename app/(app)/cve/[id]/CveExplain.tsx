import { CardHeader } from "@/components/ui/Card";
import { askWorker } from "./ask";

type Explain = { explanation: string | null };

/** A plain-language explanation of the CVE from Gemini (opt-in on the worker). Renders
 * nothing when the feature is off or it gave no answer, so the page is unchanged by default.
 * Only public CVE facts are sent to the model -- no scan data, target, or identity. */
export async function CveExplain({ id }: { id: string }) {
  const answer = await askWorker<Explain>(`/cve/${id}/explain`, 30);
  const text = answer?.explanation?.trim();
  if (!text) return null;
  return (
    <div className="card p-5">
      <CardHeader icon="info" title="In plain language" sub="AI-generated — verify against the public record" />
      <p className="mt-4 whitespace-pre-line text-sm leading-relaxed [overflow-wrap:anywhere]">{text}</p>
    </div>
  );
}
