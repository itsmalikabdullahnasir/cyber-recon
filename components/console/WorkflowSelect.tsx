import Link from "next/link";
import { DEFAULT_DEPTH, DEPTHS, type Workflows } from "@/components/console/useWorkflows";

/** The user's own workflows. Lives under "Advanced", because most scans need one of the three choices. */
export function WorkflowSelect({ workflows, value, onChange }: { workflows: Workflows; value: string; onChange: (id: string) => void }) {
  const { custom, failed, registry, reload } = workflows;
  const chosen = DEPTHS.some((depth) => depth.id === value) ? "" : value;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label className="flex min-w-0 flex-col gap-1.5">
        <span className="text-xs text-muted">Your own workflow</span>
        <select value={chosen} onChange={(event) => onChange(event.target.value || DEFAULT_DEPTH)} disabled={!registry} className="field">
          <option value="">{registry || failed ? "None, use the choice above" : "Loading workflows…"}</option>
          {custom.map((workflow) => <option key={workflow.id} value={workflow.id}>{workflow.name}{workflow.full ? " (active, needs permission)" : ""}</option>)}
        </select>
      </label>
      {failed ? (
        <p className="text-xs text-warning">
          The list of workflows did not load. The three choices above still work.{" "}
          <button type="button" onClick={() => void reload()} className="text-accent underline underline-offset-4">Try again</button>
        </p>
      ) : (
        <p className="text-xs text-muted">Pick the exact checks yourself on the <Link href="/pipeline" className="text-accent underline-offset-4 hover:underline">Workflows page</Link>.</p>
      )}
    </div>
  );
}
