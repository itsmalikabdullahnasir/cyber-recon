import Link from "next/link";
import { DEFAULT_DEPTH, DEPTHS, type Workflows } from "@/components/console/useWorkflows";

/** Ready-made and own workflows. Lives under "Advanced", because most scans need one of the three choices. */
export function WorkflowSelect({ workflows, value, onChange }: { workflows: Workflows; value: string; onChange: (id: string) => void }) {
  const { custom, failed, registry, reload } = workflows;
  const group = (own: boolean) => custom.filter((workflow) => workflow.own === own)
    .map((workflow) => <option key={workflow.id} value={workflow.id}>{workflow.name}{workflow.full ? " (active, needs permission)" : ""}</option>);
  const about = custom.find((workflow) => workflow.id === value)?.about;
  const chosen = DEPTHS.some((depth) => depth.id === value) ? "" : value;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label className="flex min-w-0 flex-col gap-1.5">
        <span className="text-xs text-muted">Workflow</span>
        <select value={chosen} onChange={(event) => onChange(event.target.value || DEFAULT_DEPTH)} disabled={!registry} className="field">
          <option value="">{registry || failed ? "None, use the choice above" : "Loading workflows…"}</option>
          <optgroup label="Ready-made">{group(false)}</optgroup>
          {custom.some((workflow) => workflow.own) && <optgroup label="Saved by your team">{group(true)}</optgroup>}
        </select>
      </label>
      {failed ? (
        <p className="text-xs text-warning">
          The list of workflows did not load. The three choices above still work.{" "}
          <button type="button" onClick={() => void reload()} className="text-accent underline underline-offset-4">Try again</button>
        </p>
      ) : (
        <p className="text-xs text-muted">{about && `${about} `}Pick the exact checks yourself on the <Link href="/pipeline" className="text-accent underline-offset-4 hover:underline">Workflows page</Link>.</p>
      )}
    </div>
  );
}
