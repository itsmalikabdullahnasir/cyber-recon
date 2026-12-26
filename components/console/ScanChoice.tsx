import Link from "next/link";
import { useState } from "react";
import { ChecksList } from "@/components/console/ChecksList";
import { DEPTHS, type ScanPlan, type Workflow, type Workflows } from "@/components/console/useWorkflows";
import { Icon, type IconName } from "@/components/ui/Icon";

const FEW = 6;
const count = (n: number) => `${n} ${n === 1 ? "check" : "checks"}`;

/** What a scan does: one of three depths, a workflow of the team, or a ready-made one. All are one group of radio buttons. */
export function ScanChoice({ value, onChange, plan, workflows, fullBlocked, legend, name }: {
  value: string; onChange: (id: string) => void; plan: ScanPlan; workflows: Workflows; legend: React.ReactNode; name: string;
  /** Why active tests cannot run here, if they cannot. */
  fullBlocked?: string;
}) {
  const [all, setAll] = useState(false);
  const { custom, failed, registry, reload } = workflows;
  const own = custom.filter((workflow) => workflow.own);
  const ready = custom.filter((workflow) => !workflow.own);
  // The chosen one always shows, also when it is far down the list.
  const shown = all ? own : own.filter((workflow, i) => i < FEW || workflow.id === value);
  const chosen = custom.find((workflow) => workflow.id === value);

  const tile = (workflow: Workflow) => (
    <Choice
      key={workflow.id} name={name} label={workflow.name} text={workflow.about} meta={count(workflow.checks)} icon="list-checks"
      active={workflow.full} blocked={fullBlocked} checked={value === workflow.id} onPick={() => onChange(workflow.id)}
    />
  );

  return (
    <fieldset className="min-w-0">
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="mt-2 grid gap-2 md:grid-cols-3">
        {DEPTHS.map((depth) => (
          <Choice
            key={depth.id} name={name} label={depth.label} text={depth.text} meta={depth.time} icon="clock"
            active={depth.mode === "full"} blocked={fullBlocked} checked={value === depth.id} onPick={() => onChange(depth.id)}
          />
        ))}
      </div>

      <div className="mt-5 flex flex-wrap items-center justify-between gap-x-4">
        <h3 className="text-[13px] font-medium">Or use one of your workflows</h3>
        <Link href="/pipeline" className="inline-flex min-h-10 items-center gap-1.5 text-[13px] text-accent underline-offset-4 hover:underline"><Icon name="plus" size={14} /> New workflow</Link>
      </div>
      {failed ? (
        <p className="tile px-3.5 py-3 text-xs text-warning">
          The workflows did not load. The three choices above still work.{" "}
          <button type="button" onClick={() => void reload()} className="min-h-8 text-accent underline underline-offset-4">Try again</button>
        </p>
      ) : !registry ? (
        <p role="status" className="tile px-3.5 py-3 text-xs text-muted">Loading your workflows…</p>
      ) : own.length === 0 ? (
        <p className="tile px-3.5 py-3 text-xs text-muted">Nothing saved yet. Make your own set of checks and it shows up here.</p>
      ) : (
        <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-3">{shown.map(tile)}</div>
      )}
      {shown.length < own.length && (
        <button type="button" onClick={() => setAll(true)} className="mt-1 min-h-10 text-[13px] text-accent underline-offset-4 hover:underline">Show all {own.length}</button>
      )}

      {ready.length > 0 && (
        // Opens by itself when the choice is in here, for example after a link from the Workflows page.
        <details className="group mt-2" open={chosen?.own === false || undefined}>
          <summary className="flex min-h-10 w-fit list-none items-center gap-1.5 rounded-lg text-[13px] text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
            <Icon name="chevron-right" size={15} className="shrink-0 transition-transform group-open:rotate-90" />
            <span>{ready.length} ready-made for one job<span className="group-open:hidden">: {ready.slice(0, 3).map((workflow) => workflow.name).join(", ")}{ready.length > 3 && "…"}</span></span>
          </summary>
          <div className="mt-1 grid gap-2 sm:grid-cols-2 md:grid-cols-3">{ready.map(tile)}</div>
        </details>
      )}

      {plan.checks && (
        <div className="mt-3 border-t border-border pt-2">
          <div className="flex flex-wrap items-center gap-x-4 text-[13px]">
            <p className="min-w-0 text-muted [overflow-wrap:anywhere]">Chosen: <b className="font-medium text-foreground">{plan.name}</b></p>
            {chosen?.own && <Link href={`/pipeline?edit=${chosen.id}`} className="inline-flex min-h-10 items-center text-accent underline-offset-4 hover:underline">Change its checks</Link>}
          </div>
          <ChecksList key={plan.id} checks={plan.checks} />
        </div>
      )}
    </fieldset>
  );
}

function Choice({ name, label, text, meta, icon, active, blocked: reason, checked, onPick }: {
  name: string; label: string; text?: string | null; meta: string; icon: IconName;
  active: boolean; blocked?: string; checked: boolean; onPick: () => void;
}) {
  const blocked = active && !!reason;
  return (
    <label
      className={`tile flex min-w-0 gap-3 p-3.5 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent ${
        blocked ? "cursor-not-allowed" : "tile-hover cursor-pointer has-checked:border-accent has-checked:bg-accent/10"
      }`}
    >
      <input type="radio" name={name} checked={checked} disabled={blocked} onChange={onPick} className="mt-0.5 h-4 w-4 shrink-0 outline-none" />
      <span className="flex min-w-0 flex-col">
        <span className={`text-sm font-medium [overflow-wrap:anywhere] ${blocked ? "text-muted" : ""}`}>{label}</span>
        {text && <span className="mt-1 text-xs text-muted [overflow-wrap:anywhere]">{text}</span>}
        <span className="mt-2 flex items-center gap-1.5 text-xs text-muted"><Icon name={icon} size={13} /> {meta}</span>
        {active && (
          <span className="mt-1.5 flex items-start gap-1.5 text-xs text-warning"><Icon name="lock" size={13} className="mt-0.5" /> {reason ?? "You need permission to test"}</span>
        )}
      </span>
    </label>
  );
}
