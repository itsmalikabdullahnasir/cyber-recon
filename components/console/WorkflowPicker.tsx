import { Icon, type IconName } from "@/components/ui/Icon";
import type { ModuleRegistry, PipelineProfile } from "@/lib/types";

export type ScanMode = "passive" | "full";

const MODES: { id: ScanMode; label: string; risk: string; tone: string; icon: IconName; text: string }[] = [
  { id: "passive", label: "Passive", risk: "Low risk", tone: "text-success", icon: "eye", text: "Reads public records and visits web pages. Safe on any target." },
  { id: "full", label: "Full", risk: "High risk", tone: "text-danger", icon: "activity", text: "Adds active tests for ports, folders and known flaws. Allowlist only." },
];

/** Built-in workflows, then saved ones, sorted into the two modes. One active module makes a workflow "full". */
function workflowsByMode(registry: ModuleRegistry | null, saved: PipelineProfile[]) {
  const active = new Set((registry?.modules ?? []).filter((module) => module.tier === "active").map((module) => module.id));
  const all = [
    ...Object.entries(registry?.profiles ?? {}).map(([key, profile]) => ({ id: `builtin:${key}`, name: profile.name, modules: profile.modules })),
    ...saved.map((profile) => ({ id: profile.id, name: profile.name, modules: profile.modules.filter((module) => module.enabled).map((module) => module.id) })),
  ];
  const isFull = (workflow: { modules: string[] }) => workflow.modules.some((id) => active.has(id));
  return { passive: all.filter((workflow) => !isFull(workflow)), full: all.filter(isFull) };
}

type Props = { registry: ModuleRegistry | null; saved: PipelineProfile[]; mode: ScanMode; onChange: (workflowId: string) => void };

/** The mode follows from the workflow, so picking a mode picks the first workflow of that kind. */
export function ModeChoice({ registry, saved, mode, onChange }: Props) {
  const workflows = workflowsByMode(registry, saved);
  return (
    <div role="group" aria-label="Scan mode" className="grid gap-2 sm:grid-cols-2">
      {MODES.map((item) => {
        const chosen = item.id === mode;
        return (
          <button
            key={item.id}
            type="button"
            aria-pressed={chosen}
            disabled={!chosen && workflows[item.id].length === 0}
            onClick={() => { if (!chosen) onChange(workflows[item.id][0].id); }}
            className={`tile tile-hover flex items-start gap-3 p-3.5 text-left ${chosen ? "border-accent bg-accent/10" : ""}`}
          >
            <Icon name={item.icon} size={18} className={`mt-0.5 ${chosen ? "text-accent" : "text-muted"}`} />
            <span className="min-w-0 flex-1">
              <span className="flex items-baseline justify-between gap-2">
                <span className="text-sm font-medium">{item.label}</span>
                <span className={`text-xs ${item.tone}`}>{item.risk}</span>
              </span>
              <span className="mt-1 block text-xs text-muted">{item.text}</span>
            </span>
          </button>
        );
      })}
    </div>
  );
}

export function WorkflowSelect({ registry, saved, value, onChange }: Omit<Props, "mode"> & { value: string }) {
  const workflows = workflowsByMode(registry, saved);
  return (
    <select value={value} onChange={(event) => onChange(event.target.value)} className="field">
      {!registry && <option value={value}>Loading workflows…</option>}
      {MODES.map((item) => workflows[item.id].length > 0 && (
        <optgroup key={item.id} label={`${item.label}, ${item.risk.toLowerCase()}`}>
          {workflows[item.id].map((workflow) => <option key={workflow.id} value={workflow.id}>{workflow.name}</option>)}
        </optgroup>
      ))}
    </select>
  );
}
