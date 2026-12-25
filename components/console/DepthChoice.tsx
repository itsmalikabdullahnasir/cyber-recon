import { DEPTHS } from "@/components/console/useWorkflows";
import { Icon } from "@/components/ui/Icon";

/** Quick look, Safe check or Full test. Nothing is ticked while a custom workflow is chosen. */
export function DepthChoice({ value, onChange, fullBlocked, legend, name }: {
  value: string; onChange: (id: string) => void; legend: React.ReactNode; name: string;
  /** Why active tests cannot run here, if they cannot. */
  fullBlocked?: string;
}) {
  return (
    <fieldset className="min-w-0">
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="mt-2 grid gap-2 md:grid-cols-3">
        {DEPTHS.map((depth) => {
          const blocked = depth.mode === "full" && !!fullBlocked;
          return (
            <label
              key={depth.id}
              className={`tile flex min-w-0 gap-3 p-3.5 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent ${
                blocked ? "cursor-not-allowed" : "tile-hover cursor-pointer has-checked:border-accent has-checked:bg-accent/10"
              }`}
            >
              <input type="radio" name={name} checked={value === depth.id} disabled={blocked} onChange={() => onChange(depth.id)} className="mt-0.5 h-4 w-4 shrink-0 outline-none" />
              <span className="flex min-w-0 flex-col">
                <span className={`text-sm font-medium ${blocked ? "text-muted" : ""}`}>{depth.label}</span>
                <span className="mt-1 text-xs text-muted">{depth.text}</span>
                <span className="mt-2 flex items-center gap-1.5 text-xs text-muted"><Icon name="clock" size={13} /> {depth.time}</span>
                {depth.mode === "full" && (
                  <span className="mt-1.5 flex items-start gap-1.5 text-xs text-warning"><Icon name="lock" size={13} className="mt-0.5" /> {fullBlocked ?? "You need permission to test"}</span>
                )}
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
