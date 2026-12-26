import { ToolTags } from "@/components/ToolTags";
import { Icon } from "@/components/ui/Icon";
import { STAGE_ABOUT, STAGE_LABELS, groupStages, stageIcon } from "@/lib/stages";

/** "See the 13 checks": what a scan does, sorted by purpose, closed until someone asks. */
export function ChecksList({ checks }: { checks: string[] }) {
  return (
    <details className="group">
      <summary className="flex min-h-10 w-fit list-none items-center gap-1.5 rounded-lg text-[13px] text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
        <Icon name="chevron-right" size={15} className="transition-transform group-open:rotate-90" /> See the {checks.length} checks
      </summary>
      <div className="tile mt-1 grid gap-x-6 gap-y-5 p-4 sm:grid-cols-2">
        {groupStages(checks).map((group) => (
          <section key={group.id}>
            <h4 className="text-[13px] font-medium">{group.label}</h4>
            <ul className="mt-2 flex flex-col gap-2 text-xs">
              {group.stages.map((id) => (
                <li key={id} className="flex gap-2.5">
                  <Icon name={stageIcon(id)} size={16} className="mt-px text-accent" />
                  <span className="min-w-0">
                    <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5"><span className="text-foreground">{STAGE_LABELS[id] ?? id}</span><ToolTags id={id} /></span>
                    {STAGE_ABOUT[id] && <span className="block text-muted">{STAGE_ABOUT[id]}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </details>
  );
}
