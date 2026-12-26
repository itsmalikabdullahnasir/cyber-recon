import { TimeAgo } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import type { Activity } from "@/lib/types";

export function ActivityFeed({ activities, order, className = "" }: { activities: Activity[]; order: number; className?: string }) {
  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader icon="history" title="Activity" action={<span className="text-xs text-muted">{activities.length} latest</span>} />
      {activities.length === 0 ? (
        <p className="m-auto py-10 text-sm text-muted">Nothing has happened yet.</p>
      ) : (
        <ul className="-mr-2 mt-4 flex max-h-[318px] flex-col gap-3.5 overflow-y-auto pr-2" tabIndex={0} aria-label="Latest activity">
          {activities.map((activity) => (
            <li key={activity.id} className="flex gap-3">
              <span className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
              <div className="min-w-0 flex-1">
                <p className="flex justify-between gap-3 text-[13px]">
                  <span className="min-w-0"><span className="font-medium">{activity.user_name ?? "system"}</span> <span className="text-muted">{activity.action}</span></span>
                  <span className="shrink-0 text-xs text-muted-dim"><TimeAgo value={activity.created_at} /></span>
                </p>
                {activity.detail && <p className="mt-0.5 truncate text-xs text-muted" title={activity.detail}>{activity.detail}</p>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
