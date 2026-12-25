import { TimeAgo } from "@/components/LocalTime";
import { Icon } from "@/components/ui/Icon";

/** From get_worker_status(): what the worker last wrote about itself. */
export type WorkerStatusRow = {
  online: boolean;
  last_seen: string | null;
  info: { disk_free_bytes?: number; disk_total_bytes?: number; cve_age_hours?: number | null; running?: number } | null;
};

/** One plain answer to "is the server fine?", and what to do when it is not. */
export function ServerAlarms({ status, error }: { status: WorkerStatusRow | null; error: string | null }) {
  const info = status?.info ?? {};
  const alarms: { title: string; todo: string }[] = [];
  if (status && !status.online) {
    alarms.push({ title: "The worker has stopped reporting", todo: "Scans wait until it is back. Sign in to the server over SSH and run: sudo systemctl restart recon-worker" });
  }
  if (info.disk_free_bytes !== undefined && info.disk_total_bytes && info.disk_free_bytes / info.disk_total_bytes < 0.15) {
    alarms.push({ title: "The server disk is almost full", todo: "Old scan files are removed every hour. If this stays, clear old logs or make the disk bigger." });
  }
  if (typeof info.cve_age_hours === "number" && info.cve_age_hours > 48) {
    alarms.push({ title: "The list of known flaws is out of date", todo: "It should refresh every day. On the server, run: sudo systemctl start cve-sync" });
  }

  if (error || !status) {
    return <p role="status" className="rounded-2xl border border-warning/35 bg-warning/10 px-4 py-3 text-sm">Could not read the server status{error ? `: ${error}` : ""}. Reload the page to try again.</p>;
  }
  if (!alarms.length) {
    return (
      <p role="status" className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-2xl border border-success/35 bg-success/10 px-4 py-3 text-sm">
        <Icon name="check" size={16} className="text-success" /> <span className="font-medium">All good.</span>
        {status.last_seen && <span className="text-muted">The worker last reported <TimeAgo value={status.last_seen} />.</span>}
      </p>
    );
  }
  return (
    <ul className="flex flex-col gap-2" aria-label="Problems">
      {alarms.map((alarm) => (
        <li key={alarm.title} className="rounded-2xl border border-danger/35 bg-danger/10 px-4 py-3 text-sm">
          <p className="font-medium text-danger">{alarm.title}</p>
          <p className="mt-0.5 text-muted [overflow-wrap:anywhere]">{alarm.todo}</p>
        </li>
      ))}
    </ul>
  );
}
