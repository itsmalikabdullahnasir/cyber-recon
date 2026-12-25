import { LocalTime } from "@/components/LocalTime";
import { Icon } from "@/components/ui/Icon";

/** When the page last got new data, or why it could not, and a way to get it now. */
export function RefreshStatus({ error, lastUpdated, refreshing, onRefresh, buttonClass = "" }: {
  error: string | null; lastUpdated: string | null; refreshing: boolean; onRefresh: () => void; buttonClass?: string;
}) {
  return (
    <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-2 text-xs">
      <p role="status" className={error ? "text-danger" : "text-muted"}>
        {error ? `Could not refresh: ${error}` : lastUpdated ? <>Updated at <LocalTime value={lastUpdated} show="time" /></> : "Updates by itself while scans run"}
      </p>
      <button type="button" onClick={onRefresh} disabled={refreshing} className={`btn btn-sm ${buttonClass}`}>
        <Icon name="refresh" size={13} className={refreshing ? "animate-spin" : ""} /> {refreshing ? "Refreshing" : "Refresh"}
      </button>
    </div>
  );
}
