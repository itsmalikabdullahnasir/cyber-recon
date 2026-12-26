import { redirect } from "next/navigation";
import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { TeamCard, type Member } from "@/components/TeamCard";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export const dynamic = "force-dynamic";

/** "scan_batch_requested" becomes "Scan batch requested". */
const words = (value: string) => value.replaceAll("_", " ").replace(/^./, (first) => first.toUpperCase());

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function short(value: unknown): string {
  if (value === null || value === undefined || value === "") return "none";
  if (Array.isArray(value)) return `${value.length} ${value.length === 1 ? "entry" : "entries"}`;
  if (typeof value === "object") return JSON.stringify(value);
  return UUID.test(String(value)) ? String(value).slice(0, 8) : String(value);
}

/** The metadata as short "key: value" pairs. The full JSON is in the tooltip. */
function Details({ metadata }: { metadata: Record<string, unknown> | null }) {
  const pairs = Object.entries(metadata ?? {});
  if (pairs.length === 0) return <span className="text-muted-dim">—</span>;
  return (
    <span title={JSON.stringify(metadata, null, 2)} className="flex flex-wrap gap-x-4 gap-y-1">
      {pairs.map(([key, value]) => (
        <span key={key} className="max-w-72 truncate">
          <span className="text-muted-dim">{key.replaceAll("_", " ")}:</span>{" "}
          {key.endsWith("_at") && typeof value === "string" ? <LocalTime value={value} /> : short(value)}
        </span>
      ))}
    </span>
  );
}

export default async function AuditPage() {
  const supabase = await createClient();
  const user = await getUser();
  if (!user) redirect("/login");

  const [{ data: logs, error }, members] = await Promise.all([
    supabase
      .from("audit_logs")
      .select("id, actor_email, action, target_id, metadata, created_at")
      .order("created_at", { ascending: false })
      .limit(200),
    supabase.rpc("get_members"),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <TeamCard members={(members.data as Member[] | null) ?? []} error={members.error?.message ?? null} />

      <Card>
        <CardHeader icon="history" title="What happened" sub="Newest first" action={<span className="text-xs text-muted">Latest {logs?.length ?? 0}</span>} />
        {error ? (
          <p role="alert" className="mt-4 text-sm text-danger">Could not load the activity list: {error.message}. Reload the page to try again.</p>
        ) : !logs?.length ? (
          <Empty icon="history" className="mt-4" title="No events yet">What your team starts, stops or changes is listed here.</Empty>
        ) : (
          <div className="mt-3 overflow-x-auto">
            {/* On a phone each row becomes a small block, so nothing hides behind a sideways scroll. */}
            <table className="w-full text-left text-[13px] max-md:block md:min-w-[920px]">
              <thead className="text-xs text-muted max-md:sr-only">
                <tr>
                  <th scope="col" className="w-[180px] py-2 pr-4 font-normal">Time</th>
                  <th scope="col" className="w-[190px] py-2 pr-4 font-normal">Action</th>
                  <th scope="col" className="w-[220px] py-2 pr-4 font-normal">Who</th>
                  <th scope="col" className="py-2 font-normal">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border border-t border-border max-md:block">
                {logs.map((log) => (
                  <tr key={log.id} className="align-top transition-colors hover:bg-tint max-md:flex max-md:flex-col max-md:gap-1 max-md:py-3">
                    <td className="whitespace-nowrap text-xs leading-5 text-muted max-md:order-1 md:py-2.5 md:pr-4"><LocalTime value={log.created_at} /></td>
                    <td className="font-medium md:py-2.5 md:pr-4" title={log.action}>{words(log.action)}</td>
                    <td className="break-words text-muted md:py-2.5 md:pr-4">{log.actor_email ?? "—"}</td>
                    <td className="text-xs leading-5 md:py-2.5"><Details metadata={log.metadata} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
