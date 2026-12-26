import Link from "next/link";
import { TimeAgo } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader, Empty, ViewAll } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import { SEVERITY_CHIP } from "@/lib/severity";
import type { AttentionFinding } from "@/lib/attention";
import { SEVERITY_ORDER } from "@/lib/types";

/** The same problem on several hosts is one row here. */
function worst(findings: AttentionFinding[]) {
  const groups = new Map<string, { finding: AttentionFinding; count: number }>();
  for (const finding of findings) {
    const id = `${finding.severity} ${finding.title}`;
    const group = groups.get(id);
    if (!group) groups.set(id, { finding, count: 1 });
    else {
      group.count++;
      if (finding.created_at > group.finding.created_at) group.finding = finding;
    }
  }
  return [...groups.values()].sort((a, b) =>
    SEVERITY_ORDER[b.finding.severity] - SEVERITY_ORDER[a.finding.severity] || b.finding.created_at.localeCompare(a.finding.created_at));
}

const icon = (finding: AttentionFinding): IconName =>
  finding.cve_id ? "shield-alert" : /tls|ssl|certificate/i.test(finding.title) ? "lock" : /file|director|path|\.env/i.test(finding.title) ? "file-warning" : /cors|header|cookie/i.test(finding.title) ? "globe" : "findings";

export function TopFindings({ findings, nameById, order, className = "" }: { findings: AttentionFinding[]; nameById: Map<string, string>; order: number; className?: string }) {
  const rows = worst(findings).slice(0, 5);
  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader icon="findings" title="Look at these first" sub="The worst open problems across all targets" action={<ViewAll href="/findings" />} />
      {rows.length === 0 ? (
        <Empty icon="shield" className="mt-4 flex-1" title="Nothing serious is open">New critical and high findings show up here.</Empty>
      ) : (
        <ul className="mt-3 divide-y divide-border">
          {rows.map(({ finding, count }) => (
            <li key={finding.id}>
              <Link href={`/findings?q=${encodeURIComponent(finding.cve_id ?? finding.title)}`} className="-mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5 transition-colors hover:bg-tint">
                <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${SEVERITY_CHIP[finding.severity]}`}><Icon name={icon(finding)} size={18} /></span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{finding.title}</span>
                  <span className="block truncate text-xs text-muted">
                    {count > 1 ? `Seen ${count} times · ` : nameById.has(finding.target_id) ? `${nameById.get(finding.target_id)} · ` : ""}<TimeAgo value={finding.created_at} />
                  </span>
                </span>
                <SeverityBadge value={finding.severity} />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
