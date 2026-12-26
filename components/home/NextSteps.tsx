"use client";

import Link from "next/link";
import { useHydrated } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import type { Attention } from "@/lib/attention";
import type { QueueCounts } from "@/lib/dashboardShape";
import type { Scan } from "@/lib/types";
import { useWorkerHealth } from "@/lib/useWorkerHealth";

type Step = { icon: IconName; tone: string; title: string; why: string; href: string; action: string };
const DAY = 86_400_000;

/** At most three things worth doing now, most important first. */
function stepsFor(attention: Attention, scans: Scan[], queue: QueueCounts, workerDown: boolean): Step[] {
  const steps: Step[] = [];
  const recent = (scan: Scan) => Date.now() - Date.parse(scan.finished_at ?? scan.created_at) < DAY;
  if (workerDown) {
    steps.push({
      icon: "server", tone: "text-danger", title: "The scan server is not answering", href: "/operations", action: "Check it",
      why: queue.queued ? `${queue.queued.toLocaleString()} scans are waiting for it` : "New scans wait until it is back",
    });
  }
  if (attention.count) {
    const worst = attention.findings[0];
    steps.push({
      icon: "findings", tone: "text-danger", href: "/findings", action: "Review", why: worst ? `Worst first: ${worst.title}` : "Critical and high, not handled yet",
      title: attention.count === 1 ? "Look at 1 serious finding" : `Look at ${attention.count.toLocaleString()} serious findings`,
    });
  }
  const failed = scans.filter((scan) => scan.status === "failed" && !/cancel|stopped/i.test(scan.error ?? "") && recent(scan));
  if (failed.length) {
    steps.push({
      icon: "refresh", tone: "text-warning", action: "Open", why: `${failed[0].input}: ${failed[0].error ?? "no reason was recorded"}`,
      title: failed.length === 1 ? "1 scan failed today" : `${failed.length} scans failed today`,
      href: failed.length === 1 ? `/scans/${failed[0].id}` : "/scans",
    });
  }
  const done = scans.find((scan) => scan.status === "done" && recent(scan));
  if (done) steps.push({ icon: "check", tone: "text-success", title: "See what the last scan found", why: done.input, href: `/scans/${done.id}`, action: "Open" });
  return steps.slice(0, 3);
}

export function NextSteps({ attention, scans, queue, order }: { attention: Attention; scans: Scan[]; queue: QueueCounts; order: number }) {
  const worker = useWorkerHealth();
  // "Today" depends on the clock, which differs between the server and the browser.
  const hydrated = useHydrated();
  const steps = hydrated ? stepsFor(attention, scans, queue, worker !== null && !worker.ok) : null;
  return (
    <Card order={order} className="flex flex-col">
      <CardHeader icon="list-checks" title="What to do next" />
      {steps === null ? (
        <div className="mt-3 flex flex-col gap-2" aria-hidden>{[0, 1].map((row) => <div key={row} className="tile shimmer h-14" />)}</div>
      ) : steps.length === 0 ? (
        <p className="m-auto max-w-xs py-8 text-center text-sm text-muted">
          {scans.length ? "Nothing needs you right now." : "Start with a Safe check of a site you know. The results show up on this page."}
        </p>
      ) : (
        <ul className="mt-3 flex flex-col gap-2">
          {steps.map((step) => (
            <li key={step.title}>
              <Link href={step.href} className="tile tile-hover flex min-h-14 items-center gap-3 px-3.5 py-3">
                <Icon name={step.icon} size={19} className={`shrink-0 ${step.tone}`} />
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium">{step.title}</span>
                  <span className="mt-0.5 block truncate text-xs text-muted">{step.why}</span>
                </span>
                <span className="shrink-0 text-xs font-medium text-accent">{step.action}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
