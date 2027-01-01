import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Suspense } from "react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { CVE_ID, type CveAnswer } from "@/lib/cve";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";
import type { Severity } from "@/lib/types";
import { askWorker } from "./ask";
import { CveExplain } from "./CveExplain";
import { PublicRecord } from "./PublicRecord";

const SEVERITIES: Severity[] = ["Low", "Medium", "High", "Critical"];
const day = (value: string | null) => (value ? value.slice(0, 10) : "unknown");

/** One CVE: what it is, whether our scans can find it, and where they did. */
export default async function CvePage({ params }: { params: Promise<{ id: string }> }) {
  const id = decodeURIComponent((await params).id).toUpperCase();
  if (!CVE_ID.test(id)) notFound();
  if (!(await getUser())) redirect("/login");
  const supabase = await createClient();
  const [answer, found] = await Promise.all([
    askWorker<CveAnswer>(`/cve/${id}`, 10),
    supabase.from("findings").select("id", { count: "exact", head: true }).or(`cve_id.eq.${id},title.ilike.%${id}%`),
  ]);
  const cve = answer?.cve;
  const matched = found.count ?? 0;
  const severity = SEVERITIES.find((value) => value.toUpperCase() === cve?.severity);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          as="h1"
          icon="shield-alert"
          title={id}
          sub={cve ? `Published ${day(cve.published)}, last changed ${day(cve.last_modified)}` : undefined}
          action={severity && <SeverityBadge value={severity} />}
        />
        {!answer && <p role="alert" className="mt-4 text-sm text-warning">The scan server did not answer, so its CVE list could not be read. Reload the page to try again.</p>}
        {answer && !cve && (
          <p className="mt-4 text-sm">
            This CVE is not in our own list yet, so scans cannot find it. The list was updated {Math.round(answer.list_age_hours ?? 0)} hours ago.
          </p>
        )}
        {cve && (
          <>
            <p className="mt-4 text-sm leading-relaxed [overflow-wrap:anywhere]">{cve.summary}</p>
            <p className="mt-3 flex flex-wrap gap-2">
              {cve.known_exploited && <span className="badge border-danger/35 text-danger">Attackers use it now</span>}
              {cve.cvss !== null && <span className="badge">Score {cve.cvss}</span>}
              {cve.cwe && <span className="badge">{cve.cwe}</span>}
            </p>
          </>
        )}
        <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer" className="btn btn-sm mt-4"><Icon name="external" size={14} /> Public page (NVD)</a>
      </Card>

      <Suspense fallback={null}>
        <CveExplain id={id} />
      </Suspense>

      <Suspense fallback={<p role="status" className="card p-5 text-sm text-muted">Reading fixed versions and links from the public list...</p>}>
        <PublicRecord id={id} cve={cve ?? null} />
      </Suspense>

      <Card>
        <CardHeader icon="findings" title="On your targets" />
        <p className="mt-4 text-sm">
          {found.error ? "The findings could not be read. Reload the page to try again."
            : matched ? `${matched.toLocaleString()} ${matched === 1 ? "finding names" : "findings name"} this CVE.`
              : cve && !cve.products.length && !answer.active_test ? "No finding names this CVE. Our scans cannot see it from outside, so check the version on the machine itself."
                : "No finding names this CVE yet. Targets scanned before it was in our list need a new scan."}
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          {matched > 0 && <Link href={`/findings?view=all&closed=1&q=${id}`} className="btn btn-sm btn-accent">Show them</Link>}
          <Link href="/console" className="btn btn-sm">New scan</Link>
        </div>
      </Card>

      {cve && (
        <Card>
          <CardHeader icon="scan" title="How our scans look for it" />
          <ul className="mt-4 flex flex-col gap-2.5 text-sm">
            <Way ok={cve.products.length > 0}>
              {cve.products.length ? "Scans that look for known CVEs compare the software they find with the list below." : "Our list has no program versions for this CVE. That is normal for flaws in Windows itself or in devices: a scan from outside cannot see if the update is installed."}
            </Way>
            <Way ok={answer.active_test}>
              {answer.active_test ? "A full test, or the CVE hunt workflow, also tries a check made for this CVE." : "There is no active test for it on the scan server yet."}
            </Way>
          </ul>
          {cve.products.length > 0 && (
            <ul className="mt-4 divide-y divide-border border-t border-border">
              {cve.products.map((item) => (
                <li key={`${item.vendor}/${item.product}`} className="flex flex-col gap-0.5 py-2.5 sm:flex-row sm:gap-4">
                  <span className="shrink-0 text-sm font-medium [overflow-wrap:anywhere] sm:w-64">{`${item.vendor} ${item.product}`.replaceAll("_", " ")}</span>
                  <span className="text-xs leading-5 text-muted [overflow-wrap:anywhere]">{item.versions.join(", ")}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </div>
  );
}

function Way({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2.5">
      <Icon name={ok ? "check" : "minus"} size={16} className={`mt-0.5 ${ok ? "text-success" : "text-muted"}`} />
      <span>{children}</span>
    </li>
  );
}
