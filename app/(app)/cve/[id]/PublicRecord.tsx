import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { explainVector, versionText, weakness, type CveAnswer, type CvePublic, type CveVersion } from "@/lib/cve";
import { askWorker } from "./ask";

const percent = (value: number) => (value < 0.001 ? "Less than 0.1%" : value > 0.99 ? "Over 99%" : `${(value * 100).toFixed(value < 0.1 ? 1 : 0)}%`);
const CISA: Record<string, string> = { none: "No attacks and no public example known", poc: "A public example of the attack exists", active: "Attacks were seen" };
const host = (url: string) => { try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return url; } };

/** Everything the public record adds to our own list. Asked for live, so it may be slow or missing. */
export async function PublicRecord({ id, cve }: { id: string; cve: CveAnswer["cve"] }) {
  const answer = await askWorker<CvePublic>(`/cve/${id}/public`, 20);
  const record = answer?.record;
  const best = record?.scores[0];
  const facts = explainVector(cve?.vector ?? best?.vector ?? null);
  const weak = (record?.weaknesses.length ? record.weaknesses : cve?.cwe ? [cve.cwe] : []).map(weakness);
  const fixes = record?.affected ?? [];
  const chance = answer?.forecast;
  const attacked = record?.attacked;

  return (
    <>
      {!answer?.answered && (
        <p role="alert" className="text-sm text-warning">The public list (NVD) did not answer, so fixed versions and links are missing. Reload the page to try again.</p>
      )}
      {answer?.answered && !record && <p className="text-sm">The public list does not know this number either. Check that it is right.</p>}
      {!cve && record && (
        <Card>
          <CardHeader icon="file-warning" title="From the public list" sub="Our own list gets it with its next update, within 6 hours." />
          <p className="mt-4 text-sm leading-relaxed [overflow-wrap:anywhere]">{record.summary}</p>
        </Card>
      )}

      {(facts.length > 0 || weak.length > 0) && (
        <Card>
          <CardHeader icon="info" title="What it means" />
          {weak.map((item) => (
            <p key={item.url} className="mt-4 text-sm leading-relaxed">
              <a href={item.url} target="_blank" rel="noreferrer" className="font-medium underline underline-offset-2">{item.name}</a>{item.text && `: ${item.text}`}
            </p>
          ))}
          <Facts rows={facts} />
        </Card>
      )}

      {(chance || attacked || record?.cisa || cve?.known_exploited) && (
        <Card>
          <CardHeader icon="siren" title="Is it used in attacks?" />
          <Facts rows={[
            attacked ? { label: "Real attacks", text: `Yes, on the US government's list of attacked flaws since ${attacked.since}` }
              : { label: "Real attacks", text: cve?.known_exploited ? "Yes, it is on the US government's list of attacked flaws" : "Not on the US government's list of attacked flaws" },
            ...(record?.cisa && !attacked && CISA[record.cisa.exploitation] ? [{ label: "What CISA saw", text: CISA[record.cisa.exploitation] }] : []),
            ...(record?.cisa?.automatable ? [{ label: "Can attackers automate it", text: record.cisa.automatable === "yes" ? "Yes, so many targets can be hit at once" : "No, each target needs work" }] : []),
            ...(chance ? [{ label: "Chance of attacks in the next 30 days", text: `${percent(chance.chance)}, higher than ${Math.floor(chance.higher_than * 100)}% of all CVEs (EPSS forecast)` }] : []),
          ]} />
        </Card>
      )}

      {(fixes.length > 0 || attacked) && (
        <Card>
          <CardHeader icon="tool" title="How to fix it" sub={fixes.length ? "Update to the fixed version or a newer one." : undefined} />
          {attacked?.action && <p className="mt-4 text-sm leading-relaxed [overflow-wrap:anywhere]"><span className="font-medium">CISA says{attacked.due && ` (US agencies had to be done by ${attacked.due})`}:</span> {attacked.action}</p>}
          {fixes.length > 0 && <Versions items={fixes.slice(0, 8)} />}
          {fixes.length > 8 && (
            <details className="mt-3">
              <summary className="cursor-pointer text-sm font-medium">Show {fixes.length - 8} more</summary>
              <Versions items={fixes.slice(8)} />
            </details>
          )}
        </Card>
      )}

      {record && (record.links.length > 0 || record.scores.length > 0) && (
        <Card>
          <CardHeader icon="link" title="Scores and links" sub={`Reported by ${record.reporter}. Status at NVD: ${record.status || "unknown"}.`} />
          <Facts rows={record.scores.map((row) => ({ label: `${row.source}, CVSS ${row.version}`, text: `${row.score} ${row.severity.toLowerCase()} (${row.vector})` }))} />
          <ul className="mt-4 flex flex-col gap-2.5 text-sm">
            {record.links.map((link) => (
              <li key={link.url} className="flex items-start gap-2.5">
                <Icon name="external" size={16} className="mt-0.5 text-muted" />
                <span className="min-w-0">
                  <a href={link.url} target="_blank" rel="noreferrer" className="underline underline-offset-2 [overflow-wrap:anywhere]">{host(link.url)}</a>
                  {link.tags.length > 0 && <span className="text-xs text-muted"> {link.tags.join(", ")}</span>}
                  <span className="block text-xs text-muted [overflow-wrap:anywhere]">{link.url}</span>
                </span>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

function Versions({ items }: { items: { name: string; versions: CveVersion[] }[] }) {
  return (
    <ul className="mt-4 divide-y divide-border border-t border-border">
      {items.map((item) => (
        <li key={item.name} className="flex flex-col gap-1 py-2.5 sm:flex-row sm:gap-4">
          <span className="shrink-0 text-sm font-medium [overflow-wrap:anywhere] sm:w-64">{item.name}</span>
          <ul className="flex min-w-0 flex-col gap-1 text-xs leading-5">
            {item.versions.map((version) => (
              <li key={versionText(version)} className="[overflow-wrap:anywhere]">
                <span className="text-muted">Affected: {versionText(version)}.</span>{" "}
                {version.fixed && <span className="font-medium text-success">Fixed in {version.fixed}</span>}
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ul>
  );
}

function Facts({ rows }: { rows: { label: string; text: string }[] }) {
  if (!rows.length) return null;
  return (
    <dl className="mt-4 divide-y divide-border border-t border-border text-sm">
      {rows.map((row) => (
        <div key={row.label + row.text} className="flex flex-col gap-0.5 py-2.5 sm:flex-row sm:gap-4">
          <dt className="shrink-0 text-muted sm:w-64">{row.label}</dt>
          <dd className="min-w-0 [overflow-wrap:anywhere]">{row.text}</dd>
        </div>
      ))}
    </dl>
  );
}
