import type { ReactNode } from "react";
import { Icon } from "@/components/ui/Icon";

export type Level = "pass" | "warn" | "fail" | "none";

const LEVEL: Record<Level, { word: string; look: string }> = {
  pass: { word: "Pass", look: "border-success/40 bg-success/10 text-success" },
  warn: { word: "Warning", look: "border-warning/40 bg-warning/10 text-warning" },
  fail: { word: "Fail", look: "border-danger/45 bg-danger/12 text-danger" },
  none: { word: "Info", look: "" },
};

/** The outcome as a word and a colour. */
export function Verdict({ level, children }: { level: Level; children?: ReactNode }) {
  return (
    <span className={`badge shrink-0 ${LEVEL[level].look}`}>
      {level !== "none" && <span className="h-1.5 w-1.5 rounded-full bg-current" />}
      {children ?? LEVEL[level].word}
    </span>
  );
}

export type Check = { label: string; level: Level; word?: string; detail?: ReactNode };

export function CheckList({ checks }: { checks: Check[] }) {
  if (!checks.length) return null;
  return (
    <ul className="mt-2 divide-y divide-border">
      {checks.map((check, i) => (
        <li key={i} className="flex items-center justify-between gap-4 py-2.5">
          <div className="min-w-0 text-[13px] [overflow-wrap:anywhere]">
            <p>{check.label}</p>
            {check.detail && <p className="mt-0.5 text-xs text-muted">{check.detail}</p>}
          </div>
          <Verdict level={check.level}>{check.word}</Verdict>
        </li>
      ))}
    </ul>
  );
}

/** "4 of 6 pass", for the line above a list of checks. */
export function Tally({ checks }: { checks: Check[] }) {
  const passed = checks.filter((check) => check.level === "pass").length;
  return <Verdict level={passed === checks.length ? "pass" : passed ? "warn" : "fail"}>{passed} of {checks.length} pass</Verdict>;
}

export const Note = ({ children }: { children: ReactNode }) => <p className="mt-3 text-[13px] text-muted">{children}</p>;

const ACRONYMS = /\b(ip|url|dns|smtp|mx|asn|isp|id|ttl|vpn|tls|ssl|cidr)\b/g;

/** "smtpCheck" becomes "SMTP check". */
function words(key: string) {
  if (/^[A-Z\d]+$/.test(key)) return key;
  const text = key.replace(/[_-]+/g, " ").replace(/([a-z\d])([A-Z])/g, "$1 $2").toLowerCase().replace(ACRONYMS, (word) => word.toUpperCase());
  return text.charAt(0).toUpperCase() + text.slice(1);
}

type Json = Record<string, unknown>;
const isRecord = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

/** Outside services change the shape of their answers, so any value has to come out as readable text. */
function asText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return value.map(asText).filter(Boolean).join(", ");
  if (isRecord(value)) return Object.entries(value).map(([key, item]) => [words(key), asText(item)]).filter(([, text]) => text).map((pair) => pair.join(": ")).join("; ");
  return String(value);
}

export type Fact = [label: string, value: unknown];

/** Names and values. Empty values are left out. */
export function Facts({ rows }: { rows: Fact[] }) {
  const filled = rows.map(([label, value]) => [label, asText(value)]).filter(([, text]) => text);
  if (!filled.length) return null;
  return (
    <dl className="mt-2 divide-y divide-border">
      {filled.map(([label, text], i) => (
        <div key={i} className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-3 py-2 sm:grid-cols-[10rem_minmax(0,1fr)]">
          <dt className="text-xs leading-5 text-muted">{label}</dt>
          <dd className="text-[13px] [overflow-wrap:anywhere]">{text}</dd>
        </div>
      ))}
    </dl>
  );
}

/** The untouched answer, for anything the panel does not pick out. */
export function Raw({ value, label = "Raw answer" }: { value: unknown; label?: string }) {
  return (
    <details className="group mt-2">
      <summary className="inline-flex min-h-[30px] list-none items-center gap-1.5 rounded-lg text-xs text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
        <Icon name="chevron-right" size={14} className="transition-transform group-open:rotate-90" /> {label}
      </summary>
      <pre tabIndex={0} className="tile mt-1 max-h-64 overflow-auto p-3 font-mono text-xs text-muted">{JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}

/** Known fields of an outside service's answer, then the whole answer. */
export function Details({ rows, raw }: { rows: Fact[]; raw: unknown }) {
  return (
    <>
      {rows.some(([, value]) => asText(value)) ? <Facts rows={rows} /> : <Note>The answer has none of the usual details. Open the raw answer to see what came back.</Note>}
      <Raw value={raw} />
    </>
  );
}

const MAX_ROWS = 50;

function Rows({ label, rows }: { label: string; rows: Json[] }) {
  const shown = rows.slice(0, MAX_ROWS);
  const columns = [...new Set(shown.flatMap((row) => Object.keys(row).filter((key) => asText(row[key]))))];
  return (
    <div className="mt-4">
      <p className="text-xs text-muted">{label} ({rows.length})</p>
      <div className="mt-1 overflow-x-auto">
        <table className="w-full text-left text-[13px]">
          <thead className="text-xs text-muted">
            <tr>{columns.map((key) => <th key={key} scope="col" className="whitespace-nowrap py-2 pr-5 font-normal">{words(key)}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-border border-t border-border">
            {shown.map((row, i) => (
              <tr key={i} className="align-top">
                {columns.map((key) => {
                  const text = asText(row[key]);
                  return <td key={key} className={`py-2 pr-5 ${text.length > 28 ? "min-w-48 max-w-80 break-words" : "whitespace-nowrap"}`}>{text}</td>;
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > MAX_ROWS && <p className="mt-2 text-xs text-muted">{rows.length - MAX_ROWS} more in the raw answer.</p>}
    </div>
  );
}

/** Any JSON answer: single values as a list, lists of records as tables, then the whole answer. */
export function Answer({ value, raw = value }: { value: unknown; raw?: unknown }) {
  const facts: Fact[] = [];
  const tables: { label: string; rows: Json[] }[] = [];

  function collect(item: unknown, label: string) {
    if (Array.isArray(item) && item.some(isRecord)) tables.push({ label: label || "Results", rows: item.map((row) => (isRecord(row) ? row : { value: row })) });
    else if (isRecord(item)) {
      const entries = Object.entries(item);
      // A lone wrapper such as { result: { … } } adds nothing to the labels.
      for (const [key, inner] of entries) collect(inner, entries.length === 1 && isRecord(inner) ? label : label ? `${label}: ${words(key)}` : words(key));
    } else facts.push([label || "Answer", item]);
  }
  collect(value, "");

  if (!tables.length) return <Details rows={facts} raw={raw} />;
  return (
    <>
      <Facts rows={facts} />
      {tables.map((table) => <Rows key={table.label} {...table} />)}
      <Raw value={raw} />
    </>
  );
}
