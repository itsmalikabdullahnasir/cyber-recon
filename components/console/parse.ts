import { parseTarget } from "@/lib/target";

/** One row of a list that comes with addresses, such as an export from another tool. */
export interface HostRow { name: string | null; ip: string | null; cdn: boolean }

export interface Parsed {
  /** Valid names and addresses, each one once. */
  targets: string[];
  /** What was typed but cannot be scanned, as typed. */
  invalid: string[];
  /** Filled only when the list pairs names with addresses, so it can be saved as hosts too. */
  hosts: HostRow[];
  /** Set when the text as a whole cannot be read. */
  problem: string | null;
}

type Row = Record<string, unknown>;

/** Reads whatever was pasted: one address, a list with any separator, or JSON. */
export function parseInput(text: string): Parsed {
  const trimmed = text.trim();
  let items: unknown[] = trimmed.split(/[\s,;]+/).filter(Boolean);
  let problem: string | null = null;
  if (/^[[{]/.test(trimmed)) {
    try {
      const data: unknown = JSON.parse(trimmed);
      items = Array.isArray(data) ? data : [data];
    } catch {
      // A bracketed IPv6 address also starts with "[", so only complain when nothing in it is valid.
      if (!items.some((item) => parseTarget(String(item)))) problem = "This looks like JSON, but it cannot be read. Check the brackets, quotes and commas.";
    }
  }
  if (problem) return { targets: [], invalid: [], hosts: [], problem };

  const targets = new Set<string>(), invalid = new Set<string>();
  const hosts: HostRow[] = [];
  for (const item of items) {
    const row = item && typeof item === "object" ? item as Row : null;
    const typed = row ? row.subdomain ?? row.domain ?? row.host ?? row.target ?? row.ip : item;
    // "*.example.com" is how scope lists write it; the scan looks for the subdomains itself.
    const target = typeof typed === "string" ? parseTarget(typed.trim().replace(/^\*\./, "")) : null;
    if (!target) {
      invalid.add(typeof typed === "string" ? typed : JSON.stringify(item) ?? "");
      continue;
    }
    targets.add(target.value);
    const ip = typeof row?.ip === "string" ? parseTarget(row.ip) : null;
    if (row) hosts.push({
      name: target.kind === "domain" ? target.value : null,
      ip: ip?.kind === "ip" ? ip.value : null,
      cdn: row.cloudflare === true || row.cloudflare === "true" || row.cdn === true,
    });
  }
  return { targets: [...targets], invalid: [...invalid], hosts: hosts.some((host) => host.name && host.ip) ? hosts : [], problem };
}

const count = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

/** "3 targets, 1 not valid" */
export function describeInput({ targets, invalid }: Parsed) {
  return [targets.length || !invalid.length ? count(targets.length, "target") : "", invalid.length ? `${invalid.length.toLocaleString()} not valid` : ""].filter(Boolean).join(", ");
}
