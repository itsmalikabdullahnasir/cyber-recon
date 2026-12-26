import type { IconName } from "@/components/ui/Icon";
import type { AssetEvent, AssetEventKind } from "@/lib/types";

/** What each kind is called when several are counted: "3 new names". */
export const KINDS: Record<AssetEventKind, { one: string; many: string; icon: IconName }> = {
  subdomain_new: { one: "new name", many: "new names", icon: "globe" },
  host_new: { one: "new host", many: "new hosts", icon: "server" },
  port_opened: { one: "port opened", many: "ports opened", icon: "door" },
  port_closed: { one: "port closed", many: "ports closed", icon: "door-closed" },
  cert_new: { one: "first certificate", many: "first certificates", icon: "award" },
  cert_changed: { one: "certificate changed", many: "certificates changed", icon: "award" },
  tech_changed: { one: "software change", many: "software changes", icon: "layers" },
  finding_new: { one: "new finding", many: "new findings", icon: "findings" },
  finding_reopened: { one: "finding came back", many: "findings came back", icon: "refresh" },
  finding_not_seen: { one: "finding not seen again", many: "findings not seen again", icon: "check" },
};
export const KIND_ORDER = Object.keys(KINDS) as AssetEventKind[];

export const countText = (kind: AssetEventKind, count: number) => `${count.toLocaleString()} ${KINDS[kind][count === 1 ? "one" : "many"]}`;

/** "3 new names, 1 port opened". Empty when nothing changed. */
export const diffText = (counts: Partial<Record<string, number>> | null | undefined) =>
  KIND_ORDER.filter((kind) => counts?.[kind]).map((kind) => countText(kind, counts![kind]!)).join(", ");

const text = (value: unknown) => (typeof value === "string" || typeof value === "number" ? String(value) : "");
const list = (value: unknown) => (Array.isArray(value) ? value.map(String) : []);

/** "nginx:1.18.0" as "nginx 1.18.0". */
const product = (value: string) => value.replace(":", " ");
/** The name out of "CN=R3, O=Let's Encrypt". */
const issuer = (value: unknown) => /(?:^|,\s*)(?:O|CN)=([^,]+)/.exec(text(value))?.[1] ?? (text(value) || "an unknown issuer");

/** One change as a sentence somebody can read without knowing the scanner. */
export function describe(event: Pick<AssetEvent, "kind" | "asset_key" | "before" | "after">): string {
  const key = event.asset_key;
  const before = event.before ?? {};
  const after = event.after ?? {};
  const [, address = key, port = "", protocol = "tcp"] = /^(.*):(\d+)\/(\w+)$/.exec(key) ?? [];
  const portName = `${protocol === "tcp" ? "Port" : `${protocol.toUpperCase()} port`} ${port}`;
  const service = text(after.product) || text(after.service) || text(before.product) || text(before.service);
  const on = `${address}${text(after.hostname) || text(before.hostname) ? ` (${text(after.hostname) || text(before.hostname)})` : ""}`;
  switch (event.kind) {
    case "subdomain_new": return `New name ${key}`;
    case "host_new": {
      const ports = list(after.ports).map((value) => value.replace("/tcp", ""));
      return `New host ${key}${text(after.hostname) ? ` (${text(after.hostname)})` : ""}${ports.length ? ` with open ${ports.length === 1 ? "port" : "ports"} ${ports.slice(0, 6).join(", ")}${ports.length > 6 ? ` and ${ports.length - 6} more` : ""}` : ""}`;
    }
    case "port_opened": return port ? `${portName} opened on ${on}${service ? `, running ${service}` : ""}` : `A port opened on ${key}`;
    case "port_closed": return port ? `${portName} closed on ${on}${service ? `, was running ${service}` : ""}` : `A port closed on ${key}`;
    case "cert_new": return `${key} now has a certificate from ${issuer(after.issuer)}`;
    case "cert_changed":
      if (after.self_signed && !before.self_signed) return `${key} now uses a self-signed certificate`;
      return issuer(before.issuer) === issuer(after.issuer)
        ? `The certificate of ${key} was replaced`
        : `The certificate of ${key} now comes from ${issuer(after.issuer)}, before it was ${issuer(before.issuer)}`;
    case "tech_changed": {
      const was = list(event.before).map(product);
      const now = list(event.after).map(product);
      return `${key} now runs ${now.join(", ") || "other software"}${was.length ? `, before it was ${was.join(", ")}` : ""}`;
    }
    case "finding_new": return `New finding: ${key}`;
    case "finding_reopened": return `Came back after it was closed: ${key}`;
    case "finding_not_seen": return `Not seen in the last scan, it may be fixed: ${key}`;
    // The worker may learn new kinds before this app does.
    default: return `${String(event.kind).replaceAll("_", " ")}: ${key}`;
  }
}

export type EventGroup = { kind: AssetEventKind; events: AssetEvent[] };

/** One day's changes by kind, in the order that kind first appears. */
export const groupByKind = (events: AssetEvent[]): EventGroup[] =>
  [...Map.groupBy(events, (event) => event.kind)].map(([kind, group]) => ({ kind, events: group }));
