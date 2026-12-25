"use client";

import { LookupPanel, postJson } from "@/components/tools/LookupPanel";
import { Answer, CheckList, Details, Facts, Note, Raw, Verdict } from "@/components/tools/results";

type PanelProps = { defaultTarget?: string };

const infra = <T,>(service: string) => async (target: string): Promise<T | null> =>
  (await postJson("/api/infra", { service, target })).data;

/* ─── BGP / ASN LOOKUP ─── */
type BgpAnswer = {
  ip?: string; hostname?: string; city?: string; region?: string; country?: string;
  loc?: string; org?: string; postal?: string; timezone?: string;
};

export function BgpPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="pipeline" title="BGP and ASN" about="The network an IP address belongs to, and where it is"
      kind="ip" defaultTarget={defaultTarget} request={infra<BgpAnswer>("bgp")}
    >
      {(data) => (
        <Facts
          rows={[
            ["IP address", data.ip],
            ["Hostname", data.hostname],
            ["Organization / ASN", data.org],
            ["City", data.city],
            ["Region", data.region],
            ["Country", data.country],
            ["Coordinates", data.loc],
            ["Postal code", data.postal],
            ["Time zone", data.timezone],
          ]}
        />
      )}
    </LookupPanel>
  );
}

/* ─── CDN DETECTION ─── */
type CdnAnswer = {
  server: string | null; poweredBy: string | null;
  cdns?: { name: string; evidence: string }[]; headers?: { [name: string]: string };
};

export function CdnPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="server" title="CDN detection" about="Whether a content network sits in front of the server"
      kind="domain" defaultTarget={defaultTarget} request={infra<CdnAnswer>("cdn")}
      verdict={({ cdns }) => <Verdict level="none">{cdns?.length ? "CDN found" : "No CDN detected"}</Verdict>}
    >
      {({ server, poweredBy, cdns = [], headers }) => (
        <>
          {cdns.length > 0
            ? <CheckList checks={cdns.map((cdn) => ({ label: cdn.name, detail: `Seen in: ${cdn.evidence}`, level: "none", word: "CDN" }))} />
            : <Note>No sign of a CDN, so this looks like a direct server.</Note>}
          <Facts rows={[["Server", server], ["X-Powered-By", poweredBy]]} />
          {headers && <Raw value={headers} label="Raw headers" />}
        </>
      )}
    </LookupPanel>
  );
}

/* ─── IP NETBLOCKS ─── */
export function NetblocksPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="grid" title="IP netblocks" about="The address ranges the IP is part of, and who holds them"
      kind="ip" defaultTarget={defaultTarget} request={infra<object>("netblocks")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── DOMAIN HISTORY ─── */
type WhoisFields = {
  registrarName?: string; createdDate?: string; expiresDate?: string; updatedDate?: string;
  registrant?: { name?: string; organization?: string; country?: string }; nameServers?: { hostNames?: string[] };
};
type HistoryAnswer = { WhoisRecord?: WhoisFields & { registryData?: WhoisFields } };

export function HistoryPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="clock" title="Domain history" about="Registration dates, registrar and owner on record"
      kind="domain" defaultTarget={defaultTarget} request={infra<HistoryAnswer>("history")}
    >
      {(data) => {
        // Many domains have their dates only in the registry's part of the answer.
        const { registryData, ...own } = data.WhoisRecord ?? {};
        const record: WhoisFields = { ...registryData, ...own };
        return (
          <Details
            raw={data}
            rows={[
              ["Registrar", record.registrarName],
              ["Created", record.createdDate],
              ["Expires", record.expiresDate],
              ["Updated", record.updatedDate],
              ["Registrant", record.registrant?.name],
              ["Organization", record.registrant?.organization],
              ["Country", record.registrant?.country],
              ["Name servers", record.nameServers?.hostNames],
            ]}
          />
        );
      }}
    </LookupPanel>
  );
}
