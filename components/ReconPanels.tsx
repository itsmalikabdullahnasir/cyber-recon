"use client";

import { LookupPanel, postJson } from "@/components/tools/LookupPanel";
import { Answer, Details, Raw, Verdict, type Level } from "@/components/tools/results";

type PanelProps = { defaultTarget?: string };

/** WhoisXML lookups. What they answer varies by plan and version, so every field is optional. */
const whois = <T,>(service: string) => async (target: string): Promise<T | null> =>
  (await postJson("/api/whois", { service, target })).data;

/* ─── WHOIS ─── */
type WhoisAnswer = {
  WhoisRecord?: {
    domainName?: string; registrarName?: string; createdDate?: string; expiresDate?: string; updatedDate?: string;
    status?: unknown; nameServers?: unknown; registrant?: { name?: string; organization?: string; country?: string };
  };
};

export function WhoisPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="user" title="WHOIS" about="Who registered the domain, and when it expires"
      kind="domain" defaultTarget={defaultTarget} request={whois<WhoisAnswer>("whois")}
    >
      {(data) => {
        const record = data.WhoisRecord;
        return (
          <Details
            raw={data}
            rows={[
              ["Domain", record?.domainName],
              ["Registrar", record?.registrarName],
              ["Created", record?.createdDate],
              ["Expires", record?.expiresDate],
              ["Updated", record?.updatedDate],
              ["Status", record?.status],
              ["Name servers", record?.nameServers],
              ["Registrant", record?.registrant?.name],
              ["Organization", record?.registrant?.organization],
              ["Country", record?.registrant?.country],
            ]}
          />
        );
      }}
    </LookupPanel>
  );
}

/* ─── DNS ─── */
export function DnsPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="globe" title="DNS records" about="Addresses, mail servers and other records the domain publishes"
      kind="domain" defaultTarget={defaultTarget} request={whois<object>("dns")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── IP GEOLOCATION ─── */
type Named = string | { name?: string };
type Place = {
  ip?: string; country?: Named; countryName?: string; region?: Named; state_prov?: string; city?: Named;
  postalCode?: string; zipcode?: string; latitude?: number; longitude?: number; timezone?: string;
  isp?: Named; as?: { name?: string }; org?: string;
  location?: { latitude?: number; longitude?: number; time_zone?: string };
};
type GeoAnswer = Place & { location?: Place };

const nameOf = (value?: Named) => (typeof value === "object" ? value?.name : undefined);

export function GeoPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="flag" title="IP location" about="Where the address is, and which provider runs it"
      kind="ip" defaultTarget={defaultTarget} request={whois<GeoAnswer>("geo")}
    >
      {(data) => {
        const place: Place = data.location || data;
        return (
          <Details
            raw={data}
            rows={[
              ["IP address", place.ip || data.ip],
              ["Country", nameOf(place.country) || place.countryName],
              ["Region", nameOf(place.region) || place.state_prov],
              ["City", nameOf(place.city) || place.city],
              ["Postal code", place.postalCode || place.zipcode],
              ["Latitude", place.location?.latitude || place.latitude],
              ["Longitude", place.location?.longitude || place.longitude],
              ["Provider", nameOf(place.isp) || place.isp],
              ["Organization", place.as?.name || place.org],
              ["Time zone", place.location?.time_zone || place.timezone],
            ]}
          />
        );
      }}
    </LookupPanel>
  );
}

/* ─── SSL CERTIFICATE ─── */
type CertificateFields = {
  subjectCN?: string; commonName?: string; subject?: unknown; issuerCN?: string; issuerOrganization?: string; issuer?: unknown;
  validFrom?: string; notBefore?: string; issuedOn?: string; validTo?: string; notAfter?: string; expiresOn?: string;
  serialNumber?: string; keySize?: number; keySizeInBits?: number; subjectAltName?: unknown; san?: unknown;
  signatureAlgorithm?: string; signatureAlg?: string;
};
type SslAnswer = CertificateFields & {
  sslCertificates?: CertificateFields[]; sslCertificate?: CertificateFields; certificate?: CertificateFields;
};

export function SslPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="lock" title="SSL certificate" about="Who issued the certificate, and when it ends"
      kind="domain" defaultTarget={defaultTarget} request={whois<SslAnswer>("ssl")}
    >
      {(data) => {
        const cert: CertificateFields = data.sslCertificates?.[0] || data.sslCertificate || data.certificate || data;
        return (
          <Details
            raw={cert}
            rows={[
              ["Issued to", cert.subjectCN || cert.commonName || cert.subject],
              ["Issued by", cert.issuerCN || cert.issuerOrganization || cert.issuer],
              ["Valid from", cert.validFrom || cert.notBefore || cert.issuedOn],
              ["Valid until", cert.validTo || cert.notAfter || cert.expiresOn],
              ["Serial number", cert.serialNumber],
              ["Key size", cert.keySize || cert.keySizeInBits],
              ["Other names", cert.subjectAltName || cert.san],
              ["Signature", cert.signatureAlgorithm || cert.signatureAlg],
            ]}
          />
        );
      }}
    </LookupPanel>
  );
}

/* ─── THREAT INTELLIGENCE ─── */
export function ThreatPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="findings" title="Threat intelligence" about="Reports of attacks, malware or spam from this address"
      kind="host" defaultTarget={defaultTarget} request={whois<object>("threat")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── DOMAIN REPUTATION ─── */
type Reputation = { score?: number };
type ReputationAnswer = Reputation & { domainReputation?: Reputation; reputation?: Reputation };

const reputationOf = (data: ReputationAnswer): Reputation => data.domainReputation || data.reputation || data;

function rateReputation(score: number): { level: Level; word: string } {
  if (score >= 80) return { level: "pass", word: "Good" };
  if (score >= 50) return { level: "warn", word: "Mixed" };
  return { level: "fail", word: "Poor" };
}

export function ReputationPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="shield" title="Domain reputation" about="How trustworthy the domain looks, from 0 to 100"
      kind="domain" defaultTarget={defaultTarget} request={whois<ReputationAnswer>("reputation")}
      verdict={(data) => {
        const { score } = reputationOf(data);
        if (score === undefined) return null;
        const { level, word } = rateReputation(score);
        return <Verdict level={level}>{word}</Verdict>;
      }}
    >
      {(data) => {
        const { score, ...others } = reputationOf(data);
        return (
          <>
            {score !== undefined && (
              <p className="mt-4 text-xs text-muted"><span className="numeral mr-2 text-[40px] text-foreground">{score}</span>out of 100</p>
            )}
            {Object.keys(others).length ? <Answer value={others} raw={reputationOf(data)} /> : <Raw value={data} />}
          </>
        );
      }}
    </LookupPanel>
  );
}

/* ─── WEBSITE CATEGORIZATION ─── */
export function CategorizationPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="layers" title="Website category" about="What kind of site this is, like shop, news or bank"
      kind="domain" defaultTarget={defaultTarget} request={whois<object>("categorization")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── DOMAIN AVAILABILITY ─── */
type Availability = { domainAvailability?: string };

export function AvailabilityPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="cart" title="Domain availability" about="Whether the domain can still be registered"
      kind="domain" defaultTarget={defaultTarget} request={whois<Availability & { DomainInfo?: Availability }>("availability")}
      verdict={(data) => {
        const { domainAvailability } = data.DomainInfo || data;
        if (!domainAvailability) return null;
        return domainAvailability === "AVAILABLE" ? <Verdict level="pass">Available</Verdict> : <Verdict level="fail">Taken</Verdict>;
      }}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── VPN / PROXY DETECTION ─── */
export function VpnPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="eye" title="VPN and proxy" about="Whether the address belongs to a VPN, proxy or Tor"
      kind="ip" defaultTarget={defaultTarget} request={whois<object>("vpn")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── EMAIL VERIFICATION ─── */
export function EmailPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="message" title="Email address" about="Whether the mailbox exists and can receive mail"
      kind="email" defaultTarget={defaultTarget} request={whois<object>("email")}
    >
      {(data) => <Answer value={data} />}
    </LookupPanel>
  );
}

/* ─── SCREENSHOT ─── */
export function ScreenshotPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="camera" title="Screenshot" about="A picture of the page as it looks right now"
      kind="url" defaultTarget={defaultTarget} request={whois<{ screenshot?: string }>("screenshot")}
    >
      {(data) => (
        <>
          {data.screenshot && <img src={data.screenshot} alt="The page as it looks now" className="mt-3 w-full rounded-xl border border-border" />}
          <Raw value={data} />
        </>
      )}
    </LookupPanel>
  );
}
