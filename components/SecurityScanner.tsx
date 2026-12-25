"use client";

import { LookupPanel, postJson } from "@/components/tools/LookupPanel";
import { CheckList, Facts, Note, Tally, Verdict, type Check } from "@/components/tools/results";
import type { analyzeCookies, Certificate, checkCors, checkSecurityHeaders, detectWaf, parseHsts } from "@/lib/checks/web";

type PanelProps = { defaultTarget?: string };

const scan = <T,>(test: string) => (url: string): Promise<T | null> => postJson("/api/scan", { url, test });

/* ─── SECURITY HEADERS ─── */
type HeadersAnswer = { headers: ReturnType<typeof checkSecurityHeaders> };

const headerChecks = ({ headers }: HeadersAnswer): Check[] =>
  headers.map((header) => ({ label: header.name, detail: header.desc, level: header.good ? "pass" : "fail" }));

export function SecurityHeadersPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="audit" title="Security headers" about="Six response headers that protect visitors"
      kind="url" defaultTarget={defaultTarget} request={scan<HeadersAnswer>("headers")}
      verdict={(data) => <Tally checks={headerChecks(data)} />}
    >
      {(data) => <CheckList checks={headerChecks(data)} />}
    </LookupPanel>
  );
}

/* ─── CORS ─── */
type CorsAnswer = { cors: ReturnType<typeof checkCors> };

export function CorsPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="link" title="CORS" about="Whether other websites may read what this site answers"
      kind="url" defaultTarget={defaultTarget} request={scan<CorsAnswer>("cors")}
      verdict={({ cors }) =>
        cors.status === "safe" ? <Verdict level="pass">Looks safe</Verdict>
          : cors.status === "vulnerable" ? <Verdict level="fail">Issues found</Verdict>
            : <Verdict level="none">No CORS headers</Verdict>}
    >
      {({ cors }) => (
        <>
          <CheckList checks={cors.issues.map((issue) => ({ label: issue, level: "fail" }))} />
          <Facts rows={[["Access-Control-Allow-Origin", cors.acao], ["Access-Control-Allow-Credentials", cors.acac]]} />
          {!cors.acao && <Note>The site sends no CORS headers, so browsers keep its answers away from other websites.</Note>}
        </>
      )}
    </LookupPanel>
  );
}

/* ─── WAF DETECTION ─── */
type WafAnswer = { waf: ReturnType<typeof detectWaf> };

export function WafPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="shield" title="WAF detection" about="Signs of a web application firewall in front of the site"
      kind="url" defaultTarget={defaultTarget} request={scan<WafAnswer>("waf")}
      verdict={({ waf }) => <Verdict level="none">{waf.length ? "Firewall found" : "No WAF detected"}</Verdict>}
    >
      {({ waf }) => waf.length
        ? <CheckList checks={waf.map((found) => ({ label: found.name, detail: `Confidence: ${found.confidence}`, level: "none", word: "Detected" }))} />
        : <Note>Nothing in the headers or cookies points to a known firewall.</Note>}
    </LookupPanel>
  );
}

/* ─── HTTP METHODS ─── */
type MethodsAnswer = {
  methods: { allowed: string[]; error?: string; hasTrace?: boolean; hasPut?: boolean; hasDelete?: boolean; hasPatch?: boolean };
};

function riskyMethods({ methods }: MethodsAnswer): Check[] {
  const checks: Check[] = [];
  if (methods.hasTrace) checks.push({ label: "TRACE is enabled", detail: "It repeats requests back, which can expose headers", level: "warn" });
  if (methods.hasPut) checks.push({ label: "PUT is enabled", detail: "It can create or replace files if access is not limited", level: "warn" });
  if (methods.hasDelete) checks.push({ label: "DELETE is enabled", detail: "It can remove data if access is not limited", level: "fail" });
  if (methods.hasPatch) checks.push({ label: "PATCH is enabled", detail: "It can change data if access is not limited", level: "warn" });
  return checks;
}

export function MethodsPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="terminal" title="HTTP methods" about="Which request methods the server says it allows"
      kind="url" defaultTarget={defaultTarget} request={scan<MethodsAnswer>("methods")}
      verdict={(data) => {
        const risky = riskyMethods(data);
        if (!data.methods.allowed.length) return <Verdict level="none">Not listed</Verdict>;
        if (!risky.length) return <Verdict level="pass">Only safe methods</Verdict>;
        return <Verdict level={risky.some((check) => check.level === "fail") ? "fail" : "warn"}>{risky.length} risky</Verdict>;
      }}
    >
      {(data) => {
        const { allowed, error } = data.methods;
        return (
          <>
            {allowed.length > 0
              ? <div className="mt-3 flex flex-wrap gap-1.5">{allowed.map((method) => <span key={method} className="badge font-mono text-foreground">{method}</span>)}</div>
              : <Note>{error ? `${error}.` : "The server does not list its allowed methods."}</Note>}
            <CheckList checks={riskyMethods(data)} />
          </>
        );
      }}
    </LookupPanel>
  );
}

/* ─── COOKIES ─── */
type CookiesAnswer = { cookies: ReturnType<typeof analyzeCookies> };

export function CookiesPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="database" title="Cookies" about="Safety flags on the cookies the site sets"
      kind="url" defaultTarget={defaultTarget} request={scan<CookiesAnswer>("cookies")}
      verdict={({ cookies }) => {
        const weak = cookies.filter((cookie) => cookie.issues.length).length;
        if (!cookies.length) return <Verdict level="none">No cookies set</Verdict>;
        return weak ? <Verdict level="warn">{weak} of {cookies.length} need work</Verdict> : <Verdict level="pass">All flags set</Verdict>;
      }}
    >
      {({ cookies }) => cookies.length === 0 ? <Note>The site set no cookies on this request.</Note> : (
        <ul className="mt-2 divide-y divide-border">
          {cookies.map((cookie, i) => (
            <li key={i} className="py-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="mr-1.5 font-mono text-[13px] [overflow-wrap:anywhere]">{cookie.name}</span>
                <Verdict level={cookie.secure ? "pass" : "fail"}>{cookie.secure ? "Secure" : "Not Secure"}</Verdict>
                <Verdict level={cookie.httponly ? "pass" : "fail"}>{cookie.httponly ? "HttpOnly" : "Not HttpOnly"}</Verdict>
                <Verdict level="none">SameSite: {cookie.samesite}</Verdict>
              </div>
              {cookie.issues.length > 0 && <p className="mt-1.5 text-xs text-warning">{cookie.issues.join(" · ")}</p>}
            </li>
          ))}
        </ul>
      )}
    </LookupPanel>
  );
}

/* ─── TLS AND HSTS ─── */
type TlsAnswer = { tls: ReturnType<typeof parseHsts> & Partial<Certificate> & { error?: string } };

function tlsChecks({ tls }: TlsAnswer): Check[] {
  const checks: Check[] = [tls.hsts
    ? { label: "HSTS is on", detail: [tls.maxAge && `max-age ${tls.maxAge}`, tls.includeSubDomains && "includeSubDomains", tls.preload && "preload"].filter(Boolean).join(", "), level: "pass" }
    : { label: "HSTS is off", detail: "Browsers are not told to always use HTTPS", level: "fail" }];
  if (tls.error) checks.push({ label: "Certificate not checked", detail: tls.error, level: "warn" });
  if (tls.version) {
    checks.push({ label: `Protocol ${tls.version}`, detail: tls.cipher, level: ["TLSv1.2", "TLSv1.3"].includes(tls.version) ? "pass" : "fail" });
    checks.push({
      label: tls.trusted ? "Certificate is trusted" : `Certificate problem: ${tls.problem}`,
      detail: tls.issuer && `Issued by ${tls.issuer}`,
      level: tls.trusted ? "pass" : "fail",
    });
    if (typeof tls.daysLeft === "number") {
      checks.push({
        label: tls.daysLeft < 0 ? `Expired ${-tls.daysLeft} days ago` : `Expires in ${tls.daysLeft} days`,
        detail: tls.expires?.slice(0, 10),
        level: tls.daysLeft >= 14 ? "pass" : tls.daysLeft >= 0 ? "warn" : "fail",
      });
    }
  }
  return checks;
}

export function TlsPanel({ defaultTarget }: PanelProps) {
  return (
    <LookupPanel
      icon="lock" title="TLS and HSTS" about="Protocol, certificate and whether HTTPS is forced"
      kind="url" defaultTarget={defaultTarget} request={scan<TlsAnswer>("tls")}
      verdict={(data) => <Tally checks={tlsChecks(data)} />}
    >
      {(data) => <CheckList checks={tlsChecks(data)} />}
    </LookupPanel>
  );
}
