// SSRF protection for server-side requests to addresses a user typed.
// The host is resolved once, every address must be public, and the connection
// goes to the address that was checked: a second lookup by the HTTP client could
// return a different, internal one (DNS rebinding). Every redirect is checked the
// same way. Node runtime only, so routes that use this export runtime = "nodejs".

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { isPublicIp } from "@/lib/target";

/** The address may not be requested. The message can be shown to the user. */
export class RefusedUrlError extends Error {}

export interface PublicAddress { url: URL; host: string; ip: string }

/** Resolve the URL's host and throw if any of its addresses is internal. */
export async function assertPublicUrl(raw: string): Promise<PublicAddress> {
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    throw new RefusedUrlError("That is not a valid web address. Write it like https://example.com.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new RefusedUrlError("Only http and https addresses can be checked.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true }).catch(() => [])).map((record) => record.address);
  if (!ips.length) throw new Error(`Could not find an address for ${host}. Check the spelling.`);
  if (!ips.every(isPublicIp)) throw new RefusedUrlError(`${host} points to a private address, so it is not checked.`);
  return { url, host, ip: ips[0] };
}

/** A lookup for node:http and node:https that only ever answers with the checked address. */
export function pinnedLookup(ip: string): net.LookupFunction {
  const family = net.isIPv6(ip) ? 6 : 4;
  return (_host, options, done) => {
    if (options.all) done(null, [{ address: ip, family }]);
    else done(null, ip, family);
  };
}

export interface SafeResponse { status: number; headers: Headers; body: string; url: URL; ip: string }
interface SafeOptions {
  method?: string; headers?: Record<string, string>; timeoutMs?: number;
  /** How much of the body to read. The default reads none. */
  maxBody?: number;
  /** Also talk to servers whose certificate is broken. Only for checks that send nothing secret. */
  allowBadCertificate?: boolean;
}

function requestOnce({ url, host, ip }: PublicAddress, options: SafeOptions, signal: AbortSignal): Promise<SafeResponse> {
  const { method = "GET", headers = {}, maxBody = 0, allowBadCertificate = false } = options;
  return new Promise((resolve, reject) => {
    const request = (url.protocol === "https:" ? https : http).request(url, {
      method, signal, agent: false, lookup: pinnedLookup(ip),
      headers: { Accept: "*/*", "Accept-Encoding": "identity", ...headers },
      ...(url.protocol === "https:" && { rejectUnauthorized: !allowBadCertificate, servername: net.isIP(host) ? "" : host }),
    }, (response) => {
      const answer = new Headers();
      for (let i = 0; i < response.rawHeaders.length; i += 2) {
        // A header the Headers class does not accept is not worth failing the check for.
        try { answer.append(response.rawHeaders[i], response.rawHeaders[i + 1]); } catch {}
      }
      const chunks: Buffer[] = [];
      let size = 0;
      const finish = () => {
        response.destroy();
        resolve({ status: response.statusCode ?? 0, headers: answer, body: Buffer.concat(chunks).toString("utf8").slice(0, maxBody), url, ip });
      };
      if (!maxBody) return finish();
      response.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size >= maxBody) finish();
      });
      response.on("end", finish);
      response.on("error", reject);
    });
    request.on("error", reject);
    request.end();
  });
}

/** Request a public address, following redirects only to other public addresses. */
export async function safeFetch(raw: string, options: SafeOptions = {}, maxRedirects = 4): Promise<SafeResponse> {
  const signal = AbortSignal.timeout(options.timeoutMs ?? 10_000);
  let current = raw;
  try {
    for (let i = 0; i <= maxRedirects; i++) {
      const response = await requestOnce(await assertPublicUrl(current), options, signal);
      const next = response.status >= 300 && response.status < 400 ? response.headers.get("location") : null;
      if (!next) return response;
      current = new URL(next, response.url).toString();
    }
  } catch (error) {
    if (signal.aborted) throw new Error("The site did not answer in time. Try again in a moment.");
    throw error;
  }
  throw new Error("The site keeps redirecting, so the check stopped.");
}
