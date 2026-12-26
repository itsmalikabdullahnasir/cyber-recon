import "server-only";

/** Ask the scan server about a CVE. Null when it gives no answer; the reason goes to the server log. */
export async function askWorker<T>(path: string, seconds: number): Promise<T | null> {
  const url = process.env.RECON_WORKER_URL?.replace(/\/$/, "");
  const secret = process.env.RECON_WORKER_SECRET;
  if (!url || !secret) return null;
  try {
    const response = await fetch(`${url}${path}`, { headers: { "X-Worker-Secret": secret }, signal: AbortSignal.timeout(seconds * 1000), cache: "no-store" });
    if (response.ok) return await response.json();
    console.error(`Scan server: ${path} gave ${response.status}`);
  } catch (error) {
    console.error(`Scan server: ${path} failed`, error instanceof Error ? error.name : error);
  }
  return null;
}
