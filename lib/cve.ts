export const CVE_ID = /^CVE-\d{4}-\d{4,10}$/;

/** One CVE as the scan server's own list knows it (worker GET /cve/<id>). */
export interface CveAnswer {
  cve: {
    id: string; published: string | null; last_modified: string | null; cvss: number | null; severity: string | null;
    vector: string | null; cwe: string | null; summary: string | null; known_exploited: boolean;
    products: { vendor: string; product: string; versions: string[] }[];
  } | null;
  list_age_hours: number | null;
  active_test: boolean;
}
