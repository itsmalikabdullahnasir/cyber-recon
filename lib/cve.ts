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

export interface CveVersion { from: string; fixed: string; last: string; single: boolean }

/** The whole public record, asked for live (worker GET /cve/<id>/public). */
export interface CvePublic {
  answered: boolean;
  record: {
    status: string; reporter: string; published: string | null; last_modified: string | null; summary: string;
    scores: { source: string; version: string; score: number; severity: string; vector: string }[];
    weaknesses: string[];
    affected: { name: string; versions: CveVersion[] }[];
    links: { url: string; tags: string[] }[];
    cisa: { exploitation: string; automatable: string | null } | null;
    attacked: { name: string; since: string; due: string; action: string } | null;
  } | null;
  forecast: { chance: number; higher_than: number; date: string } | null;
}

type Words = Record<string, string>;
const HARM: Words = { H: "everything", C: "everything", L: "a part", P: "a part" };

/** A CVSS vector in plain words. Empty for a version we do not know. */
export function explainVector(vector: string | null): { label: string; text: string }[] {
  if (!vector || !/^CVSS:[34]\./.test(vector)) return [];
  const v: Words = Object.fromEntries(vector.split("/").slice(1).map((part) => part.split(":")));
  const say = (label: string, key: string, words: Words) => (words[v[key]] ? [{ label, text: words[v[key]] }] : []);
  const harm = ([["C", "read"], ["I", "change"], ["A", "stop"]] as const)
    .map(([key, verb]) => [verb, HARM[v[`V${key}`] ?? v[key]]] as const)
    .filter(([, much]) => much);
  const all = harm.length === 3 && harm.every(([, much]) => much === "everything");
  return [
    ...say("Attack from", "AV", { N: "Anywhere on the network or internet", A: "The same local network only", L: "The machine itself, or a file somebody opens there", P: "Physical access to the device" }),
    ...say("How hard", "AC", v.AT === "P" ? { L: "Needs a special situation on the target", H: "Hard, and needs a special situation on the target" } : { L: "Easy, works every time", H: "Hard, the attacker needs luck or a special situation" }),
    ...say("Account needed", "PR", { N: "No, anybody can try", L: "Yes, a normal account", H: "Yes, an admin account" }),
    ...say("Needs a victim to click", "UI", { N: "No", R: "Yes", P: "Yes, but only normal use", A: "Yes" }),
    {
      label: "What the attacker gets",
      text: all ? "Full control: can read, change and stop everything the software can reach"
        : harm.length ? `Can ${harm.map(([verb, much]) => `${verb} ${much}`).join(", ")}` : "Nothing directly on this system",
    },
  ];
}

const CWE: Record<string, [string, string]> = {
  "CWE-20": ["Unchecked input", "The software trusts input that it should check first."],
  "CWE-22": ["Path traversal", "A changed file path lets the attacker reach files outside the allowed folder."],
  "CWE-77": ["Command injection", "Text from the attacker becomes part of a command that the server runs."],
  "CWE-78": ["System command injection", "Text from the attacker becomes part of a command that the server runs."],
  "CWE-79": ["Cross-site scripting (XSS)", "The attacker's script runs in the browser of other visitors."],
  "CWE-89": ["SQL injection", "Text from the attacker becomes part of a database query, so the database can be read or changed."],
  "CWE-94": ["Code injection", "Text from the attacker is run as program code."],
  "CWE-119": ["Memory error", "The software reads or writes memory outside its own space."],
  "CWE-120": ["Buffer overflow", "Too much input overwrites nearby memory, which can lead to running the attacker's code."],
  "CWE-121": ["Stack overflow in memory", "Too much input overwrites nearby memory, which can lead to running the attacker's code."],
  "CWE-122": ["Heap overflow in memory", "Too much input overwrites nearby memory, which can lead to running the attacker's code."],
  "CWE-125": ["Reads outside its memory", "The software reads memory it should not, which can leak secrets or crash it."],
  "CWE-190": ["Number overflow", "A number grows too big and wraps around, which often leads to a memory error."],
  "CWE-200": ["Information leak", "The software shows information to people who should not see it."],
  "CWE-269": ["Wrong permissions", "A user can get more rights than they should have."],
  "CWE-284": ["Missing access control", "The software does not properly check who may do what."],
  "CWE-287": ["Broken login", "The login check can be passed without the right account."],
  "CWE-306": ["No login needed", "An important function works without any login."],
  "CWE-352": ["Forged request (CSRF)", "A bad site can make a signed-in visitor's browser do something they did not want."],
  "CWE-362": ["Race condition", "Two things happen at the same moment, and the software mixes them up."],
  "CWE-400": ["Uses up resources", "The attacker can make the software use so much that it stops working."],
  "CWE-416": ["Use after free", "The software uses memory it already gave back. An attacker can put their own data there and may get their code to run."],
  "CWE-434": ["Dangerous file upload", "The attacker can upload a file that the server then runs."],
  "CWE-476": ["Null pointer crash", "The software uses a value that is not there, and crashes."],
  "CWE-502": ["Unsafe data loading", "The software rebuilds objects from the attacker's data, which can run code."],
  "CWE-601": ["Open redirect", "A link on the trusted site can send visitors to a bad site."],
  "CWE-611": ["XML external entity (XXE)", "A special XML file makes the server read its own files or call other servers."],
  "CWE-639": ["Access by changed ID", "Changing a number in the request shows somebody else's data."],
  "CWE-770": ["No limits", "The attacker can ask for so much that the software stops working."],
  "CWE-787": ["Writes outside its memory", "The software writes memory it should not, which can lead to running the attacker's code."],
  "CWE-798": ["Built-in password", "The same password or key is inside every copy of the software."],
  "CWE-843": ["Type confusion", "The software treats data as the wrong kind, which can lead to running the attacker's code."],
  "CWE-862": ["Missing permission check", "The software does not check if the user may do this."],
  "CWE-863": ["Wrong permission check", "The software checks permissions, but the check can be passed."],
  "CWE-918": ["Server-side request forgery (SSRF)", "The attacker makes the server send requests to places only the server can reach."],
};

export function weakness(id: string): { name: string; text: string; url: string } {
  const [name, text] = CWE[id] ?? [id, ""];
  return { name, text, url: `https://cwe.mitre.org/data/definitions/${id.slice(4)}.html` };
}

/** "10.0.1 up to, not including, 10.0.9" in the words the page uses. */
export function versionText({ from, fixed, last, single }: CveVersion): string {
  if (single) return from;
  if (fixed) return from ? `${from} to before ${fixed}` : `Before ${fixed}`;
  if (last) return from ? `${from} to ${last}` : `Up to ${last}`;
  return from ? `${from} and later` : "All versions";
}
