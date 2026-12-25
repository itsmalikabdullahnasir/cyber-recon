"use client";

import { Component, useState, type ReactNode } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";

/** What a check runs against: the field's name, an example, and what to say when it is empty. */
const ADDRESS = {
  domain: { label: "Domain", example: "example.com", missing: "Enter a domain first, like example.com." },
  ip: { label: "IP address", example: "203.0.113.10", missing: "Enter an IP address first, like 203.0.113.10." },
  host: { label: "IP address or domain", example: "IP address or domain", missing: "Enter an IP address or a domain first." },
  url: { label: "Web address", example: "https://example.com", missing: "Enter a web address first, like https://example.com." },
  email: { label: "Email address", example: "user@example.com", missing: "Enter an email address first, like user@example.com." },
};

type CardProps = { icon: IconName; title: string; about: string; kind: keyof typeof ADDRESS };

export const missingAddress = (kind: keyof typeof ADDRESS) => ADDRESS[kind].missing;

/** Asks one of the app's own lookup routes. Every error it throws can be shown as it is. */
export async function postJson(route: string, body: object) {
  let response: Response;
  try {
    response = await fetch(route, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Could not reach the app server. Check your connection and try again.");
  }
  const answer = await response.json().catch(() => null);
  if (!response.ok || !answer) throw new Error(answer?.error || `The check failed (HTTP ${response.status}). Try again in a moment.`);
  return answer;
}

/** The card every lookup shares: what it checks, the address field, "Run check", then progress, errors and results. */
export function LookupCard({ icon, title, about, kind, target, onTarget, onRun, busy, busyText, error, children }: CardProps & {
  target: string; onTarget: (value: string) => void; onRun: () => void;
  busy: boolean; busyText?: string; error: string | null; children?: ReactNode;
}) {
  const { label, example } = ADDRESS[kind];
  return (
    <Card>
      <CardHeader icon={icon} title={title} sub={about} />
      <form className="mt-4 flex gap-2" onSubmit={(event) => { event.preventDefault(); onRun(); }}>
        <input
          value={target}
          onChange={(event) => onTarget(event.target.value)}
          aria-label={`${title}: ${label}`}
          placeholder={example}
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          className="field min-w-0 flex-1 font-mono"
        />
        <button type="submit" disabled={busy} className="btn btn-accent min-h-10 shrink-0">{busy ? "Checking…" : "Run check"}</button>
      </form>
      {busy && (
        <p role="status" className="mt-3 flex items-center gap-2 text-xs text-muted">
          <span className="h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 border-tint-strong border-t-accent" />
          {busyText ?? "Waiting for an answer. This can take a few seconds."}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-3 flex gap-2 rounded-xl border border-danger/35 bg-danger/10 px-3 py-2 text-[13px] text-danger [overflow-wrap:anywhere]">
          <Icon name="findings" size={16} className="mt-0.5" />
          <span className="min-w-0">{error}</span>
        </p>
      )}
      {children}
    </Card>
  );
}

/** Says which address the result belongs to, with the verdict or an action on the right. */
export function ResultFor({ target, aside, children }: { target: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <div className="animate-fade-in mt-4 border-t border-border pt-4">
      <div className="flex items-center justify-between gap-3">
        <p className="min-w-0 truncate text-xs text-muted">Result for <span className="font-mono text-foreground">{target}</span></p>
        {aside}
      </div>
      {children}
    </div>
  );
}

/** Outside services change their answers without warning. One that cannot be shown must not take the page down. */
class ResultBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed
      ? <p role="alert" className="mt-4 border-t border-border pt-4 text-[13px] text-warning">An answer came back, but in a form this page cannot show. Try again later.</p>
      : this.props.children;
  }
}

/** Calls the panel's own code while rendering, so that the boundary around it catches a mistake there. */
function LookupResult<T>({ target, data, verdict, body }: { target: string; data: T; verdict?: (data: T) => ReactNode; body: (data: T) => ReactNode }) {
  return <ResultFor target={target} aside={verdict?.(data)}>{body(data)}</ResultFor>;
}

/** A lookup that asks once and shows the answer. A new check clears the old answer, so it is never read as the new one. */
export function LookupPanel<T>({ defaultTarget = "", request, verdict, children, ...card }: CardProps & {
  defaultTarget?: string;
  request: (target: string) => Promise<T | null>;
  verdict?: (data: T) => ReactNode;
  children: (data: T) => ReactNode;
}) {
  const [target, setTarget] = useState(defaultTarget);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ target: string; data: T } | null>(null);

  async function run() {
    const address = target.trim();
    if (!address) return setError(missingAddress(card.kind));
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const data = await request(address);
      if (data) setResult({ target: address, data });
      else setError(`Nothing came back for ${address}. Check the address, or try again later.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The check failed. Try again in a moment.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <LookupCard {...card} target={target} onTarget={setTarget} onRun={() => void run()} busy={busy} error={error}>
      {/* The result unmounts before each new check, which also resets the boundary. */}
      {result && <ResultBoundary><LookupResult {...result} verdict={verdict} body={children} /></ResultBoundary>}
    </LookupCard>
  );
}
