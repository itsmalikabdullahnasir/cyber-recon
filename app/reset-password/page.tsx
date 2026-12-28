"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

const MIN_LENGTH = 8;

function explain(message: string): string {
  if (/should be different|same as the old/i.test(message)) return "Choose a password different from your current one.";
  if (/weak|at least|characters/i.test(message)) return `Use at least ${MIN_LENGTH} characters.`;
  if (/session|expired|not authenticated|Auth session missing/i.test(message)) return "expired";
  if (/failed to fetch|network|load failed/i.test(message)) return "Could not reach the service. Check your connection and try again.";
  return message || "Could not update the password. Try again.";
}

export default function ResetPasswordPage() {
  // "checking" until we know whether the recovery link gave us a session.
  const [ready, setReady] = useState<"checking" | "ok" | "invalid">("checking");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    // The callback exchanged the emailed code for a (recovery) session before
    // redirecting here. No session means the link was missing, wrong or expired.
    createClient().auth.getSession().then(({ data }) => {
      setReady(data.session ? "ok" : "invalid");
    });
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password.length < MIN_LENGTH) return setError(`Use at least ${MIN_LENGTH} characters.`);
    if (password !== confirm) return setError("The two passwords do not match.");
    setLoading(true);
    try {
      const { error } = await createClient().auth.updateUser({ password });
      if (error) {
        const msg = explain(error.message);
        if (msg === "expired") { setReady("invalid"); return; }
        setError(msg);
        setLoading(false);
        return;
      }
      setDone(true);
      // Land on the dashboard with the now-updated session.
      setTimeout(() => window.location.replace("/"), 1200);
    } catch (error) {
      setError(explain(error instanceof Error ? error.message : ""));
      setLoading(false);
    }
  }

  return (
    <main className="relative flex flex-1 items-center justify-center px-4 py-16">
      <div className="absolute right-4 top-4">
        <ThemeToggle />
      </div>

      <div className="w-full max-w-[400px]">
        <Card glow className="sm:p-8">
          <div className="flex flex-col items-center text-center">
            <span className="btn-accent flex h-14 w-14 items-center justify-center rounded-[18px]"><Icon name="shield" size={28} /></span>
            <h1 className="numeral mt-5 text-[34px]">New password</h1>
            <p className="mt-2.5 text-sm text-muted">
              {done ? "Password updated" : ready === "invalid" ? "This link cannot be used" : "Choose a new password for your account"}
            </p>
          </div>

          {ready === "checking" && (
            <p className="mt-7 text-center text-sm text-muted">Checking your link…</p>
          )}

          {ready === "invalid" && (
            <div className="mt-7 flex flex-col gap-4">
              <p className="rounded-xl border border-danger/30 bg-danger/10 px-3.5 py-3 text-xs text-danger">
                This reset link is invalid or has expired. Request a new one and use it promptly.
              </p>
              <Link href="/forgot-password" className="btn btn-accent mt-1 min-h-11">Request a new link</Link>
              <Link href="/login" className="text-center text-xs text-muted hover:text-fg">Back to sign in</Link>
            </div>
          )}

          {ready === "ok" && (done ? (
            <p className="mt-7 rounded-xl border border-success/30 bg-success/10 px-3.5 py-3 text-center text-xs text-success">
              Your password has been updated. Taking you to your workspace…
            </p>
          ) : (
            <form onSubmit={handleSubmit} className="mt-7 flex flex-col gap-4">
              <div>
                <label htmlFor="new-password" className="mb-1.5 block text-xs text-muted">New password</label>
                <input
                  id="new-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  required
                  minLength={MIN_LENGTH}
                  disabled={loading}
                  className="field"
                />
              </div>
              <div>
                <label htmlFor="confirm-password" className="mb-1.5 block text-xs text-muted">Confirm new password</label>
                <input
                  id="confirm-password"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  autoComplete="new-password"
                  required
                  minLength={MIN_LENGTH}
                  disabled={loading}
                  aria-invalid={Boolean(error)}
                  aria-describedby={error ? "reset-error" : undefined}
                  className="field"
                />
              </div>

              {error && <p id="reset-error" role="alert" className="rounded-xl border border-danger/30 bg-danger/10 px-3.5 py-2.5 text-xs text-danger">{error}</p>}

              <button type="submit" disabled={loading} className="btn btn-accent mt-1 min-h-11">
                {loading ? "Updating…" : "Update password"}
              </button>
            </form>
          ))}
        </Card>
        <p className="mt-5 text-center text-xs text-muted">Authorized personnel only</p>
      </div>
    </main>
  );
}
