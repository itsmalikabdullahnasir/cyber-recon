"use client";

import Link from "next/link";
import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

const REQUEST_TIMEOUT_MS = 20_000;

/** Reset errors in words that say what to do next. */
function explain(message: string): string {
  if (/rate limit|too many/i.test(message)) return "Too many attempts. Wait a minute, then try again.";
  if (/failed to fetch|network|load failed/i.test(message)) return "Could not reach the service. Check your connection and try again.";
  return message || "Could not send the reset link. Try again.";
}

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sent, setSent] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const redirectTo = `${window.location.origin}/auth/callback?next=/reset-password`;
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("The service took too long to answer. Try again.")), REQUEST_TIMEOUT_MS);
      });
      const { error } = await Promise.race([
        createClient().auth.resetPasswordForEmail(email.trim(), { redirectTo }),
        timeout,
      ]);
      // Show the same confirmation whether or not the address has an account, so
      // this page can't be used to find out which emails are registered.
      if (error && /rate limit|too many|failed to fetch|network|load failed/i.test(error.message)) {
        setError(explain(error.message));
        setLoading(false);
        return;
      }
      setSent(true);
    } catch (error) {
      setError(explain(error instanceof Error ? error.message : ""));
    } finally {
      setLoading(false);
      clearTimeout(timer);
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
            <h1 className="numeral mt-5 text-[34px]">Reset password</h1>
            <p className="mt-2.5 text-sm text-muted">
              {sent ? "Check your inbox" : "We'll email you a link to set a new password"}
            </p>
          </div>

          {sent ? (
            <div className="mt-7 flex flex-col gap-4">
              <p className="rounded-xl border border-success/30 bg-success/10 px-3.5 py-3 text-xs text-success">
                If an account exists for <span className="font-medium [overflow-wrap:anywhere]">{email.trim()}</span>, a
                password-reset link is on its way. The link expires after a short while, so use it soon.
              </p>
              <Link href="/login" className="btn mt-1 min-h-11">Back to sign in</Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="mt-7 flex flex-col gap-4">
              <div>
                <label htmlFor="reset-email" className="mb-1.5 block text-xs text-muted">Email</label>
                <input
                  id="reset-email"
                  type="email"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  required
                  disabled={loading}
                  aria-invalid={Boolean(error)}
                  aria-describedby={error ? "reset-error" : undefined}
                  className="field"
                />
              </div>

              {error && <p id="reset-error" role="alert" className="rounded-xl border border-danger/30 bg-danger/10 px-3.5 py-2.5 text-xs text-danger">{error}</p>}

              <button type="submit" disabled={loading} className="btn btn-accent mt-1 min-h-11">
                {loading ? "Sending…" : "Send reset link"}
              </button>
              <Link href="/login" className="text-center text-xs text-muted hover:text-fg">Back to sign in</Link>
            </form>
          )}
        </Card>
        <p className="mt-5 text-center text-xs text-muted">Authorized personnel only</p>
      </div>
    </main>
  );
}
