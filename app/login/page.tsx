"use client";

import Link from "next/link";
import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

const SIGN_IN_TIMEOUT_MS = 20_000;

/** Sign-in errors in words that say what to do next. */
function explain(message: string): string {
  if (/invalid login credentials/i.test(message)) return "Wrong email or password. Check both and try again.";
  if (/email not confirmed/i.test(message)) return "This account's email address is not confirmed yet.";
  if (/rate limit|too many/i.test(message)) return "Too many attempts. Wait a minute, then try again.";
  if (/failed to fetch|network|load failed/i.test(message)) return "Could not reach the sign-in service. Check your connection and try again.";
  return message || "Sign-in failed. Try again.";
}

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("The sign-in service took too long to answer. Try again.")), SIGN_IN_TIMEOUT_MS);
      });
      const { data, error } = await Promise.race([
        createClient().auth.signInWithPassword({ email: email.trim(), password }),
        timeout,
      ]);
      if (error || !data.session) {
        setError(explain(error?.message ?? ""));
        setLoading(false);
        return;
      }
      // A full page load, not router.push: after an expired session the router
      // still has "/" cached as a redirect to /login, so a client-side move
      // left people on this page with no message. The button stays busy until
      // the dashboard replaces the page.
      window.location.replace("/");
    } catch (error) {
      setError(explain(error instanceof Error ? error.message : ""));
      setLoading(false);
    } finally {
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
            <h1 className="numeral mt-5 text-[34px]">Cyber Recon</h1>
            <p className="mt-2.5 text-sm text-muted">Sign in to your private recon workspace</p>
          </div>

          <form onSubmit={handleLogin} className="mt-7 flex flex-col gap-4">
            <div>
              <label htmlFor="login-email" className="mb-1.5 block text-xs text-muted">Email</label>
              <input
                id="login-email"
                type="email"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                required
                disabled={loading}
                className="field"
              />
            </div>
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label htmlFor="login-password" className="block text-xs text-muted">Password</label>
                <Link href="/forgot-password" className="text-xs text-muted hover:text-fg">Forgot password?</Link>
              </div>
              <input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
                disabled={loading}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? "login-error" : undefined}
                className="field"
              />
            </div>

            {error && <p id="login-error" role="alert" className="rounded-xl border border-danger/30 bg-danger/10 px-3.5 py-2.5 text-xs text-danger">{error}</p>}

            <button type="submit" disabled={loading} className="btn btn-accent mt-1 min-h-11">
              {loading ? "Signing in…" : "Sign in"}
            </button>
          </form>
        </Card>
        <p className="mt-5 text-center text-xs text-muted">Authorized personnel only</p>
      </div>
    </main>
  );
}
