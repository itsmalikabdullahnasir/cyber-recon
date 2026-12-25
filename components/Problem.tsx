"use client";

import { useEffect } from "react";
import { Icon } from "@/components/ui/Icon";

/** Shown when a page breaks: what happened, and two ways on. */
export function Problem({ error, retry }: { error: Error & { digest?: string }; retry: () => void }) {
  useEffect(() => {
    console.error(error);
  }, [error]);
  return (
    <section role="alert" className="card mx-auto flex max-w-lg flex-col items-center px-6 py-12 text-center">
      <Icon name="refresh" size={28} className="text-accent" />
      <h1 className="card-title mt-4">This page did not load</h1>
      <p className="mt-2 text-sm text-muted">Your scans and results are safe. Try again, and if it keeps happening, check the server page.</p>
      <div className="mt-6 flex flex-wrap justify-center gap-2">
        <button type="button" onClick={retry} className="btn btn-accent">Try again</button>
        {/* A full load, so a broken page state cannot follow along. */}
        {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
        <a href="/" className="btn">Go to Home</a>
      </div>
      {error.digest && <p className="mt-5 text-xs text-muted-dim">Error code {error.digest}</p>}
    </section>
  );
}
