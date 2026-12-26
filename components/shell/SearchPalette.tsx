"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Icon, type IconName } from "@/components/ui/Icon";
import { NAV_ITEMS } from "@/components/shell/nav";
import { CVE_ID } from "@/lib/cve";
import { createClient } from "@/lib/supabase/client";

type Hit = { kind: string; id: string; title: string; subtitle: string | null; href: string };
const KIND: Record<string, { icon: IconName; label: string }> = {
  page: { icon: "arrow-right", label: "Page" },
  target: { icon: "target", label: "Target" },
  subdomain: { icon: "globe", label: "Subdomain" },
  host: { icon: "server", label: "Host" },
  finding: { icon: "findings", label: "Finding" },
  scan: { icon: "scan", label: "Scan" },
  cve: { icon: "database", label: "CVE list" },
};

const pagesFor = (query: string): Hit[] =>
  NAV_ITEMS.filter((item) => `${item.label} ${item.title}`.toLowerCase().includes(query.toLowerCase()))
    .map((item) => ({ kind: "page", id: item.href, title: item.label, subtitle: item.sub, href: item.href }));

/** A whole CVE number can be looked up, also when no finding has it. */
const cveFor = (query: string): Hit[] => {
  const id = query.toUpperCase();
  return CVE_ID.test(id) ? [{ kind: "cve", id, title: id, subtitle: "What it is, and whether our scans look for it", href: `/cve/${id}` }] : [];
};

/** One box that finds any target, subdomain, host, finding or scan. Ctrl K opens it from anywhere. */
export function SearchPalette() {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen(true);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open) dialog.current?.showModal();
  }, [open]);

  return (
    <>
      <button type="button" onClick={() => setOpen(true)} aria-label="Search" title="Search (Ctrl K)" className="btn shrink-0 max-lg:w-[38px] max-lg:px-0">
        <Icon name="search" size={16} />
        <span className="hidden text-muted lg:inline">Search</span>
        <kbd className="hidden rounded-md border border-border-strong px-1.5 py-0.5 font-sans text-[10px] text-muted lg:inline">Ctrl K</kbd>
      </button>
      {open && (
        <dialog
          ref={dialog}
          aria-label="Search"
          onClose={() => setOpen(false)}
          onClick={(event) => { if (event.target === event.currentTarget) dialog.current?.close(); }}
          className="card mx-auto mt-[10vh] w-[min(640px,calc(100vw-2rem))] max-w-none overflow-hidden p-0 text-foreground backdrop:bg-black/60"
        >
          <SearchBox close={() => dialog.current?.close()} />
        </dialog>
      )}
    </>
  );
}

function SearchBox({ close }: { close: () => void }) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [found, setFound] = useState<{ query: string; hits: Hit[]; error: string | null } | null>(null);
  const [picked, setPicked] = useState(0);
  const text = query.trim();

  useEffect(() => {
    if (text.length < 2) return;
    let current = true;
    const timer = setTimeout(async () => {
      const { data, error } = await createClient().rpc("search_all", { p_query: text, p_limit: 20 });
      if (current) setFound({ query: text, hits: (data as Hit[] | null) ?? [], error: error?.message ?? null });
    }, 200);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [text]);

  const ready = found?.query === text;
  const hits = [...cveFor(text), ...(text.length >= 2 && ready ? found.hits : []), ...pagesFor(text)];
  const at = Math.min(picked, Math.max(0, hits.length - 1));

  function go(hit: Hit) {
    close();
    router.push(hit.href);
  }

  function onKeyDown(event: React.KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (hits.length) setPicked((at + (event.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length);
    } else if (event.key === "Enter" && hits[at]) {
      event.preventDefault();
      go(hits[at]);
    }
  }

  return (
    <>
      <div className="flex items-center gap-3 border-b border-border px-4">
        <Icon name="search" size={17} className="shrink-0 text-muted" />
        <input
          autoFocus
          role="combobox"
          aria-expanded="true"
          aria-controls="search-results"
          aria-activedescendant={hits[at] ? `hit-${at}` : undefined}
          aria-label="Search targets, subdomains, hosts, findings and scans"
          placeholder="Search a domain, IP, finding, scan or CVE number"
          value={query}
          onChange={(event) => { setQuery(event.target.value); setPicked(0); }}
          onKeyDown={onKeyDown}
          autoComplete="off"
          spellCheck={false}
          className="min-h-14 min-w-0 flex-1 bg-transparent text-base outline-none"
        />
        <button type="button" onClick={close} className="btn btn-sm">Close</button>
      </div>
      <p role="status" className={text.length >= 2 && (!ready || found.error || !hits.length) ? "px-4 py-3 text-sm text-muted" : "sr-only"}>
        {text.length < 2 ? "" : !ready ? "Searching…" : found.error ? `Search is not working right now: ${found.error}` : hits.length ? `${hits.length} results` : `Nothing matches "${text}".`}
      </p>
      <ul id="search-results" role="listbox" aria-label="Results" className="max-h-[55vh] overflow-y-auto p-2">
        {hits.map((hit, index) => {
          const kind = KIND[hit.kind] ?? KIND.page;
          return (
            <li
              key={`${hit.kind}-${hit.id}`}
              id={`hit-${index}`}
              role="option"
              aria-selected={index === at}
              ref={(node) => { if (index === at) node?.scrollIntoView({ block: "nearest" }); }}
              onMouseMove={() => { if (index !== at) setPicked(index); }}
              onClick={() => go(hit)}
              className={`flex min-h-12 cursor-pointer items-center gap-3 rounded-xl px-3 py-2 ${index === at ? "bg-tint-strong" : ""}`}
            >
              <Icon name={kind.icon} size={17} className="shrink-0 text-accent" />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm">{hit.title}</span>
                {hit.subtitle && <span className="block truncate text-xs text-muted">{hit.subtitle}</span>}
              </span>
              <span className="shrink-0 text-xs text-muted">{kind.label}</span>
            </li>
          );
        })}
      </ul>
    </>
  );
}
