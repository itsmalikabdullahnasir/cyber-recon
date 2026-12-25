"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";
import type { Scope, TargetStatus, Priority } from "@/lib/types";
import {
  TARGET_STATUSES,
  CATEGORY_ICONS,
  METHODOLOGY_PRESETS,
} from "@/lib/types";
import Link from "next/link";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { categoryIcon } from "@/components/ui/category";

const CATEGORIES = Object.keys(CATEGORY_ICONS);
const LABEL = "flex min-w-0 flex-col gap-1.5 text-xs text-muted";

export function NewTargetForm() {
  const [name, setName] = useState("");
  const [category, setCategory] = useState("Other");
  const [domain, setDomain] = useState("");
  const [ipRange, setIpRange] = useState("");
  const [scope, setScope] = useState<Scope>("In Scope");
  const [status, setStatus] = useState<TargetStatus>("Not Started");
  const [owner, setOwner] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState<Priority>("None");
  const [methodology, setMethodology] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const address = domain.trim() ? parseTarget(domain) : null;
    if (domain.trim() && !address) return setError("This is not a public domain or IP address. Write it like example.com.");
    const title = name.trim() || address?.value;
    if (!title) return setError("Write a name or a domain, one of them is enough.");
    setError(null);
    setLoading(true);

    const supabase = createClient();
    const { data: created, error } = await supabase.from("targets").insert({
      name: title,
      category,
      domain: address?.kind === "domain" ? address.value : null,
      ip_range: [address?.kind === "ip" ? address.value : null, ipRange.trim()].filter(Boolean).join(", ") || null,
      scope,
      status,
      owner: owner.trim() || null,
      description: description.trim() || null,
      priority,
      methodology: methodology || null,
    }).select("id").single();

    if (error) {
      setError(`Could not add the target: ${error.message}`);
      setLoading(false);
      return;
    }

    router.push(`/targets/${created.id}`);
    router.refresh();
  }

  return (
    <Card order={0} className="mx-auto w-full max-w-2xl sm:p-6">
      <CardHeader icon="target" title="New target" as="h1" sub="One organisation or system you have permission to test. You can scan it right after this." />

      <form onSubmit={handleSubmit} className="mt-6">
        <div className="grid gap-4 sm:grid-cols-2">
          <label className={LABEL}>
            Domain or IP address
            <input type="text" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" autoFocus autoCapitalize="none" autoCorrect="off" spellCheck={false} className="field min-h-10 font-mono" />
          </label>
          <label className={LABEL}>
            Name
            <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="Example Ltd, or leave empty to use the domain" className="field min-h-10" />
          </label>
        </div>

        <details className="group mt-5 border-t border-border">
          <summary className="flex min-h-12 cursor-pointer list-none items-center gap-2 text-[13px] text-muted hover:text-foreground">
            <Icon name="chevron-down" size={14} className="transition-transform group-open:rotate-180" /> More details, all optional
          </summary>
          <div className="grid gap-4 pb-2 pt-1 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <span className="text-xs text-muted">Category</span>
              <div className="-mx-1 flex flex-wrap gap-1.5" role="group" aria-label="Category">
                {CATEGORIES.map((cat) => (
                  <button key={cat} type="button" aria-pressed={category === cat} data-active={category === cat} onClick={() => setCategory(cat)} className="seg-item inline-flex min-h-10 items-center gap-2">
                    <Icon name={categoryIcon(cat)} size={15} />
                    {cat}
                  </button>
                ))}
              </div>
            </div>
            <label className={`${LABEL} sm:col-span-2`}>
              IP ranges
              <input type="text" value={ipRange} onChange={(e) => setIpRange(e.target.value)} placeholder="192.0.2.0/24, 198.51.100.7" className="field min-h-10 font-mono" />
            </label>
            <label className={`${LABEL} sm:col-span-2`}>
              What may be tested, and what not
              <textarea value={description} onChange={(e) => setDescription(e.target.value)} placeholder="For example: the public website and its API. Not the mail server." rows={3} className="field" />
            </label>
            <label className={LABEL}>
              Permission
              <select value={scope} onChange={(e) => setScope(e.target.value as Scope)} className="field min-h-10">
                <option value="In Scope">In scope, may be tested</option>
                <option value="Out of Scope">Out of scope, do not test</option>
              </select>
            </label>
            <label className={LABEL}>
              Priority
              <select value={priority} onChange={(e) => setPriority(e.target.value as Priority)} className="field min-h-10">
                {["None", "Low", "Medium", "High", "Critical"].map((value) => <option key={value}>{value}</option>)}
              </select>
            </label>
            <label className={LABEL}>
              Stage of the work
              <select value={status} onChange={(e) => setStatus(e.target.value as TargetStatus)} className="field min-h-10">
                {TARGET_STATUSES.map((value) => <option key={value}>{value}</option>)}
              </select>
            </label>
            <label className={LABEL}>
              Methodology
              <select value={methodology} onChange={(e) => setMethodology(e.target.value)} className="field min-h-10">
                <option value="">None chosen</option>
                {METHODOLOGY_PRESETS.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
            </label>
            <label className={LABEL}>
              Owner
              <input type="text" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Who looks after it" className="field min-h-10" />
            </label>
          </div>
        </details>

        {error && <p role="alert" className="mt-4 text-[13px] text-danger">{error}</p>}
        <div className="mt-5 flex flex-wrap items-center justify-end gap-3 border-t border-border pt-5">
          <Link href="/targets" className="btn min-h-10">Cancel</Link>
          <button type="submit" disabled={loading} className="btn btn-accent min-h-10">{loading ? "Adding" : "Add target"}</button>
        </div>
      </form>
    </Card>
  );
}
