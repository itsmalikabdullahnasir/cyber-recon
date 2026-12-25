"use client";

import { useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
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

/** A titled group of fields: heading and hint on the left, fields on the right. */
function Group({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <div role="group" aria-label={title} className="grid gap-4 border-t border-border py-6 md:grid-cols-[200px_1fr] md:gap-8">
      <div>
        <h2 className="text-sm font-medium">{title}</h2>
        <p className="mt-1 text-xs text-muted">{hint}</p>
      </div>
      <div className="grid min-w-0 grid-cols-1 gap-4 sm:grid-cols-2">{children}</div>
    </div>
  );
}

export function NewTargetForm() {
  const [name, setName] = useState("");
  const [category, setCategory] = useState("University");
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
    if (!name.trim()) {
      setError("Target name is required");
      return;
    }
    setError(null);
    setLoading(true);

    const supabase = createClient();
    const { data: created, error } = await supabase.from("targets").insert({
      name: name.trim(),
      category,
      domain: domain.trim() || null,
      ip_range: ipRange.trim() || null,
      scope,
      status,
      owner: owner.trim() || null,
      description: description.trim() || null,
      priority,
      methodology: methodology || null,
    }).select("id").single();

    if (error) {
      setError(error.message);
      setLoading(false);
      return;
    }

    router.push(`/targets/${created.id}`);
    router.refresh();
  }

  return (
    <Card order={0} className="mx-auto w-full max-w-4xl sm:p-6">
      <CardHeader icon="target" title="New target" as="h1" sub="Add a system to your workspace. Its hosts, scans and findings are kept together." />

      <form onSubmit={handleSubmit} className="mt-6">
        <Group title="System" hint="What it is and where it lives">
          <label className={LABEL}>
            <span>Name <span className="text-danger">*</span></span>
            <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Bahria University" aria-required="true" autoFocus className="field" />
          </label>
          <label className={LABEL}>
            Domain
            <input type="text" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="e.g. bahria.edu.pk" className="field font-mono" />
          </label>
          <label className={`${LABEL} sm:col-span-2`}>
            IP range
            <input type="text" value={ipRange} onChange={(e) => setIpRange(e.target.value)} placeholder="e.g. 192.0.2.0/24, 10.0.0.1-10.0.0.254" className="field font-mono" />
          </label>
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <span className="text-xs text-muted">Category</span>
            <div className="-mx-1 flex flex-wrap gap-1.5" role="group" aria-label="Category">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  aria-pressed={category === cat}
                  data-active={category === cat}
                  onClick={() => setCategory(cat)}
                  className="seg-item inline-flex min-h-[34px] items-center gap-2"
                >
                  <Icon name={categoryIcon(cat)} size={15} />
                  {cat}
                </button>
              ))}
            </div>
          </div>
        </Group>

        <Group title="Scope" hint="What you are allowed to test">
          <label className={LABEL}>
            Scope
            <select value={scope} onChange={(e) => setScope(e.target.value as Scope)} className="field">
              <option>In Scope</option>
              <option>Out of Scope</option>
            </select>
          </label>
          <label className={`${LABEL} sm:col-span-2`}>
            Scope notes
            <textarea value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What is in bounds for this engagement, and what is not?" rows={3} className="field" />
          </label>
        </Group>

        <Group title="Engagement" hint="How the work is planned">
          <label className={LABEL}>
            Status
            <select value={status} onChange={(e) => setStatus(e.target.value as TargetStatus)} className="field">
              {TARGET_STATUSES.map((value) => <option key={value}>{value}</option>)}
            </select>
          </label>
          <label className={LABEL}>
            Priority
            <select value={priority} onChange={(e) => setPriority(e.target.value as Priority)} className="field">
              <option>None</option>
              <option>Low</option>
              <option>Medium</option>
              <option>High</option>
              <option>Critical</option>
            </select>
          </label>
          <label className={LABEL}>
            Methodology
            <select value={methodology} onChange={(e) => setMethodology(e.target.value)} className="field">
              <option value="">None chosen</option>
              {METHODOLOGY_PRESETS.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label className={LABEL}>
            Owner
            <input type="text" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="e.g. You" className="field" />
          </label>
        </Group>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-border pt-5">
          {error && <p role="alert" className="mr-auto text-[13px] text-danger max-sm:w-full">{error}</p>}
          <Link href="/" className="btn">Cancel</Link>
          <button type="submit" disabled={loading} className="btn btn-accent">{loading ? "Creating…" : "Create target"}</button>
        </div>
      </form>
    </Card>
  );
}
