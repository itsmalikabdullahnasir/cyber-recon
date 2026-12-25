"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { EngagementGroupMember, Finding, Host, ModuleRegistry, PipelineProfile, Scan, ScopeEntry, Subdomain, Target } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { selectAll } from "@/lib/supabase/selectAll";
import { GroupMembersCard, type MemberFilter } from "@/components/console/GroupMembersCard";
import { GroupQueueCard } from "@/components/console/GroupQueueCard";
import { ModeChoice, WorkflowSelect, type ScanMode } from "@/components/console/WorkflowPicker";
import { ScopeManager } from "@/components/ScopeManager";
import { ReconResults } from "@/components/ReconResults";
import { ScanRow } from "@/components/ScanRow";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { parseTarget } from "@/lib/target";

type GroupLite = Pick<Target, "id" | "name" | "category"> & { is_console?: boolean };

export function ConsoleClient({
  consoleTargetId,
  userEmail,
  groups,
  scopeEntries: scopeInit,
  initialScans,
  subdomains: subsInit,
  hosts: hostsInit,
  findings: findingsInit,
  members: membersInit,
  initialMemberCount,
}: {
  consoleTargetId: string;
  userEmail: string;
  groups: GroupLite[];
  scopeEntries: ScopeEntry[];
  initialScans: Scan[];
  subdomains: Subdomain[];
  hosts: Host[];
  findings: Finding[];
  members: EngagementGroupMember[];
  initialMemberCount: number;
}) {
  const [groupId, setGroupId] = useState(consoleTargetId);
  const [newGroup, setNewGroup] = useState("");
  const [groupList, setGroupList] = useState<GroupLite[]>(groups);

  const [input, setInput] = useState("");
  const [bulk, setBulk] = useState(false);
  const [pipelineRegistry, setPipelineRegistry] = useState<ModuleRegistry | null>(null);
  const [pipelineProfiles, setPipelineProfiles] = useState<PipelineProfile[]>([]);
  const [selectedPipeline, setSelectedPipeline] = useState("builtin:basic_passive");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [scopeActionBusy, setScopeActionBusy] = useState(false);

  const [scopeEntries, setScopeEntries] = useState<ScopeEntry[]>(scopeInit);
  const [scans, setScans] = useState<Scan[]>(initialScans);
  const [subs, setSubs] = useState<Subdomain[]>(subsInit);
  const [hosts, setHosts] = useState<Host[]>(hostsInit);
  const [finds, setFinds] = useState<Finding[]>(findingsInit);
  const [members, setMembers] = useState<EngagementGroupMember[]>(membersInit);
  const [memberCount, setMemberCount] = useState(initialMemberCount);
  const [memberLoading, setMemberLoading] = useState(false);
  const [memberError, setMemberError] = useState<string | null>(null);
  const [memberHasMore, setMemberHasMore] = useState(membersInit.length < initialMemberCount);
  const [selectAllMembers, setSelectAllMembers] = useState(false);
  const [excludedMembers, setExcludedMembers] = useState<Set<string>>(new Set());
  const [selectedMembers, setSelectedMembers] = useState<Set<string>>(new Set());
  const [memberSearch, setMemberSearch] = useState("");
  const [memberFilter, setMemberFilter] = useState<MemberFilter>("all");
  const [pending, setPending] = useState<number | null>(null);
  const [failed, setFailed] = useState<number | null>(null);
  const [statusCounts, setStatusCounts] = useState({ queued: null as number | null, running: null as number | null, done: null as number | null, failed: null as number | null, total: null as number | null });
  const [statusError, setStatusError] = useState<string | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [scanListError, setScanListError] = useState<string | null>(null);
  const [loadingMoreScans, setLoadingMoreScans] = useState(false);
  const [visibleScans, setVisibleScans] = useState(8);
  const [resultsHasMore, setResultsHasMore] = useState(
    [subsInit, hostsInit, findingsInit].some((rows) => rows.length === 200),
  );
  const scanStatus = useRef<Map<string, string>>(new Map(initialScans.map((s) => [s.id, s.status])));
  const liveRefreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  async function writeAudit(action: string, targetId: string | null, metadata: Record<string, unknown> = {}) {
    const supabase = createClient();
    const { error } = await supabase.from("audit_logs").insert({
      actor_email: userEmail,
      action,
      target_id: targetId,
      metadata,
    });
    if (error) console.error("Could not write audit event", error.message);
  }

  useEffect(() => {
    Promise.all([fetch("/api/modules"), fetch("/api/pipelines")])
      .then(async ([modulesRes, profilesRes]) => {
        if (!modulesRes.ok || !profilesRes.ok) throw new Error("Could not load scan pipelines");
        const [modules, profiles] = await Promise.all([modulesRes.json(), profilesRes.json()]);
        setPipelineRegistry(modules);
        setPipelineProfiles(profiles.profiles ?? []);
      })
      .catch(() => setNotice({ kind: "err", text: "Could not load the scan workflows. Reload the page to try again." }));
  }, []);

  const selectedPipelineData = useMemo(() => {
    if (selectedPipeline.startsWith("builtin:")) {
      const key = selectedPipeline.slice("builtin:".length);
      const profile = pipelineRegistry?.profiles?.[key];
      return profile ? { name: profile.name, description: profile.description, modules: profile.modules.map((id) => ({ id, enabled: true })), profileId: null } : null;
    }
    const profile = pipelineProfiles.find((p) => p.id === selectedPipeline);
    return profile ? { name: profile.name, description: profile.description, modules: profile.modules, profileId: profile.id } : null;
  }, [pipelineProfiles, pipelineRegistry, selectedPipeline]);

  const pipelineModuleNames = useMemo(() => {
    const names = new Map((pipelineRegistry?.modules ?? []).map((m) => [m.id, m.name]));
    return selectedPipelineData?.modules.filter((m) => m.enabled).map((m) => names.get(m.id) ?? m.id) ?? [];
  }, [pipelineRegistry, selectedPipelineData]);

  const selectedMode: ScanMode = useMemo(() => {
    const active = selectedPipelineData?.modules.some((module) =>
      module.enabled && pipelineRegistry?.modules.some((definition) => definition.id === module.id && definition.tier === "active"),
    );
    return active ? "full" : "passive";
  }, [pipelineRegistry, selectedPipelineData]);

  const workflowRisk = selectedMode === "full" ? "High" : "Low";

  function chooseWorkflow(value: string) {
    setSelectedPipeline(value);
  }

  const refreshPending = useCallback(async (id: string) => {
    setStatusLoading(true);
    const supabase = createClient();
    const statuses = await Promise.all(["queued", "running", "done", "failed"].map((status) =>
      supabase.from("scans").select("id", { count: "exact", head: true }).eq("target_id", id).eq("status", status),
    ));
    // User-cancelled scans are stored as status "failed" with this exact error.
    // Count them separately so the re-runnable "failed" total matches what the
    // re-run action (which skips cancelled rows) will actually re-queue.
    const cancelled = await supabase
      .from("scans")
      .select("id", { count: "exact", head: true })
      .eq("target_id", id)
      .eq("status", "failed")
      .eq("error", "cancelled by user");
    const error = [...statuses, cancelled].find((result) => result.error)?.error?.message ?? null;
    if (error) {
      setStatusError(error);
      setStatusLoading(false);
      return;
    }
    const counts = {
      queued: statuses[0].count ?? 0,
      running: statuses[1].count ?? 0,
      done: statuses[2].count ?? 0,
      failed: statuses[3].count ?? 0,
    };
    setStatusCounts({ ...counts, total: Object.values(counts).reduce((sum, count) => sum + count, 0) });
    setPending(counts.queued + counts.running);
    // Only count re-runnable (genuinely failed, not cancelled) scans.
    setFailed(Math.max(0, counts.failed - (cancelled.count ?? 0)));
    setStatusError(null);
    setStatusLoading(false);
  }, []);

  const loadFor = useCallback(async (id: string) => {
    const supabase = createClient();
    const [sc, sd, h, f, scp, gm, gmc] = await Promise.all([
      supabase.from("scans").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 24),
      supabase.from("subdomains").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("hosts").select("*").eq("target_id", id).order("risk_score", { ascending: false, nullsFirst: false }).order("id").range(0, 199),
      supabase.from("findings").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("scope_entries").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 49),
      supabase.from("engagement_group_members").select("*").eq("group_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("engagement_group_members").select("id", { count: "exact", head: true }).eq("group_id", id),
    ]);
    setScans(sc.data ?? []);
    setScanListError(sc.error?.message ?? null);
    setVisibleScans(8);
    setSubs(sd.data ?? []);
    setHosts(h.data ?? []);
    setFinds(f.data ?? []);
    setResultsHasMore([sd.data, h.data, f.data].some((rows) => (rows?.length ?? 0) === 200));
    setScopeEntries(scp.data ?? []);
    setMembers(gm.data ?? []);
    setMemberCount(gmc.count ?? 0);
    setMemberHasMore((gm.data?.length ?? 0) < (gmc.count ?? 0));
    setMemberError(gm.error?.message ?? gmc.error?.message ?? null);
    setSelectAllMembers(false);
    setExcludedMembers(new Set());
    setSelectedMembers(new Set());
    scanStatus.current = new Map((sc.data ?? []).map((s) => [s.id, s.status]));
    await refreshPending(id);
  }, [refreshPending]);

  const loadMoreMembers = async () => {
    if (memberLoading || !memberHasMore) return;
    setMemberLoading(true);
    try {
      const supabase = createClient();
      const { data, error } = await supabase
        .from("engagement_group_members")
        .select("*")
        .eq("group_id", groupId)
        .order("created_at", { ascending: false })
        .order("id")
        .range(members.length, members.length + 199);
      if (error) throw new Error(error.message);
      setMembers((current) => [...current, ...(data ?? [])]);
      setMemberHasMore(members.length + (data?.length ?? 0) < memberCount);
      setMemberError(null);
    } catch (error) {
      setMemberError(error instanceof Error ? error.message : "Could not load group members");
    } finally {
      setMemberLoading(false);
    }
  };

  const getAllMembers = async () => {
    const supabase = createClient();
    const all: EngagementGroupMember[] = [];
    for (let offset = 0; offset < memberCount; offset += 1000) {
      const { data, error } = await supabase
        .from("engagement_group_members")
        .select("*")
        .eq("group_id", groupId)
        .order("created_at", { ascending: false })
        .order("id")
        .range(offset, Math.min(offset + 999, memberCount - 1));
      if (error) throw new Error(error.message);
      all.push(...(data ?? []));
      if (!data || data.length < 1000) break;
    }
    return all;
  };

  const getRecentMemberValues = async () => {
    const supabase = createClient();
    const recent = new Set<string>();
    for (let offset = 0; ; offset += 1000) {
      const { data, error } = await supabase
        .from("scans")
        .select("input, finished_at")
        .eq("target_id", groupId)
        .gte("finished_at", new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString())
        .order("finished_at", { ascending: false })
        .range(offset, offset + 999);
      if (error) throw new Error(error.message);
      for (const scan of data ?? []) {
        recent.add(scan.input);
      }
      if (!data || data.length < 1000) break;
    }
    return recent;
  };

  const loadMoreScans = async () => {
    if (loadingMoreScans || statusCounts.total === null || scans.length >= statusCounts.total) return;
    setLoadingMoreScans(true);
    try {
      const supabase = createClient();
      const { data, error } = await supabase
        .from("scans")
        .select("*")
        .eq("target_id", groupId)
        .order("created_at", { ascending: false })
        .order("id")
        .range(scans.length, scans.length + 24);
      if (error) throw new Error(error.message);
      setScans((current) => [...current, ...(data ?? [])]);
    } catch (error) {
      setNotice({ kind: "err", text: error instanceof Error ? error.message : "Could not load more scans" });
    } finally {
      setLoadingMoreScans(false);
    }
  };

  const loadResults = useCallback(async (id: string) => {
    const supabase = createClient();
    const [sd, h, f] = await Promise.all([
      supabase.from("subdomains").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("hosts").select("*").eq("target_id", id).order("risk_score", { ascending: false, nullsFirst: false }).order("id").range(0, 199),
      supabase.from("findings").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
    ]);
    setSubs(sd.data ?? []);
    setHosts(h.data ?? []);
    setFinds(f.data ?? []);
    setResultsHasMore([sd.data, h.data, f.data].some((rows) => (rows?.length ?? 0) === 200));
  }, []);

  const loadMoreResults = async () => {
    const supabase = createClient();
    const [sd, h, f] = await Promise.all([
      supabase.from("subdomains").select("*").eq("target_id", groupId).order("created_at", { ascending: false }).order("id").range(subs.length, subs.length + 199),
      supabase.from("hosts").select("*").eq("target_id", groupId).order("risk_score", { ascending: false, nullsFirst: false }).order("id").range(hosts.length, hosts.length + 199),
      supabase.from("findings").select("*").eq("target_id", groupId).order("created_at", { ascending: false }).order("id").range(finds.length, finds.length + 199),
    ]);
    if (sd.error || h.error || f.error) {
      setNotice({ kind: "err", text: sd.error?.message ?? h.error?.message ?? f.error?.message ?? "Could not load more results" });
      return;
    }
    setSubs((current) => [...current, ...(sd.data ?? [])]);
    setHosts((current) => [...current, ...(h.data ?? [])]);
    setFinds((current) => [...current, ...(f.data ?? [])]);
    setResultsHasMore([sd.data, h.data, f.data].some((rows) => (rows?.length ?? 0) === 200));
  };

  // When the selected group changes (and isn't the initial default), load it.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    // "__new__" is the "New group…" sentinel, not a real target id — loading it
    // would fire queries with target_id="__new__" that error against the uuid
    // column and flash a spurious error banner.
    // loadFor is async; its setState calls run in a later microtask, not
    // synchronously in the effect body, so the rule is a false positive here.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (groupId !== "__new__") loadFor(groupId);
  }, [groupId, loadFor]);

  // Live scans for the selected group; reload results when a scan finishes.
  useEffect(() => {
    // "__new__" is the sentinel for an unsaved group — there is nothing to
    // subscribe to or count yet, and a target_id=eq.__new__ filter would error.
    if (groupId === "__new__") return;
    const supabase = createClient();
    const scheduleRefresh = () => {
      if (liveRefreshTimer.current) return;
      liveRefreshTimer.current = setTimeout(() => {
        liveRefreshTimer.current = null;
        void loadFor(groupId);
      }, 1500);
    };
    const channel = supabase
      .channel(`console:${groupId}`)
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "scans", filter: `target_id=eq.${groupId}` },
        (payload) => {
          const row = payload.new as Scan;
          const prev = scanStatus.current.get(row.id);
          scanStatus.current.set(row.id, row.status);
          // Debounced refresh on any status change for this group's scans.
          if (prev !== row.status) scheduleRefresh();
        },
      )
      .subscribe();
    const t = setTimeout(() => refreshPending(groupId), 0);
    return () => {
      clearTimeout(t);
      if (liveRefreshTimer.current) clearTimeout(liveRefreshTimer.current);
      supabase.removeChannel(channel);
    };
  }, [groupId, loadFor, refreshPending]);

  const parsed = useMemo(() => parseInput(input), [input]);
  const importable = useMemo(() => parseImport(input), [input]);

  async function ensureGroup(): Promise<string | null> {
    if (groupId !== "__new__") return groupId;
    const name = newGroup.trim();
    if (!name) {
      setNotice({ kind: "err", text: "Enter a name for the new group first." });
      return null;
    }
    const supabase = createClient();
    const { data, error } = await supabase
      .from("targets")
      .insert({ name, category: "Engagement", scope: "In Scope", status: "Recon" })
      .select("id, name, category")
      .single();
    if (error || !data) {
      setNotice({ kind: "err", text: error?.message ?? "Could not create group" });
      return null;
    }
    setGroupList((g) => [{ ...data }, ...g]);
    void writeAudit("group_created", data.id, { name });
    setNewGroup("");
    setGroupId(data.id);
    return data.id;
  }

  async function addEnteredTargetToScopeAndRetry() {
    const target = parseTarget(parsed[0] ?? "");
    if (!target || groupId === "__new__") {
      setNotice({ kind: "err", text: "Enter a valid target and choose an existing group before adding to the allowlist." });
      return;
    }
    setScopeActionBusy(true);
    try {
      const supabase = createClient();
      const { error } = await supabase.from("scope_entries").upsert(
        {
          target_id: groupId,
          kind: target.kind === "ip" ? "ip" : "domain",
          value: target.value,
          note: "added before active workflow run",
        },
        { onConflict: "target_id,kind,value", ignoreDuplicates: true },
      );
      if (error) throw new Error(error.message);
      setScopeEntries((entries) => [
        ...entries,
        { id: `pending-${target.value}`, target_id: groupId, kind: target.kind, value: target.value, note: "added before active workflow run", created_at: new Date().toISOString() },
      ]);
      await launch();
    } catch (e) {
      setNotice({ kind: "err", text: `Could not add the target to the allowlist: ${e instanceof Error ? e.message : "unknown error"}` });
    } finally {
      setScopeActionBusy(false);
    }
  }

  async function importMembers() {
      const values = [...new Set(parsed.map((value) => parseTarget(value)).filter((value): value is NonNullable<typeof value> => !!value).map((value) => value.value))];
      if (!values.length) {
        setNotice({ kind: "err", text: "Enter valid public domains or IPs to import." });
        return;
      }
      setBusy(true);
      try {
        const target = await ensureGroup();
        if (!target) return;
        const supabase = createClient();
        const rows = values.map((value) => {
          const parsedTarget = parseTarget(value);
          return { group_id: target, value, kind: parsedTarget?.kind ?? "domain" };
        });
        const { error } = await supabase.from("engagement_group_members").upsert(rows, { onConflict: "group_id,value", ignoreDuplicates: true });
        if (error) throw new Error(error.message);
        await loadFor(target);
        void writeAudit("group_members_imported", target, { count: values.length });
        setInput("");
        setNotice({ kind: "ok", text: `Saved ${values.length} group member${values.length === 1 ? "" : "s"}. No scans were started.` });
      } catch (error) {
        setNotice({ kind: "err", text: error instanceof Error ? error.message : "Could not import group members" });
      } finally {
        setBusy(false);
      }
    }

  async function scanMembers(values: string[]) {
    if (!values.length) return;
    for (let i = 0; i < values.length; i += 50) {
      await launch(values.slice(i, i + 50));
    }
  }

  async function launch(targetsOverride?: string[]) {
    const targetsToLaunch = targetsOverride ?? parsed;
    if (targetsToLaunch.length === 0) {
      setNotice({ kind: "err", text: "Enter at least one IP or domain." });
      return;
    }
    setNotice(null);
    setBusy(true);
    try {
      const target = await ensureGroup();
      if (!target) return;
      const batch = targetsToLaunch.slice(0, 50);
      // Warn about targets that already have a scan in this group — but allow continuing.
      const dupes = batch.filter((t) => scans.some((s) => s.input === t));
      if (
        dupes.length &&
        !confirm(
          `${dupes.length} of these already have a scan: ${dupes.slice(0, 6).join(", ")}${dupes.length > 6 ? ", …" : ""}.\n\nRun them again anyway?`,
        )
      ) {
        return;
      }
      const res = await fetch("/api/console", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: selectedMode,
          targets: batch,
          group_id: target,
          authorize: false,
          profile_id: selectedPipelineData?.profileId ?? null,
          pipeline: selectedPipelineData?.modules ?? null,
        }),
      });
      const data = await res.json();
      void writeAudit("scan_request_completed", target, { requested: batch.length, accepted: data.accepted ?? 0 });
      if (!res.ok) {
        const resultErrors = (data.results ?? [])
          .filter((result: { status?: string; target?: string; error?: string }) => result.error)
          .slice(0, 5)
          .map((result: { target?: string; error?: string }) => `${result.target ?? "target"}: ${result.error}`);
        const message = resultErrors.length
          ? resultErrors.join(" · ")
          : data.detail
            ? `${data.error ?? "Scan request failed"}: ${data.detail}`
            : data.error || "Scan request failed";
        setNotice({ kind: "err", text: message });
      } else {
        const refused = (data.results ?? []).filter((r: { status: string }) => r.status !== "accepted");
        const parts = [`${data.accepted} of ${data.total} scan${data.total === 1 ? "" : "s"} queued`];
        if (data.worker_online === false) parts.push("The scan worker is offline; these start when it is back");
        if (targetsToLaunch.length > 50) parts.push(`Only the first 50 of ${targetsToLaunch.length.toLocaleString()} were sent. Import the list to add the rest`);
        refused.slice(0, 5).forEach((r: { target: string; error?: string }) => parts.push(`${r.target}: ${r.error}`));
        setNotice({ kind: data.accepted > 0 ? "ok" : "err", text: parts.join(" · ") });
        if (data.accepted > 0) setInput("");
      }
    } catch {
      setNotice({ kind: "err", text: "Could not reach the app server. Check your connection and try again." });
    } finally {
      setBusy(false);
    }
  }

  async function runImport(scanAfter: boolean) {
    if (!importable) return;
    setNotice(null);
    setBusy(true);
    try {
      const target = await ensureGroup();
      if (!target) return;
      const supabase = createClient();
      const memberRows = importable.flatMap((item) => {
        const entries = [item.name, item.ip].filter((value): value is string => !!value);
        return entries.flatMap((value) => {
          const parsedTarget = parseTarget(value);
          return parsedTarget ? [{ group_id: target, value: parsedTarget.value, kind: parsedTarget.kind }] : [];
        });
      });
      const { error: memberError } = await supabase.from("engagement_group_members").upsert(memberRows, {
        onConflict: "group_id,value",
        ignoreDuplicates: true,
      });
      if (memberError) throw new Error(memberError.message);
      const [exSubs, exHosts] = await Promise.all([
        selectAll<{ name: string }>((from, to) => supabase.from("subdomains").select("name").eq("target_id", target).order("id").range(from, to)),
        selectAll<{ ip: string }>((from, to) => supabase.from("hosts").select("ip").eq("target_id", target).order("id").range(from, to)),
      ]);
      const haveNames = new Set(exSubs.map((s) => s.name.toLowerCase()));
      const haveIps = new Set(exHosts.map((h) => h.ip));
      const check = ({ error }: { error: { message: string } | null }) => { if (error) throw new Error(error.message); };
      const subRows: Record<string, unknown>[] = [];
      const hostRows: Record<string, unknown>[] = [];
      for (const it of importable) {
        if (haveNames.has(it.name)) continue;
        haveNames.add(it.name);
        subRows.push({
          target_id: target, name: it.name, ip: it.ip, resolved_ips: it.ip ? [it.ip] : null,
          is_cdn: it.cdn, cdn_name: it.cdn ? "Cloudflare" : null,
          status: it.ip ? "Active" : "Unknown", discovered_by: "import",
        });
        if (it.ip && !haveIps.has(it.ip)) {
          haveIps.add(it.ip);
          hostRows.push({
            target_id: target, ip: it.ip, status: "Live", is_cdn: it.cdn,
            cdn_name: it.cdn ? "Cloudflare" : null, hostname: it.name, checked_by: "import",
          });
        }
      }
      const skipped = importable.length - subRows.length;
      const newNames = subRows.map((r) => r.name as string);
      for (let i = 0; i < subRows.length; i += 500) {
        check(await supabase.from("subdomains").insert(subRows.slice(i, i + 500)));
        setNotice({ kind: "ok", text: `Importing… ${Math.min(i + 500, subRows.length)} / ${subRows.length}` });
      }
      for (let i = 0; i < hostRows.length; i += 500) check(await supabase.from("hosts").insert(hostRows.slice(i, i + 500)));

      let queued = 0;
      let scanCancelled = false;
      if (scanAfter && newNames.length) {
        // Bulk scans now run through the SELECTED workflow (same pipeline/profile/
        // mode as a normal scan), not the old fast "enrich" path. The worker's DB
        // poller reads scans.pipeline / scans.mode per row, so a direct insert is
        // enough — no per-scan API round-trip, so thousands can queue at once.
        const mode = selectedMode;
        const workflowName = selectedPipelineData?.name ?? "selected workflow";
        if (mode === "full") {
          // Active workflow: confirm once, then authorize every imported name in
          // this group's scope so the worker's active-stage gate passes unattended.
          const ok = window.confirm(
            `Queue ${newNames.length} scan(s) through the "${workflowName}" workflow (ACTIVE).\n\n` +
              `This runs active modules (port scan, directory brute-force, vuln templates, web-server scan) against every imported host, and adds them to this group's authorized scope so the whole batch runs without asking again. Only continue for systems you are permitted to test.\n\n` +
              `Authorize and queue all ${newNames.length}?`,
          );
          if (ok) {
            check(await supabase.from("targets").update({ scope: "In Scope" }).eq("id", target));
            const scopeRows = newNames.map((n) => ({
              target_id: target, kind: "domain", value: n.toLowerCase(), note: "auto-authorized from bulk import",
            }));
            for (let i = 0; i < scopeRows.length; i += 500) {
              check(await supabase.from("scope_entries").upsert(scopeRows.slice(i, i + 500), {
                onConflict: "target_id,kind,value", ignoreDuplicates: true,
              }));
            }
          } else {
            scanCancelled = true;
          }
        }
        if (!scanCancelled) {
          const profile_id = selectedPipelineData?.profileId ?? null;
          const pipeline = selectedPipelineData?.modules ?? null;
          const scanRows = newNames.map((n) => ({
            target_id: target, input: n, mode, status: "queued",
            requested_by_email: userEmail, profile_id, pipeline,
          }));
          for (let i = 0; i < scanRows.length; i += 500) {
            check(await supabase.from("scans").insert(scanRows.slice(i, i + 500)));
            setNotice({ kind: "ok", text: `Queueing scans… ${Math.min(i + 500, scanRows.length)} / ${scanRows.length}` });
          }
          queued = scanRows.length;
          await refreshPending(target);
        }
      }

      await loadFor(target);
      const parts = [`Imported ${subRows.length} new`];
      if (skipped > 0) parts.push(`${skipped} already present (skipped)`);
      if (queued > 0) parts.push(`${queued} "${selectedPipelineData?.name ?? "scan"}" scans queued`);
      else if (scanCancelled) parts.push("scanning cancelled (rows imported only)");
      setNotice({ kind: "ok", text: parts.join(" · ") });
      setInput("");
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "Import failed" });
    } finally {
      setBusy(false);
    }
  }

  async function deleteGroup() {
    if (groupId === consoleTargetId || groupId === "__new__") return;
    const g = groupList.find((x) => x.id === groupId);
    if (!confirm(`Delete group "${g?.name ?? "this group"}" and ALL its hosts, subdomains, findings and scans? This cannot be undone.`)) return;
    setBusy(true);
    try {
      const supabase = createClient();
      await supabase.from("scans").update({ status: "failed", error: "group deleted" }).eq("target_id", groupId).eq("status", "queued");
      const { error } = await supabase.from("targets").delete().eq("id", groupId); // cascades to hosts/subdomains/findings/scans/scope
      if (error) throw new Error(error.message);
      void writeAudit("group_deleted", null, { name: g?.name ?? null });
      setGroupList((list) => list.filter((x) => x.id !== groupId));
      setGroupId(consoleTargetId);
      setNotice({ kind: "ok", text: `Group "${g?.name ?? ""}" deleted.` });
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "Could not delete group" });
    } finally {
      setBusy(false);
    }
  }

  async function stopQueue() {
    setBusy(true);
    try {
      const supabase = createClient();
      // Cancel queued AND the running scan. The worker checks the row status at
      // each stage boundary and aborts the one in progress.
      const { error } = await supabase
        .from("scans")
        .update({ status: "failed", error: "cancelled by user" })
        .eq("target_id", groupId)
        .in("status", ["queued", "running"]);
      if (error) throw new Error(error.message);
      await refreshPending(groupId);
      await loadFor(groupId);
      setNotice({ kind: "ok", text: "Queue stopped. Waiting scans are cancelled, and running scans stop at their next step." });
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "Could not stop the queue" });
    } finally {
      setBusy(false);
    }
  }

  async function reRunFailed() {
    if ((failed ?? 0) > 20 && !confirm(`Queue ${failed?.toLocaleString()} failed scans again? Full scans actively test their targets.`)) return;
    setBusy(true);
    try {
      const supabase = createClient();
      // Resume genuinely-failed scans: re-queue them (poller re-runs in order).
      // A user-cancelled scan is stored as status "failed" with the error
      // "cancelled by user" — exclude those so "Re-run failed" never restarts
      // scans the user deliberately stopped.
      const { error } = await supabase
        .from("scans")
        .update({ status: "queued", error: null, finished_at: null, started_at: null, stage: null, stages: {} })
        .eq("target_id", groupId)
        .eq("status", "failed")
        .neq("error", "cancelled by user");
      if (error) throw new Error(error.message);
      await refreshPending(groupId);
      await loadFor(groupId);
      setNotice({ kind: "ok", text: "Failed scans are queued again." });
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "Could not re-run failed scans" });
    } finally {
      setBusy(false);
    }
  }

  const memberLastScan = useMemo(() => {
    const result = new Map<string, string>();
    for (const scan of scans) {
      if (!result.has(scan.input) && scan.finished_at) result.set(scan.input, scan.finished_at);
    }
    return result;
  }, [scans]);
  const filteredMembers = useMemo(() => {
    const query = memberSearch.trim().toLowerCase();
    return members.filter((member) => {
      if (query && !member.value.toLowerCase().includes(query)) return false;
      const scanned = memberLastScan.has(member.value);
      return memberFilter === "all" || (memberFilter === "scanned" ? scanned : !scanned);
    });
  }, [memberFilter, memberLastScan, memberSearch, members]);
  const [skipRecent, setSkipRecent] = useState(false);
  const selectedMemberCount = selectAllMembers ? Math.max(memberCount - excludedMembers.size, 0) : selectedMembers.size;
  const allMembersSelected = memberCount > 0 && selectedMemberCount === memberCount;
  const scanGroupMembers = async (all: boolean) => {
    setBusy(true);
    try {
      const allMembers = await getAllMembers();
      const recent = skipRecent ? await getRecentMemberValues() : new Set<string>();
      const values = allMembers
        .filter((member) => all || (selectAllMembers ? !excludedMembers.has(member.value) : selectedMembers.has(member.value)))
        .map((member) => member.value)
        .filter((value) => !recent.has(value));
      if (values.length > 100 && !confirm(`Queue ${values.length.toLocaleString()} scans? The worker runs two at a time.`)) return;
      await scanMembers(values);
    } catch (error) {
      setNotice({ kind: "err", text: error instanceof Error ? error.message : "Could not prepare group scan" });
    } finally {
      setBusy(false);
    }
  };
  const exportMembers = () => {
    const payload = members.map((member) => ({
      value: member.value,
      kind: member.kind,
      last_scanned: memberLastScan.get(member.value) ?? null,
    }));
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${groupList.find((group) => group.id === groupId)?.name ?? "engagement-group"}-members.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  const selectableGroups = groupList.filter((g) => g.id !== consoleTargetId);
  const assignTargets = groupList.filter((g) => !g.is_console && g.id !== groupId);

  const isNewGroup = groupId === "__new__";
  const groupName = groupId === consoleTargetId ? "Scan Console" : groupList.find((group) => group.id === groupId)?.name ?? "this group";
  const targetCount = Math.min(parsed.length, 50);
  const startLabel = targetCount === 0
    ? "Start scan"
    : `Start ${parsed.length > 50 ? "the first " : ""}${targetCount} ${selectedMode} scan${targetCount === 1 ? "" : "s"}`;

  function toggleAllMembers() {
    if (allMembersSelected || selectAllMembers) {
      setSelectAllMembers(false);
      setExcludedMembers(new Set());
    } else {
      setSelectAllMembers(true);
      setSelectedMembers(new Set());
    }
  }

  // With "select all" on, unticking a member leaves it out instead.
  function toggleMember(value: string) {
    const change = selectAllMembers ? setExcludedMembers : setSelectedMembers;
    change((current) => {
      const next = new Set(current);
      if (next.has(value)) next.delete(value);
      else next.add(value);
      return next;
    });
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-4 lg:grid-cols-[1.55fr_1fr]">
        <Card glow className="flex flex-col">
          <CardHeader
            icon="scan"
            title="New scan"
            sub="Scan one IP or domain, or many at once."
            action={
              <div className="seg" role="group" aria-label="How to enter targets">
                <button type="button" aria-pressed={!bulk} data-active={!bulk} onClick={() => setBulk(false)} className="seg-item">One line</button>
                <button type="button" aria-pressed={bulk} data-active={bulk} onClick={() => setBulk(true)} className="seg-item">List or JSON</button>
              </div>
            }
          />

          <div className="mt-5 flex flex-1 flex-col gap-4">
            <label className="flex flex-col gap-1.5">
              <span className="text-xs text-muted">Targets</span>
              {bulk ? (
                <textarea
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  rows={6}
                  placeholder={'One per line, or JSON:\n["example.com","203.0.113.10"]\nTo import hosts as well:\n[{"subdomain":"a.example.com","ip":"203.0.113.10","cloudflare":"true"}]'}
                  className="field font-mono"
                />
              ) : (
                <input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="example.com or 203.0.113.10"
                  autoCapitalize="none"
                  autoComplete="off"
                  spellCheck={false}
                  className="field py-3 font-mono"
                />
              )}
            </label>

            {importable && (
              <div className="tile flex flex-col gap-3 p-3.5">
                <p className="text-[13px] text-muted">
                  This list comes with IP addresses, so its <b className="font-medium text-foreground">{importable.length.toLocaleString()} host{importable.length === 1 ? "" : "s"}</b> can be loaded into the group right away.
                </p>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => runImport(true)}
                    disabled={busy}
                    className="btn"
                    title={`Load these hosts and queue a "${selectedPipelineData?.name ?? "selected"}" scan (${workflowRisk} risk) for each new one`}
                  >
                    <Icon name="play" size={14} /> Import and scan {importable.length.toLocaleString()}
                  </button>
                  <button type="button" onClick={() => runImport(false)} disabled={busy} className="btn" title="Load the hosts without scanning them">
                    <Icon name="download" size={14} /> Import {importable.length.toLocaleString()}, no scan
                  </button>
                </div>
              </div>
            )}
            {parsed.length > 50 && (
              <p className="rounded-2xl border border-warning/35 bg-warning/10 px-3.5 py-3 text-xs text-warning">
                That is <b>{parsed.length.toLocaleString()}</b> targets, and one batch starts <b>50</b> at most.{" "}
                {importable
                  ? "Import the hosts to load them all, then scan the ones you need."
                  : "To keep them all, open More options and save them to the group, then scan them from there."}
              </p>
            )}

            <ModeChoice registry={pipelineRegistry} saved={pipelineProfiles} mode={selectedMode} onChange={chooseWorkflow} />

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex min-w-0 flex-col gap-1.5">
                <span className="text-xs text-muted">Workflow</span>
                <WorkflowSelect registry={pipelineRegistry} saved={pipelineProfiles} value={selectedPipeline} onChange={chooseWorkflow} />
              </label>
              <label className="flex min-w-0 flex-col gap-1.5">
                <span className="text-xs text-muted">Save results in</span>
                <select value={groupId} onChange={(e) => setGroupId(e.target.value)} className="field">
                  <option value={consoleTargetId}>Scan Console (default)</option>
                  {selectableGroups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                  <option value="__new__">New group…</option>
                </select>
              </label>
              <p className={`text-xs text-muted ${isNewGroup ? "self-center" : "sm:col-span-2"}`}>
                {isNewGroup ? "The group is created when you start." : "Results land in this group and count toward its risk on the dashboard."}
              </p>
              {isNewGroup && (
                <label className="flex min-w-0 flex-col gap-1.5">
                  <span className="text-xs text-muted">Group name</span>
                  <input value={newGroup} onChange={(e) => setNewGroup(e.target.value)} placeholder="Example University" className="field" />
                </label>
              )}
            </div>

            <details className="group mt-auto">
              <summary className="flex min-h-[30px] w-fit list-none items-center gap-1.5 rounded-lg text-[13px] text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
                <Icon name="chevron-right" size={15} className="transition-transform group-open:rotate-90" /> More options
              </summary>
              <div className="tile mt-2 divide-y divide-border px-3.5">
                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0 flex-1 basis-56">
                    <p className="text-[13px] font-medium">Save without scanning</p>
                    <p className="mt-0.5 text-xs text-muted">
                      {isNewGroup ? "Available once the group exists." : "Keeps valid targets as group members, so you can scan them later."}
                    </p>
                  </div>
                  <button type="button" onClick={() => void importMembers()} disabled={busy || isNewGroup || parsed.length === 0} className="btn btn-sm">
                    <Icon name="plus" size={14} /> Save to group
                  </button>
                </div>
                <div className="py-3">
                  <p className="text-[13px] font-medium">What this workflow runs</p>
                  <p className="mt-0.5 text-xs text-muted">
                    {pipelineModuleNames.length ? `${selectedPipelineData?.name}, ${pipelineModuleNames.length} modules in this order:` : "Loading pipeline modules…"}
                  </p>
                  <ol className="mt-2 flex flex-wrap gap-1.5">
                    {pipelineModuleNames.map((name) => <li key={name} className="badge">{name}</li>)}
                  </ol>
                </div>
                <div className="py-3">
                  <p className="text-[13px] font-medium">What the scan modes mean</p>
                  <dl className="mt-1.5 flex flex-col gap-2 text-xs text-muted">
                    <div><dt className="inline font-medium text-foreground">Passive</dt>{" "}<dd className="inline">only reads: it finds subdomains, resolves DNS, visits web pages, identifies the software and matches known CVEs by version. Safe on anything.</dd></div>
                    <div><dt className="inline font-medium text-foreground">Full</dt>{" "}<dd className="inline">runs the chosen workflow, which can include nmap, a TLS audit, directory brute-force and nuclei. These active steps only run for targets in this group&apos;s allowlist.</dd></div>
                    <div><dt className="inline font-medium text-foreground">Enrich</dt>{" "}<dd className="inline">is a faster passive scan for hosts you already have, about 3 seconds each instead of 30. It skips finding subdomains. You see it on older imports; imports now use the chosen workflow.</dd></div>
                  </dl>
                </div>
              </div>
            </details>

            <button type="button" onClick={() => void launch()} disabled={busy || parsed.length === 0} className="btn btn-accent min-h-[44px] w-full sm:w-fit sm:px-6">
              {busy ? "Working…" : <><Icon name="play" size={15} /> {startLabel}</>}
            </button>
          </div>
        </Card>

        {isNewGroup ? (
          <Card className="flex flex-col">
            <CardHeader icon="shield" title="Allowlist" sub="Active tests only run against the targets listed here." />
            <Empty icon="shield" className="mt-4 flex-1" title="This group does not exist yet">
              Each group has its own allowlist. Start a passive scan to create the group, then add its targets here.
            </Empty>
          </Card>
        ) : (
          <ScopeManager key={groupId} targetId={groupId} entries={scopeEntries} />
        )}

        {!isNewGroup && (
          <>
            <GroupMembersCard
              groupName={groupName}
              members={filteredMembers}
              loadedCount={members.length}
              total={memberCount}
              lastScan={memberLastScan}
              error={memberError}
              loading={memberLoading}
              hasMore={memberHasMore}
              busy={busy}
              search={memberSearch}
              onSearch={setMemberSearch}
              filter={memberFilter}
              onFilter={setMemberFilter}
              skipRecent={skipRecent}
              onSkipRecent={setSkipRecent}
              selectedCount={selectedMemberCount}
              allSelected={allMembersSelected}
              isSelected={(value) => (selectAllMembers ? !excludedMembers.has(value) : selectedMembers.has(value))}
              onToggle={toggleMember}
              onToggleAll={toggleAllMembers}
              onScanAll={() => void scanGroupMembers(true)}
              onScanSelected={() => void scanGroupMembers(false)}
              onLoadMore={() => void loadMoreMembers()}
              onExport={exportMembers}
              onDeleteGroup={groupId === consoleTargetId ? undefined : () => void deleteGroup()}
            />
            <GroupQueueCard
              scans={scans}
              counts={statusCounts}
              pending={pending ?? 0}
              loading={statusLoading}
              busy={busy}
              countError={statusError}
              listError={scanListError}
              onStop={() => void stopQueue()}
              onRetryCounts={() => void refreshPending(groupId)}
              onRetryList={() => void loadFor(groupId)}
            />
          </>
        )}
      </div>

      {!isNewGroup && (
        <>
          <Card>
            <CardHeader
              icon="queue"
              title="Scans"
              sub={!statusCounts.total ? "In this group" : `${Math.min(visibleScans, scans.length).toLocaleString()} of ${statusCounts.total.toLocaleString()} in this group, newest first`}
              action={failed !== null && failed > 0 && (
                <button type="button" onClick={() => void reRunFailed()} disabled={busy} className="btn btn-sm" title="Queue failed scans again. Scans you stopped yourself are left out.">
                  <Icon name="refresh" size={14} /> Run {failed.toLocaleString()} failed again
                </button>
              )}
            />
            {scanListError ? (
              <div role="alert" className="mt-4 flex items-center justify-between gap-3 rounded-2xl border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
                <span title={scanListError}>Could not load the scans.</span>
                <button type="button" onClick={() => void loadFor(groupId)} className="btn btn-sm btn-danger">Retry</button>
              </div>
            ) : scans.length === 0 ? (
              <Empty icon="scan" className="mt-4" title="No scans in this group yet">Scans you start above show up here.</Empty>
            ) : (
              <div className="mt-5 grid items-start gap-3 xl:grid-cols-2">
                {scans.slice(0, visibleScans).map((s) => <ScanRow key={s.id} scan={s} />)}
              </div>
            )}
            {statusCounts.total !== null && (visibleScans < scans.length || scans.length < statusCounts.total) ? (
              <button
                type="button"
                onClick={() => {
                  if (visibleScans < scans.length) setVisibleScans((current) => current + 8);
                  else void loadMoreScans();
                }}
                disabled={loadingMoreScans}
                className="btn mx-auto mt-5 flex"
              >
                {loadingMoreScans ? "Loading…" : `Show more scans (${Math.max(statusCounts.total - visibleScans, 0).toLocaleString()} left)`}
              </button>
            ) : null}
          </Card>

          <ReconResults
            subdomains={subs}
            hosts={hosts}
            findings={finds}
            assignTargets={assignTargets}
            onAssigned={() => loadResults(groupId)}
            onLoadMore={resultsHasMore ? () => void loadMoreResults() : undefined}
          />
        </>
      )}

      {/* Sticks to the bottom of the screen, because the buttons that report here are spread over the page. */}
      <div role="status" className="sticky bottom-24 z-30 mx-auto w-full max-w-2xl empty:hidden md:bottom-5">
        {notice && (
          <div className="card animate-slide-in flex items-start gap-3 rounded-2xl border-border-strong bg-surface-raised px-4 py-3 text-[13px]">
            <Icon name={notice.kind === "ok" ? "check" : "findings"} size={17} strokeWidth={2} className={`mt-0.5 ${notice.kind === "ok" ? "text-success" : "text-danger"}`} />
            <div className="flex max-h-48 min-w-0 flex-1 flex-col gap-1.5 overflow-y-auto break-words">
              {notice.text.split(" · ").map((line, i) => <span key={i}>{line}</span>)}
              {notice.kind === "err" && selectedMode === "full" && !isNewGroup && parsed.length > 0 && (
                <button type="button" onClick={() => void addEnteredTargetToScopeAndRetry()} disabled={scopeActionBusy || busy} className="btn btn-sm mt-1 w-fit max-w-full">
                  <span className="truncate">{scopeActionBusy ? "Adding to the allowlist…" : `Allow ${parsed[0]} and retry`}</span>
                </button>
              )}
            </div>
            <button type="button" onClick={() => setNotice(null)} aria-label="Close message" className="btn btn-icon btn-sm btn-ghost -mr-1.5 -mt-0.5"><Icon name="x" size={14} /></button>
          </div>
        )}
      </div>
    </div>
  );
}

// Targets to scan (recognizes subdomain/domain/ip/host/target keys).
function parseInput(text: string): string[] {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith("[") || t.startsWith("{")) {
    try {
      const data = JSON.parse(t);
      const arr = Array.isArray(data) ? data : [data];
      const out: string[] = [];
      for (const it of arr) {
        if (typeof it === "string") out.push(it.trim());
        else if (it && typeof it === "object") {
          const v = it.subdomain ?? it.domain ?? it.host ?? it.target ?? it.ip;
          if (typeof v === "string") out.push(v.trim());
        }
      }
      return [...new Set(out.filter(Boolean))];
    } catch {
      /* fall through */
    }
  }
  return [...new Set(t.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
}

// Import shape: [{subdomain, ip, cloudflare}]. Returns null if it isn't that.
function parseImport(text: string): { name: string; ip: string | null; cdn: boolean }[] | null {
  const t = text.trim();
  if (!t.startsWith("[") && !t.startsWith("{")) return null;
  try {
    const data = JSON.parse(t);
    const arr = Array.isArray(data) ? data : [data];
    const out: { name: string; ip: string | null; cdn: boolean }[] = [];
    for (const it of arr) {
      if (!it || typeof it !== "object") continue;
      const name = String(it.subdomain ?? it.domain ?? it.host ?? "").trim().toLowerCase();
      if (!name) continue;
      const ipRaw = String(it.ip ?? "").trim();
      const ip = /^[0-9.]+$/.test(ipRaw) || ipRaw.includes(":") ? ipRaw : null;
      const cdn = it.cloudflare === true || it.cloudflare === "true" || it.cdn === true;
      out.push({ name, ip, cdn });
    }
    // Only treat as "import" if at least one row carries an IP (i.e. recon data, not bare targets).
    return out.length && out.some((r) => r.ip) ? out : null;
  } catch {
    return null;
  }
}
