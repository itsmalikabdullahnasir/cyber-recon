import type { IconName } from "@/components/ui/Icon";

export type TargetTab = "overview" | "assets" | "findings" | "pages" | "changes" | "settings" | "scan" | "tools";

/** `scan` and `tools` are opened by the buttons in the header instead. */
export const TABS: { id: TargetTab; label: string; icon: IconName }[] = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "assets", label: "Assets", icon: "globe" },
  { id: "findings", label: "Findings", icon: "findings" },
  { id: "pages", label: "Pages & APIs", icon: "window" },
  { id: "changes", label: "Changes", icon: "compare" },
  { id: "settings", label: "Settings", icon: "settings" },
];

/** Names from before the tabs were merged, for saved links. */
const OLD_NAMES: Record<string, TargetTab> = { subdomains: "assets", hosts: "assets", scans: "scan", notes: "settings" };

export const tabFrom = (value: string | null): TargetTab =>
  value === "scan" || value === "tools" ? value : TABS.find((tab) => tab.id === value)?.id ?? OLD_NAMES[value ?? ""] ?? "overview";
