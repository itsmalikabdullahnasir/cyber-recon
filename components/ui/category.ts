import type { IconName } from "@/components/ui/Icon";

const CATEGORY_ICON: Record<string, IconName> = {
  University: "cap",
  Corp: "building",
  Government: "bank",
  CTF: "flag",
  Healthcare: "heart",
  Finance: "bank",
  Retail: "cart",
  Telecom: "activity",
  Startup: "layers",
};

/** Categories are free text, so anything unknown gets the folder. */
export function categoryIcon(category: string): IconName {
  return CATEGORY_ICON[category] ?? "folder";
}
