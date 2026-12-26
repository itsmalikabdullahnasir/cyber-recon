"use client";

import { Icon } from "@/components/ui/Icon";
import { useTheme } from "@/lib/ThemeContext";

export function ThemeToggle() {
  const { theme, toggle } = useTheme();
  const label = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";

  return (
    <button
      type="button"
      onClick={toggle}
      title={label}
      aria-label={label}
      className="flex h-10 w-10 items-center justify-center rounded-2xl text-muted transition-colors hover:bg-tint hover:text-foreground"
    >
      {/* Both are in the page and the theme class picks one, so the right one shows before the scripts run. */}
      <Icon name="moon" size={19} className="[html:not(.light)_&]:hidden" />
      <Icon name="sun" size={19} className="[html.light_&]:hidden" />
    </button>
  );
}
