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
      <Icon name={theme === "dark" ? "sun" : "moon"} size={19} />
    </button>
  );
}
