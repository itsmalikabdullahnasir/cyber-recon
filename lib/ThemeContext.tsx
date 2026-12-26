"use client";

import { createContext, useContext, useLayoutEffect, useSyncExternalStore } from "react";

type Theme = "dark" | "light";

const listeners = new Set<() => void>();
/** The choice made on this page. It also counts when the browser does not allow saving. */
let chosen: Theme | null = null;

/** Light, unless this browser saved "dark". */
function readTheme(): Theme {
  if (chosen) return chosen;
  try {
    return localStorage.getItem("theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

const showTheme = () => document.documentElement.classList.toggle("light", readTheme() === "light");

/** Another tab changed the theme (the key is null when it cleared everything). */
function onStorage(event: StorageEvent) {
  if (event.key !== "theme" && event.key !== null) return;
  chosen = null;
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  if (!listeners.size) window.addEventListener("storage", onStorage);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (!listeners.size) window.removeEventListener("storage", onStorage);
  };
}

function toggle() {
  chosen = readTheme() === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("theme", chosen);
  } catch {
    // Not saved, so the next visit starts light again.
  }
  listeners.forEach((listener) => listener());
}

const ThemeContext = createContext<{ theme: Theme; toggle: () => void }>({ theme: "light", toggle });

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  // The server's HTML is light, so taking it over has to start from light as well.
  const theme = useSyncExternalStore<Theme>(subscribe, readTheme, () => "light");

  // Reads the choice again instead of using `theme`, which is still "light" in that
  // first step. The script in app/layout.tsx has already set the class by then.
  useLayoutEffect(() => {
    showTheme();
  }, [theme]);

  return <ThemeContext.Provider value={{ theme, toggle }}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  return useContext(ThemeContext);
}
