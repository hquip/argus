import { createContext, useContext, useState } from "react";

export type Theme = "light" | "dark";

export const ThemeContext = createContext<Theme>("light");
export const useTheme = () => useContext(ThemeContext);

/** The initial value is set on <html> by public/theme.js before first paint. */
export function useThemeState() {
  const [theme, setTheme] = useState<Theme>(document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  const toggle = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("argus-theme", next);
    } catch {
      // storage can be blocked; the choice then lasts until reload
    }
    setTheme(next);
  };
  return [theme, toggle] as const;
}
