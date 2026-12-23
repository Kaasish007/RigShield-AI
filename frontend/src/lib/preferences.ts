export type AppTheme = "dark" | "light";

export type FrontendPreferences = {
  systemName: string;
  timezone: string;
  theme: AppTheme;
  refreshIntervalMs: number;
};

const STORAGE_KEY = "rigshield_frontend_preferences_v1";

export const DEFAULT_PREFERENCES: FrontendPreferences = {
  systemName: "RigShield AI",
  timezone: "local",
  theme: "dark",
  refreshIntervalMs: 5000,
};

export function loadPreferences(): FrontendPreferences {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_PREFERENCES;

    const parsed = JSON.parse(raw) as Partial<FrontendPreferences>;
    const refresh = Number(parsed.refreshIntervalMs);

    return {
      systemName:
        typeof parsed.systemName === "string" && parsed.systemName.trim()
          ? parsed.systemName.trim().slice(0, 60)
          : DEFAULT_PREFERENCES.systemName,
      timezone:
        typeof parsed.timezone === "string" && parsed.timezone.trim()
          ? parsed.timezone.trim()
          : DEFAULT_PREFERENCES.timezone,
      theme: parsed.theme === "light" ? "light" : "dark",
      refreshIntervalMs:
        Number.isFinite(refresh) && refresh >= 2000 && refresh <= 60000
          ? refresh
          : DEFAULT_PREFERENCES.refreshIntervalMs,
    };
  } catch {
    return DEFAULT_PREFERENCES;
  }
}

export function savePreferences(prefs: FrontendPreferences): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}
