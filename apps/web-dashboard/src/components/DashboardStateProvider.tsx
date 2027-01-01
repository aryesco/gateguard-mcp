"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

type StoreMap = Record<string, unknown>;

interface DashboardStateContextValue {
  store: StoreMap;
  setEntry: (key: string, updater: (prev: unknown, hasPrev: boolean) => unknown) => void;
}

const STORAGE_KEY = "gateguard-dashboard-state";
const MAX_STORAGE_CHARS = 2_000_000;
const BLOCKED_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isSafeStoreKey(key: string): boolean {
  return key.length > 0 && !BLOCKED_KEYS.has(key);
}

function sanitizeStoredObject(raw: unknown): StoreMap {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const clean: StoreMap = {};
  for (const key of Object.keys(raw as Record<string, unknown>)) {
    if (!isSafeStoreKey(key)) continue;
    clean[key] = (raw as Record<string, unknown>)[key];
  }
  return clean;
}

const DashboardStateContext = createContext<DashboardStateContextValue>({
  store: {},
  setEntry: () => {},
});

export function DashboardStateProvider({ children }: { children: ReactNode }) {
  const [store, setStore] = useState<StoreMap>({});
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    try {
      const raw = window.sessionStorage.getItem(STORAGE_KEY);
      if (raw && raw.length <= MAX_STORAGE_CHARS) {
        const parsed = JSON.parse(raw) as unknown;
        const clean = sanitizeStoredObject(parsed);
        setStore((prev) => ({ ...clean, ...prev }));
      }
    } catch {
      // Abaikan jika sessionStorage rusak atau diblokir browser
    }
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    try {
      const serialized = JSON.stringify(store);
      if (serialized.length <= MAX_STORAGE_CHARS) {
        window.sessionStorage.setItem(STORAGE_KEY, serialized);
      }
    } catch {
      // Abaikan jika kuota storage penuh; state tetap tersimpan di memori tab
    }
  }, [store, hydrated]);

  const setEntry = useCallback(
    (key: string, updater: (prev: unknown, hasPrev: boolean) => unknown) => {
      if (!isSafeStoreKey(key)) return;
      setStore((prev) => {
        const hasPrev = Object.prototype.hasOwnProperty.call(prev, key);
        const nextVal = updater(hasPrev ? prev[key] : undefined, hasPrev);
        return { ...prev, [key]: nextVal };
      });
    },
    []
  );

  const contextValue = useMemo(() => ({ store, setEntry }), [store, setEntry]);

  return (
    <DashboardStateContext.Provider value={contextValue}>
      {children}
    </DashboardStateContext.Provider>
  );
}

export function usePersistedState<T>(
  key: string,
  initialValue: T
): [T, (value: T | ((prev: T) => T)) => void] {
  const { store, setEntry } = useContext(DashboardStateContext);
  const initialRef = useRef(initialValue);

  useEffect(() => {
    initialRef.current = initialValue;
  }, [initialValue]);

  const safeKey = isSafeStoreKey(key);
  const hasStored = safeKey && Object.prototype.hasOwnProperty.call(store, key);
  const value = hasStored ? (store[key] as T) : initialValue;

  const setValue = useCallback(
    (updater: T | ((prev: T) => T)) => {
      setEntry(key, (prevRaw, hasPrev) => {
        const base = hasPrev ? (prevRaw as T) : initialRef.current;
        return typeof updater === "function"
          ? (updater as (prev: T) => T)(base)
          : updater;
      });
    },
    [key, setEntry]
  );

  return [value, setValue];
}
