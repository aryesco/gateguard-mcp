"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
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
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          setStore((prev) => ({ ...(parsed as StoreMap), ...prev }));
        }
      }
    } catch {
      // Abaikan jika sessionStorage diblokir browser
    }
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    try {
      window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(store));
    } catch {
      // Abaikan jika kuota storage penuh; state tetap tersimpan di memori tab
    }
  }, [store, hydrated]);

  const setEntry = useCallback(
    (key: string, updater: (prev: unknown, hasPrev: boolean) => unknown) => {
      setStore((prev) => {
        const hasPrev = Object.prototype.hasOwnProperty.call(prev, key);
        const nextVal = updater(hasPrev ? prev[key] : undefined, hasPrev);
        return { ...prev, [key]: nextVal };
      });
    },
    []
  );

  return (
    <DashboardStateContext.Provider value={{ store, setEntry }}>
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

  const hasStored = Object.prototype.hasOwnProperty.call(store, key);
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