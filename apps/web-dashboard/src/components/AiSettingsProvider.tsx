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
import {
  Bot,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  ShieldCheck,
  Trash2,
  X,
  XCircle,
} from "lucide-react";

export type ClientAiProviderId =
  | "gemini"
  | "groq"
  | "openrouter"
  | "ollama"
  | "openai"
  | "anthropic"
  | "openai-compatible";

export interface ClientProviderMeta {
  id: ClientAiProviderId;
  label: string;
  shortLabel: string;
  requiresApiKey: boolean;
  defaultModel: string;
  defaultBaseUrl: string;
  freeTierBadge: string;
  placeholderKey: string;
}

export const CLIENT_AI_PROVIDERS: ClientProviderMeta[] = [
  {
    id: "gemini",
    label: "Google Gemini (BYOK)",
    shortLabel: "Gemini",
    requiresApiKey: true,
    defaultModel: "gemini-3.5-flash-lite",
    defaultBaseUrl: "https://generativelanguage.googleapis.com/v1beta",
    freeTierBadge: "Free Tier",
    placeholderKey: "AIzaSy...",
  },
  {
    id: "groq",
    label: "Groq Cloud (BYOK)",
    shortLabel: "Groq",
    requiresApiKey: true,
    defaultModel: "llama-3.3-70b-versatile",
    defaultBaseUrl: "https://api.groq.com/openai/v1",
    freeTierBadge: "Free Tier",
    placeholderKey: "gsk_...",
  },
  {
    id: "openrouter",
    label: "OpenRouter (BYOK)",
    shortLabel: "OpenRouter",
    requiresApiKey: true,
    defaultModel: "meta-llama/llama-3.3-70b-instruct:free",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    freeTierBadge: "Free Models",
    placeholderKey: "sk-or-v1-...",
  },
  {
    id: "ollama",
    label: "Ollama (Local LLM)",
    shortLabel: "Ollama",
    requiresApiKey: false,
    defaultModel: "qwen2.5-coder:7b",
    defaultBaseUrl: "http://127.0.0.1:11434/v1",
    freeTierBadge: "100% Local $0",
    placeholderKey: "(Tidak perlu API key)",
  },
  {
    id: "openai",
    label: "OpenAI (BYOK)",
    shortLabel: "OpenAI",
    requiresApiKey: true,
    defaultModel: "gpt-4o-mini",
    defaultBaseUrl: "https://api.openai.com/v1",
    freeTierBadge: "Paid API",
    placeholderKey: "sk-proj-...",
  },
  {
    id: "anthropic",
    label: "Anthropic Claude (BYOK)",
    shortLabel: "Claude",
    requiresApiKey: true,
    defaultModel: "claude-3-5-haiku-latest",
    defaultBaseUrl: "https://api.anthropic.com/v1",
    freeTierBadge: "Paid API",
    placeholderKey: "sk-ant-...",
  },
  {
    id: "openai-compatible",
    label: "Custom OpenAI-Compatible",
    shortLabel: "Custom",
    requiresApiKey: false,
    defaultModel: "gpt-4o-mini",
    defaultBaseUrl: "",
    freeTierBadge: "BYOK / Local",
    placeholderKey: "Optional API key",
  },
];

export interface AiSettingsState {
  provider: ClientAiProviderId;
  apiKey: string;
  model: string;
  baseUrl: string;
  language: "id" | "en";
}

export interface AiRequestPayload {
  provider: ClientAiProviderId;
  apiKey: string;
  model: string;
  baseUrl?: string;
}

interface AiSettingsContextValue {
  settings: AiSettingsState;
  providerMeta: ClientProviderMeta;
  isConfigured: boolean;
  modalOpen: boolean;
  openModal: () => void;
  closeModal: () => void;
  updateSettings: (patch: Partial<AiSettingsState>) => void;
  selectProvider: (provider: ClientAiProviderId) => void;
  clearApiKey: () => void;
  getRequestConfig: () => AiRequestPayload | null;
}

const SESSION_KEY = "gateguard-ai-byok-session";

const DEFAULT_SETTINGS: AiSettingsState = {
  provider: "gemini",
  apiKey: "",
  model: "gemini-3.5-flash-lite",
  baseUrl: "https://generativelanguage.googleapis.com/v1beta",
  language: "id",
};

function findProviderMeta(id: ClientAiProviderId): ClientProviderMeta {
  return CLIENT_AI_PROVIDERS.find((p) => p.id === id) ?? CLIENT_AI_PROVIDERS[0];
}

const AiSettingsContext = createContext<AiSettingsContextValue | null>(null);

export function AiSettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<AiSettingsState>(DEFAULT_SETTINGS);
  const [hydrated, setHydrated] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);

  useEffect(() => {
    try {
      const raw = window.sessionStorage.getItem(SESSION_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<AiSettingsState>;
        const validProvider = CLIENT_AI_PROVIDERS.some((p) => p.id === parsed.provider)
          ? (parsed.provider as ClientAiProviderId)
          : DEFAULT_SETTINGS.provider;
        const meta = findProviderMeta(validProvider);
        setSettings({
          provider: validProvider,
          apiKey: typeof parsed.apiKey === "string" ? parsed.apiKey : "",
          model:
            typeof parsed.model === "string" && parsed.model.trim()
              ? parsed.model
              : meta.defaultModel,
          baseUrl:
            typeof parsed.baseUrl === "string" ? parsed.baseUrl : meta.defaultBaseUrl,
          language: parsed.language === "en" ? "en" : "id",
        });
      }
    } catch {
      // Abaikan jika sessionStorage tidak tersedia
    }
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    try {
      window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(settings));
    } catch {
      // Abaikan jika storage penuh
    }
  }, [settings, hydrated]);

  const providerMeta = useMemo(
    () => findProviderMeta(settings.provider),
    [settings.provider]
  );

  const isConfigured = useMemo(() => {
    if (providerMeta.id === "openai-compatible") {
      return settings.baseUrl.trim().length > 0 && settings.model.trim().length > 0;
    }
    if (!providerMeta.requiresApiKey) {
      return settings.model.trim().length > 0;
    }
    return settings.apiKey.trim().length > 0;
  }, [providerMeta, settings]);

  const openModal = useCallback(() => setModalOpen(true), []);
  const closeModal = useCallback(() => setModalOpen(false), []);

  const updateSettings = useCallback((patch: Partial<AiSettingsState>) => {
    setSettings((prev) => ({ ...prev, ...patch }));
  }, []);

  const selectProvider = useCallback((provider: ClientAiProviderId) => {
    const meta = findProviderMeta(provider);
    setSettings((prev) => {
      if (prev.provider === provider) return prev;
      // Kosongkan apiKey saat berpindah penyedia agar kredensial lama tidak pernah terkirim ke endpoint lain
      return {
        ...prev,
        provider,
        apiKey: "",
        model: meta.defaultModel,
        baseUrl: meta.defaultBaseUrl,
      };
    });
  }, []);

  const clearApiKey = useCallback(() => {
    setSettings((prev) => ({ ...prev, apiKey: "" }));
  }, []);

  const getRequestConfig = useCallback((): AiRequestPayload | null => {
    if (!isConfigured) return null;
    return {
      provider: settings.provider,
      apiKey: settings.apiKey.trim(),
      model: settings.model.trim() || providerMeta.defaultModel,
      baseUrl: settings.baseUrl.trim() || undefined,
    };
  }, [isConfigured, settings, providerMeta]);

  const value = useMemo<AiSettingsContextValue>(
    () => ({
      settings,
      providerMeta,
      isConfigured,
      modalOpen,
      openModal,
      closeModal,
      updateSettings,
      selectProvider,
      clearApiKey,
      getRequestConfig,
    }),
    [
      settings,
      providerMeta,
      isConfigured,
      modalOpen,
      openModal,
      closeModal,
      updateSettings,
      selectProvider,
      clearApiKey,
      getRequestConfig,
    ]
  );

  return (
    <AiSettingsContext.Provider value={value}>
      {children}
      {modalOpen && <AiSettingsModal />}
    </AiSettingsContext.Provider>
  );
}

export function useAiSettings(): AiSettingsContextValue {
  const ctx = useContext(AiSettingsContext);
  if (!ctx) {
    throw new Error("useAiSettings harus digunakan di dalam AiSettingsProvider.");
  }
  return ctx;
}

function AiSettingsModal() {
  const {
    settings,
    providerMeta,
    closeModal,
    updateSettings,
    selectProvider,
    clearApiKey,
  } = useAiSettings();

  const [showKey, setShowKey] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeModal();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      abortRef.current?.abort();
    };
  }, [closeModal]);

  const handleTest = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setTesting(true);
    setTestResult(null);
    try {
      const res = await fetch("/api/ai/test", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          provider: settings.provider,
          apiKey: settings.apiKey.trim(),
          model: settings.model.trim() || providerMeta.defaultModel,
          baseUrl: settings.baseUrl.trim() || undefined,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        model?: string;
        latencyMs?: number;
        error?: string;
      };
      if (controller.signal.aborted) return;
      if (res.ok && data.ok) {
        setTestResult({
          ok: true,
          message: `Terhubung ke ${data.model ?? settings.model} (${data.latencyMs ?? 0} ms).`,
        });
      } else {
        setTestResult({
          ok: false,
          message: data.error ?? `Gagal terhubung ke penyedia AI (HTTP ${res.status}).`,
        });
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      setTestResult({
        ok: false,
        message: "Gagal menghubungi server GateGuard untuk uji koneksi.",
      });
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setTesting(false);
      }
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ai-settings-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) closeModal();
      }}
    >
      <div className="w-full max-w-lg rounded-[12px] bg-surface-container border border-outline-variant shadow-xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between gap-3 px-5 py-4 border-b border-outline-variant">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-[6px] bg-primary-container text-on-primary-container flex items-center justify-center">
              <Bot size={17} aria-hidden="true" />
            </div>
            <div>
              <h2 id="ai-settings-title" className="text-[15px] font-semibold text-on-surface">
                AI Brain Settings (BYOK)
              </h2>
              <p className="text-[12px] text-on-surface-variant">
                Bring Your Own Key &mdash; 0-Cost &amp; stateless
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeModal}
            aria-label="Close AI settings"
            className="p-1.5 rounded-[6px] text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high cursor-pointer"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 flex flex-col gap-4 max-h-[75vh] overflow-y-auto">
          {/* Provider Grid */}
          <div className="flex flex-col gap-1.5">
            <label className="text-[12px] font-medium text-on-surface">
              Pilih Penyedia AI
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {CLIENT_AI_PROVIDERS.map((p) => {
                const active = settings.provider === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      abortRef.current?.abort();
                      setTesting(false);
                      selectProvider(p.id);
                      setTestResult(null);
                    }}
                    className={`px-3 py-2 rounded-[8px] border text-left transition-colors cursor-pointer ${
                      active
                        ? "border-primary bg-primary-container/40 text-on-surface"
                        : "border-outline-variant bg-surface text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high"
                    }`}
                  >
                    <div className="text-[12px] font-semibold truncate">{p.shortLabel}</div>
                    <div className="text-[10px] opacity-80 truncate">{p.freeTierBadge}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* API Key */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="ai-api-key" className="text-[12px] font-medium text-on-surface">
                API Key {providerMeta.requiresApiKey ? "(Wajib)" : "(Opsional)"}
              </label>
              {settings.apiKey && (
                <button
                  type="button"
                  onClick={clearApiKey}
                  className="inline-flex items-center gap-1 text-[11px] text-on-surface-variant hover:text-on-error-container cursor-pointer"
                >
                  <Trash2 size={12} aria-hidden="true" />
                  <span>Hapus Key</span>
                </button>
              )}
            </div>
            <div className="relative">
              <KeyRound
                size={14}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-on-surface-variant"
                aria-hidden="true"
              />
              <input
                id="ai-api-key"
                type={showKey ? "text" : "password"}
                autoComplete="off"
                spellCheck={false}
                value={settings.apiKey}
                onChange={(e) => updateSettings({ apiKey: e.target.value })}
                placeholder={providerMeta.placeholderKey}
                className="w-full pl-9 pr-10 py-2 rounded-[6px] bg-surface border border-outline-variant text-[13px] font-mono text-on-surface placeholder:text-on-surface-variant/60 focus:outline-none focus:border-primary"
              />
              <button
                type="button"
                onClick={() => setShowKey((v) => !v)}
                aria-label={showKey ? "Sembunyikan API key" : "Tampilkan API key"}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-on-surface-variant hover:text-on-surface cursor-pointer"
              >
                {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>

          {/* Model & Base URL */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="ai-model" className="text-[12px] font-medium text-on-surface">
                Model ID
              </label>
              <input
                id="ai-model"
                type="text"
                value={settings.model}
                onChange={(e) => updateSettings({ model: e.target.value })}
                placeholder={providerMeta.defaultModel}
                className="w-full px-3 py-2 rounded-[6px] bg-surface border border-outline-variant text-[13px] font-mono text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="ai-language" className="text-[12px] font-medium text-on-surface">
                Bahasa Output AI
              </label>
              <select
                id="ai-language"
                value={settings.language}
                onChange={(e) =>
                  updateSettings({ language: e.target.value === "en" ? "en" : "id" })
                }
                className="w-full px-3 py-2 rounded-[6px] bg-surface border border-outline-variant text-[13px] text-on-surface focus:outline-none focus:border-primary"
              >
                <option value="id">Bahasa Indonesia</option>
                <option value="en">English</option>
              </select>
            </div>
          </div>

          {(settings.provider === "ollama" || settings.provider === "openai-compatible") && (
            <div className="flex flex-col gap-1.5">
              <label htmlFor="ai-base-url" className="text-[12px] font-medium text-on-surface">
                Base URL Endpoint
              </label>
              <input
                id="ai-base-url"
                type="url"
                value={settings.baseUrl}
                onChange={(e) => updateSettings({ baseUrl: e.target.value })}
                placeholder={providerMeta.defaultBaseUrl || "https://api.example.com/v1"}
                className="w-full px-3 py-2 rounded-[6px] bg-surface border border-outline-variant text-[13px] font-mono text-on-surface focus:outline-none focus:border-primary"
              />
            </div>
          )}

          {/* Privacy note */}
          <div className="rounded-[8px] bg-surface border border-outline-variant px-3.5 py-2.5 flex items-start gap-2.5">
            <ShieldCheck size={15} className="text-primary shrink-0 mt-0.5" aria-hidden="true" />
            <p className="text-[12px] text-on-surface-variant leading-relaxed">
              API key hanya disimpan di <code className="font-mono">sessionStorage</code> tab
              browser Anda (hilang saat tab ditutup) dan tidak pernah disimpan atau dilog di server.
              Secret kode otomatis disamarkan sebelum dikirim ke AI.
            </p>
          </div>

          {/* Test Result */}
          {testResult && (
            <div
              className={`rounded-[8px] px-3.5 py-2.5 text-[12px] flex items-start gap-2 border ${
                testResult.ok
                  ? "bg-success-container text-on-success-container border-outline-variant"
                  : "bg-error-container text-on-error-container border-outline-variant"
              }`}
            >
              {testResult.ok ? (
                <CheckCircle2 size={15} className="shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <XCircle size={15} className="shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-2 px-5 py-3.5 border-t border-outline-variant bg-surface">
          <button
            type="button"
            disabled={testing}
            onClick={handleTest}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[6px] border border-outline-variant bg-surface-container text-on-surface text-[13px] font-medium hover:bg-surface-container-high disabled:opacity-60 cursor-pointer"
          >
            {testing ? (
              <Loader2 size={14} className="animate-spin" aria-hidden="true" />
            ) : (
              <Bot size={14} className="text-primary" aria-hidden="true" />
            )}
            <span>{testing ? "Testing..." : "Test Connection"}</span>
          </button>

          <button
            type="button"
            onClick={closeModal}
            className="px-4 py-2 rounded-[6px] bg-primary text-on-primary text-[13px] font-medium hover:opacity-90 cursor-pointer"
          >
            Simpan &amp; Tutup
          </button>
        </div>
      </div>
    </div>
  );
}
