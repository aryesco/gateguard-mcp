import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  completeChat,
  completeJson,
  extractJsonFromText,
  normalizeProviderBaseUrl,
  sanitizeProviderError,
} from "../src/providers.js";

describe("@gateguard/agent — BYOK LLM Providers", () => {
  it("mengirim Gemini request dengan header x-goog-api-key (bukan query string) dan mem-parse usage", async () => {
    let capturedUrl = "";
    let capturedHeaders: Record<string, string> = {};

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = typeof input === "string" ? input : input.toString();
      capturedHeaders = Object.fromEntries(new Headers(init?.headers).entries());
      return new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [{ text: '{"risk":"low","notes":"ok"}' }],
              },
            },
          ],
          usageMetadata: {
            promptTokenCount: 120,
            candidatesTokenCount: 30,
            totalTokenCount: 150,
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const schema = z.object({ risk: z.string(), notes: z.string() });
    const result = await completeJson(
      {
        provider: "gemini",
        apiKey: "AIzaSySecretTestKey123456",
        fetchFn: mockFetch,
      },
      [
        { role: "system", content: "You are a security auditor." },
        { role: "user", content: "Return JSON." },
      ],
      schema
    );

    expect(capturedUrl).not.toContain("AIzaSySecretTestKey123456");
    expect(capturedHeaders["x-goog-api-key"]).toBe("AIzaSySecretTestKey123456");
    expect(result.data).toEqual({ risk: "low", notes: "ok" });
    expect(result.raw.usage?.totalTokens).toBe(150);
  });

  it("mendukung Ollama lokal tanpa API key dan mem-parse blok JSON markdown", async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: "Berikut hasilnya:\n```json\n{\"status\":\"clean\"}\n```",
              },
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );

    const { data } = await completeJson(
      { provider: "ollama", fetchFn: mockFetch },
      [{ role: "user", content: "Check" }],
      z.object({ status: z.string() })
    );

    expect(data.status).toBe("clean");
  });

  it("mendukung Anthropic Messages API dengan header x-api-key & anthropic-version", async () => {
    let capturedHeaders: Record<string, string> = {};
    const mockFetch: typeof fetch = async (_url, init) => {
      capturedHeaders = Object.fromEntries(new Headers(init?.headers).entries());
      return new Response(
        JSON.stringify({
          content: [{ type: "text", text: "Audit selesai." }],
          usage: { input_tokens: 50, output_tokens: 10 },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const res = await completeChat(
      { provider: "anthropic", apiKey: "sk-ant-test-key-123456", fetchFn: mockFetch },
      [
        { role: "system", content: "System" },
        { role: "user", content: "User" },
      ]
    );

    expect(capturedHeaders["x-api-key"]).toBe("sk-ant-test-key-123456");
    expect(capturedHeaders["anthropic-version"]).toBe("2023-06-01");
    expect(res.text).toBe("Audit selesai.");
    expect(res.usage?.totalTokens).toBe(60);
  });

  it("menyamarkan API key jika ikut muncul dalam error upstream dan menolak baseUrl tidak aman", async () => {
    const secretKey = "sk-live-super-secret-9999";
    const mockFetch: typeof fetch = async () =>
      new Response(`Unauthorized key: ${secretKey}`, { status: 401 });

    await expect(
      completeChat(
        { provider: "openai", apiKey: secretKey, fetchFn: mockFetch },
        [{ role: "user", content: "hi" }]
      )
    ).rejects.toThrow(/REDACTED_API_KEY/);

    expect(sanitizeProviderError(`Failed Bearer ${secretKey}`, secretKey)).not.toContain(secretKey);
    expect(() => normalizeProviderBaseUrl("file:///etc/passwd")).toThrow();
    expect(() => normalizeProviderBaseUrl("https://user:pass@api.example.com")).toThrow();
    expect(extractJsonFromText('prefix {"a":1} suffix')).toBe('{"a":1}');
  });
});