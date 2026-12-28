import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import {
  checkFileHash,
  checkUrlReputation,
  clearThreatIntelCache,
  hashFileSha256,
  type FetchLike,
} from "../src/index.js";

const SAMPLE_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

describe("Threat Intelligence & File Hash Checker", () => {
  beforeEach(() => {
    clearThreatIntelCache();
  });

  it("menghitung SHA-256 file lokal secara streaming", async () => {
    const tmpFile = path.join(os.tmpdir(), `gateguard-test-${Date.now()}.txt`);
    await fs.writeFile(tmpFile, "", "utf8");
    try {
      const hash = await hashFileSha256(tmpFile);
      expect(hash).toBe(SAMPLE_HASH);
    } finally {
      await fs.unlink(tmpFile);
    }
  });

  it("mendeteksi malware dari MalwareBazaar dan melakukan fallback aman saat VirusTotal rate-limited (429)", async () => {
    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.includes("mb-api.abuse.ch")) {
        return new Response(
          JSON.stringify({ query_status: "ok", data: [{ signature: "AgentTesla" }] }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("Too Many Requests", { status: 429 });
    };

    const res = await checkFileHash(
      { sha256: SAMPLE_HASH, expectedSha256: SAMPLE_HASH },
      { fetchFn: mockFetch, virusTotalApiKey: "dummy-key" }
    );

    expect(res.checksumMatch).toBe(true);
    expect(res.threatStatus).toBe("known_malware");
    expect(res.detectionsCount).toBe(1);
    expect(res.sourcesChecked.find((s) => s.source === "virustotal")?.status).toBe("rate_limited");
    expect(res.cached).toBe(false);

    const cachedRes = await checkFileHash(
      { sha256: SAMPLE_HASH },
      { fetchFn: mockFetch, virusTotalApiKey: "dummy-key" }
    );
    expect(cachedRes.cached).toBe(true);
  });

  it("mengembalikan status not_found_in_public_db beserta disclaimer anti false-confidence jika bersih", async () => {
    const mockFetch: FetchLike = async () =>
      new Response(JSON.stringify({ query_status: "hash_not_found" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });

    const res = await checkFileHash(
      { sha256: SAMPLE_HASH, expectedSha256: "a".repeat(64) },
      { fetchFn: mockFetch, virusTotalApiKey: "" }
    );

    expect(res.checksumMatch).toBe(false);
    expect(res.threatStatus).toBe("not_found_in_public_db");
    expect(res.disclaimer).toMatch(/zero-day/i);
  });

  it("mengecek reputasi URL melalui URLhaus dan VirusTotal", async () => {
    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.includes("urlhaus-api.abuse.ch")) {
        return new Response(
          JSON.stringify({ query_status: "ok", threat: "malware_download", url_status: "online" }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          data: { attributes: { last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 60, undetected: 6 } } },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const res = await checkUrlReputation("https://evil.example.com/payload.exe", {
      fetchFn: mockFetch,
      virusTotalApiKey: "dummy-key",
    });

    expect(res.reputation).toBe("malicious");
    expect(res.detectionsCount).toBe(7);
  });
});