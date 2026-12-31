import { MemoryWorkspace, scanRepoSecrets, type UrlAuditResult } from "@gateguard/core";
import { describe, expect, it } from "vitest";
import {
  redactSecretsForLlm,
  redactWithPlaceholders,
  restorePlaceholders,
} from "../src/redactor.js";
import {
  analyzeUrlWithAi,
  generateSecurityPatchWithAi,
  runAutonomousAudit,
  semanticAuditWorkspace,
  triageFindingsWithAi,
} from "../src/securityBrain.js";

function makeOpenAiJsonMock(payloads: unknown[], capturedBodies: string[] = []): typeof fetch {
  let idx = 0;
  return async (_input, init) => {
    capturedBodies.push(String(init?.body ?? ""));
    const payload = payloads[Math.min(idx, payloads.length - 1)];
    idx += 1;
    return new Response(
      JSON.stringify({
        choices: [{ message: { content: JSON.stringify(payload) } }],
        usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 },
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
}

describe("@gateguard/agent — Redactor & AI Security Brain", () => {
  it("menyamarkan secret sebelum dikirim ke LLM dan mendukung restorasi placeholder secara lokal", () => {
    const rawSecret = ("sk_" + "live_51AbCdEfGhIjKlMnOpQrStUv1234");
    const source = `export const stripe = "${rawSecret}";\n`;

    const res = redactWithPlaceholders(source);
    expect(res.redactedCount).toBe(1);
    expect(res.redactedText).toContain("__GG_SECRET_1__");
    expect(res.redactedText).not.toContain(rawSecret);

    expect(restorePlaceholders(res.redactedText, res.placeholders)).toBe(source);
    expect(redactSecretsForLlm(source)).not.toContain(rawSecret);
  });

  it("menganalisis hasil audit URL pasif + surface menjadi skenario serangan & aksi prioritas", async () => {
    const sampleUrlAudit: UrlAuditResult = {
      inputUrl: "https://shop.example.com",
      finalUrl: "https://shop.example.com/",
      statusCode: 200,
      score: 65,
      grade: "D",
      summary: { critical: 0, high: 1, medium: 1, low: 0, info: 0, total: 2 },
      sslStatus: "https",
      corsStatus: "wildcard_with_credentials",
      headersAudit: [],
      findings: [],
      surface: {
        contentType: "text/html",
        pageTitle: "Shop",
        serverHeader: "nginx",
        poweredBy: "Next.js",
        detectedTechnologies: ["Next.js"],
        cookies: [{ name: "sid", httpOnly: false, secure: false, sameSite: "absent" }],
        formsCount: 1,
        insecureFormActions: [],
        externalScripts: [{ src: "https://cdn.example.net/a.js", hasIntegrity: false }],
        inlineScriptsCount: 1,
        exposedApiPaths: ["/api/v1/orders"],
        htmlSampledBytes: 512,
        truncated: false,
      },
      disclaimers: [],
      cached: false,
    };

    const mockFetch = makeOpenAiJsonMock([
      {
        executiveSummary: "CORS wildcard + cookie sesi tanpa HttpOnly berisiko pembajakan sesi.",
        overallRisk: "high",
        attackScenarios: [
          {
            title: "Session Hijacking via XSS & Cookie Non-HttpOnly",
            severity: "high",
            description: "Cookie sid dapat dibaca melalui document.cookie.",
          },
        ],
        prioritizedActions: [
          { priority: 1, action: "Batasi CORS origin & aktifkan HttpOnly+Secure", impact: "Tinggi" },
        ],
        recommendSourceCodeAudit: true,
        sourceCodeAuditReason: "Perlu audit middleware CORS dan konfigurasi cookie di kode server.",
      },
    ]);

    const analysis = await analyzeUrlWithAi(
      { provider: "ollama", fetchFn: mockFetch },
      sampleUrlAudit
    );

    expect(analysis.overallRisk).toBe("high");
    expect(analysis.attackScenarios).toHaveLength(1);
    expect(analysis.recommendSourceCodeAudit).toBe(true);
  });

  it("menjalankan patch generator dengan self-healing retry tanpa membocorkan secret asli ke API AI", async () => {
    const rawSecret = ("sk_" + "live_51AbCdEfGhIjKlMnOpQrStUv1234");
    const ws = new MemoryWorkspace(
      {
        "src/stripe.ts": [
          "export function getStripeKey() {",
          `  return "${rawSecret}";`,
          "}",
        ].join("\n"),
      },
      { rootLabel: "demo-stripe" }
    );

    const scan = await scanRepoSecrets(ws);
    expect(scan.findings).toHaveLength(1);

    const capturedPayloads: string[] = [];
    const mockFetch = makeOpenAiJsonMock(
      [
        // Percobaan 1: snippet salah agar memicu self-healing retry
        {
          explanation: "Pindah ke env",
          originalSnippet: '  return "WRONG_LINE";',
          patchedSnippet: '  return process.env.STRIPE_SECRET_KEY ?? "";',
          confidence: 0.7,
        },
        // Percobaan 2: snippet persis dengan placeholder __GG_SECRET_1__
        {
          explanation: "Hapus hardcoded Stripe key dan baca dari process.env.STRIPE_SECRET_KEY.",
          originalSnippet: '  return "__GG_SECRET_1__";',
          patchedSnippet: '  return process.env.STRIPE_SECRET_KEY ?? "";',
          confidence: 0.96,
        },
      ],
      capturedPayloads
    );

    const result = await generateSecurityPatchWithAi(
      { provider: "ollama", fetchFn: mockFetch },
      ws,
      scan.findings[0],
      { apply: true, verifyRescan: true, maxAttempts: 2 }
    );

    // Pastikan secret asli TIDAK PERNAH terkirim dalam request ke LLM
    expect(capturedPayloads.join("\n")).not.toContain(rawSecret);
    expect(capturedPayloads.join("\n")).toContain("__GG_SECRET_1__");

    // Pastikan retry sukses, file tertambal, dan re-scan menyatakan bersih
    expect(result.attempts).toBe(2);
    expect(result.status).toBe("applied");
    expect(result.verifiedClean).toBe(true);
    expect(await ws.readFile("src/stripe.ts")).toContain("process.env.STRIPE_SECRET_KEY");
  });

  it("menjalankan semantic audit & autonomous audit end-to-end dengan AI triage", async () => {
    const ws = new MemoryWorkspace(
      {
        "src/routes/orders.ts": [
          "export async function getOrder(req: any, db: any) {",
          "  const id = req.params.id;",
          "  return db.query('SELECT * FROM orders WHERE id = $1', [id]);",
          "}",
        ].join("\n"),
        "src/ui/render.ts": [
          "export function show(el: HTMLElement, html: string) {",
          "  el.innerHTML = html;",
          "}",
        ].join("\n"),
      },
      { rootLabel: "github:aryesco/shop-api" }
    );

    // 1. Test semanticAuditWorkspace secara langsung
    const semMock = makeOpenAiJsonMock([
      {
        summary: "Ditemukan celah IDOR pada endpoint order.",
        findings: [
          {
            ruleId: "AI_SEMANTIC_IDOR",
            severity: "high",
            title: "Missing ownership check (IDOR) pada getOrder",
            description: "Endpoint mengambil order hanya berdasarkan req.params.id tanpa verifikasi req.user.id.",
            remediation: "Tambahkan klausa AND user_id = $2 dengan req.user.id yang terautentikasi.",
            cweId: "CWE-639",
            file: "src/routes/orders.ts",
            lineStart: 3,
            evidence: "db.query('SELECT * FROM orders WHERE id = $1', [id])",
          },
        ],
      },
    ]);

    const semResult = await semanticAuditWorkspace(
      { provider: "ollama", fetchFn: semMock },
      ws
    );
    expect(semResult.findings).toHaveLength(1);
    expect(semResult.findings[0].ruleId).toBe("AI_SEMANTIC_IDOR");

    // 2. Test triageFindingsWithAi + runAutonomousAudit gabungan
    const combinedMock = makeOpenAiJsonMock([
      // Panggilan 1: triage untuk temuan innerHTML -> dikonfirmasi
      {
        executiveSummary: "1 celah XSS terkonfirmasi.",
        decisions: [
          {
            findingId: "SAST_XSS_UNSAFE_HTML:src/ui/render.ts:2",
            verdict: "confirmed",
            adjustedSeverity: "high",
            confidence: 0.95,
            rationale: "Input html langsung ditetapkan ke innerHTML tanpa sanitasi.",
          },
        ],
      },
      // Panggilan 2: semantic audit -> tambah temuan IDOR
      {
        summary: "1 celah IDOR ditemukan.",
        findings: [
          {
            ruleId: "AI_SEMANTIC_IDOR",
            severity: "high",
            title: "IDOR pada getOrder",
            description: "Tidak ada pengecekan kepemilikan user.",
            remediation: "Validasi kepemilikan user sebelum mengembalikan data order.",
            cweId: "CWE-639",
            file: "src/routes/orders.ts",
            lineStart: 3,
          },
        ],
      },
    ]);

    const full = await runAutonomousAudit(
      { provider: "ollama", fetchFn: combinedMock },
      {
        workspace: ws,
        includeAiTriage: true,
        includeSemanticAudit: true,
      }
    );

    expect(full.targetLabel).toBe("github:aryesco/shop-api");
    expect(full.findings.map((f) => f.ruleId)).toEqual(
      expect.arrayContaining(["SAST_XSS_UNSAFE_HTML", "AI_SEMANTIC_IDOR"])
    );
    expect(full.score).toBeLessThan(100);
  });

  it("triageFindingsWithAi menyaring false positive dari daftar temuan akhir", async () => {
    const ws = new MemoryWorkspace({
      "src/theme.ts": "export const init = '<script>/* static */</script>';\n",
    });

    const mockFetch = makeOpenAiJsonMock([
      {
        executiveSummary: "Temuan merupakan skrip statis aman.",
        decisions: [
          {
            findingId: "SAST_XSS_UNSAFE_HTML:src/theme.ts:1",
            verdict: "likely_false_positive",
            adjustedSeverity: "info",
            confidence: 0.92,
            rationale: "String statis tanpa input pengguna.",
          },
        ],
      },
    ]);

    const res = await triageFindingsWithAi({ provider: "ollama", fetchFn: mockFetch }, ws, [
      {
        id: "SAST_XSS_UNSAFE_HTML:src/theme.ts:1",
        ruleId: "SAST_XSS_UNSAFE_HTML",
        category: "sast",
        severity: "high",
        title: "XSS",
        description: "Desc",
        remediation: "Fix",
        location: { file: "src/theme.ts", lineStart: 1, lineEnd: 1 },
        patchable: true,
      },
    ]);

    expect(res.falsePositiveIds).toEqual(["SAST_XSS_UNSAFE_HTML:src/theme.ts:1"]);
    expect(res.confirmedFindings).toHaveLength(0);
  });
});