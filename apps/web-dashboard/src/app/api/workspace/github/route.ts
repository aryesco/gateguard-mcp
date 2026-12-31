import { z } from "zod";
import { DEFAULT_IGNORED_DIRS, hasIgnoredDirectory, normalizeWorkspacePath } from "@gateguard/core";
import { apiJson, readJsonBodySafe } from "@/lib/apiUtils";
import { MAX_WORKSPACE_PAYLOAD_BYTES, sanitizeSecretError } from "@/lib/aiApiUtils";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";

export const runtime = "nodejs";

const GITHUB_API_BASE = "https://api.github.com";
const MAX_IMPORT_FILES = 120;
const MAX_IMPORT_TOTAL_BYTES = 1.8 * 1024 * 1024; // 1.8 MB
const MAX_IMPORT_SINGLE_FILE_BYTES = 180 * 1024; // 180 KB
const FETCH_CONCURRENCY = 6;

const ALLOWED_TEXT_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".json", ".yml", ".yaml", ".toml", ".env",
  ".py", ".rs", ".go", ".java", ".kt", ".php", ".rb", ".cs",
  ".html", ".css", ".scss", ".sql", ".sh", ".md", ".txt", ".xml", ".dockerfile",
]);

const ALLOWED_BASENAMES = new Set([
  "dockerfile", "makefile", "requirements.txt", "package.json",
  "package-lock.json", "cargo.toml", "cargo.lock", ".gitignore",
]);

const GithubRequestSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("import"),
    repoUrl: z.string().trim().min(1, "Link repositori GitHub wajib diisi.").max(300),
    branch: z.string().trim().max(120).optional(),
    token: z.string().trim().max(300).optional(),
  }),
  z.object({
    action: z.literal("create_pr"),
    owner: z.string().regex(/^[A-Za-z0-9_.-]{1,100}$/, "Owner GitHub tidak valid."),
    repo: z.string().regex(/^[A-Za-z0-9_.-]{1,100}$/, "Nama repo GitHub tidak valid."),
    baseBranch: z.string().regex(/^[A-Za-z0-9._\/-]{1,120}$/, "Nama branch tidak valid."),
    token: z.string().trim().min(10, "GitHub Personal Access Token wajib diisi untuk membuat PR.").max(300),
    prTitle: z.string().trim().min(1).max(200).optional(),
    prBody: z.string().trim().max(8000).optional(),
    changes: z
      .array(
        z.object({
          path: z.string().min(1).max(500),
          content: z.string().max(250_000),
        })
      )
      .min(1, "Minimal 1 file perubahan diperlukan untuk membuat PR.")
      .max(50),
  }),
]);

function parseGithubRepoRef(rawInput: string): { owner: string; repo: string; branch?: string } {
  const trimmed = rawInput.trim().replace(/\.git$/i, "").replace(/\/+$/, "");

  const shorthand = trimmed.match(/^([A-Za-z0-9_.-]{1,100})\/([A-Za-z0-9_.-]{1,100})$/);
  if (shorthand) {
    return { owner: shorthand[1], repo: shorthand[2] };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed.startsWith("http") ? trimmed : `https://${trimmed}`);
  } catch {
    throw new Error("Format link GitHub tidak valid. Gunakan https://github.com/owner/repo atau owner/repo.");
  }

  const host = parsed.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") {
    throw new Error("Hanya domain github.com yang didukung.");
  }

  const parts = parsed.pathname.split("/").filter(Boolean);
  if (parts.length < 2) {
    throw new Error("URL GitHub harus menyertakan owner dan nama repositori.");
  }

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(repo)) {
    throw new Error("Nama owner atau repositori GitHub mengandung karakter tidak valid.");
  }

  const branch = parts[2] === "tree" && parts[3] ? parts.slice(3).join("/") : undefined;
  return { owner, repo, branch };
}

function shouldImportPath(relPath: string): boolean {
  if (hasIgnoredDirectory(relPath, DEFAULT_IGNORED_DIRS)) return false;
  const base = relPath.split("/").pop()?.toLowerCase() ?? "";
  if (ALLOWED_BASENAMES.has(base)) return true;
  if (base === ".env" || (base.startsWith(".env.") && !base.endsWith(".example"))) return true;
  const dotIdx = base.lastIndexOf(".");
  if (dotIdx === -1) return false;
  return ALLOWED_TEXT_EXTS.has(base.slice(dotIdx));
}

function githubHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    accept: "application/vnd.github+json",
    "user-agent": "GateGuard-AI-Workbench/0.1",
    "x-github-api-version": "2022-11-28",
  };
  if (token?.trim()) {
    headers.authorization = `Bearer ${token.trim()}`;
  }
  return headers;
}

async function ghJson<T>(url: string, init: RequestInit, token?: string): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      ...githubHeaders(token),
      ...(init.headers as Record<string, string> | undefined),
    },
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`GitHub API HTTP ${res.status}: ${errText.slice(0, 220)}`);
  }

  return (await res.json()) as T;
}

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`workspace-github:${ip}`);
  if (!limit.allowed) {
    return apiJson(
      { error: `Terlalu banyak permintaan. Coba lagi dalam ${limit.retryAfterSec} detik.` },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSec) } }
    );
  }

  const bodyRes = await readJsonBodySafe(request, MAX_WORKSPACE_PAYLOAD_BYTES);
  if (!bodyRes.ok) return bodyRes.response;

  const parsed = GithubRequestSchema.safeParse(bodyRes.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Payload GitHub tidak valid." },
      { status: 400 }
    );
  }

  const userToken = parsed.data.token;

  try {
    if (parsed.data.action === "import") {
      const ref = parseGithubRepoRef(parsed.data.repoUrl);
      const repoMeta = await ghJson<{ default_branch: string; private: boolean; full_name: string }>(
        `${GITHUB_API_BASE}/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}`,
        { method: "GET" },
        userToken
      );

      const branch = parsed.data.branch?.trim() || ref.branch || repoMeta.default_branch || "main";
      const treeData = await ghJson<{
        truncated?: boolean;
        tree: Array<{ path: string; type: string; sha: string; size?: number }>;
      }>(
        `${GITHUB_API_BASE}/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
        { method: "GET" },
        userToken
      );

      const blobs = (treeData.tree ?? []).filter((item) => item.type === "blob");
      const eligible = blobs.filter((item) => {
        if ((item.size ?? 0) > MAX_IMPORT_SINGLE_FILE_BYTES) return false;
        try {
          const norm = normalizeWorkspacePath(item.path);
          return shouldImportPath(norm);
        } catch {
          return false;
        }
      });

      const selected = eligible.slice(0, MAX_IMPORT_FILES);
      const files: Record<string, string> = {};
      let totalBytes = 0;
      let cursor = 0;

      const workers = Array.from(
        { length: Math.min(FETCH_CONCURRENCY, selected.length) },
        async () => {
          while (cursor < selected.length) {
            const idx = cursor;
            cursor += 1;
            const item = selected[idx];
            if (!item || totalBytes >= MAX_IMPORT_TOTAL_BYTES) break;

            try {
              const normPath = normalizeWorkspacePath(item.path);
              let text = "";

              if (userToken?.trim()) {
                const blob = await ghJson<{ content?: string; encoding?: string }>(
                  `${GITHUB_API_BASE}/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/blobs/${encodeURIComponent(item.sha)}`,
                  { method: "GET" },
                  userToken
                );
                if (blob.encoding === "base64" && blob.content) {
                  text = Buffer.from(blob.content.replace(/\n/g, ""), "base64").toString("utf8");
                }
              } else {
                const encodedPath = normPath
                  .split("/")
                  .map((seg) => encodeURIComponent(seg))
                  .join("/");
                const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/${encodeURIComponent(branch)}/${encodedPath}`;
                const rawRes = await fetch(rawUrl, {
                  headers: { "user-agent": "GateGuard-AI-Workbench/0.1" },
                });
                if (!rawRes.ok) continue;
                text = await rawRes.text();
              }

              if (!text || text.includes("\0")) continue;
              const byteLen = Buffer.byteLength(text, "utf8");
              if (byteLen > MAX_IMPORT_SINGLE_FILE_BYTES) continue;
              if (totalBytes + byteLen > MAX_IMPORT_TOTAL_BYTES) continue;

              totalBytes += byteLen;
              files[normPath] = text;
            } catch {
              // Lewati file tunggal yang gagal diunduh
            }
          }
        }
      );

      await Promise.all(workers);

      return apiJson({
        owner: ref.owner,
        repo: ref.repo,
        fullName: repoMeta.full_name,
        branch,
        isPrivate: repoMeta.private,
        files,
        importedCount: Object.keys(files).length,
        totalTreeFiles: blobs.length,
        skippedCount: Math.max(0, blobs.length - Object.keys(files).length),
        truncated: Boolean(treeData.truncated) || eligible.length > MAX_IMPORT_FILES,
      });
    }

    // --- action: "create_pr" ---
    const { owner, repo, baseBranch, token, changes } = parsed.data;
    const repoBase = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

    const refData = await ghJson<{ object: { sha: string } }>(
      `${repoBase}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
      { method: "GET" },
      token
    );
    const baseCommitSha = refData.object.sha;

    const baseCommit = await ghJson<{ tree: { sha: string } }>(
      `${repoBase}/git/commits/${encodeURIComponent(baseCommitSha)}`,
      { method: "GET" },
      token
    );

    const treeEntries: Array<{ path: string; mode: "100644"; type: "blob"; sha: string }> = [];
    for (const change of changes) {
      const safePath = normalizeWorkspacePath(change.path);
      const blob = await ghJson<{ sha: string }>(
        `${repoBase}/git/blobs`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ content: change.content, encoding: "utf-8" }),
        },
        token
      );
      treeEntries.push({ path: safePath, mode: "100644", type: "blob", sha: blob.sha });
    }

    const newTree = await ghJson<{ sha: string }>(
      `${repoBase}/git/trees`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ base_tree: baseCommit.tree.sha, tree: treeEntries }),
      },
      token
    );

    const branchName = `gateguard/security-fix-${Date.now()}`;
    const commitMsg =
      parsed.data.prTitle?.trim() || "fix(security): apply GateGuard AI security patches";

    const newCommit = await ghJson<{ sha: string }>(
      `${repoBase}/git/commits`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          message: commitMsg,
          tree: newTree.sha,
          parents: [baseCommitSha],
        }),
      },
      token
    );

    await ghJson(
      `${repoBase}/git/refs`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          ref: `refs/heads/${branchName}`,
          sha: newCommit.sha,
        }),
      },
      token
    );

    const pr = await ghJson<{ html_url: string; number: number }>(
      `${repoBase}/pulls`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          title: commitMsg,
          head: branchName,
          base: baseBranch,
          body:
            parsed.data.prBody?.trim() ||
            `Pull request ini dibuat otomatis oleh **GateGuard AI Security Workbench** berisi ${treeEntries.length} file yang telah ditambal dan ditinjau.`,
        }),
      },
      token
    );

    return apiJson({
      ok: true,
      prUrl: pr.html_url,
      prNumber: pr.number,
      branchName,
      filesChanged: treeEntries.length,
    });
  } catch (err) {
    return apiJson(
      {
        error: sanitizeSecretError(err, "Operasi GitHub gagal dijalankan.", [userToken]),
      },
      { status: 502 }
    );
  }
}