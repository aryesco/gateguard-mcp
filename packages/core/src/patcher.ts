import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";

export interface ApplyPatchInput {
  projectPath: string;
  filePath: string;
  originalSnippet: string;
  patchedSnippet: string;
  dryRun?: boolean;
}

export interface ApplyPatchResult {
  status: "preview_only" | "applied" | "rejected";
  filePath: string;
  unifiedDiff: string;
  backupCreated: boolean;
  backupPath?: string;
  reason?: string;
  nextStep: string;
}

function buildUnifiedDiff(
  relFile: string,
  contentNorm: string,
  matchIndex: number,
  origNorm: string,
  patchNorm: string
): string {
  const beforeText = contentNorm.slice(0, matchIndex);
  const startLine = beforeText.split("\n").length;

  const allOldLines = contentNorm.split("\n");
  const origLines = origNorm.split("\n");
  const patchLines = patchNorm.split("\n");

  const contextCount = 2;
  const ctxStartIdx = Math.max(0, startLine - 1 - contextCount);
  const beforeCtx = allOldLines.slice(ctxStartIdx, startLine - 1);

  const afterStartIdx = startLine - 1 + origLines.length;
  const afterCtx = allOldLines.slice(afterStartIdx, afterStartIdx + contextCount);

  const oldCount = beforeCtx.length + origLines.length + afterCtx.length;
  const newCount = beforeCtx.length + patchLines.length + afterCtx.length;
  const hunkStart = ctxStartIdx + 1;

  const diffLines: string[] = [
    `--- a/${relFile}`,
    `+++ b/${relFile}`,
    `@@ -${hunkStart},${oldCount} +${hunkStart},${newCount} @@`,
    ...beforeCtx.map((l) => ` ${l}`),
    ...origLines.map((l) => `-${l}`),
    ...patchLines.map((l) => `+${l}`),
    ...afterCtx.map((l) => ` ${l}`),
  ];

  return diffLines.join("\n");
}

function findAllOccurrences(haystack: string, needle: string): number[] {
  const indices: number[] = [];
  if (!needle) return indices;

  let pos = 0;
  while (pos <= haystack.length - needle.length) {
    const found = haystack.indexOf(needle, pos);
    if (found === -1) break;
    indices.push(found);
    pos = found + Math.max(1, needle.length);
  }
  return indices;
}

export async function applySecurityPatch(
  input: ApplyPatchInput
): Promise<ApplyPatchResult> {
  const resolvedRoot = path.resolve(input.projectPath);
  const absTarget = assertWithinWorkspace(resolvedRoot, input.filePath);
  const relFile = path.relative(resolvedRoot, absTarget).replace(/\\/g, "/");
  const dryRun = input.dryRun ?? true;

  let rawContent: string;
  try {
    rawContent = await fs.readFile(absTarget, "utf8");
  } catch {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: `File "${relFile}" tidak ditemukan atau tidak dapat dibaca.`,
      nextStep: "Periksa kembali path file relatif terhadap projectPath.",
    };
  }

  const eol = rawContent.includes("\r\n") ? "\r\n" : "\n";
  const contentNorm = rawContent.replace(/\r\n/g, "\n");
  const origNorm = input.originalSnippet.replace(/\r\n/g, "\n");
  const patchNorm = input.patchedSnippet.replace(/\r\n/g, "\n");

  if (!origNorm.trim()) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: "originalSnippet tidak boleh kosong.",
      nextStep: "Berikan potongan kode asli yang spesifik dari file target.",
    };
  }

  if (origNorm === patchNorm) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: "patchedSnippet identik dengan originalSnippet (tidak ada perubahan).",
      nextStep: "Pastikan patchedSnippet benar-benar berisi perbaikan kode yang berbeda.",
    };
  }

  const matches = findAllOccurrences(contentNorm, origNorm);

  if (matches.length === 0) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: `Potongan kode originalSnippet tidak ditemukan secara persis di "${relFile}".`,
      nextStep: "Baca ulang isi file target dan salin originalSnippet persis sesuai baris aslinya.",
    };
  }

  if (matches.length > 1) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: `Potongan kode originalSnippet cocok di ${matches.length} lokasi pada "${relFile}" (ambigu).`,
      nextStep: "Sertakan 1-2 baris konteks di sekitar originalSnippet agar hanya cocok di satu lokasi unik.",
    };
  }

  const matchIndex = matches[0];
  const unifiedDiff = buildUnifiedDiff(relFile, contentNorm, matchIndex, origNorm, patchNorm);

  if (dryRun) {
    return {
      status: "preview_only",
      filePath: relFile,
      unifiedDiff,
      backupCreated: false,
      nextStep:
        "Tampilkan unifiedDiff kepada pengguna dan minta persetujuan eksplisit. Jika disetujui, panggil apply_security_patch lagi dengan dry_run: false.",
    };
  }

  const safeBackupName = relFile.replace(/[^A-Za-z0-9._-]/g, "_");
  const backupRel = `.gateguard-backups/${Date.now()}-${safeBackupName}.bak`;
  const backupAbs = assertWithinWorkspace(resolvedRoot, backupRel);

  await fs.mkdir(path.dirname(backupAbs), { recursive: true });
  await fs.writeFile(backupAbs, rawContent, "utf8");

  const updatedNorm =
    contentNorm.slice(0, matchIndex) +
    patchNorm +
    contentNorm.slice(matchIndex + origNorm.length);
  const finalContent = eol === "\r\n" ? updatedNorm.replace(/\n/g, "\r\n") : updatedNorm;

  await fs.writeFile(absTarget, finalContent, "utf8");

  return {
    status: "applied",
    filePath: relFile,
    unifiedDiff,
    backupCreated: true,
    backupPath: backupRel,
    nextStep: `Tambalan berhasil diterapkan ke "${relFile}". Segera panggil scan_code_vulnerabilities dan/atau scan_repo_secrets dengan target_files: ["${relFile}"] untuk verifikasi ulang.`,
  };
}