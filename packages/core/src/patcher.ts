import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";
import { LocalFsWorkspace } from "./localWorkspace.js";
import {
  normalizeWorkspacePath,
  utf8ByteLength,
  type WorkspaceProvider,
} from "./workspace.js";

export interface ApplyPatchInput {
  projectPath?: string;
  workspace?: WorkspaceProvider;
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

const MAX_PATCH_FILE_BYTES = 5 * 1024 * 1024; // 5 MB
const MAX_BACKUP_BASENAME_CHARS = 100;
const PROTECTED_SEGMENTS = new Set([".git", ".gateguard-backups"]);

function hasProtectedSegment(relativePath: string): boolean {
  if (!relativePath) return false;
  return relativePath
    .split(/[\\/]+/)
    .some((segment) => PROTECTED_SEGMENTS.has(segment.toLowerCase()));
}

function resolveRealPathOrParent(targetPath: string): string | null {
  const suffix: string[] = [];
  let current = targetPath;

  while (true) {
    try {
      const real = fsSync.realpathSync(current);
      return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== "ENOENT") {
        return null;
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return null;
      }
      suffix.push(path.basename(current));
      current = parent;
    }
  }
}

function assertNotProtectedRepoPath(resolvedRoot: string, absTarget: string): void {
  const lexicalRel = path.relative(resolvedRoot, absTarget);
  if (hasProtectedSegment(lexicalRel)) {
    throw new Error(
      `Akses ditolak: modifikasi file di direktori internal "${lexicalRel}" tidak diizinkan.`
    );
  }

  try {
    const realRoot = fsSync.realpathSync(resolvedRoot);
    const realTarget = resolveRealPathOrParent(absTarget);
    if (realTarget) {
      const realRel = path.relative(realRoot, realTarget);
      if (hasProtectedSegment(realRel)) {
        throw new Error(
          `Akses ditolak: target mengarah ke direktori internal terproteksi "${realRel}".`
        );
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("Akses ditolak:")) {
      throw err;
    }
  }
}

async function hasSymlinkInRelativePath(
  resolvedRoot: string,
  relPosix: string
): Promise<boolean> {
  const segments = relPosix.split("/").filter(Boolean);
  let current = resolvedRoot;
  for (const seg of segments) {
    current = path.join(current, seg);
    try {
      const lst = await fs.lstat(/* turbopackIgnore: true */ current);
      if (lst.isSymbolicLink()) return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") break;
      throw err;
    }
  }
  return false;
}

function buildUnifiedDiff(
  relFile: string,
  oldContentNorm: string,
  newContentNorm: string
): string {
  const oldLines = oldContentNorm.split("\n");
  const newLines = newContentNorm.split("\n");

  const minLen = Math.min(oldLines.length, newLines.length);
  let prefixLen = 0;
  while (prefixLen < minLen && oldLines[prefixLen] === newLines[prefixLen]) {
    prefixLen += 1;
  }

  let suffixLen = 0;
  while (
    suffixLen < minLen - prefixLen &&
    oldLines[oldLines.length - 1 - suffixLen] === newLines[newLines.length - 1 - suffixLen]
  ) {
    suffixLen += 1;
  }

  const contextCount = 2;
  const ctxStartIdx = Math.max(0, prefixLen - contextCount);
  const beforeCtx = oldLines.slice(ctxStartIdx, prefixLen);

  const oldChangeEnd = oldLines.length - suffixLen;
  const newChangeEnd = newLines.length - suffixLen;

  const changedOld = oldLines.slice(prefixLen, oldChangeEnd);
  const changedNew = newLines.slice(prefixLen, newChangeEnd);
  const afterCtx = oldLines.slice(
    oldChangeEnd,
    Math.min(oldLines.length, oldChangeEnd + contextCount)
  );

  const oldCount = beforeCtx.length + changedOld.length + afterCtx.length;
  const newCount = beforeCtx.length + changedNew.length + afterCtx.length;
  const hunkStart = ctxStartIdx + 1;

  const diffLines: string[] = [
    `--- a/${relFile}`,
    `+++ b/${relFile}`,
    `@@ -${hunkStart},${oldCount} +${hunkStart},${newCount} @@`,
    ...beforeCtx.map((l) => ` ${l}`),
    ...changedOld.map((l) => `-${l}`),
    ...changedNew.map((l) => `+${l}`),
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
    pos = found + 1;
  }
  return indices;
}

export async function applySecurityPatch(
  input: ApplyPatchInput
): Promise<ApplyPatchResult> {
  const workspace: WorkspaceProvider = input.workspace
    ? input.workspace
    : input.projectPath
      ? new LocalFsWorkspace(input.projectPath)
      : (() => {
          throw new Error("Akses ditolak: projectPath atau workspace wajib disediakan.");
        })();

  const isLocal = workspace instanceof LocalFsWorkspace;
  const dryRun = input.dryRun ?? true;

  let resolvedRoot = "";
  let absTarget = "";
  let origMode = 0o644;
  let relFile: string;
  let rawContent: string;

  if (isLocal) {
    resolvedRoot = workspace.rootPath;
    absTarget = assertWithinWorkspace(resolvedRoot, input.filePath);
    assertNotProtectedRepoPath(resolvedRoot, absTarget);
    relFile = path.relative(resolvedRoot, absTarget).replace(/\\/g, "/");

    try {
      if (await hasSymlinkInRelativePath(resolvedRoot, relFile)) {
        return {
          status: "rejected",
          filePath: relFile,
          unifiedDiff: "",
          backupCreated: false,
          reason: `Target "${relFile}" adalah atau melewati symbolic link yang tidak diizinkan.`,
          nextStep: "Pilih file teks reguler langsung di dalam workspace.",
        };
      }

      const stat = await fs.lstat(/* turbopackIgnore: true */ absTarget);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        return {
          status: "rejected",
          filePath: relFile,
          unifiedDiff: "",
          backupCreated: false,
          reason: `Target "${relFile}" bukan file reguler.`,
          nextStep: "Pilih file teks reguler di dalam workspace.",
        };
      }
      origMode = stat.mode & 0o777;
      if (stat.size > MAX_PATCH_FILE_BYTES) {
        return {
          status: "rejected",
          filePath: relFile,
          unifiedDiff: "",
          backupCreated: false,
          reason: `Ukuran file "${relFile}" melebihi batas aman 5 MB.`,
          nextStep: "Lakukan perbaikan manual untuk file berukuran besar.",
        };
      }
      const buffer = await fs.readFile(/* turbopackIgnore: true */ absTarget);
      if (buffer.includes(0)) {
        return {
          status: "rejected",
          filePath: relFile,
          unifiedDiff: "",
          backupCreated: false,
          reason: `File "${relFile}" terdeteksi sebagai file biner dan tidak dapat dipatch.`,
          nextStep: "Pilih file kode sumber berbasis teks UTF-8.",
        };
      }
      rawContent = buffer.toString("utf8");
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
  } else {
    relFile = normalizeWorkspacePath(input.filePath);
    if (hasProtectedSegment(relFile)) {
      throw new Error(
        `Akses ditolak: modifikasi file di direktori internal "${relFile}" tidak diizinkan.`
      );
    }

    if (!(await workspace.exists(relFile))) {
      return {
        status: "rejected",
        filePath: relFile,
        unifiedDiff: "",
        backupCreated: false,
        reason: `File "${relFile}" tidak ditemukan atau tidak dapat dibaca.`,
        nextStep: "Periksa kembali path file relatif terhadap workspace.",
      };
    }

    try {
      rawContent = await workspace.readFile(relFile);
    } catch {
      return {
        status: "rejected",
        filePath: relFile,
        unifiedDiff: "",
        backupCreated: false,
        reason: `File "${relFile}" tidak ditemukan atau tidak dapat dibaca.`,
        nextStep: "Periksa kembali path file relatif terhadap workspace.",
      };
    }

    if (utf8ByteLength(rawContent) > MAX_PATCH_FILE_BYTES) {
      return {
        status: "rejected",
        filePath: relFile,
        unifiedDiff: "",
        backupCreated: false,
        reason: `Ukuran file "${relFile}" melebihi batas aman 5 MB.`,
        nextStep: "Lakukan perbaikan manual untuk file berukuran besar.",
      };
    }

    if (rawContent.includes("\0")) {
      return {
        status: "rejected",
        filePath: relFile,
        unifiedDiff: "",
        backupCreated: false,
        reason: `File "${relFile}" terdeteksi sebagai file biner dan tidak dapat dipatch.`,
        nextStep: "Pilih file kode sumber berbasis teks UTF-8.",
      };
    }
  }

  if (input.patchedSnippet.includes("\0")) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: "patchedSnippet mengandung karakter null-byte biner yang tidak diizinkan.",
      nextStep: "Pastikan patchedSnippet hanya berisi teks UTF-8 yang valid.",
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
  const updatedNorm =
    contentNorm.slice(0, matchIndex) +
    patchNorm +
    contentNorm.slice(matchIndex + origNorm.length);

  const finalContent = eol === "\r\n" ? updatedNorm.replace(/\n/g, "\r\n") : updatedNorm;

  if (utf8ByteLength(finalContent) > MAX_PATCH_FILE_BYTES) {
    return {
      status: "rejected",
      filePath: relFile,
      unifiedDiff: "",
      backupCreated: false,
      reason: `Hasil patch untuk "${relFile}" melebihi batas aman 5 MB.`,
      nextStep: "Perkecil ukuran perubahan patch.",
    };
  }

  const unifiedDiff = buildUnifiedDiff(relFile, contentNorm, updatedNorm);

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

  if (isLocal) {
    const rawSafeName = relFile.replace(/[^A-Za-z0-9._-]/g, "_");
    const safeBackupName =
      rawSafeName.length > MAX_BACKUP_BASENAME_CHARS
        ? rawSafeName.slice(-MAX_BACKUP_BASENAME_CHARS)
        : rawSafeName;
    const uniqueSuffix = crypto.randomBytes(4).toString("hex");
    const backupRel = `.gateguard-backups/${Date.now()}-${uniqueSuffix}-${safeBackupName}.bak`;
    const backupAbs = assertWithinWorkspace(resolvedRoot, backupRel);

    await fs.mkdir(path.dirname(backupAbs), { recursive: true, mode: 0o700 });
    if (await hasSymlinkInRelativePath(resolvedRoot, backupRel)) {
      throw new Error("Akses ditolak: direktori backup mengarah ke symbolic link.");
    }
    await fs.writeFile(backupAbs, rawContent, { encoding: "utf8", flag: "wx", mode: 0o600 });

    // Re-verifikasi target bukan symlink lalu tulis secara atomik via file sementara
    if (await hasSymlinkInRelativePath(resolvedRoot, relFile)) {
      throw new Error(`Akses ditolak: target "${relFile}" berubah menjadi symbolic link.`);
    }
    const tmpTarget = path.join(
      path.dirname(absTarget),
      `.gateguard-tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`
    );
    try {
      await fs.writeFile(tmpTarget, finalContent, {
        encoding: "utf8",
        flag: "wx",
        mode: origMode || 0o644,
      });
      await fs.rename(tmpTarget, absTarget);
    } catch (writeErr) {
      await fs.unlink(tmpTarget).catch(() => {});
      throw writeErr;
    }

    return {
      status: "applied",
      filePath: relFile,
      unifiedDiff,
      backupCreated: true,
      backupPath: backupRel,
      nextStep: `Tambalan berhasil diterapkan ke "${relFile}". Segera panggil scan_code_vulnerabilities dan/atau scan_repo_secrets dengan target_files: ["${relFile}"] untuk verifikasi ulang.`,
    };
  }

  await workspace.writeFile(relFile, finalContent);

  return {
    status: "applied",
    filePath: relFile,
    unifiedDiff,
    backupCreated: false,
    nextStep: `Tambalan berhasil diterapkan ke "${relFile}". Segera panggil scan_code_vulnerabilities dan/atau scan_repo_secrets dengan target_files: ["${relFile}"] untuk verifikasi ulang.`,
  };
}
