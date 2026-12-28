import path from "node:path";

export function maskSecret(rawValue: string): string {
  const trimmed = rawValue.trim();
  if (trimmed.length <= 8) {
    return "****";
  }
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

export function assertWithinWorkspace(projectRoot: string, targetPath: string): string {
  const resolvedRoot = path.resolve(projectRoot);
  const resolvedTarget = path.resolve(resolvedRoot, targetPath);
  const relative = path.relative(resolvedRoot, resolvedTarget);

  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    throw new Error(
      `Akses ditolak: path "${targetPath}" berada di luar workspace yang diizinkan ("${resolvedRoot}").`
    );
  }

  return resolvedTarget;
}