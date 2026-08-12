from __future__ import annotations

import os


def categorize_path(path: str, kind: str) -> str:
    normalized = os.path.normpath(path)
    lowered = normalized.lower()
    name = os.path.basename(lowered)

    if "/.trash/" in f"{lowered}/" or lowered.endswith("/.trash"):
        return "trash"
    if "/downloads/" in f"{lowered}/" or lowered.endswith("/downloads"):
        if name.endswith((".dmg", ".pkg")):
            return "installer"
        if name.endswith((".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z")):
            return "archive"
        return "downloads"
    if "/library/developer/xcode/deriveddata/" in f"{lowered}/":
        return "xcode-derived-data"
    if "/library/developer/xcode/archives/" in f"{lowered}/":
        return "xcode-archive"
    if "/library/developer/coresimulator/" in f"{lowered}/":
        return "ios-simulator"
    if "/library/caches/" in f"{lowered}/" or "/.cache/" in f"{lowered}/":
        return "cache"
    if "/library/logs/" in f"{lowered}/" or name.endswith(".log"):
        return "log"
    if "/homebrew/" in lowered and "/caches/" in f"{lowered}/":
        return "package-cache"
    if name in {"node_modules", ".gradle", ".m2", ".npm", ".pnpm-store"}:
        return "package-cache"
    if kind == "directory" and name in {"build", "dist", "target", "deriveddata"}:
        return "build-output"
    if name.endswith((".dmg", ".pkg")):
        return "installer"
    if name.endswith((".zip", ".tar", ".tgz", ".bz2", ".xz", ".7z")):
        return "archive"
    return "large-directory" if kind == "directory" else "large-file"
