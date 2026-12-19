#!/usr/bin/env python3
"""Package release binaries for Windows, Linux or macOS.

This script uses only the Python standard library and is intended to run on the
same operating system as the binaries it packages (for example in GitHub
Actions). Set DIGCASTLE_RELEASE_DIR to override target/release.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Cargo.toml içinde sürüm bulunamadı")
    return match.group(1)


def arch_name() -> str:
    machine = platform.machine().lower()
    if machine in {"amd64", "x86_64", "x64"}:
        return "x64"
    if machine in {"arm64", "aarch64"}:
        return "arm64"
    return machine


def release_dir() -> Path:
    return Path(os.environ.get("DIGCASTLE_RELEASE_DIR", ROOT / "target" / "release")).resolve()


def require(path: Path) -> None:
    if not path.is_file():
        raise SystemExit(f"Gerekli dosya yok: {path}")


def copy_common(destination: Path) -> None:
    for name in ("README.md", "LICENSE", "SECURITY.md"):
        shutil.copy2(ROOT / name, destination / name)
    shutil.copytree(ROOT / "docs", destination / "docs", dirs_exist_ok=True)
    fonts = ROOT / "assets" / "fonts"
    if fonts.is_dir():
        shutil.copytree(fonts, destination / "assets" / "fonts", dirs_exist_ok=True)
    # Files copied from read-only source locations keep that attribute on
    # Windows; clear it so later packaging runs can replace the staging folder.
    ensure_tree_writable(destination)


def ensure_tree_writable(root: Path) -> None:
    if not root.exists():
        return
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
        except OSError:
            pass
    try:
        os.chmod(root, 0o755)
    except OSError:
        pass


def reset_stage(stage: Path) -> None:
    ensure_tree_writable(stage)
    shutil.rmtree(stage, ignore_errors=True)
    if stage.exists():
        raise SystemExit(f"Eski paketleme klasörü kaldırılamadı: {stage}")
    stage.mkdir(parents=True)


def write_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def add_zip_file(zf: zipfile.ZipFile, source: Path, arcname: str, mode: int) -> None:
    info = zipfile.ZipInfo(arcname, time.localtime(source.stat().st_mtime)[:6])
    info.create_system = 3  # Unix permissions are stored in external_attr.
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(info, source.read_bytes())


def add_zip_dir(zf: zipfile.ZipFile, arcname: str) -> None:
    info = zipfile.ZipInfo(arcname.rstrip("/") + "/", time.localtime()[:6])
    info.create_system = 3
    info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
    info.compress_type = zipfile.ZIP_STORED
    zf.writestr(info, b"")


def zip_tree(
    archive: Path,
    stage_root: Path,
    *,
    directories: tuple[str, ...] = (),
    executable_suffixes: tuple[str, ...] = (".exe",),
    executables: tuple[str, ...] = (),
) -> None:
    archive.unlink(missing_ok=True)
    top = stage_root.name
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_zip_dir(zf, top)
        for directory in directories:
            add_zip_dir(zf, f"{top}/{directory}")
        for path in sorted(stage_root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(stage_root).as_posix()
            is_executable = (
                path.name in executables
                or path.suffix.lower() in executable_suffixes
                or relative.endswith("/MacOS/DigCastle")
            )
            add_zip_file(zf, path, f"{top}/{relative}", 0o755 if is_executable else 0o644)


def build_tar(stage_root: Path, archive: Path, executables: tuple[str, ...]) -> None:
    archive.unlink(missing_ok=True)
    top = stage_root.name
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for path in sorted(stage_root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(stage_root).as_posix()
            info = tarfile.TarInfo(f"{top}/{relative}")
            info.size = path.stat().st_size
            info.mtime = int(path.stat().st_mtime)
            info.mode = 0o755 if path.name in executables else 0o644
            with path.open("rb") as handle:
                tf.addfile(info, handle)


def macos_icon(app_resources: Path) -> bool:
    """Best-effort .icns generation using macOS-only sips/iconutil."""
    if sys.platform != "darwin":
        return False
    tools = (shutil.which("sips"), shutil.which("iconutil"))
    if not all(tools):
        return False
    iconset = app_resources.parent.parent / "icon.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    source = ROOT / "assets" / "icon.png"
    sizes = [(16, "16x16"), (32, "16x16@2x"), (32, "32x32"), (64, "32x32@2x"),
             (128, "128x128"), (256, "128x128@2x"), (256, "256x256"),
             (512, "256x256@2x"), (512, "512x512"), (1024, "512x512@2x")]
    try:
        for size, name in sizes:
            subprocess.run(
                [tools[0], "-z", str(size), str(size), str(source), "--out",
                 str(iconset / f"icon_{name}.png")],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        result = subprocess.run(
            [tools[1], "-c", "icns", str(iconset), "-o", str(app_resources / "AppIcon.icns")],
            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return result.returncode == 0 and (app_resources / "AppIcon.icns").is_file()
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        shutil.rmtree(iconset, ignore_errors=True)


def package_windows(ver: str, rel: Path) -> Path:
    arch = arch_name()
    stage = DIST / "stage" / f"DigCastle-{ver}-windows-{arch}"
    reset_stage(stage)
    for name in ("digcastle.exe", "digcastle-cli.exe"):
        require(rel / name)
        shutil.copy2(rel / name, stage / name)
    copy_common(stage)
    archive = DIST / f"DigCastle-{ver}-windows-{arch}.zip"
    zip_tree(archive, stage, executables=("digcastle.exe", "digcastle-cli.exe"))
    return archive


def package_linux(ver: str, rel: Path) -> Path:
    arch = arch_name()
    stage = DIST / "stage" / f"DigCastle-{ver}-linux-{arch}"
    reset_stage(stage)
    for name in ("digcastle", "digcastle-cli"):
        require(rel / name)
        target = stage / name
        shutil.copy2(rel / name, target)
        target.chmod(0o755)
    copy_common(stage)
    archive = DIST / f"DigCastle-{ver}-linux-{arch}.tar.gz"
    build_tar(stage, archive, ("digcastle", "digcastle-cli"))
    return archive


def package_macos(ver: str, rel: Path) -> Path:
    arch = arch_name()
    stage = DIST / "stage" / f"DigCastle-{ver}-macos-{arch}"
    reset_stage(stage)
    app = stage / "DigCastle.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "Resources").mkdir(parents=True)
    require(rel / "digcastle")
    shutil.copy2(rel / "digcastle", app / "MacOS" / "DigCastle")
    (app / "MacOS" / "DigCastle").chmod(0o755)
    shutil.copy2(ROOT / "assets" / "icon.png", app / "Resources" / "AppIcon.png")

    has_icns = macos_icon(app / "Resources")
    icon_entry = "<key>CFBundleIconFile</key><string>AppIcon</string>" if has_icns else ""
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>DigCastle</string>
  <key>CFBundleDisplayName</key><string>DigCastle</string>
  <key>CFBundleIdentifier</key><string>com.digcastle.app</string>
  <key>CFBundleVersion</key><string>{ver}</string>
  <key>CFBundleShortVersionString</key><string>{ver}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>DigCastle</string>
  {icon_entry}
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
"""
    write_file(app / "Info.plist", plist)

    require(rel / "digcastle-cli")
    shutil.copy2(rel / "digcastle-cli", stage / "digcastle-cli")
    (stage / "digcastle-cli").chmod(0o755)
    copy_common(stage)
    archive = DIST / f"DigCastle-{ver}-macos-{arch}.zip"
    zip_tree(
        archive,
        stage,
        directories=("DigCastle.app", "DigCastle.app/Contents", "DigCastle.app/Contents/MacOS",
                     "DigCastle.app/Contents/Resources"),
        executable_suffixes=(),
        executables=("digcastle-cli", "DigCastle"),
    )
    return archive


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ver = version()
    rel = release_dir()
    DIST.mkdir(exist_ok=True)
    if sys.platform == "win32":
        archive = package_windows(ver, rel)
    elif sys.platform == "darwin":
        archive = package_macos(ver, rel)
    elif sys.platform.startswith("linux"):
        archive = package_linux(ver, rel)
    else:
        raise SystemExit(f"Desteklenmeyen paketleme platformu: {sys.platform}")
    print(f"Package ready: {archive} ({archive.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
