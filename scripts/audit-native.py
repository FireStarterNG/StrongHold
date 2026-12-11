#!/usr/bin/env python3
"""Audit Android APK native libraries (.so) and iOS static archives (.a) for alignment, packaging, and host-path hygiene."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

FORBIDDEN_PATH_PREFIXES = (
    b"/home/",
    b"/Users/",
    b"/srv/" + b"workspaces/",
    b"/private/" + b"var/folders/",
)


def resolve_readelf() -> str:
    override = os.environ.get("READELF")
    if override and Path(override).is_file():
        return override
    ndk_home = os.environ.get("ANDROID_NDK_HOME")
    if not ndk_home and os.environ.get("ANDROID_HOME"):
        ndk_home = str(Path(os.environ["ANDROID_HOME"]) / "ndk" / "27.0.12077973")
    if ndk_home:
        for host_tag in ("linux-x86_64", "darwin-x86_64", "darwin-aarch64"):
            cand = Path(ndk_home) / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin" / "llvm-readelf"
            if cand.is_file():
                return str(cand)
    for tool in ("llvm-readelf", "readelf"):
        found = shutil.which(tool)
        if found:
            return found
    raise SystemExit("audit-native: unable to locate llvm-readelf or readelf")


def check_embedded_host_paths(data: bytes, label: str) -> None:
    for prefix in FORBIDDEN_PATH_PREFIXES:
        if prefix in data:
            decoded = prefix.decode("ascii", errors="replace")
            raise SystemExit(f"audit-native: {label} contains embedded host path prefix '{decoded}'")


def audit_apk(apk_path: Path) -> None:
    readelf = resolve_readelf()
    with zipfile.ZipFile(apk_path, "r") as apk, tempfile.TemporaryDirectory() as tmp_dir:
        so_entries = [info for info in apk.infolist() if info.filename.endswith(".so")]
        names = [info.filename for info in so_entries]
        if len(names) != len(set(names)):
            raise SystemExit(f"audit-native: duplicate .so entries in {apk_path}")

        required = {
            "lib/arm64-v8a/libstronghold_ffi.so",
            "lib/x86_64/libstronghold_ffi.so",
        }
        missing = required - set(names)
        if missing:
            raise SystemExit(f"audit-native: missing required native libraries in {apk_path}: {sorted(missing)}")

        for entry in so_entries:
            if entry.compress_type != zipfile.ZIP_STORED:
                raise SystemExit(
                    f"audit-native: {entry.filename} is compressed (type={entry.compress_type}); expected ZIP_STORED"
                )
            raw = apk.read(entry)
            check_embedded_host_paths(raw, f"{apk_path.name}:{entry.filename}")

            elf_tmp = Path(tmp_dir) / Path(entry.filename).name
            elf_tmp.write_bytes(raw)
            out = subprocess.check_output([readelf, "-lW", str(elf_tmp)], text=True)
            loads = [line.split() for line in out.splitlines() if line.split()[:1] == ["LOAD"]]
            if not loads:
                raise SystemExit(f"audit-native: no ELF PT_LOAD segments found in {entry.filename}")
            for fields in loads:
                align = int(fields[-1], 0)
                if align < 16384:
                    raise SystemExit(
                        f"audit-native: {entry.filename} PT_LOAD alignment {hex(align)} < 0x4000 (16 KiB)"
                    )


def main(argv: list[str]) -> int:
    if not argv:
        raise SystemExit("Usage: scripts/audit-native.py <apk-or-native-archive> [...]")
    for raw_arg in argv:
        target = Path(raw_arg)
        if not target.is_file() or target.stat().st_size == 0:
            raise SystemExit(f"audit-native: missing or empty artifact: {target}")
        if target.suffix == ".apk":
            audit_apk(target)
        else:
            check_embedded_host_paths(target.read_bytes(), str(target))
    print(f"audit-native OK ({len(argv)} artifact(s) verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
