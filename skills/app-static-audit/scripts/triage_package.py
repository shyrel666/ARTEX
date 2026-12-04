#!/usr/bin/env python3
"""
ARTEX APP Static Audit — Stage 0: Package Triage Engine (triage_package.py)

100% pure Python 3 standard library (Python 3.11–3.14, zero third-party pip deps).
Windows-first design:
  - Forced UTF-8 I/O for Chinese/space paths and GBK consoles.
  - Strict Windows Zip Slip & Zip Bomb validation before extraction.
  - Local toolchain discovery with L0–L4 capability hints.
  - Pure-Python binary AXML (AndroidManifest.xml) parser supporting UTF-8/UTF-16
    string pools, resource-ID/ARSC fallback, and malformed-chunk fault tolerance.
  - Android APK v1/v2/v3 signing & Debug cert detection, domestic packer signatures,
    DEX package/string/obfuscation triage.
  - Hybrid/cross-platform extraction & detection (React Native/Hermes, UniApp,
    Cordova/H5, Flutter, nested sub-packages).
  - iOS IPA (Info.plist, embedded.mobileprovision, thin/FAT Mach-O cryptid/PIE/ARC).
  - HarmonyOS HAP (module.json / config.json).
  - Outputs <out_dir>/triage.json and <out_dir>/file_index.json (F0001..).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# UTF-8 Console & Atomic JSON Helpers
# ---------------------------------------------------------------------------

def configure_utf8_io() -> None:
    """Force UTF-8 stdout/stderr on Windows GBK consoles."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Security Constants: Windows Zip Slip & Zip Bomb
# ---------------------------------------------------------------------------

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

DEFAULT_MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024        # 4 GiB
DEFAULT_MAX_ENTRIES = 100_000                           # 100k entries
DEFAULT_MAX_SINGLE_FILE_BYTES = 512 * 1024 * 1024       # 512 MiB
DEFAULT_MAX_RATIO = 100.0                               # >100x
DEFAULT_RATIO_MIN_BYTES = 50 * 1024 * 1024              # when >50 MiB
DEFAULT_MAX_PATH_LEN = 240                              # Windows MAX_PATH guard

DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def validate_zip_entry(
    info: zipfile.ZipInfo,
    dest_root: Optional[Path] = None,
    max_path_len: int = DEFAULT_MAX_PATH_LEN,
) -> Dict[str, Any]:
    """
    Validate a single ZIP entry against Windows-specific Zip Slip, symlink,
    reserved device name, trailing space/dot, and long-path rules.

    Returns:
        {
            "safe": bool,
            "reason": Optional[str],
            "long_path_warning": bool,
            "is_symlink": bool,
            "normalized_rel": Optional[str],
        }
    """
    name = info.filename
    result: Dict[str, Any] = {
        "safe": True,
        "reason": None,
        "long_path_warning": False,
        "is_symlink": False,
        "normalized_rel": None,
    }

    # Check symlink via Unix external_attr mode bits
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode and stat.S_ISLNK(unix_mode):
        result["safe"] = False
        result["is_symlink"] = True
        result["reason"] = "symlink_entry"
        return result

    if not name or name.strip() == "":
        result["safe"] = False
        result["reason"] = "empty_name"
        return result

    # Control chars / NUL
    if any(ord(ch) < 32 for ch in name):
        result["safe"] = False
        result["reason"] = "control_character"
        return result

    # UNC paths
    if name.startswith("\\\\") or name.startswith("//"):
        result["safe"] = False
        result["reason"] = "unc_path"
        return result

    # Absolute POSIX or Windows root path
    if name.startswith("/") or name.startswith("\\"):
        result["safe"] = False
        result["reason"] = "leading_slash_or_backslash"
        return result

    # Windows drive letter (C:\, C:foo, etc.)
    if DRIVE_PREFIX_RE.match(name):
        result["safe"] = False
        result["reason"] = "drive_letter_prefix"
        return result

    # Any backslash in ZIP entry name (violates ZIP spec and enables Windows traversal)
    if "\\" in name:
        parts_both = re.split(r"[\\/]", name)
        if ".." in parts_both:
            result["safe"] = False
            result["reason"] = "backslash_path_traversal"
            return result
        result["safe"] = False
        result["reason"] = "backslash_in_entry_name"
        return result

    # Strip single trailing slash for directory entries before inspecting segments
    is_dir = name.endswith("/")
    trimmed = name.rstrip("/") if is_dir else name
    if not trimmed:
        result["safe"] = False
        result["reason"] = "root_directory_entry"
        return result

    segments = trimmed.split("/")
    clean_segments: List[str] = []
    for seg in segments:
        if seg == "":
            # Reject empty interior segments (e.g. a//b)
            result["safe"] = False
            result["reason"] = "empty_path_segment"
            return result
        if seg == "..":
            result["safe"] = False
            result["reason"] = "path_traversal"
            return result
        if seg == ".":
            continue
        # Colon anywhere (NTFS Alternate Data Streams or drive injection)
        if ":" in seg:
            result["safe"] = False
            result["reason"] = "colon_in_segment"
            return result
        # Trailing space or period (Windows silently strips these, causing bypasses)
        if seg.endswith(" ") or seg.endswith("."):
            result["safe"] = False
            result["reason"] = "trailing_space_or_dot"
            return result
        # Windows reserved device names (with or without extension, e.g. CON, CON.txt)
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            result["safe"] = False
            result["reason"] = f"windows_reserved_name:{stem}"
            return result
        clean_segments.append(seg)

    if not clean_segments:
        result["safe"] = False
        result["reason"] = "empty_normalized_path"
        return result

    norm_rel = "/".join(clean_segments)
    result["normalized_rel"] = norm_rel

    # Containment & long path guard
    if dest_root is not None:
        root_resolved = dest_root.resolve()
        candidate = (root_resolved / Path(*clean_segments)).resolve()
        try:
            candidate.relative_to(root_resolved)
        except ValueError:
            result["safe"] = False
            result["reason"] = "escapes_destination_root"
            return result
        if len(str(candidate)) >= max_path_len or len(norm_rel) >= max_path_len:
            result["long_path_warning"] = True
    else:
        if len(norm_rel) >= max_path_len:
            result["long_path_warning"] = True

    return result


def inspect_zip_safety(
    zf: zipfile.ZipFile,
    dest_root: Optional[Path] = None,
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_single_file_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES,
    max_ratio: float = DEFAULT_MAX_RATIO,
    ratio_min_bytes: int = DEFAULT_RATIO_MIN_BYTES,
    max_path_len: int = DEFAULT_MAX_PATH_LEN,
) -> Dict[str, Any]:
    """Inspect all entries in a ZipFile for Zip Slip, symlink, and Zip Bomb threats."""
    infos = zf.infolist()
    zip_slip_entries: List[Dict[str, str]] = []
    symlink_entries: List[str] = []
    zip_bomb_reasons: List[str] = []
    long_path_warnings: List[str] = []
    safe_map: Dict[str, str] = {}  # original filename -> normalized_rel

    if len(infos) > max_entries:
        zip_bomb_reasons.append(
            f"entry_count_exceeded:{len(infos)}>{max_entries}"
        )

    total_uncompressed = 0
    total_compressed = 0

    for info in infos:
        total_uncompressed += max(0, info.file_size)
        total_compressed += max(0, info.compress_size)

        if info.file_size > max_single_file_bytes:
            zip_bomb_reasons.append(
                f"single_file_exceeded:{info.filename}({info.file_size}>{max_single_file_bytes})"
            )

        if info.file_size > ratio_min_bytes:
            if info.compress_size <= 0:
                zip_bomb_reasons.append(
                    f"suspicious_ratio:{info.filename}(uncompressed={info.file_size},compressed=0)"
                )
            else:
                ratio = info.file_size / info.compress_size
                if ratio > max_ratio:
                    zip_bomb_reasons.append(
                        f"compression_ratio_exceeded:{info.filename}({ratio:.1f}x>{max_ratio:.0f}x)"
                    )

        check = validate_zip_entry(info, dest_root=dest_root, max_path_len=max_path_len)
        if not check["safe"]:
            if check["is_symlink"]:
                symlink_entries.append(info.filename)
            else:
                zip_slip_entries.append(
                    {"entry": info.filename, "reason": str(check["reason"])}
                )
        else:
            if check["long_path_warning"]:
                long_path_warnings.append(info.filename)
            elif check["normalized_rel"]:
                safe_map[info.filename] = check["normalized_rel"]

    if total_uncompressed > max_total_bytes:
        zip_bomb_reasons.append(
            f"total_uncompressed_exceeded:{total_uncompressed}>{max_total_bytes}"
        )

    safe = (not zip_slip_entries) and (not symlink_entries) and (not zip_bomb_reasons)
    return {
        "safe": safe,
        "entry_count": len(infos),
        "total_uncompressed_bytes": total_uncompressed,
        "total_compressed_bytes": total_compressed,
        "zip_slip_entries": zip_slip_entries[:100],
        "zip_slip_count": len(zip_slip_entries),
        "symlink_entries": symlink_entries[:100],
        "symlink_count": len(symlink_entries),
        "zip_bomb_reasons": zip_bomb_reasons[:50],
        "long_path_warnings": long_path_warnings[:100],
        "long_path_warning_count": len(long_path_warnings),
        "_safe_map": safe_map,
    }


def safe_read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES,
) -> bytes:
    """Read a ZIP member with streaming decompression cap to defeat forged headers."""
    chunks: List[bytes] = []
    total = 0
    with zf.open(info, "r") as fp:
        while True:
            buf = fp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(
                    f"Decompressed stream for {info.filename} exceeded limit ({max_bytes} bytes)"
                )
            chunks.append(buf)
    return b"".join(chunks)


def safe_extract_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    dest_file: Path,
    dest_root: Path,
    max_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES,
) -> int:
    """Safely extract one validated ZIP member to dest_file with bounded streaming."""
    root_resolved = dest_root.resolve()
    dest_resolved = dest_file.resolve()
    dest_resolved.relative_to(root_resolved)
    dest_resolved.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with zf.open(info, "r") as src, open(dest_resolved, "wb") as dst:
        while True:
            buf = src.read(65536)
            if not buf:
                break
            written += len(buf)
            if written > max_bytes:
                dst.close()
                try:
                    dest_resolved.unlink(missing_ok=True)
                except OSError:
                    pass
                raise ValueError(
                    f"Extracted stream for {info.filename} exceeded limit ({max_bytes} bytes)"
                )
            dst.write(buf)
    return written


# ---------------------------------------------------------------------------
# Toolchain Detection (Windows + Git Bash aware)
# ---------------------------------------------------------------------------

TOOLCHAIN_PROBES = [
    "java", "jadx", "jadx-cli", "apktool", "aapt2",
    "rg", "grep", "strings", "readelf", "nm", "objdump", "file",
]


def _discover_windows_extra_tool_dirs() -> List[Path]:
    """Dynamically derive companion tool dirs (JDK / Git usr/bin) from env and PATH."""
    candidates: List[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p).lower()
        if key not in seen and p.is_dir():
            seen.add(key)
            candidates.append(p)

    # 1. JAVA_HOME
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        _add(Path(java_home) / "bin")

    # 2. ARTEX_BASH / SHELL -> derive companion <git_root>/usr/bin and <git_root>/bin
    for env_key in ("ARTEX_BASH", "SHELL"):
        val = os.environ.get(env_key)
        if not val:
            continue
        bp = Path(val)
        if bp.is_file():
            parent = bp.parent
            _add(parent)
            if parent.name.lower() == "bin":
                grand = parent.parent
                if grand.name.lower() == "usr":
                    _add(grand.parent / "bin")
                else:
                    _add(grand / "usr" / "bin")

    # 3. GIT_EXEC_PATH -> walk up to Git root
    git_exec = os.environ.get("GIT_EXEC_PATH")
    if git_exec:
        gp = Path(git_exec)
        for anc in (gp, *gp.parents):
            if (anc / "usr" / "bin").is_dir():
                _add(anc / "usr" / "bin")
                _add(anc / "bin")
                break

    # 4. shutil.which("git") -> derive <git_root>/usr/bin and <git_root>/bin
    git_exe = shutil.which("git")
    if git_exe:
        gp = Path(git_exe).resolve()
        for anc in (gp.parent, *gp.parents):
            if (anc / "usr" / "bin").is_dir():
                _add(anc / "usr" / "bin")
                _add(anc / "bin")
                break

    # 5. Standard Windows ProgramFiles environment variables (no hardcoded drive letters)
    for pf_key in ("ProgramFiles", "ProgramFiles(x86)"):
        pf = os.environ.get(pf_key)
        if pf:
            _add(Path(pf) / "Git" / "usr" / "bin")
            _add(Path(pf) / "Git" / "bin")

    return candidates


def detect_toolchain() -> Dict[str, Any]:
    """Discover local analysis tools on PATH and dynamically derived companion dirs."""
    extra_dirs: List[Path] = _discover_windows_extra_tool_dirs() if os.name == "nt" else []

    tools: Dict[str, Optional[str]] = {}
    for name in TOOLCHAIN_PROBES:
        found = shutil.which(name)
        if not found and os.name == "nt":
            for d in extra_dirs:
                for ext in (".exe", ".bat", ".cmd", ""):
                    p = d / f"{name}{ext}"
                    if p.is_file():
                        found = str(p)
                        break
                if found:
                    break
        tools[name] = found

    has_cli_decompiler = bool(tools["jadx"] or tools["jadx-cli"] or tools["apktool"])
    has_binutils = bool(tools["strings"] or tools["readelf"] or tools["nm"] or tools["objdump"])
    cli_fallback_level = "L3" if has_cli_decompiler else "L4"

    return {
        "os": os.name,
        "python_version": sys.version.split()[0],
        "tools": tools,
        "has_java": bool(tools["java"]),
        "has_cli_decompiler": has_cli_decompiler,
        "has_native_binutils": has_binutils,
        "recommended_local_level": cli_fallback_level,
        "mcp_note": (
            "If mcp__jadx__* and mcp__ghidra__* are unlocked -> L0; "
            "if mcp__jadx__* is unlocked -> L1/L2; otherwise fall back to "
            f"{cli_fallback_level}."
        ),
    }


# ---------------------------------------------------------------------------
# Pure Python Binary AXML (AndroidManifest.xml) + Lightweight ARSC Parser
# ---------------------------------------------------------------------------

RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201

STRING_POOL_UTF8_FLAG = 1 << 8

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Canonical Android framework attribute resource IDs (fallback when AXML string pool is obfuscated/blank)
ANDROID_ATTR_RES_ID_MAP: Dict[int, str] = {
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "protectionLevel",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010012: "taskAffinity",
    0x01010013: "multiprocess",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x0101001C: "priority",
    0x0101001E: "readPermission",
    0x0101001F: "writePermission",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x01010281: "killAfterRestore",
    0x010103FF: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x0101053C: "extractNativeLibs",
    0x0101057A: "appComponentFactory",
    0x01010603: "requestLegacyExternalStorage",
}

PROTECTION_LEVEL_BASE = {
    0: "normal",
    1: "dangerous",
    2: "signature",
    3: "signatureOrSystem",
    4: "internal",
}


def _decode_utf8_len(data: bytes, pos: int, limit: int) -> Tuple[int, int]:
    """Read Android ResStringPool UTF-8 length varint (1 or 2 bytes)."""
    if pos >= limit:
        return 0, pos
    b0 = data[pos]
    pos += 1
    if b0 & 0x80:
        if pos >= limit:
            return b0 & 0x7F, pos
        b1 = data[pos]
        pos += 1
        return ((b0 & 0x7F) << 8) | b1, pos
    return b0, pos


def _decode_utf16_len(data: bytes, pos: int, limit: int) -> Tuple[int, int]:
    """Read Android ResStringPool UTF-16 length (2 or 4 bytes)."""
    if pos + 2 > limit:
        return 0, limit
    u0 = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if u0 & 0x8000:
        if pos + 2 > limit:
            return u0 & 0x7FFF, limit
        u1 = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((u0 & 0x7FFF) << 16) | u1, pos
    return u0, pos


def parse_string_pool(
    data: bytes,
    chunk_start: int,
    header_size: int,
    chunk_end: int,
    warnings: List[str],
) -> List[str]:
    """Parse an Android RES_STRING_POOL_TYPE chunk (UTF-8 and UTF-16LE)."""
    if chunk_start + 28 > chunk_end:
        warnings.append("string_pool_header_truncated")
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    is_utf8 = bool(flags & STRING_POOL_UTF8_FLAG)

    offsets_base = chunk_start + max(header_size, 28)
    max_possible = max(0, (chunk_end - offsets_base) // 4)
    if string_count > max_possible:
        warnings.append(
            f"string_pool_count_clamped:{string_count}->{max_possible}"
        )
        string_count = max_possible

    data_base = chunk_start + strings_start
    if data_base < offsets_base or data_base > chunk_end:
        warnings.append("string_pool_data_start_out_of_bounds")
        return [""] * string_count

    strings: List[str] = []
    for i in range(string_count):
        rel_off = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = data_base + rel_off
        if pos < data_base or pos >= chunk_end:
            warnings.append(f"string_pool_offset_oob:{i}")
            strings.append("")
            continue
        try:
            if is_utf8:
                # First: UTF-16 char length; second: UTF-8 byte length
                _char_len, pos = _decode_utf8_len(data, pos, chunk_end)
                byte_len, pos = _decode_utf8_len(data, pos, chunk_end)
                end_pos = min(pos + byte_len, chunk_end)
                if pos + byte_len > chunk_end:
                    warnings.append(f"string_pool_utf8_truncated:{i}")
                raw = data[pos:end_pos]
                # Strip accidental trailing NUL if truncated/corrupted
                raw = raw.split(b"\x00", 1)[0]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_utf16_len(data, pos, chunk_end)
                byte_len = char_len * 2
                end_pos = min(pos + byte_len, chunk_end)
                if pos + byte_len > chunk_end:
                    warnings.append(f"string_pool_utf16_truncated:{i}")
                # Ensure even length for UTF-16LE
                usable = (end_pos - pos) & ~1
                raw = data[pos : pos + usable]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception as exc:
            warnings.append(f"string_pool_decode_error:{i}:{exc}")
            strings.append("")
    return strings


def parse_arsc_resources(data: bytes, max_entries: int = 200_000) -> Dict[int, Any]:
    """
    Lightweight pure-Python resources.arsc parser to resolve default-config
    STRING / INT / BOOLEAN resource references (@0x7f......) used in AXML.
    Never raises on malformed data; returns best-effort {res_id: value} map.
    """
    resolved: Dict[int, Any] = {}
    warnings: List[str] = []
    if len(data) < 12:
        return resolved
    try:
        ctype, hdr_size, csize = struct.unpack_from("<HHI", data, 0)
        if ctype != RES_TABLE_TYPE or hdr_size < 12:
            return resolved
        table_end = min(csize if csize >= hdr_size else len(data), len(data))
        offset = hdr_size
        global_strings: List[str] = []
        seen_entries = 0

        while offset + 8 <= table_end:
            st_type, st_hdr, st_size = struct.unpack_from("<HHI", data, offset)
            if st_size < 8 or st_hdr < 8:
                break
            st_end = min(offset + st_size, table_end)
            if st_type == RES_STRING_POOL_TYPE and not global_strings:
                global_strings = parse_string_pool(data, offset, st_hdr, st_end, warnings)
            elif st_type == RES_TABLE_PACKAGE_TYPE and offset + 288 <= st_end:
                pkg_id = struct.unpack_from("<I", data, offset + 8)[0]
                sub_off = offset + st_hdr
                while sub_off + 8 <= st_end and seen_entries < max_entries:
                    t_type, t_hdr, t_size = struct.unpack_from("<HHI", data, sub_off)
                    if t_size < 8 or t_hdr < 8:
                        break
                    t_end = min(sub_off + t_size, st_end)
                    if t_type == RES_TABLE_TYPE_TYPE and sub_off + 20 <= t_end:
                        type_id = data[sub_off + 8]
                        flags_byte = data[sub_off + 9]
                        # Skip sparse/offset16 exotic configs safely
                        entry_count, entries_start = struct.unpack_from("<II", data, sub_off + 12)
                        is_sparse = bool(flags_byte & 0x01)
                        is_offset16 = bool(flags_byte & 0x02)
                        idx_base = sub_off + t_hdr
                        ent_base = sub_off + entries_start
                        if not is_sparse and not is_offset16 and ent_base <= t_end:
                            limit_count = min(entry_count, max(0, (t_end - idx_base) // 4))
                            for eid in range(limit_count):
                                if seen_entries >= max_entries:
                                    break
                                seen_entries += 1
                                e_off = struct.unpack_from("<I", data, idx_base + eid * 4)[0]
                                if e_off == 0xFFFFFFFF:
                                    continue
                                abs_e = ent_base + e_off
                                if abs_e + 16 > t_end:
                                    continue
                                e_size, e_flags = struct.unpack_from("<HH", data, abs_e)
                                # Skip FLAG_COMPLEX (0x0001) bags
                                if e_flags & 0x0001:
                                    continue
                                val_off = abs_e + max(e_size, 8)
                                if val_off + 8 > t_end:
                                    continue
                                _vsize, _vres0, vtype, vdata = struct.unpack_from(
                                    "<HBBI", data, val_off
                                )
                                res_id = ((pkg_id & 0xFF) << 24) | ((type_id & 0xFF) << 16) | (eid & 0xFFFF)
                                if res_id in resolved:
                                    continue
                                if vtype == TYPE_STRING and 0 <= vdata < len(global_strings):
                                    resolved[res_id] = global_strings[vdata]
                                elif vtype == TYPE_INT_BOOLEAN:
                                    resolved[res_id] = bool(vdata != 0)
                                elif vtype == TYPE_INT_DEC:
                                    resolved[res_id] = struct.unpack("<i", struct.pack("<I", vdata))[0]
                                elif vtype == TYPE_INT_HEX:
                                    resolved[res_id] = f"0x{vdata:x}"
                    sub_off = t_end if t_end > sub_off else sub_off + 8
            offset = st_end if st_end > offset else offset + 8
    except Exception:
        pass
    return resolved


def _format_typed_value(
    val_type: int,
    val_data: int,
    raw_val_idx: int,
    strings: List[str],
    arsc_map: Optional[Dict[int, Any]] = None,
) -> Any:
    """Decode an AXML Res_value with string-pool, ARSC, and raw_value fallback."""
    if val_type == TYPE_STRING:
        if 0 <= val_data < len(strings):
            return strings[val_data]
        if 0 <= raw_val_idx < len(strings):
            return strings[raw_val_idx]
        return ""
    if val_type == TYPE_INT_BOOLEAN:
        return bool(val_data != 0)
    if val_type == TYPE_INT_DEC:
        return struct.unpack("<i", struct.pack("<I", val_data))[0]
    if val_type == TYPE_INT_HEX:
        return f"0x{val_data:x}"
    if val_type == TYPE_FLOAT:
        return round(struct.unpack("<f", struct.pack("<I", val_data))[0], 6)
    if val_type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE):
        if arsc_map and val_data in arsc_map:
            return arsc_map[val_data]
        if 0 <= raw_val_idx < len(strings) and strings[raw_val_idx]:
            return strings[raw_val_idx]
        return f"@0x{val_data:08x}"
    if val_type == TYPE_ATTRIBUTE:
        if 0 <= raw_val_idx < len(strings) and strings[raw_val_idx]:
            return strings[raw_val_idx]
        return f"?0x{val_data:08x}"
    if 0 <= raw_val_idx < len(strings) and strings[raw_val_idx]:
        return strings[raw_val_idx]
    if val_type == TYPE_NULL:
        return None
    return f"0x{val_data:08x}"


def _parse_plain_xml_tree(data: bytes) -> Dict[str, Any]:
    """Fallback parser if AndroidManifest.xml is already plain-text XML."""
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    root_el = ET.fromstring(text)

    def _conv(el: ET.Element) -> Dict[str, Any]:
        tag = el.tag.split("}", 1)[-1]
        attrs: Dict[str, Any] = {}
        for k, v in el.attrib.items():
            short_k = k.split("}", 1)[-1]
            low = v.lower()
            if low == "true":
                attrs[short_k] = True
            elif low == "false":
                attrs[short_k] = False
            elif re.fullmatch(r"-?\d+", v):
                attrs[short_k] = int(v)
            else:
                attrs[short_k] = v
        return {
            "tag": tag,
            "attrs": attrs,
            "children": [_conv(c) for c in el],
        }

    return {"root": _conv(root_el), "warnings": ["plain_text_xml_fallback"], "format": "text_xml"}


def parse_axml(
    data: bytes,
    arsc_map: Optional[Dict[int, Any]] = None,
) -> Dict[str, Any]:
    """
    Parse Android binary XML (AXML) into a structured dict tree with fault tolerance.

    Handles:
      - UTF-8 and UTF-16LE string pools
      - Resource map ID -> attribute name fallback (for obfuscated AXML)
      - Typed value decoding + ARSC/raw_value fallback
      - Malformed/truncated/unknown chunks without crashing
      - Plain-text XML fallback
    """
    warnings: List[str] = []
    if not data:
        return {"root": None, "warnings": ["empty_axml_data"], "format": "empty"}

    # Plain-text XML fallback check
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<manifest") or stripped.startswith(b"<network-security-config"):
        try:
            return _parse_plain_xml_tree(data)
        except Exception as exc:
            return {"root": None, "warnings": [f"plain_xml_parse_error:{exc}"], "format": "text_xml"}

    if len(data) < 8:
        return {"root": None, "warnings": ["axml_too_short"], "format": "binary_axml"}

    file_type, file_hdr_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        warnings.append(f"unexpected_root_chunk_type:0x{file_type:04x}")
    if file_hdr_size < 8:
        warnings.append(f"invalid_root_header_size:{file_hdr_size}")
        file_hdr_size = 8
    total_end = len(data)
    if file_size > len(data):
        warnings.append(f"declared_size_exceeds_buffer:{file_size}>{len(data)}")
    elif file_size >= file_hdr_size:
        total_end = file_size

    strings: List[str] = []
    res_map: List[int] = []
    stack: List[Dict[str, Any]] = []
    root: Optional[Dict[str, Any]] = None

    offset = file_hdr_size
    chunk_guard = 0
    max_chunks = 500_000

    while offset + 8 <= total_end and chunk_guard < max_chunks:
        chunk_guard += 1
        ctype, hdr_size, csize = struct.unpack_from("<HHI", data, offset)

        # Malformed chunk recovery
        if csize < 8 or hdr_size < 8:
            warnings.append(f"malformed_chunk_header_at_{offset}:type=0x{ctype:04x},hdr={hdr_size},size={csize}")
            break
        if hdr_size > csize:
            warnings.append(f"chunk_hdr_gt_size_at_{offset}:hdr={hdr_size},size={csize}")
            offset += csize
            continue

        chunk_end = offset + csize
        if chunk_end > total_end:
            warnings.append(f"truncated_chunk_at_{offset}:type=0x{ctype:04x},end={chunk_end}>{total_end}")
            chunk_end = total_end

        if ctype == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(data, offset, hdr_size, chunk_end, warnings)

        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            body_start = offset + hdr_size
            count = max(0, (chunk_end - body_start) // 4)
            res_map = list(struct.unpack_from(f"<{count}I", data, body_start))

        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ext_off = offset + hdr_size
            if ext_off + 20 > chunk_end:
                warnings.append(f"start_element_truncated_at_{offset}")
            else:
                (
                    _ns_idx,
                    name_idx,
                    attr_start,
                    attr_size,
                    attr_count,
                    _id_idx,
                    _class_idx,
                    _style_idx,
                ) = struct.unpack_from("<IIHHHHHH", data, ext_off)

                tag = strings[name_idx] if 0 <= name_idx < len(strings) else f"unknown_tag_{name_idx}"
                if not tag:
                    tag = f"unknown_tag_{name_idx}"

                if attr_size < 20:
                    warnings.append(f"invalid_attr_size_at_{offset}:{attr_size}")
                    attr_size = 20

                # Per AOSP ResXMLTree_attrExt: attributeStart is offset from start of attrExt
                attrs_base = ext_off + (attr_start if attr_start >= 20 else 20)
                max_attrs = max(0, (chunk_end - attrs_base) // attr_size)
                if attr_count > max_attrs:
                    warnings.append(
                        f"attr_count_clamped_at_{offset}:{attr_count}->{max_attrs}"
                    )
                    attr_count = max_attrs

                attrs: Dict[str, Any] = {}
                for i in range(attr_count):
                    a_off = attrs_base + i * attr_size
                    if a_off + 20 > chunk_end:
                        break
                    (
                        _a_ns,
                        a_name_idx,
                        a_raw_val,
                        _v_size,
                        _v_res0,
                        v_type,
                        v_data,
                    ) = struct.unpack_from("<IIIHBBI", data, a_off)

                    # Attribute name with resource-ID canonical fallback (immune to AXML name obfuscation)
                    attr_name = ""
                    if 0 <= a_name_idx < len(strings):
                        attr_name = strings[a_name_idx]
                    res_id = res_map[a_name_idx] if 0 <= a_name_idx < len(res_map) else 0
                    if res_id in ANDROID_ATTR_RES_ID_MAP:
                        attr_name = ANDROID_ATTR_RES_ID_MAP[res_id]
                    elif not attr_name or not attr_name.isprintable():
                        attr_name = f"attr_0x{res_id:08x}" if res_id else f"attr_{a_name_idx}"

                    val = _format_typed_value(v_type, v_data, a_raw_val, strings, arsc_map=arsc_map)
                    attrs[attr_name] = val

                node: Dict[str, Any] = {"tag": tag, "attrs": attrs, "children": []}
                if stack:
                    stack[-1]["children"].append(node)
                elif root is None:
                    root = node
                stack.append(node)

        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
            else:
                warnings.append(f"unmatched_end_element_at_{offset}")

        elif ctype in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE, RES_XML_CDATA_TYPE):
            pass
        else:
            warnings.append(f"unknown_chunk_type_at_{offset}:0x{ctype:04x}")

        next_off = offset + csize
        if next_off <= offset:
            break
        offset = next_off

    if stack and root is not None:
        warnings.append(f"unclosed_elements_remaining:{len(stack)}")

    return {"root": root, "warnings": warnings, "format": "binary_axml"}


# ---------------------------------------------------------------------------
# Android Manifest Semantic Extraction
# ---------------------------------------------------------------------------

def _resolve_component_name(package: str, raw_name: Any) -> str:
    if not isinstance(raw_name, str) or not raw_name:
        return ""
    if raw_name.startswith("."):
        return f"{package}{raw_name}" if package else raw_name
    if "." not in raw_name and package:
        return f"{package}.{raw_name}"
    return raw_name


def _as_bool(val: Any, default: Optional[bool] = None) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return default


def _as_int(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val, 0)
        except ValueError:
            return None
    return None


def _decode_protection_level(val: Any) -> str:
    if isinstance(val, str) and not val.startswith("0x") and not val.isdigit():
        return val
    num = _as_int(val)
    if num is None:
        return str(val) if val is not None else "normal"
    base = PROTECTION_LEVEL_BASE.get(num & 0x0F, f"unknown({num & 0x0F})")
    flags: List[str] = []
    if num & 0x10:
        flags.append("privileged")
    if num & 0x20:
        flags.append("development")
    if num & 0x40:
        flags.append("appop")
    if num & 0x100:
        flags.append("installer")
    return "|".join([base, *flags]) if flags else base


def extract_manifest_semantics(
    parsed_axml: Dict[str, Any],
) -> Dict[str, Any]:
    """Extract security-relevant metadata, components, DeepLinks, and flags from AXML tree."""
    root = parsed_axml.get("root")
    info: Dict[str, Any] = {
        "parsed": bool(root and root.get("tag") == "manifest"),
        "axml_format": parsed_axml.get("format"),
        "axml_warnings": parsed_axml.get("warnings", []),
        "package": "",
        "version_code": None,
        "version_name": "",
        "min_sdk": None,
        "target_sdk": None,
        "application_name": "",
        "app_component_factory": "",
        "debuggable": False,
        "allow_backup": True,  # Android default is true unless explicitly false
        "uses_cleartext_traffic": None,
        "network_security_config": None,
        "application_permission": None,
        "uses_permissions": [],
        "custom_permissions": [],
        "components": [],
        "exported_components": [],
        "deeplinks": [],
        "unresolved_resource_refs": [],
    }
    if not root or root.get("tag") != "manifest":
        return info

    m_attrs = root.get("attrs", {})
    pkg = str(m_attrs.get("package", "") or "")
    info["package"] = pkg
    info["version_code"] = _as_int(m_attrs.get("versionCode"))
    info["version_name"] = str(m_attrs.get("versionName", "") or "")

    uses_perms: List[str] = []
    custom_perms: List[Dict[str, Any]] = []
    app_node: Optional[Dict[str, Any]] = None

    for child in root.get("children", []):
        tag = child.get("tag")
        attrs = child.get("attrs", {})
        if tag == "uses-sdk":
            info["min_sdk"] = _as_int(attrs.get("minSdkVersion"))
            info["target_sdk"] = _as_int(attrs.get("targetSdkVersion"))
        elif tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            pname = attrs.get("name")
            if isinstance(pname, str) and pname:
                uses_perms.append(pname)
        elif tag == "permission":
            pname = attrs.get("name")
            if isinstance(pname, str) and pname:
                custom_perms.append(
                    {
                        "name": pname,
                        "protection_level": _decode_protection_level(attrs.get("protectionLevel", 0)),
                    }
                )
        elif tag == "application":
            app_node = child

    info["uses_permissions"] = sorted(set(uses_perms))
    info["custom_permissions"] = custom_perms

    if not app_node:
        return info

    a_attrs = app_node.get("attrs", {})
    info["application_name"] = _resolve_component_name(pkg, a_attrs.get("name"))
    info["app_component_factory"] = str(a_attrs.get("appComponentFactory", "") or "")

    for flag_key, dest_key, default_val in (
        ("debuggable", "debuggable", False),
        ("allowBackup", "allow_backup", True),
        ("usesCleartextTraffic", "uses_cleartext_traffic", None),
    ):
        raw_v = a_attrs.get(flag_key)
        if isinstance(raw_v, str) and raw_v.startswith("@0x"):
            info["unresolved_resource_refs"].append(f"application.{flag_key}={raw_v}")
            info[dest_key] = default_val
        else:
            b = _as_bool(raw_v, default_val)
            info[dest_key] = b

    nsc = a_attrs.get("networkSecurityConfig")
    if nsc is not None:
        info["network_security_config"] = str(nsc)
        if isinstance(nsc, str) and nsc.startswith("@0x"):
            info["unresolved_resource_refs"].append(f"application.networkSecurityConfig={nsc}")

    app_perm = a_attrs.get("permission")
    if isinstance(app_perm, str) and app_perm:
        info["application_permission"] = app_perm

    # Target SDK default for cleartext traffic: < 28 defaults to true
    if info["uses_cleartext_traffic"] is None and info["target_sdk"] is not None:
        info["uses_cleartext_traffic"] = info["target_sdk"] < 28

    custom_perm_levels = {p["name"]: p["protection_level"] for p in custom_perms}
    comp_tags = {"activity", "activity-alias", "service", "receiver", "provider"}

    for child in app_node.get("children", []):
        ctag = child.get("tag")
        if ctag not in comp_tags:
            continue
        cattrs = child.get("attrs", {})
        cname = _resolve_component_name(pkg, cattrs.get("name"))
        enabled = _as_bool(cattrs.get("enabled"), True)

        intent_filters: List[Dict[str, Any]] = []
        is_launcher = False
        comp_deeplinks: List[str] = []

        for sub in child.get("children", []):
            if sub.get("tag") != "intent-filter":
                continue
            actions: List[str] = []
            categories: List[str] = []
            data_entries: List[Dict[str, str]] = []
            for item in sub.get("children", []):
                itag = item.get("tag")
                iattrs = item.get("attrs", {})
                if itag == "action" and isinstance(iattrs.get("name"), str):
                    actions.append(iattrs["name"])
                elif itag == "category" and isinstance(iattrs.get("name"), str):
                    categories.append(iattrs["name"])
                elif itag == "data":
                    d: Dict[str, str] = {}
                    for dk in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType"):
                        if dk in iattrs and iattrs[dk] is not None:
                            d[dk] = str(iattrs[dk])
                    if d:
                        data_entries.append(d)

            if (
                "android.intent.action.MAIN" in actions
                and "android.intent.category.LAUNCHER" in categories
            ):
                is_launcher = True

            # Build readable deeplink URI templates
            schemes = [d["scheme"] for d in data_entries if "scheme" in d]
            hosts = [d["host"] for d in data_entries if "host" in d]
            paths = [
                d.get("path") or d.get("pathPrefix") or d.get("pathPattern") or ""
                for d in data_entries
                if any(k in d for k in ("path", "pathPrefix", "pathPattern"))
            ]
            for sc in schemes:
                if hosts:
                    for h in hosts:
                        if paths:
                            for pth in paths:
                                comp_deeplinks.append(f"{sc}://{h}{pth}")
                        else:
                            comp_deeplinks.append(f"{sc}://{h}")
                else:
                    comp_deeplinks.append(f"{sc}://")

            intent_filters.append(
                {"actions": actions, "categories": categories, "data": data_entries}
            )

        explicit_exported = _as_bool(cattrs.get("exported"), None)
        if explicit_exported is not None:
            exported = explicit_exported
            exported_source = "explicit"
        elif ctag == "provider":
            sdk = info["min_sdk"] or info["target_sdk"] or 21
            exported = sdk < 17
            exported_source = "implicit_provider_sdk"
        else:
            exported = len(intent_filters) > 0
            exported_source = "implicit_intent_filter"

        perm = cattrs.get("permission") or info["application_permission"]
        read_perm = cattrs.get("readPermission")
        write_perm = cattrs.get("writePermission")
        perm_level = custom_perm_levels.get(str(perm), "unknown") if perm else None

        comp_entry: Dict[str, Any] = {
            "type": ctag,
            "name": cname,
            "enabled": enabled,
            "exported": exported,
            "exported_source": exported_source,
            "is_launcher": is_launcher,
            "permission": str(perm) if perm else None,
            "permission_level": perm_level,
            "read_permission": str(read_perm) if read_perm else None,
            "write_permission": str(write_perm) if write_perm else None,
            "authorities": str(cattrs["authorities"]) if "authorities" in cattrs else None,
            "grant_uri_permissions": _as_bool(cattrs.get("grantUriPermissions"), False),
            "intent_filters": intent_filters,
            "deeplinks": sorted(set(comp_deeplinks)),
        }
        info["components"].append(comp_entry)

        if exported and enabled:
            info["exported_components"].append(comp_entry)
            for dl in comp_entry["deeplinks"]:
                info["deeplinks"].append(
                    {
                        "uri": dl,
                        "component": cname,
                        "type": ctag,
                        "permission": comp_entry["permission"],
                    }
                )

    return info


def parse_network_security_config(data: bytes) -> Dict[str, Any]:
    """Parse Android network_security_config.xml (binary AXML or plain XML)."""
    parsed = parse_axml(data)
    root = parsed.get("root")
    res: Dict[str, Any] = {
        "parsed": bool(root),
        "base_cleartext_permitted": None,
        "trusts_user_certs": False,
        "has_pin_set": False,
        "domain_configs": [],
    }
    if not root:
        return res

    def _walk(node: Dict[str, Any], in_base: bool = False, domains: Optional[List[str]] = None) -> None:
        tag = node.get("tag", "")
        attrs = node.get("attrs", {})
        if tag == "base-config":
            ct = _as_bool(attrs.get("cleartextTrafficPermitted"), None)
            if ct is not None:
                res["base_cleartext_permitted"] = ct
            for ch in node.get("children", []):
                _walk(ch, in_base=True, domains=None)
            return
        if tag == "domain-config":
            ct = _as_bool(attrs.get("cleartextTrafficPermitted"), None)
            doms: List[str] = []
            dc_entry: Dict[str, Any] = {"cleartext_permitted": ct, "domains": doms, "trusts_user_certs": False}
            res["domain_configs"].append(dc_entry)
            for ch in node.get("children", []):
                _walk(ch, in_base=False, domains=doms)
            return
        if tag == "certificates":
            src = str(attrs.get("src", "")).lower()
            if src == "user":
                res["trusts_user_certs"] = True
                if res["domain_configs"] and not in_base:
                    res["domain_configs"][-1]["trusts_user_certs"] = True
        elif tag == "pin-set":
            res["has_pin_set"] = True
        for ch in node.get("children", []):
            _walk(ch, in_base=in_base, domains=domains)

    _walk(root)
    return res


# ---------------------------------------------------------------------------
# APK Signing (v1/v2/v3) & Debug Cert Detection
# ---------------------------------------------------------------------------

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V31_ID = 0x1B93AD61


def detect_apk_signing(pkg_path: Path, zf: zipfile.ZipFile) -> Dict[str, Any]:
    """Detect APK v1/v2/v3/v3.1 signature schemes and Debug certificate markers."""
    v1_files = [
        n for n in zf.namelist()
        if n.upper().startswith("META-INF/")
        and n.upper().endswith((".RSA", ".DSA", ".EC"))
    ]
    has_v1 = len(v1_files) > 0
    has_v2 = False
    has_v3 = False
    has_v31 = False
    is_debug_cert = False
    cert_sha256: List[str] = []
    cert_hints: List[str] = []

    for vf in v1_files[:4]:
        try:
            raw = safe_read_zip_member(zf, zf.getinfo(vf), max_bytes=2 * 1024 * 1024)
            cert_sha256.append(hashlib.sha256(raw).hexdigest())
            # Pure-Python ASN.1 printable string check for Android Debug cert
            low_bytes = raw.lower()
            if b"android debug" in low_bytes:
                is_debug_cert = True
                cert_hints.append("CN=Android Debug detected in v1 signature block")
            for m in re.findall(rb"[A-Za-z0-9._ -]{4,64}", raw):
                s = m.decode("ascii", errors="ignore").strip()
                if any(k in s for k in ("Android Debug", "Android", "CN=", "OU=", "O=")) and len(cert_hints) < 10:
                    if s not in cert_hints:
                        cert_hints.append(s)
        except Exception:
            pass

    # Locate APK Signing Block right before Central Directory
    try:
        file_size = pkg_path.stat().st_size
        with open(pkg_path, "rb") as fp:
            tail_len = min(file_size, 65536 + 22)
            fp.seek(file_size - tail_len)
            tail = fp.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos != -1 and eocd_pos + 22 <= len(tail):
                cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
                if 32 <= cd_offset <= file_size:
                    fp.seek(cd_offset - 24)
                    footer = fp.read(24)
                    if len(footer) == 24 and footer[8:24] == APK_SIG_BLOCK_MAGIC:
                        block_size = struct.unpack_from("<Q", footer, 0)[0]
                        block_start = cd_offset - block_size - 8
                        if 0 <= block_start < cd_offset and block_size <= 64 * 1024 * 1024:
                            fp.seek(block_start)
                            hdr_size = struct.unpack("<Q", fp.read(8))[0]
                            if hdr_size == block_size:
                                pairs_len = block_size - 24
                                pairs_data = fp.read(pairs_len)
                                pos = 0
                                while pos + 12 <= len(pairs_data):
                                    pair_len = struct.unpack_from("<Q", pairs_data, pos)[0]
                                    pos += 8
                                    if pair_len < 4 or pos + pair_len > len(pairs_data):
                                        break
                                    pair_id = struct.unpack_from("<I", pairs_data, pos)[0]
                                    val_bytes = pairs_data[pos + 4 : pos + pair_len]
                                    if pair_id == APK_SIG_SCHEME_V2_ID:
                                        has_v2 = True
                                        if b"android debug" in val_bytes.lower():
                                            is_debug_cert = True
                                    elif pair_id == APK_SIG_SCHEME_V3_ID:
                                        has_v3 = True
                                        if b"android debug" in val_bytes.lower():
                                            is_debug_cert = True
                                    elif pair_id == APK_SIG_SCHEME_V31_ID:
                                        has_v31 = True
                                    pos += pair_len
    except Exception:
        pass

    return {
        "v1": has_v1,
        "v2": has_v2,
        "v3": has_v3,
        "v3_1": has_v31,
        "v1_only_janus_risk": bool(has_v1 and not has_v2 and not has_v3),
        "is_debug_cert": is_debug_cert,
        "v1_cert_files": v1_files,
        "v1_cert_sha256": cert_sha256,
        "cert_hints": cert_hints[:8],
    }


# ---------------------------------------------------------------------------
# Domestic Packer / Hardening Detection
# ---------------------------------------------------------------------------

PACKER_SIGNATURES: List[Dict[str, Any]] = [
    {
        "vendor": "360加固 (Qihoo 360 Jiagu)",
        "so_patterns": [r"libjiagu.*\.so$", r"libprotectClass\.so$"],
        "asset_patterns": [r"^\.appkey$"],
        "app_classes": ["com.stub.StubApp", "com.qihoo.util.StubApplication"],
        "strong": True,
    },
    {
        "vendor": "腾讯乐固 (Tencent Legu)",
        "so_patterns": [r"libshell[ax].*\.so$", r"libtup\.so$", r"libBugly-yaq\.so$"],
        "asset_patterns": [r"^tosversion$", r"^0OO00l111l1l$", r"^mixz?\.dex$"],
        "app_classes": ["com.tencent.StubShell.TxAppEntry"],
        "strong": True,
    },
    {
        "vendor": "梆梆加固 (Bangcle / SecNeo)",
        "so_patterns": [r"libDexHelper.*\.so$", r"libSecShell.*\.so$", r"libsecexe\.so$", r"libsecmain\.so$"],
        "asset_patterns": [r"^secData0\.jar$", r"^bangcle_classes\.jar$"],
        "app_classes": ["com.secneo.apkwrapper.AW", "com.secshell.shellwrapper", "com.secneo.guard.ApplicationWrapper"],
        "strong": True,
    },
    {
        "vendor": "爱加密 (Ijiami)",
        "so_patterns": [r"libexec\.so$", r"libexecmain\.so$", r"libijmDataEncryption\.so$"],
        "asset_patterns": [r"^ijiami\.dat$", r"^ijiami\.ajm$", r"^af\.bin$"],
        "app_classes": ["s.h.e.l.l.S", "com.shell.SuperApplication"],
        "strong": True,
    },
    {
        "vendor": "百度加固 (Baidu Protect)",
        "so_patterns": [r"libbaiduprotect.*\.so$"],
        "asset_patterns": [r"^baiduprotect1\.jar$"],
        "app_classes": ["com.baidu.protect.StubApplication"],
        "strong": True,
    },
    {
        "vendor": "阿里聚安全 (AliProtect / Mobisec)",
        "so_patterns": [r"libmobisec.*\.so$", r"libaliprotect\.so$", r"libdemolish\.so$", r"libfakejni\.so$"],
        "asset_patterns": [],
        "app_classes": ["com.ali.mobisecenhance.StubApplication", "com.ali.fixHelper.StubApplication"],
        "strong": True,
    },
    {
        "vendor": "网易易盾 (NetEase Yidun)",
        "so_patterns": [r"libnesec\.so$"],
        "asset_patterns": [],
        "app_classes": ["com.netease.nis.wrapper.MyApplication"],
        "strong": True,
    },
    {
        "vendor": "几维安全 (Kiwisec)",
        "so_patterns": [r"libkwscmm\.so$", r"libkwscr\.so$", r"libkwslinker\.so$"],
        "asset_patterns": [],
        "app_classes": ["com.kiwisec.KiwiApplication"],
        "strong": True,
    },
    {
        "vendor": "娜迦加固 (Naga)",
        "so_patterns": [r"libddog\.so$", r"libfdog\.so$", r"libedog\.so$", r"libchaosvmp\.so$"],
        "asset_patterns": [],
        "app_classes": [],
        "strong": True,
    },
    {
        "vendor": "顶象加固 (Dingxiang)",
        "so_patterns": [r"libx3g\.so$"],
        "asset_patterns": [],
        "app_classes": ["com.dingxiang.mobile.risk.StubApplication"],
        "strong": True,
    },
    {
        "vendor": "深盾/Virbox/通用壳 (Virbox / Wrapper)",
        "so_patterns": [r"libvirbox.*\.so$", r"libdpt\.so$", r"libapkprotect.*\.so$"],
        "asset_patterns": [],
        "app_classes": ["com.wrapper.proxyapplication.WrapperProxyApplication"],
        "strong": True,
    },
]


def detect_packer(
    namelist: List[str],
    application_name: str,
    dex_classes: List[str],
) -> Dict[str, Any]:
    """Identify commercial Android packers from .so, assets, Application class, and DEX classes."""
    so_names = [Path(n).name for n in namelist if n.startswith("lib/") and n.endswith(".so")]
    asset_rels = [n[len("assets/"):] for n in namelist if n.startswith("assets/")]

    vendors: List[str] = []
    evidence: List[str] = []
    strong_hit = False

    for sig in PACKER_SIGNATURES:
        hits: List[str] = []
        for pat in sig["so_patterns"]:
            rx = re.compile(pat, re.IGNORECASE)
            for sn in so_names:
                if rx.search(sn):
                    hits.append(f"so:{sn}")
        for pat in sig["asset_patterns"]:
            rx = re.compile(pat, re.IGNORECASE)
            for ar in asset_rels:
                if rx.search(ar):
                    hits.append(f"asset:{ar}")
        for cls in sig["app_classes"]:
            if application_name == cls or application_name.startswith(cls):
                hits.append(f"application:{application_name}")
            elif any(c == cls or c.startswith(cls) for c in dex_classes):
                hits.append(f"dex_class:{cls}")
        if hits:
            vendors.append(sig["vendor"])
            evidence.extend(sorted(set(hits)))
            if sig.get("strong"):
                strong_hit = True

    severity = "strong" if strong_hit else ("suspected" if vendors else "none")
    return {
        "detected": bool(vendors),
        "vendors": sorted(set(vendors)),
        "evidence": sorted(set(evidence)),
        "severity": severity,
        "stop_loss_recommended": bool(strong_hit),
    }


# ---------------------------------------------------------------------------
# Lightweight Pure-Python DEX Inspector
# ---------------------------------------------------------------------------

def _read_uleb128(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    limit = len(data)
    while pos < limit and shift < 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


DEX_INTERESTING_STRING_RE = re.compile(
    r"(?i)(?:https?://[^\s\"'<>]{6,180}|wss?://[^\s\"'<>]{6,180}|"
    r"AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{12,24}|AKID[0-9A-Za-z]{20,36}|"
    r"BEGIN [A-Z ]*PRIVATE KEY|Java_[A-Za-z0-9_]+|JNI_OnLoad|"
    r"SharedPreferences|SQLiteDatabase|X509TrustManager|HostnameVerifier|"
    r"addJavascriptInterface|setAllowFileAccessFromFileURLs)"
)


def inspect_dex_bytes(
    dex_data: bytes,
    max_strings: int = 2000,
    max_classes: int = 20000,
) -> Dict[str, Any]:
    """Parse DEX header, class descriptors, obfuscation ratio, and interesting plaintext strings."""
    if len(dex_data) < 112 or not dex_data.startswith(b"dex\n"):
        return {"valid": False}

    try:
        (
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            _proto_size,
            _proto_off,
            _field_size,
            _field_off,
            _method_size,
            _method_off,
            class_defs_size,
            class_defs_off,
        ) = struct.unpack_from("<IIIIIIIIIIII", dex_data, 56)
    except struct.error:
        return {"valid": False}

    data_len = len(dex_data)

    def _get_string(idx: int) -> str:
        if idx < 0 or idx >= string_ids_size:
            return ""
        off_pos = string_ids_off + idx * 4
        if off_pos + 4 > data_len:
            return ""
        s_off = struct.unpack_from("<I", dex_data, off_pos)[0]
        if s_off >= data_len:
            return ""
        _utf16_len, p = _read_uleb128(dex_data, s_off)
        nul = dex_data.find(b"\x00", p, min(data_len, p + 4096))
        if nul == -1:
            return ""
        return dex_data[p:nul].decode("utf-8", errors="replace")

    classes: List[str] = []
    prefix_counter: Counter[str] = Counter()
    short_name_count = 0

    class_limit = min(class_defs_size, max_classes)
    for i in range(class_limit):
        c_off = class_defs_off + i * 32
        if c_off + 4 > data_len:
            break
        class_type_idx = struct.unpack_from("<I", dex_data, c_off)[0]
        if class_type_idx >= type_ids_size:
            continue
        t_off = type_ids_off + class_type_idx * 4
        if t_off + 4 > data_len:
            continue
        desc_idx = struct.unpack_from("<I", dex_data, t_off)[0]
        desc = _get_string(desc_idx)
        if desc.startswith("L") and desc.endswith(";"):
            cname = desc[1:-1].replace("/", ".")
            classes.append(cname)
            parts = cname.split(".")
            if len(parts) >= 2:
                prefix_counter[".".join(parts[: min(3, len(parts) - 1)])] += 1
            leaf = parts[-1].split("$", 1)[0]
            if len(leaf) <= 2:
                short_name_count += 1

    interesting_strings: List[str] = []
    seen_str = set()
    # Scan strings up to reasonable ceiling to stay fast on huge APKs
    scan_limit = min(string_ids_size, 80_000)
    for i in range(scan_limit):
        if len(interesting_strings) >= max_strings:
            break
        s = _get_string(i)
        if not s or len(s) < 6 or len(s) > 300:
            continue
        if DEX_INTERESTING_STRING_RE.search(s):
            if s not in seen_str:
                seen_str.add(s)
                interesting_strings.append(s)

    return {
        "valid": True,
        "string_count": string_ids_size,
        "class_count": class_defs_size,
        "classes": classes,
        "top_prefixes": prefix_counter.most_common(25),
        "short_class_ratio": round(short_name_count / max(1, len(classes)), 3),
        "interesting_strings": interesting_strings,
    }


# ---------------------------------------------------------------------------
# Hybrid / Cross-Platform & Native .so Detection
# ---------------------------------------------------------------------------

HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"

THIRD_PARTY_SO_PREFIXES = (
    "libflutter.so", "libhermes", "libreactnative", "libjsc", "libfbjni",
    "libfolly", "libglog", "libyoga", "libBugly", "libmmkv", "libmarsxlog",
    "libtencent", "libtbs", "libx5", "libweex", "libumeng", "libamap",
    "libBaiduMap", "liblocSDK", "libjcore", "libjpush", "libgetui",
    "libhms", "libopencv", "libffmpeg", "libavcodec", "libavformat",
    "libijk", "libsqlite", "libsqlcipher", "libconscrypt", "libc++_shared",
    "libcronet", "libprotobuf", "libv8", "libil2cpp", "libunity", "libmono",
)


def is_third_party_so(so_filename: str) -> bool:
    low = so_filename.lower()
    return any(low.startswith(p.lower()) for p in THIRD_PARTY_SO_PREFIXES)


def detect_hybrid_and_plugins(
    zf: zipfile.ZipFile,
    namelist: List[str],
    safe_map: Dict[str, str],
    extract_root: Optional[Path],
    file_index_entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Detect and safely extract plaintext hybrid framework assets and identify nested plugins."""
    frameworks: List[str] = []
    details: Dict[str, Any] = {
        "frameworks": frameworks,
        "react_native": {"detected": False, "bundles": []},
        "uniapp": {"detected": False, "app_ids": [], "files": []},
        "cordova_h5": {"detected": False, "files": []},
        "flutter": {"detected": False, "abis": [], "assets_count": 0},
        "nested_packages": [],
    }

    extracted_hybrid_count = 0
    max_hybrid_extract = 400

    for name in namelist:
        norm = safe_map.get(name)
        if not norm:
            continue
        low = norm.lower()

        # React Native
        if low.endswith((".android.bundle", ".jsbundle")) or low in ("assets/index.android.bundle", "assets/index.ios.bundle"):
            details["react_native"]["detected"] = True
            if "react_native" not in frameworks:
                frameworks.append("react_native")
            binfo: Dict[str, Any] = {"path": norm, "hermes_bytecode": False, "hermes_version": None}
            try:
                head = zf.read(name)[:16]
                if len(head) >= 12 and head[:8] == HERMES_MAGIC:
                    binfo["hermes_bytecode"] = True
                    binfo["hermes_version"] = struct.unpack_from("<I", head, 8)[0]
                elif extract_root is not None and extracted_hybrid_count < max_hybrid_extract:
                    dst = extract_root / "hybrid" / "rn" / norm
                    sz = safe_extract_member(zf, zf.getinfo(name), dst, extract_root)
                    binfo["extracted_path"] = str(dst)
                    extracted_hybrid_count += 1
                    file_index_entries.append(
                        {
                            "rel_path": f"extracted/hybrid/rn/{norm}",
                            "abs_path": str(dst.resolve()),
                            "origin": "hybrid_rn",
                            "size": sz,
                            "kind": "js_bundle",
                            "is_third_party": False,
                        }
                    )
            except Exception as exc:
                binfo["error"] = str(exc)
            details["react_native"]["bundles"].append(binfo)

        # UniApp / DCloud
        if "assets/apps/__uni__" in low:
            details["uniapp"]["detected"] = True
            if "uniapp" not in frameworks:
                frameworks.append("uniapp")
            m = re.search(r"assets/apps/(__UNI__[^/]+)", norm, re.IGNORECASE)
            if m and m.group(1) not in details["uniapp"]["app_ids"]:
                details["uniapp"]["app_ids"].append(m.group(1))
            if low.endswith((".js", ".json", ".html", ".htm", ".css", ".vue")):
                details["uniapp"]["files"].append(norm)
                if extract_root is not None and extracted_hybrid_count < max_hybrid_extract:
                    try:
                        dst = extract_root / "hybrid" / "uniapp" / norm
                        sz = safe_extract_member(zf, zf.getinfo(name), dst, extract_root)
                        extracted_hybrid_count += 1
                        file_index_entries.append(
                            {
                                "rel_path": f"extracted/hybrid/uniapp/{norm}",
                                "abs_path": str(dst.resolve()),
                                "origin": "hybrid_uniapp",
                                "size": sz,
                                "kind": Path(norm).suffix.lstrip(".") or "text",
                                "is_third_party": False,
                            }
                        )
                    except Exception:
                        pass

        # Cordova / Capacitor / H5
        if low.startswith(("assets/www/", "assets/public/")) or low == "res/xml/config.xml":
            if low.startswith(("assets/www/", "assets/public/")):
                details["cordova_h5"]["detected"] = True
                if "cordova_h5" not in frameworks:
                    frameworks.append("cordova_h5")
            if low.endswith((".js", ".html", ".htm", ".json", ".xml")):
                if len(details["cordova_h5"]["files"]) < 200:
                    details["cordova_h5"]["files"].append(norm)
                if extract_root is not None and extracted_hybrid_count < max_hybrid_extract:
                    try:
                        dst = extract_root / "hybrid" / "cordova" / norm
                        sz = safe_extract_member(zf, zf.getinfo(name), dst, extract_root)
                        extracted_hybrid_count += 1
                        file_index_entries.append(
                            {
                                "rel_path": f"extracted/hybrid/cordova/{norm}",
                                "abs_path": str(dst.resolve()),
                                "origin": "hybrid_cordova",
                                "size": sz,
                                "kind": Path(norm).suffix.lstrip(".") or "text",
                                "is_third_party": False,
                            }
                        )
                    except Exception:
                        pass

        # Flutter
        if low.endswith(("libflutter.so", "libapp.so")) or low.startswith("assets/flutter_assets/"):
            details["flutter"]["detected"] = True
            if "flutter" not in frameworks:
                frameworks.append("flutter")
            if low.startswith("lib/") and low.endswith(".so"):
                parts = norm.split("/")
                if len(parts) >= 3 and parts[1] not in details["flutter"]["abis"]:
                    details["flutter"]["abis"].append(parts[1])
            elif low.startswith("assets/flutter_assets/"):
                details["flutter"]["assets_count"] += 1

        # Nested sub-packages / plugins (.apk / .dex / .zip / .jar under assets/ or res/raw/ or root for XAPK)
        if (
            low.endswith((".apk", ".dex", ".zip", ".jar"))
            and not re.fullmatch(r"classes\d*\.dex", low)
            and (low.startswith(("assets/", "res/raw/")) or "/" not in norm)
        ):
            info_obj = zf.getinfo(name)
            details["nested_packages"].append(
                {"path": norm, "size": info_obj.file_size}
            )

    return details


# ---------------------------------------------------------------------------
# iOS IPA Analyzer (Info.plist, mobileprovision, Thin & FAT Mach-O)
# ---------------------------------------------------------------------------

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

MH_PIE = 0x00200000
LC_LOAD_DYLIB = 0x0000000C
LC_ENCRYPTION_INFO = 0x00000021
LC_ENCRYPTION_INFO_64 = 0x0000002C


def _parse_single_macho_slice(data: bytes, offset: int) -> Dict[str, Any]:
    """Parse one Mach-O slice starting at offset."""
    if offset + 28 > len(data):
        return {"valid": False}
    magic = struct.unpack_from(">I", data, offset)[0]
    if magic in (MH_MAGIC, MH_MAGIC_64):
        endian = ">"
        is_64 = magic == MH_MAGIC_64
    elif magic in (MH_CIGAM, MH_CIGAM_64):
        endian = "<"
        is_64 = magic == MH_CIGAM_64
    else:
        return {"valid": False}

    hdr_size = 32 if is_64 else 28
    if offset + hdr_size > len(data):
        return {"valid": False}

    cputype, _cpusubtype, _filetype, ncmds, _sizeofcmds, flags = struct.unpack_from(
        f"{endian}IIIII I".replace(" ", ""), data, offset + 4
    )
    pie_enabled = bool(flags & MH_PIE)

    cryptid: Optional[int] = None
    cryptoff: Optional[int] = None
    cryptsize: Optional[int] = None
    dylibs: List[str] = []

    lc_off = offset + hdr_size
    for _ in range(min(ncmds, 4096)):
        if lc_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, lc_off)
        if cmdsize < 8 or lc_off + cmdsize > len(data):
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}III", data, lc_off + 8)
        elif cmd == LC_LOAD_DYLIB and cmdsize >= 24:
            str_off = struct.unpack_from(f"{endian}I", data, lc_off + 8)[0]
            if 0 < str_off < cmdsize:
                raw_name = data[lc_off + str_off : lc_off + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw_name.decode("utf-8", errors="replace"))
        lc_off += cmdsize

    return {
        "valid": True,
        "is_64": is_64,
        "cputype": f"0x{cputype:x}",
        "pie_enabled": pie_enabled,
        "cryptid": cryptid,
        "cryptoff": cryptoff,
        "cryptsize": cryptsize,
        "encrypted": bool(cryptid is not None and cryptid != 0),
        "dylibs": dylibs[:60],
    }


def parse_macho_binary(data: bytes) -> Dict[str, Any]:
    """Parse thin or FAT/Universal Mach-O binary for cryptid, PIE, ARC, and stack canary."""
    res: Dict[str, Any] = {
        "valid": False,
        "is_fat": False,
        "slices": [],
        "encrypted": False,
        "pie_enabled": None,
        "arc_detected": b"_objc_release" in data or b"objc_release" in data,
        "stack_canary_detected": b"___stack_chk_fail" in data or b"___stack_chk_guard" in data,
    }
    if len(data) < 28:
        return res

    magic_be = struct.unpack_from(">I", data, 0)[0]
    slices: List[Dict[str, Any]] = []
    if magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        res["is_fat"] = True
        endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = magic_be in (FAT_MAGIC_64, FAT_CIGAM_64)
        nfat = struct.unpack_from(f"{endian}I", data, 4)[0]
        pos = 8
        for _ in range(min(nfat, 16)):
            if is_fat64:
                if pos + 32 > len(data):
                    break
                _cpu, _sub, s_off, _s_sz, _align, _resv = struct.unpack_from(f"{endian}IIQQII", data, pos)
                pos += 32
            else:
                if pos + 20 > len(data):
                    break
                _cpu, _sub, s_off, _s_sz, _align = struct.unpack_from(f"{endian}IIIII", data, pos)
                pos += 20
            sl = _parse_single_macho_slice(data, s_off)
            if sl.get("valid"):
                slices.append(sl)
    else:
        sl = _parse_single_macho_slice(data, 0)
        if sl.get("valid"):
            slices.append(sl)

    if slices:
        res["valid"] = True
        res["slices"] = slices
        res["encrypted"] = any(s.get("encrypted") for s in slices)
        res["pie_enabled"] = all(s.get("pie_enabled") for s in slices)
    return res


def _json_safe_plist(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _json_safe_plist(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe_plist(x) for x in obj]
    if isinstance(obj, bytes):
        return f"<bytes len={len(obj)}>"
    if isinstance(obj, (_dt.datetime, _dt.date)):
        return obj.isoformat()
    return obj


def analyze_ipa(
    zf: zipfile.ZipFile,
    namelist: List[str],
    safe_map: Dict[str, str],
    extract_root: Optional[Path],
    file_index_entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Analyze iOS IPA: Info.plist, embedded.mobileprovision, and main Mach-O binary."""
    ipa: Dict[str, Any] = {
        "app_dir": None,
        "bundle_id": "",
        "version": "",
        "build": "",
        "executable": "",
        "min_os_version": "",
        "ats": {},
        "url_schemes": [],
        "queried_schemes": [],
        "privacy_permissions": {},
        "file_sharing_enabled": False,
        "entitlements": {},
        "provisioning_profile": {},
        "macho": {},
        "stop_loss_recommended": False,
    }

    plist_entry = None
    for n in namelist:
        norm = safe_map.get(n)
        if norm and re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", norm):
            plist_entry = n
            ipa["app_dir"] = norm.rsplit("/", 1)[0]
            break

    if plist_entry:
        try:
            raw_plist = safe_read_zip_member(zf, zf.getinfo(plist_entry), max_bytes=16 * 1024 * 1024)
            pl = plistlib.loads(raw_plist)
            ipa["bundle_id"] = str(pl.get("CFBundleIdentifier", "") or "")
            ipa["version"] = str(pl.get("CFBundleShortVersionString", "") or "")
            ipa["build"] = str(pl.get("CFBundleVersion", "") or "")
            ipa["executable"] = str(pl.get("CFBundleExecutable", "") or "")
            ipa["min_os_version"] = str(pl.get("MinimumOSVersion", "") or "")
            ipa["file_sharing_enabled"] = bool(pl.get("UIFileSharingEnabled", False))
            ats = pl.get("NSAppTransportSecurity")
            if isinstance(ats, dict):
                ipa["ats"] = _json_safe_plist(ats)
            schemes: List[str] = []
            for ut in pl.get("CFBundleURLTypes", []) or []:
                if isinstance(ut, dict):
                    for s in ut.get("CFBundleURLSchemes", []) or []:
                        schemes.append(str(s))
            ipa["url_schemes"] = sorted(set(schemes))
            ipa["queried_schemes"] = [str(x) for x in (pl.get("LSApplicationQueriesSchemes") or [])]
            ipa["privacy_permissions"] = {
                k: str(v) for k, v in pl.items() if isinstance(k, str) and k.startswith("NS") and k.endswith("UsageDescription")
            }
            if extract_root is not None:
                dst = extract_root / "ios" / "Info.plist.json"
                atomic_write_json(dst, _json_safe_plist(pl))
                file_index_entries.append(
                    {
                        "rel_path": "extracted/ios/Info.plist.json",
                        "abs_path": str(dst.resolve()),
                        "origin": "ios_plist",
                        "size": dst.stat().st_size,
                        "kind": "json",
                        "is_third_party": False,
                    }
                )
        except Exception as exc:
            ipa["plist_error"] = str(exc)

    if ipa["app_dir"]:
        # embedded.mobileprovision
        prov_path = f"{ipa['app_dir']}/embedded.mobileprovision"
        if prov_path in zf.namelist():
            try:
                raw_prov = safe_read_zip_member(zf, zf.getinfo(prov_path), max_bytes=8 * 1024 * 1024)
                s_idx = raw_prov.find(b"<plist")
                e_idx = raw_prov.find(b"</plist>")
                if s_idx != -1 and e_idx != -1:
                    prov_pl = plistlib.loads(raw_prov[s_idx : e_idx + len(b"</plist>")])
                    ipa["entitlements"] = _json_safe_plist(prov_pl.get("Entitlements", {}))
                    ipa["provisioning_profile"] = {
                        "team_name": prov_pl.get("TeamName"),
                        "app_id_name": prov_pl.get("AppIDName"),
                        "expiration_date": _json_safe_plist(prov_pl.get("ExpirationDate")),
                        "provisions_all_devices": bool(prov_pl.get("ProvisionsAllDevices", False)),
                        "provisioned_devices_count": len(prov_pl.get("ProvisionedDevices", []) or []),
                    }
            except Exception as exc:
                ipa["provisioning_error"] = str(exc)

        # Main Mach-O binary
        if ipa["executable"]:
            bin_path = f"{ipa['app_dir']}/{ipa['executable']}"
            if bin_path in zf.namelist():
                try:
                    bin_data = safe_read_zip_member(zf, zf.getinfo(bin_path), max_bytes=256 * 1024 * 1024)
                    macho = parse_macho_binary(bin_data)
                    ipa["macho"] = macho
                    if macho.get("encrypted"):
                        ipa["stop_loss_recommended"] = True
                except Exception as exc:
                    ipa["macho_error"] = str(exc)

    return ipa


# ---------------------------------------------------------------------------
# HarmonyOS HAP Analyzer (module.json / config.json)
# ---------------------------------------------------------------------------

def analyze_hap(
    zf: zipfile.ZipFile,
    namelist: List[str],
    safe_map: Dict[str, str],
    extract_root: Optional[Path],
    file_index_entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Analyze HarmonyOS HAP Stage (module.json) or FA (config.json) metadata."""
    hap: Dict[str, Any] = {
        "model": None,
        "bundle_name": "",
        "version_name": "",
        "version_code": None,
        "debug": False,
        "module_name": "",
        "module_type": "",
        "request_permissions": [],
        "abilities": [],
        "exported_abilities": [],
        "extension_abilities": [],
        "abc_files": [n for n in namelist if n.endswith(".abc")],
    }

    target_json = None
    if "module.json" in safe_map:
        target_json = "module.json"
        hap["model"] = "stage"
    elif "config.json" in safe_map:
        target_json = "config.json"
        hap["model"] = "fa"

    if not target_json:
        return hap

    try:
        raw = safe_read_zip_member(zf, zf.getinfo(target_json), max_bytes=16 * 1024 * 1024)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        if extract_root is not None:
            dst = extract_root / "harmony" / target_json
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw)
            file_index_entries.append(
                {
                    "rel_path": f"extracted/harmony/{target_json}",
                    "abs_path": str(dst.resolve()),
                    "origin": "harmony_manifest",
                    "size": len(raw),
                    "kind": "json",
                    "is_third_party": False,
                }
            )

        app = obj.get("app", {}) or {}
        mod = obj.get("module", {}) or {}
        hap["bundle_name"] = str(app.get("bundleName", "") or "")
        ver = app.get("version") if isinstance(app.get("version"), dict) else {}
        hap["version_name"] = str(app.get("versionName") or ver.get("name") or "")
        hap["version_code"] = app.get("versionCode") or ver.get("code")
        hap["debug"] = bool(app.get("debug", False))
        hap["module_name"] = str(mod.get("name", "") or "")
        hap["module_type"] = str(mod.get("type", "") or "")

        perms: List[str] = []
        for p in mod.get("requestPermissions", []) or mod.get("reqPermissions", []) or []:
            if isinstance(p, dict) and p.get("name"):
                perms.append(str(p["name"]))
            elif isinstance(p, str):
                perms.append(p)
        hap["request_permissions"] = sorted(set(perms))

        for ab in mod.get("abilities", []) or []:
            if not isinstance(ab, dict):
                continue
            exported = bool(ab.get("exported", ab.get("visible", False)))
            entry = {
                "name": str(ab.get("name", "")),
                "type": str(ab.get("type", "")),
                "exported": exported,
                "permissions": ab.get("permissions", []),
                "skills": ab.get("skills", []),
            }
            hap["abilities"].append(entry)
            if exported:
                hap["exported_abilities"].append(entry)

        for ext in mod.get("extensionAbilities", []) or []:
            if not isinstance(ext, dict):
                continue
            exported = bool(ext.get("exported", ext.get("visible", False)))
            entry = {
                "name": str(ext.get("name", "")),
                "type": str(ext.get("type", "")),
                "exported": exported,
                "permissions": ext.get("permissions", []),
            }
            hap["extension_abilities"].append(entry)
            if exported:
                hap["exported_abilities"].append(entry)
    except Exception as exc:
        hap["parse_error"] = str(exc)

    return hap


# ---------------------------------------------------------------------------
# Package Format Detection & Main Orchestrator
# ---------------------------------------------------------------------------

def detect_package_format(pkg_path: Path, namelist: List[str]) -> str:
    ext = pkg_path.suffix.lower()
    names_set = set(namelist)
    if "AndroidManifest.xml" in names_set or any(n.endswith(".dex") for n in namelist):
        return "android_apk"
    if "base/manifest/AndroidManifest.xml" in names_set or "BundleConfig.pb" in names_set:
        return "android_aab"
    if any(re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n) for n in namelist):
        return "ios_ipa"
    if "module.json" in names_set or ("config.json" in names_set and any(n.startswith(("ets/", "libs/", "resources/")) for n in namelist)):
        return "harmony_hap"
    if ext == ".xapk" or ("manifest.json" in names_set and any(n.endswith(".apk") for n in namelist)):
        return "android_xapk"
    if ext == ".apk":
        return "android_apk"
    if ext == ".ipa":
        return "ios_ipa"
    if ext == ".hap":
        return "harmony_hap"
    return "unknown_zip"


def compute_hashes(path: Path) -> Dict[str, Any]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    size = 0
    with open(path, "rb") as fp:
        while True:
            buf = fp.read(1024 * 1024)
            if not buf:
                break
            size += len(buf)
            sha256.update(buf)
            md5.update(buf)
    return {"size_bytes": size, "sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def triage_package(
    package_path: Path,
    out_dir: Path,
    *,
    extract: bool = True,
    max_dex_strings: int = 2000,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_single_file_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES,
    max_ratio: float = DEFAULT_MAX_RATIO,
    ratio_min_bytes: int = DEFAULT_RATIO_MIN_BYTES,
) -> Tuple[Dict[str, Any], int]:
    """Run Stage 0 triage on an APK/IPA/HAP/AAB/XAPK package. Returns (triage_dict, exit_code)."""
    package_path = package_path.resolve()
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    extract_root = out_dir / "extracted"

    if not package_path.is_file():
        raise FileNotFoundError(f"Package not found: {package_path}")

    hashes = compute_hashes(package_path)
    toolchain = detect_toolchain()

    triage: Dict[str, Any] = {
        "schema_version": 2,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "package": {
            "filename": package_path.name,
            "path": str(package_path),
            **hashes,
            "format": "unknown",
        },
        "out_dir": str(out_dir),
        "toolchain": toolchain,
        "security_validation": {},
        "android": None,
        "ios": None,
        "harmony": None,
        "hybrid_and_plugins": None,
        "native_libraries": [],
        "stop_loss": {
            "recommended": False,
            "reasons": [],
        },
    }

    file_index_entries: List[Dict[str, Any]] = []

    if not zipfile.is_zipfile(package_path):
        triage["security_validation"] = {
            "safe": False,
            "error": "not_a_valid_zip_archive",
        }
        atomic_write_json(out_dir / "triage.json", triage)
        atomic_write_json(out_dir / "file_index.json", {"schema_version": 1, "files": {}})
        return triage, 2

    with zipfile.ZipFile(package_path, "r") as zf:
        safety = inspect_zip_safety(
            zf,
            dest_root=extract_root,
            max_total_bytes=max_total_bytes,
            max_entries=max_entries,
            max_single_file_bytes=max_single_file_bytes,
            max_ratio=max_ratio,
            ratio_min_bytes=ratio_min_bytes,
        )
        safe_map: Dict[str, str] = safety.pop("_safe_map")
        triage["security_validation"] = safety

        if not safety["safe"]:
            # Hard reject: do NOT extract anything from a Zip Slip / Zip Bomb package!
            atomic_write_json(out_dir / "triage.json", triage)
            atomic_write_json(out_dir / "file_index.json", {"schema_version": 1, "files": {}})
            return triage, 2

        namelist = zf.namelist()
        pkg_format = detect_package_format(package_path, namelist)
        triage["package"]["format"] = pkg_format

        # Native .so inventory
        native_libs: List[Dict[str, Any]] = []
        for n in namelist:
            norm = safe_map.get(n)
            if not norm or not norm.endswith(".so"):
                continue
            parts = norm.split("/")
            abi = parts[1] if len(parts) >= 3 and parts[0] in ("lib", "libs") else "unknown"
            so_name = parts[-1]
            info_obj = zf.getinfo(n)
            lib_rec: Dict[str, Any] = {
                "path": norm,
                "name": so_name,
                "abi": abi,
                "size": info_obj.file_size,
                "is_third_party": is_third_party_so(so_name),
            }
            # Extract non-third-party .so (bounded <= 64 MiB) for mingw64 strings/readelf/nm
            if extract and not lib_rec["is_third_party"] and info_obj.file_size <= 64 * 1024 * 1024:
                try:
                    dst = extract_root / "native" / norm
                    sz = safe_extract_member(zf, info_obj, dst, extract_root)
                    lib_rec["extracted_path"] = str(dst.resolve())
                    file_index_entries.append(
                        {
                            "rel_path": f"extracted/native/{norm}",
                            "abs_path": str(dst.resolve()),
                            "origin": "native_so",
                            "size": sz,
                            "kind": "elf_so",
                            "is_third_party": False,
                        }
                    )
                except Exception:
                    pass
            native_libs.append(lib_rec)
        triage["native_libraries"] = native_libs

        # Hybrid & nested sub-packages
        triage["hybrid_and_plugins"] = detect_hybrid_and_plugins(
            zf, namelist, safe_map, extract_root if extract else None, file_index_entries
        )

        # Platform-specific deep triage
        if pkg_format in ("android_apk", "android_aab", "android_xapk"):
            arsc_map: Dict[int, Any] = {}
            arsc_candidates = [n for n in ("resources.arsc", "base/resources.arsc") if n in safe_map]
            if arsc_candidates:
                try:
                    arsc_bytes = safe_read_zip_member(
                        zf, zf.getinfo(arsc_candidates[0]), max_bytes=64 * 1024 * 1024
                    )
                    arsc_map = parse_arsc_resources(arsc_bytes)
                except Exception:
                    arsc_map = {}

            manifest_candidates = [
                n for n in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml") if n in safe_map
            ]
            manifest_info: Dict[str, Any] = {"parsed": False}
            if manifest_candidates:
                m_bytes = safe_read_zip_member(
                    zf, zf.getinfo(manifest_candidates[0]), max_bytes=32 * 1024 * 1024
                )
                parsed_axml = parse_axml(m_bytes, arsc_map=arsc_map)
                manifest_info = extract_manifest_semantics(parsed_axml)
                if extract:
                    dst = extract_root / "android" / "manifest_decoded.json"
                    atomic_write_json(dst, manifest_info)
                    file_index_entries.append(
                        {
                            "rel_path": "extracted/android/manifest_decoded.json",
                            "abs_path": str(dst.resolve()),
                            "origin": "android_manifest",
                            "size": dst.stat().st_size,
                            "kind": "json",
                            "is_third_party": False,
                        }
                    )

            # Network Security Config XML if present
            nsc_result: Optional[Dict[str, Any]] = None
            nsc_candidates = [
                n for n in namelist
                if safe_map.get(n) and re.search(r"res/xml/.*network.*security.*\.xml$", safe_map[n], re.IGNORECASE)
            ]
            nsc_ref = manifest_info.get("network_security_config")
            if isinstance(nsc_ref, str) and nsc_ref.endswith(".xml") and nsc_ref in safe_map and nsc_ref not in nsc_candidates:
                nsc_candidates.insert(0, nsc_ref)
            if nsc_candidates:
                try:
                    nsc_bytes = safe_read_zip_member(zf, zf.getinfo(nsc_candidates[0]), max_bytes=4 * 1024 * 1024)
                    nsc_result = parse_network_security_config(nsc_bytes)
                    nsc_result["source_entry"] = safe_map[nsc_candidates[0]]
                except Exception as exc:
                    nsc_result = {"parsed": False, "error": str(exc)}

            # DEX quick triage
            dex_names = sorted(
                n for n in namelist if safe_map.get(n) and re.fullmatch(r"(?:base/dex/)?classes\d*\.dex", safe_map[n])
            )
            all_dex_classes: List[str] = []
            merged_prefixes: Counter[str] = Counter()
            merged_strings: List[str] = []
            seen_s = set()
            total_classes = 0
            total_strings = 0
            short_ratios: List[float] = []

            for dn in dex_names[:16]:
                try:
                    d_bytes = safe_read_zip_member(zf, zf.getinfo(dn), max_bytes=64 * 1024 * 1024)
                    d_res = inspect_dex_bytes(d_bytes, max_strings=max_dex_strings)
                    if d_res.get("valid"):
                        total_classes += d_res["class_count"]
                        total_strings += d_res["string_count"]
                        short_ratios.append(d_res["short_class_ratio"])
                        all_dex_classes.extend(d_res["classes"][:5000])
                        for pref, cnt in d_res["top_prefixes"]:
                            merged_prefixes[pref] += cnt
                        for s in d_res["interesting_strings"]:
                            if s not in seen_s and len(merged_strings) < max_dex_strings:
                                seen_s.add(s)
                                merged_strings.append(s)
                except Exception:
                    pass

            signing = detect_apk_signing(package_path, zf)
            packer = detect_packer(
                namelist,
                manifest_info.get("application_name", ""),
                all_dex_classes,
            )

            triage["android"] = {
                "manifest": manifest_info,
                "network_security_config": nsc_result,
                "signing": signing,
                "packer": packer,
                "dex": {
                    "dex_files": [safe_map[d] for d in dex_names],
                    "dex_count": len(dex_names),
                    "total_classes": total_classes,
                    "total_strings": total_strings,
                    "top_package_prefixes": merged_prefixes.most_common(25),
                    "avg_short_class_ratio": round(sum(short_ratios) / max(1, len(short_ratios)), 3),
                    "obfuscation_suspected": bool(short_ratios and (sum(short_ratios) / len(short_ratios)) >= 0.35),
                    "interesting_strings": merged_strings[:500],
                },
            }

            if packer.get("stop_loss_recommended"):
                triage["stop_loss"]["recommended"] = True
                triage["stop_loss"]["reasons"].append(
                    f"Strong commercial packer detected: {', '.join(packer['vendors'])}"
                )

        elif pkg_format == "ios_ipa":
            ipa_res = analyze_ipa(
                zf, namelist, safe_map, extract_root if extract else None, file_index_entries
            )
            triage["ios"] = ipa_res
            if ipa_res.get("stop_loss_recommended"):
                triage["stop_loss"]["recommended"] = True
                triage["stop_loss"]["reasons"].append(
                    "Mach-O LC_ENCRYPTION_INFO cryptid != 0 (App Store encrypted IPA; decrypt before deep binary audit)"
                )

        elif pkg_format == "harmony_hap":
            hap_res = analyze_hap(
                zf, namelist, safe_map, extract_root if extract else None, file_index_entries
            )
            triage["harmony"] = hap_res

    # Assign stable short file IDs (F0001..)
    file_index: Dict[str, Dict[str, Any]] = {}
    for idx, entry in enumerate(file_index_entries, start=1):
        fid = f"F{idx:04d}"
        file_index[fid] = {"file_id": fid, **entry}

    atomic_write_json(out_dir / "triage.json", triage)
    atomic_write_json(
        out_dir / "file_index.json",
        {
            "schema_version": 1,
            "out_dir": str(out_dir),
            "next_id": len(file_index) + 1,
            "files": file_index,
        },
    )
    return triage, 0


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="triage_package.py",
        description=(
            "ARTEX Stage 0 mobile package triage engine: Windows Zip Slip/Bomb validation, "
            "toolchain discovery, pure-Python AXML/APK/IPA/HAP & hybrid framework analysis."
        ),
    )
    p.add_argument("package_path", help="Path to target .apk / .ipa / .hap / .aab / .xapk package")
    p.add_argument("out_dir", help="Output analysis directory (writes triage.json & file_index.json)")
    p.add_argument("--no-extract", action="store_true", help="Inspect archive without extracting assets")
    p.add_argument("--max-dex-strings", type=int, default=2000, help="Max interesting DEX strings to collect")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    configure_utf8_io()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        triage, code = triage_package(
            Path(args.package_path),
            Path(args.out_dir),
            extract=not args.no_extract,
            max_dex_strings=args.max_dex_strings,
        )
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    # Compact stdout summary for Agent context efficiency
    pkg = triage["package"]
    summary: Dict[str, Any] = {
        "status": "ok" if code == 0 else "security_rejected",
        "format": pkg["format"],
        "filename": pkg["filename"],
        "sha256": pkg["sha256"],
        "size_bytes": pkg["size_bytes"],
        "security_safe": triage["security_validation"].get("safe", False),
        "recommended_local_level": triage["toolchain"]["recommended_local_level"],
        "stop_loss_recommended": triage["stop_loss"]["recommended"],
        "stop_loss_reasons": triage["stop_loss"]["reasons"],
        "triage_json": str(Path(triage["out_dir"]) / "triage.json"),
        "file_index_json": str(Path(triage["out_dir"]) / "file_index.json"),
    }
    if triage.get("android"):
        m = triage["android"]["manifest"]
        summary["android"] = {
            "package": m.get("package"),
            "debuggable": m.get("debuggable"),
            "allow_backup": m.get("allow_backup"),
            "uses_cleartext_traffic": m.get("uses_cleartext_traffic"),
            "exported_components_count": len(m.get("exported_components", [])),
            "deeplinks_count": len(m.get("deeplinks", [])),
            "packer": triage["android"]["packer"]["vendors"],
            "signing": {
                k: triage["android"]["signing"][k]
                for k in ("v1", "v2", "v3", "is_debug_cert")
            },
        }
    elif triage.get("ios"):
        summary["ios"] = {
            "bundle_id": triage["ios"].get("bundle_id"),
            "encrypted": triage["ios"].get("macho", {}).get("encrypted"),
            "pie_enabled": triage["ios"].get("macho", {}).get("pie_enabled"),
            "url_schemes": triage["ios"].get("url_schemes", []),
        }
    elif triage.get("harmony"):
        summary["harmony"] = {
            "bundle_name": triage["harmony"].get("bundle_name"),
            "model": triage["harmony"].get("model"),
            "exported_abilities_count": len(triage["harmony"].get("exported_abilities", [])),
        }
    if triage.get("hybrid_and_plugins"):
        summary["hybrid_frameworks"] = triage["hybrid_and_plugins"]["frameworks"]
        summary["nested_packages_count"] = len(triage["hybrid_and_plugins"]["nested_packages"])

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
