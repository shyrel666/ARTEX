#!/usr/bin/env python3
"""
Full unittest suite for ARTEX Phase 0 APP static audit scripts:
  - triage_package.py (AXML UTF-8/UTF-16/res-id fallback/malformed chunks,
    APK v1/v2/v3 signing, packers, DEX, IPA thin/FAT Mach-O, HAP, hybrid frameworks,
    Windows Zip Slip all variants, Zip Bomb, long paths)
  - build_index.py (SQLite FTS5 anti-obfuscation anchors, Retrofit/OkHttp API
    contract, bidirectional audit queue, MASVS 8-domain state board, L4 fallback)
  - scan_patterns.py (anti-intercept /delete/ClearController.java scan & slice
    readback, secret masking, SDK filter, FTS/anchor/queue queries, state updates)
  - verify_findings.py (anti-hallucination blocking & passing, 100-pt Rubric helper)
  - End-to-end Chinese + spaces path CLI integration
"""

from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_index as bi
import scan_patterns as sp
import triage_package as tp
import verify_findings as vf


# ---------------------------------------------------------------------------
# Synthetic Binary Builders (AXML, ARSC, DEX, APK v2/v3 Sig, Mach-O)
# ---------------------------------------------------------------------------

def _encode_utf8_pool_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    return bytes([((n >> 8) & 0x7F) | 0x80, n & 0xFF])


def _encode_utf16_pool_len(n: int) -> bytes:
    if n < 0x8000:
        return struct.pack("<H", n)
    return struct.pack("<HH", ((n >> 16) & 0x7FFF) | 0x8000, n & 0xFFFF)


def build_string_pool_chunk(strings: List[str], utf8: bool = True) -> bytes:
    offsets: List[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        if utf8:
            raw = s.encode("utf-8")
            char_len = len(s.encode("utf-16-le")) // 2
            blob.extend(_encode_utf8_pool_len(char_len))
            blob.extend(_encode_utf8_pool_len(len(raw)))
            blob.extend(raw)
            blob.append(0)
        else:
            raw = s.encode("utf-16-le")
            char_len = len(raw) // 2
            blob.extend(_encode_utf16_pool_len(char_len))
            blob.extend(raw)
            blob.extend(b"\x00\x00")
    # 4-byte align string data
    while len(blob) % 4 != 0:
        blob.append(0)

    header_size = 28
    offsets_bytes = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    strings_start = header_size + len(offsets_bytes)
    flags = tp.STRING_POOL_UTF8_FLAG if utf8 else 0
    chunk_size = strings_start + len(blob)
    header = struct.pack(
        "<HHIIIIII",
        tp.RES_STRING_POOL_TYPE,
        header_size,
        chunk_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    return header + offsets_bytes + bytes(blob)


def build_res_map_chunk(res_ids: List[int]) -> bytes:
    body = struct.pack(f"<{len(res_ids)}I", *res_ids)
    return struct.pack("<HHI", tp.RES_XML_RESOURCE_MAP_TYPE, 8, 8 + len(body)) + body


def build_start_elem_chunk(
    name_idx: int,
    attrs: List[Tuple[int, int, int, int, int]],  # (ns, name_idx, raw_val, v_type, v_data)
    ns_idx: int = 0xFFFFFFFF,
) -> bytes:
    attr_bytes = bytearray()
    for a_ns, a_name, a_raw, v_type, v_data in attrs:
        attr_bytes.extend(
            struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, v_type, v_data)
        )
    ext = struct.pack("<IIHHHHHH", ns_idx, name_idx, 20, 20, len(attrs), 0, 0, 0)
    hdr_size = 16
    csize = hdr_size + len(ext) + len(attr_bytes)
    hdr = struct.pack("<HHIII", tp.RES_XML_START_ELEMENT_TYPE, hdr_size, csize, 1, 0xFFFFFFFF)
    return hdr + ext + bytes(attr_bytes)


def build_end_elem_chunk(name_idx: int, ns_idx: int = 0xFFFFFFFF) -> bytes:
    body = struct.pack("<II", ns_idx, name_idx)
    return struct.pack("<HHIII", tp.RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF) + body


def build_synthetic_axml(
    *,
    utf8: bool = True,
    obfuscate_attr_names: bool = False,
    nsc_res_ref: Optional[int] = None,
    application_name: str = ".DemoApp",
    append_malformed_tail: bool = False,
) -> bytes:
    """Build a realistic binary AndroidManifest.xml with customizable encoding/edge cases."""
    # First slots align with Resource Map IDs
    android_attrs = [
        ("name", 0x01010003),
        ("debuggable", 0x0101000F),
        ("allowBackup", 0x01010280),
        ("usesCleartextTraffic", 0x010104EC),
        ("exported", 0x01010010),
        ("scheme", 0x01010027),
        ("host", 0x01010028),
        ("pathPrefix", 0x0101002B),
        ("versionCode", 0x0101021B),
        ("versionName", 0x0101021C),
        ("minSdkVersion", 0x0101020C),
        ("targetSdkVersion", 0x01010270),
        ("permission", 0x01010006),
        ("protectionLevel", 0x01010007),
        ("networkSecurityConfig", 0x01010527),
        ("label", 0x01010001),
    ]
    strings: List[str] = []
    res_ids: List[int] = []
    idx_map: Dict[str, int] = {}

    for aname, rid in android_attrs:
        idx_map[f"attr:{aname}"] = len(strings)
        strings.append("" if obfuscate_attr_names else aname)
        res_ids.append(rid)

    def _add(s: str) -> int:
        if s not in idx_map:
            idx_map[s] = len(strings)
            strings.append(s)
        return idx_map[s]

    ns_android = _add("http://schemas.android.com/apk/res/android")
    t_manifest = _add("manifest")
    t_uses_sdk = _add("uses-sdk")
    t_uses_perm = _add("uses-permission")
    t_perm = _add("permission")
    t_application = _add("application")
    t_activity = _add("activity")
    t_service = _add("service")
    t_receiver = _add("receiver")
    t_intent_filter = _add("intent-filter")
    t_action = _add("action")
    t_category = _add("category")
    t_data = _add("data")

    a_pkg = _add("package")
    v_pkg = _add("com.demo.shop")
    v_ver_name = _add("2.3.4-中文测试")
    v_app_name = _add(application_name)
    v_label = _add("测试商城App_" + ("A" * 135))  # >128 chars tests 2-byte UTF-8 pool length
    v_perm_internet = _add("android.permission.INTERNET")
    v_custom_perm = _add("com.demo.shop.PERM_INTERNAL")
    v_act_deeplink = _add(".ui.DeepLinkActivity")
    v_svc_protected = _add(".svc.ProtectedService")
    v_rcv_private = _add(".rcv.InternalReceiver")
    v_act_view = _add("android.intent.action.VIEW")
    v_cat_default = _add("android.intent.category.DEFAULT")
    v_scheme = _add("demoshop")
    v_host = _add("pay")
    v_path_prefix = _add("/callback")

    chunks = bytearray()
    chunks.extend(build_string_pool_chunk(strings, utf8=utf8))
    chunks.extend(build_res_map_chunk(res_ids))

    NO_NS = 0xFFFFFFFF
    NO_RAW = 0xFFFFFFFF

    # <manifest package="com.demo.shop" versionCode=23 versionName="2.3.4-中文测试">
    chunks.extend(
        build_start_elem_chunk(
            t_manifest,
            [
                (NO_NS, a_pkg, v_pkg, tp.TYPE_STRING, v_pkg),
                (ns_android, idx_map["attr:versionCode"], NO_RAW, tp.TYPE_INT_DEC, 23),
                (ns_android, idx_map["attr:versionName"], v_ver_name, tp.TYPE_STRING, v_ver_name),
            ],
        )
    )
    # <uses-sdk minSdkVersion=21 targetSdkVersion=33 />
    chunks.extend(
        build_start_elem_chunk(
            t_uses_sdk,
            [
                (ns_android, idx_map["attr:minSdkVersion"], NO_RAW, tp.TYPE_INT_DEC, 21),
                (ns_android, idx_map["attr:targetSdkVersion"], NO_RAW, tp.TYPE_INT_DEC, 33),
            ],
        )
    )
    chunks.extend(build_end_elem_chunk(t_uses_sdk))

    # <uses-permission android:name="android.permission.INTERNET" />
    chunks.extend(
        build_start_elem_chunk(
            t_uses_perm,
            [(ns_android, idx_map["attr:name"], v_perm_internet, tp.TYPE_STRING, v_perm_internet)],
        )
    )
    chunks.extend(build_end_elem_chunk(t_uses_perm))

    # <permission android:name="com.demo.shop.PERM_INTERNAL" android:protectionLevel="signature(2)" />
    chunks.extend(
        build_start_elem_chunk(
            t_perm,
            [
                (ns_android, idx_map["attr:name"], v_custom_perm, tp.TYPE_STRING, v_custom_perm),
                (ns_android, idx_map["attr:protectionLevel"], NO_RAW, tp.TYPE_INT_DEC, 2),
            ],
        )
    )
    chunks.extend(build_end_elem_chunk(t_perm))

    # <application ...>
    app_attrs = [
        (ns_android, idx_map["attr:name"], v_app_name, tp.TYPE_STRING, v_app_name),
        (ns_android, idx_map["attr:label"], v_label, tp.TYPE_STRING, v_label),
        (ns_android, idx_map["attr:debuggable"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
        (ns_android, idx_map["attr:allowBackup"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
        (ns_android, idx_map["attr:usesCleartextTraffic"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
    ]
    if nsc_res_ref is not None:
        app_attrs.append(
            (ns_android, idx_map["attr:networkSecurityConfig"], NO_RAW, tp.TYPE_REFERENCE, nsc_res_ref)
        )
    chunks.extend(build_start_elem_chunk(t_application, app_attrs))

    # Exported Activity with DeepLink
    chunks.extend(
        build_start_elem_chunk(
            t_activity,
            [
                (ns_android, idx_map["attr:name"], v_act_deeplink, tp.TYPE_STRING, v_act_deeplink),
                (ns_android, idx_map["attr:exported"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
            ],
        )
    )
    chunks.extend(build_start_elem_chunk(t_intent_filter, []))
    chunks.extend(
        build_start_elem_chunk(
            t_action, [(ns_android, idx_map["attr:name"], v_act_view, tp.TYPE_STRING, v_act_view)]
        )
    )
    chunks.extend(build_end_elem_chunk(t_action))
    chunks.extend(
        build_start_elem_chunk(
            t_category, [(ns_android, idx_map["attr:name"], v_cat_default, tp.TYPE_STRING, v_cat_default)]
        )
    )
    chunks.extend(build_end_elem_chunk(t_category))
    chunks.extend(
        build_start_elem_chunk(
            t_data,
            [
                (ns_android, idx_map["attr:scheme"], v_scheme, tp.TYPE_STRING, v_scheme),
                (ns_android, idx_map["attr:host"], v_host, tp.TYPE_STRING, v_host),
                (ns_android, idx_map["attr:pathPrefix"], v_path_prefix, tp.TYPE_STRING, v_path_prefix),
            ],
        )
    )
    chunks.extend(build_end_elem_chunk(t_data))
    chunks.extend(build_end_elem_chunk(t_intent_filter))
    chunks.extend(build_end_elem_chunk(t_activity))

    # Exported Service protected by signature permission
    chunks.extend(
        build_start_elem_chunk(
            t_service,
            [
                (ns_android, idx_map["attr:name"], v_svc_protected, tp.TYPE_STRING, v_svc_protected),
                (ns_android, idx_map["attr:exported"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
                (ns_android, idx_map["attr:permission"], v_custom_perm, tp.TYPE_STRING, v_custom_perm),
            ],
        )
    )
    chunks.extend(build_end_elem_chunk(t_service))

    # Non-exported Receiver
    chunks.extend(
        build_start_elem_chunk(
            t_receiver,
            [
                (ns_android, idx_map["attr:name"], v_rcv_private, tp.TYPE_STRING, v_rcv_private),
                (ns_android, idx_map["attr:exported"], NO_RAW, tp.TYPE_INT_BOOLEAN, 0),
            ],
        )
    )
    chunks.extend(build_end_elem_chunk(t_receiver))

    chunks.extend(build_end_elem_chunk(t_application))
    chunks.extend(build_end_elem_chunk(t_manifest))

    if append_malformed_tail:
        # Unknown chunk + truncated chunk + zero-size chunk
        chunks.extend(struct.pack("<HHI", 0x9999, 8, 12) + b"\xde\xad\xbe\xef")
        chunks.extend(struct.pack("<HHI", tp.RES_XML_START_ELEMENT_TYPE, 16, 4000) + b"\x00\x01\x02")

    total_size = 8 + len(chunks)
    return struct.pack("<HHI", tp.RES_XML_TYPE, 8, total_size) + bytes(chunks)


def build_synthetic_arsc(entries: Dict[int, str]) -> bytes:
    """Build minimal valid resources.arsc mapping 0x7fTTeeee -> string values."""
    pool_strings = list(entries.values())
    str_pool = build_string_pool_chunk(pool_strings, utf8=True)

    # Group by type_id
    by_type: Dict[int, List[Tuple[int, int]]] = {}
    for s_idx, (res_id, _val) in enumerate(entries.items()):
        type_id = (res_id >> 16) & 0xFF
        entry_id = res_id & 0xFFFF
        by_type.setdefault(type_id, []).append((entry_id, s_idx))

    type_chunks = bytearray()
    for type_id, pairs in sorted(by_type.items()):
        max_eid = max(eid for eid, _ in pairs)
        entry_count = max_eid + 1
        offsets = [0xFFFFFFFF] * entry_count
        entries_blob = bytearray()
        for eid, s_idx in pairs:
            offsets[eid] = len(entries_blob)
            # ResTable_entry (8 bytes: size=8, flags=0, key=0) + Res_value (8 bytes: size=8, res0=0, type=STRING, data=s_idx)
            entries_blob.extend(struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, tp.TYPE_STRING, s_idx))

        t_hdr_size = 52
        offsets_bytes = struct.pack(f"<{entry_count}I", *offsets)
        entries_start = t_hdr_size + len(offsets_bytes)
        t_size = entries_start + len(entries_blob)
        t_hdr = struct.pack(
            "<HHIBBHII",
            tp.RES_TABLE_TYPE_TYPE,
            t_hdr_size,
            t_size,
            type_id,
            0,
            0,
            entry_count,
            entries_start,
        ) + (b"\x00" * (t_hdr_size - 20))
        type_chunks.extend(t_hdr + offsets_bytes + bytes(entries_blob))

    pkg_hdr_size = 288
    pkg_size = pkg_hdr_size + len(type_chunks)
    pkg_hdr = struct.pack("<HHII", tp.RES_TABLE_PACKAGE_TYPE, pkg_hdr_size, pkg_size, 0x7F) + (
        b"\x00" * (pkg_hdr_size - 12)
    )
    pkg_chunk = pkg_hdr + bytes(type_chunks)

    table_hdr_size = 12
    table_size = table_hdr_size + len(str_pool) + len(pkg_chunk)
    table_hdr = struct.pack("<HHII", tp.RES_TABLE_TYPE, table_hdr_size, table_size, 1)
    return table_hdr + str_pool + pkg_chunk


def build_synthetic_dex(classes: List[str], extra_strings: List[str]) -> bytes:
    """Build a minimal structurally valid DEX file (header + string_ids + type_ids + class_defs)."""
    class_descs = [f"L{c.replace('.', '/')};" for c in classes]
    all_strings = class_descs + extra_strings

    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(all_strings) * 4
    class_defs_off = type_ids_off + len(class_descs) * 4
    data_off = class_defs_off + len(class_descs) * 32

    str_offsets: List[int] = []
    str_blob = bytearray()
    for s in all_strings:
        str_offsets.append(data_off + len(str_blob))
        raw = s.encode("utf-8")
        # ULEB128 length (works for len < 128)
        n = len(s)
        while True:
            byte = n & 0x7F
            n >>= 7
            if n:
                str_blob.append(byte | 0x80)
            else:
                str_blob.append(byte)
                break
        str_blob.extend(raw)
        str_blob.append(0)

    hdr = bytearray(header_size)
    hdr[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<IIIIIIIIIIII",
        hdr,
        56,
        len(all_strings), string_ids_off,
        len(class_descs), type_ids_off,
        0, 0,
        0, 0,
        0, 0,
        len(class_descs), class_defs_off,
    )
    string_ids_bytes = struct.pack(f"<{len(str_offsets)}I", *str_offsets)
    type_ids_bytes = struct.pack(f"<{len(class_descs)}I", *range(len(class_descs)))
    class_defs_bytes = bytearray()
    for i in range(len(class_descs)):
        class_defs_bytes.extend(struct.pack("<IIIIIIII", i, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0))
    return bytes(hdr) + string_ids_bytes + type_ids_bytes + bytes(class_defs_bytes) + bytes(str_blob)


def inject_apk_sig_block_v2_v3(apk_path: Path, include_v3: bool = True) -> None:
    """Inject a valid APK Signing Block (v2 + optional v3) right before ZIP Central Directory."""
    raw = apk_path.read_bytes()
    eocd_pos = raw.rfind(b"PK\x05\x06")
    assert eocd_pos != -1
    cd_offset = struct.unpack_from("<I", raw, eocd_pos + 16)[0]

    pairs = bytearray()
    # v2 pair
    v2_val = b"\x00\x01Android Debug Mock V2"
    pairs.extend(struct.pack("<QI", 4 + len(v2_val), tp.APK_SIG_SCHEME_V2_ID) + v2_val)
    if include_v3:
        v3_val = b"\x00\x02MockV3Block"
        pairs.extend(struct.pack("<QI", 4 + len(v3_val), tp.APK_SIG_SCHEME_V3_ID) + v3_val)

    # Block size = len(pairs) + 8 (footer size) + 16 (magic)
    block_size = len(pairs) + 24
    sig_block = (
        struct.pack("<Q", block_size)
        + bytes(pairs)
        + struct.pack("<Q", block_size)
        + tp.APK_SIG_BLOCK_MAGIC
    )
    new_cd_offset = cd_offset + len(sig_block)
    updated = bytearray(raw[:cd_offset]) + sig_block + bytearray(raw[cd_offset:])
    # Patch EOCD CD offset at its shifted position
    new_eocd_pos = eocd_pos + len(sig_block)
    struct.pack_into("<I", updated, new_eocd_pos + 16, new_cd_offset)
    apk_path.write_bytes(bytes(updated))


def build_macho_64(cryptid: int = 0, pie: bool = True, arc: bool = True) -> bytes:
    """Build a minimal valid 64-bit little-endian Mach-O binary with LC_ENCRYPTION_INFO_64."""
    flags = tp.MH_PIE if pie else 0
    # 1 load command: LC_ENCRYPTION_INFO_64 (size 24)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, flags, 0)
    lc = struct.pack("<IIIIII", tp.LC_ENCRYPTION_INFO_64, 24, 0x4000, 0x8000, cryptid, 0)
    tail = b"\x00_objc_release\x00___stack_chk_fail\x00" if arc else b"\x00plain\x00"
    return hdr + lc + tail


def build_fat_macho(slices: List[bytes]) -> bytes:
    """Build a FAT/Universal Mach-O wrapping multiple thin slices."""
    hdr_size = 8 + len(slices) * 20
    offset = hdr_size
    entries = bytearray()
    body = bytearray()
    for sl in slices:
        entries.extend(struct.pack(">IIIII", 0x0100000C, 0, offset, len(sl), 0))
        body.extend(sl)
        offset += len(sl)
    return struct.pack(">II", tp.FAT_MAGIC, len(slices)) + bytes(entries) + bytes(body)


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------

class TestTriagePackage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_axml_utf8_utf16_obfuscated_resref_and_malformed_chunks(self) -> None:
        # 1. UTF-8 + ARSC resource reference resolution
        axml_utf8 = build_synthetic_axml(utf8=True, nsc_res_ref=0x7F010000)
        arsc = build_synthetic_arsc({0x7F010000: "res/xml/network_security_config.xml"})
        arsc_map = tp.parse_arsc_resources(arsc)
        parsed = tp.parse_axml(axml_utf8, arsc_map=arsc_map)
        sem = tp.extract_manifest_semantics(parsed)
        self.assertTrue(sem["parsed"])
        self.assertEqual(sem["package"], "com.demo.shop")
        self.assertEqual(sem["version_code"], 23)
        self.assertEqual(sem["version_name"], "2.3.4-中文测试")
        self.assertTrue(sem["debuggable"])
        self.assertTrue(sem["allow_backup"])
        self.assertTrue(sem["uses_cleartext_traffic"])
        self.assertEqual(sem["network_security_config"], "res/xml/network_security_config.xml")
        self.assertEqual(len(sem["deeplinks"]), 1)
        self.assertEqual(sem["deeplinks"][0]["uri"], "demoshop://pay/callback")

        # 2. UTF-16LE string pool + unresolved resource ref fallback (no ARSC)
        axml_utf16 = build_synthetic_axml(utf8=False, nsc_res_ref=0x7F090005)
        sem16 = tp.extract_manifest_semantics(tp.parse_axml(axml_utf16))
        self.assertTrue(sem16["parsed"])
        self.assertEqual(sem16["package"], "com.demo.shop")
        self.assertEqual(sem16["version_name"], "2.3.4-中文测试")
        self.assertEqual(sem16["network_security_config"], "@0x7f090005")
        self.assertTrue(any("0x7f090005" in r for r in sem16["unresolved_resource_refs"]))

        # 3. Obfuscated blank attribute names -> Resource Map ID fallback
        axml_obf = build_synthetic_axml(utf8=True, obfuscate_attr_names=True)
        sem_obf = tp.extract_manifest_semantics(tp.parse_axml(axml_obf))
        self.assertTrue(sem_obf["parsed"])
        self.assertTrue(sem_obf["debuggable"])
        self.assertEqual(len(sem_obf["exported_components"]), 2)  # DeepLinkActivity + ProtectedService
        self.assertEqual(sem_obf["deeplinks"][0]["uri"], "demoshop://pay/callback")

        # 4. Malformed trailing chunks fault tolerance
        axml_bad = build_synthetic_axml(utf8=True, append_malformed_tail=True)
        parsed_bad = tp.parse_axml(axml_bad)
        sem_bad = tp.extract_manifest_semantics(parsed_bad)
        self.assertTrue(sem_bad["parsed"])
        self.assertEqual(sem_bad["package"], "com.demo.shop")
        self.assertGreater(len(parsed_bad["warnings"]), 0)

    def test_synthetic_apk_signing_dex_nsc_and_hybrid_frameworks(self) -> None:
        apk_path = self.root / "demo.apk"
        axml = build_synthetic_axml(utf8=True, nsc_res_ref=0x7F010000)
        arsc = build_synthetic_arsc({0x7F010000: "res/xml/network_security_config.xml"})
        nsc_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<network-security-config><base-config cleartextTrafficPermitted="true">'
            b'<trust-anchors><certificates src="user"/></trust-anchors>'
            b'</base-config></network-security-config>'
        )
        dex = build_synthetic_dex(
            classes=["com.demo.shop.MainActivity", "a.b.c", "a.b.d"],
            extra_strings=["https://api.demo.internal/v1/order", "Java_com_demo_shop_Sign_sign"],
        )
        hermes_blob = tp.HERMES_MAGIC + struct.pack("<I", 96) + b"\x00" * 32

        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("resources.arsc", arsc)
            zf.writestr("res/xml/network_security_config.xml", nsc_xml)
            zf.writestr("classes.dex", dex)
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82MockCert CN=Android Debug O=Android")
            zf.writestr("lib/arm64-v8a/libnative_sign.so", b"\x7fELFmock_native_so")
            zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELFflutter")
            zf.writestr("assets/index.android.bundle", b"fetch('https://rn.demo.test/api/profile');")
            zf.writestr("assets/hermes.android.bundle", hermes_blob)
            zf.writestr("assets/apps/__UNI__DEMO01/www/app-service.js", b"uni.request({url: 'https://uni.demo.test/v1/login'});")
            zf.writestr("assets/www/index.html", b"<script>axios.get('/api/h5/info')</script>")
            zf.writestr("assets/plugin_ext.apk", b"PK\x03\x04dummy")

        inject_apk_sig_block_v2_v3(apk_path, include_v3=True)

        out_dir = self.root / "out_apk"
        triage, code = tp.triage_package(apk_path, out_dir)
        self.assertEqual(code, 0)
        self.assertEqual(triage["package"]["format"], "android_apk")
        self.assertTrue(triage["android"]["signing"]["v1"])
        self.assertTrue(triage["android"]["signing"]["v2"])
        self.assertTrue(triage["android"]["signing"]["v3"])
        self.assertTrue(triage["android"]["signing"]["is_debug_cert"])
        self.assertTrue(triage["android"]["network_security_config"]["trusts_user_certs"])
        self.assertEqual(triage["android"]["dex"]["dex_count"], 1)
        self.assertTrue(triage["android"]["dex"]["obfuscation_suspected"])

        hyb = triage["hybrid_and_plugins"]
        for fw in ("react_native", "uniapp", "cordova_h5", "flutter"):
            self.assertIn(fw, hyb["frameworks"])
        self.assertTrue(any(b["hermes_bytecode"] and b["hermes_version"] == 96 for b in hyb["react_native"]["bundles"]))
        self.assertEqual(hyb["uniapp"]["app_ids"], ["__UNI__DEMO01"])
        self.assertEqual(len(hyb["nested_packages"]), 1)
        self.assertTrue((out_dir / "file_index.json").is_file())

    def test_packed_apk_stop_loss_and_state_board(self) -> None:
        apk_path = self.root / "packed.apk"
        axml = build_synthetic_axml(utf8=True, application_name="com.stub.StubApp")
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("lib/arm64-v8a/libjiagu_a64.so", b"\x7fELFjiagu")
            zf.writestr("assets/.appkey", b"stub")

        out_dir = self.root / "out_packed"
        triage, code = tp.triage_package(apk_path, out_dir)
        self.assertEqual(code, 0)
        self.assertTrue(triage["android"]["packer"]["detected"])
        self.assertTrue(triage["stop_loss"]["recommended"])

        # L4 build_index should pre-mark code-heavy domains as limited
        bi.build_index(out_dir / "triage.json", out_dir)
        state = json.loads((out_dir / "audit_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["domains"]["D1"]["status"], "limited")
        self.assertEqual(state["domains"]["D2"]["status"], "limited")
        self.assertEqual(state["domains"]["D5"]["status"], "pending")

    def test_ios_ipa_unencrypted_and_encrypted_macho(self) -> None:
        plist_bytes = plistlib.dumps(
            {
                "CFBundleIdentifier": "com.demo.iosapp",
                "CFBundleShortVersionString": "1.2.0",
                "CFBundleExecutable": "DemoBin",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoios"]}],
                "NSCameraUsageDescription": "Scan QR",
            }
        )
        prov_plist = plistlib.dumps(
            {
                "TeamName": "Demo Corp",
                "Entitlements": {"get-task-allow": True, "aps-environment": "development"},
            }
        )
        prov_bytes = b"\x30\x82CMS_HDR" + prov_plist + b"CMS_SIG"

        # Unencrypted thin Mach-O
        ipa_plain = self.root / "plain.ipa"
        with zipfile.ZipFile(ipa_plain, "w") as zf:
            zf.writestr("Payload/Demo.app/Info.plist", plist_bytes)
            zf.writestr("Payload/Demo.app/embedded.mobileprovision", prov_bytes)
            zf.writestr("Payload/Demo.app/DemoBin", build_macho_64(cryptid=0, pie=True, arc=True))

        t1, c1 = tp.triage_package(ipa_plain, self.root / "out_ipa1")
        self.assertEqual(c1, 0)
        self.assertEqual(t1["package"]["format"], "ios_ipa")
        self.assertEqual(t1["ios"]["bundle_id"], "com.demo.iosapp")
        self.assertFalse(t1["ios"]["macho"]["encrypted"])
        self.assertTrue(t1["ios"]["macho"]["pie_enabled"])
        self.assertTrue(t1["ios"]["macho"]["arc_detected"])
        self.assertFalse(t1["stop_loss"]["recommended"])
        self.assertIn("demoios", t1["ios"]["url_schemes"])
        self.assertTrue(t1["ios"]["entitlements"]["get-task-allow"])

        # Encrypted FAT Mach-O
        ipa_enc = self.root / "encrypted.ipa"
        fat = build_fat_macho([build_macho_64(cryptid=0, pie=True), build_macho_64(cryptid=1, pie=False)])
        with zipfile.ZipFile(ipa_enc, "w") as zf:
            zf.writestr("Payload/Demo.app/Info.plist", plist_bytes)
            zf.writestr("Payload/Demo.app/DemoBin", fat)

        t2, c2 = tp.triage_package(ipa_enc, self.root / "out_ipa2")
        self.assertEqual(c2, 0)
        self.assertTrue(t2["ios"]["macho"]["is_fat"])
        self.assertTrue(t2["ios"]["macho"]["encrypted"])
        self.assertFalse(t2["ios"]["macho"]["pie_enabled"])
        self.assertTrue(t2["stop_loss"]["recommended"])

    def test_harmony_hap_parsing(self) -> None:
        hap_path = self.root / "demo.hap"
        mod_json = {
            "app": {"bundleName": "com.demo.harmony", "versionName": "3.0.1", "versionCode": 301, "debug": True},
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [{"name": "ohos.permission.INTERNET"}],
                "abilities": [
                    {"name": "EntryAbility", "type": "page", "exported": True},
                    {"name": "SecretAbility", "type": "page", "exported": False},
                ],
            },
        }
        with zipfile.ZipFile(hap_path, "w") as zf:
            zf.writestr("module.json", json.dumps(mod_json))
            zf.writestr("ets/modules.abc", b"PANDA\x00\x00\x00")

        t, code = tp.triage_package(hap_path, self.root / "out_hap")
        self.assertEqual(code, 0)
        self.assertEqual(t["package"]["format"], "harmony_hap")
        self.assertEqual(t["harmony"]["bundle_name"], "com.demo.harmony")
        self.assertEqual(len(t["harmony"]["exported_abilities"]), 1)
        self.assertEqual(t["harmony"]["exported_abilities"][0]["name"], "EntryAbility")

    def test_windows_zip_slip_all_variants_and_zip_bomb(self) -> None:
        bad_names = [
            "../evil.txt",
            "..\\evil.txt",
            "a/../../evil.txt",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:\\Windows\\evil.dll",
            "\\\\fileserver\\share\\evil.txt",
            "CON.txt",
            "assets/NUL.xml",
            "dir/COM1",
            "dir/trailing_space ",
            "dir/trailing_dot.",
            "dir/ads.txt:hidden",
        ]
        for bname in bad_names:
            zi = zipfile.ZipInfo(bname)
            res = tp.validate_zip_entry(zi, dest_root=self.root / "extract")
            self.assertFalse(res["safe"], f"Expected Zip Slip rejection for: {bname!r}")

        # Symlink entry inside ZIP
        sym_apk = self.root / "symlink.apk"
        with zipfile.ZipFile(sym_apk, "w") as zf:
            zi = zipfile.ZipInfo("assets/link")
            zi.create_system = 3
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, "/etc/passwd")
        t_sym, c_sym = tp.triage_package(sym_apk, self.root / "out_sym")
        self.assertEqual(c_sym, 2)
        self.assertFalse(t_sym["security_validation"]["safe"])
        self.assertEqual(t_sym["security_validation"]["symlink_count"], 1)
        self.assertFalse((self.root / "out_sym" / "extracted").exists())

        # Long path (>=240) should warn without failing security check
        long_apk = self.root / "longpath.apk"
        long_entry = "assets/" + ("a" * 80) + "/" + ("b" * 80) + "/" + ("c" * 90) + ".txt"
        with zipfile.ZipFile(long_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_synthetic_axml())
            zf.writestr(long_entry, b"benign")
        t_long, c_long = tp.triage_package(long_apk, self.root / "out_long")
        self.assertEqual(c_long, 0)
        self.assertEqual(t_long["security_validation"]["long_path_warning_count"], 1)

        # Zip Bomb: high compression ratio (>100x and >50 MiB simulated via low threshold params)
        bomb_zip = self.root / "bomb.apk"
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("assets/zeros.bin", b"\x00" * (2 * 1024 * 1024))
        t_bomb, c_bomb = tp.triage_package(
            bomb_zip,
            self.root / "out_bomb",
            ratio_min_bytes=1 * 1024 * 1024,
            max_ratio=100.0,
        )
        self.assertEqual(c_bomb, 2)
        self.assertFalse(t_bomb["security_validation"]["safe"])
        self.assertTrue(any("compression_ratio_exceeded" in r for r in t_bomb["security_validation"]["zip_bomb_reasons"]))

        # Zip Bomb: entry count exceeded
        t_cnt, c_cnt = tp.triage_package(long_apk, self.root / "out_cnt", max_entries=1)
        self.assertEqual(c_cnt, 2)
        self.assertTrue(any("entry_count_exceeded" in r for r in t_cnt["security_validation"]["zip_bomb_reasons"]))

    def test_dynamic_toolchain_discovery_no_hardcoded_paths(self) -> None:
        # Simulate custom portable Git & JDK directories via env vars
        fake_git = self.root / "portable_git"
        (fake_git / "bin").mkdir(parents=True)
        (fake_git / "usr" / "bin").mkdir(parents=True)
        fake_bash = fake_git / "bin" / "bash.exe"
        fake_bash.write_bytes(b"")
        fake_jdk = self.root / "custom_jdk"
        (fake_jdk / "bin").mkdir(parents=True)

        old_env = {k: os.environ.get(k) for k in ("ARTEX_BASH", "JAVA_HOME")}
        try:
            os.environ["ARTEX_BASH"] = str(fake_bash)
            os.environ["JAVA_HOME"] = str(fake_jdk)
            dirs = tp._discover_windows_extra_tool_dirs()
            dir_strs = {str(d).lower() for d in dirs}
            self.assertIn(str(fake_jdk / "bin").lower(), dir_strs)
            self.assertIn(str(fake_git / "usr" / "bin").lower(), dir_strs)
            self.assertIn(str(fake_git / "bin").lower(), dir_strs)
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class TestIndexScannerAndVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.out_dir = self.root / "analysis_out"
        self.dec_dir = self.root / "decompiled"

        # 1. Build base APK & triage
        self.apk_path = self.root / "target.apk"
        with zipfile.ZipFile(self.apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_synthetic_axml())
            zf.writestr("lib/arm64-v8a/libnative_sign.so", b"\x7fELFnative")
        t, code = tp.triage_package(self.apk_path, self.out_dir)
        self.assertEqual(code, 0)

        # 2. Build simulated obfuscated + anti-intercept path + SDK noise source tree
        files = {
            "sources/a/b/c.java": (
                "package a.b;\n"
                "import android.webkit.*;\n"
                "public class c extends WebViewClient {\n"
                "    @JavascriptInterface\n"
                "    public String getToken() { return \"tok\"; }\n"
                "    public void setup(WebView w) {\n"
                "        w.getSettings().setJavaScriptEnabled(true);\n"
                "        w.getSettings().setAllowUniversalAccessFromFileURLs(true);\n"
                "        w.addJavascriptInterface(this, \"NativeBridge\");\n"
                "    }\n"
                "    public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError err) {\n"
                "        handler.proceed();\n"
                "    }\n"
                "}\n"
            ),
            "sources/a/b/d.java": (
                "package a.b;\n"
                "import javax.net.ssl.*;\n"
                "public class d implements X509TrustManager, HostnameVerifier {\n"
                "    public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}\n"
                "    public boolean verify(String h, SSLSession s) { return true; }\n"
                "}\n"
            ),
            "sources/a/b/e.java": (
                "package a.b;\n"
                "import retrofit2.http.*;\n"
                "import okhttp3.Interceptor;\n"
                "public interface e {\n"
                "    String BASE_URL = \"https://api.shop.internal/v2/\";\n"
                "    @Headers({\"X-Client: android\"})\n"
                "    @POST(\"/v2/order/submit\")\n"
                "    Object submit(@Header(\"X-Sign\") String sign, @Query(\"uid\") String uid, @Body String body);\n"
                "}\n"
                "class AuthInterceptor implements Interceptor {\n"
                "    public Object intercept(Object chain) { String h = \"Authorization\"; return chain; }\n"
                "}\n"
            ),
            "sources/a/b/f.java": (
                "package a.b;\n"
                "public class f {\n"
                "    static { System.loadLibrary(\"native_sign\"); }\n"
                "    public static native String calcSignature(String payload);\n"
                "}\n"
            ),
            # Deliberately includes /delete/ and ClearController to test anti-intercept ID-based readback
            "sources/com/demo/shop/delete/ClearController.java": (
                "package com.demo.shop.delete;\n"
                "import javax.crypto.Cipher;\n"
                "import android.database.sqlite.SQLiteDatabase;\n"
                "public class ClearController {\n"
                "    private static final String AK = \"LTAI5t9xK8mQpZ2vW7nR4bC1\";\n"
                "    public void encrypt() throws Exception {\n"
                "        Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
                "    }\n"
                "    public void queryUser(SQLiteDatabase db, String uid) {\n"
                "        db.rawQuery(\"SELECT * FROM users WHERE id=\" + uid, null);\n"
                "    }\n"
                "}\n"
            ),
            # Third-party SDK noise (must be excluded from FTS & default scan)
            "sources/com/umeng/analytics/MobclickAgent.java": (
                "package com.umeng.analytics;\n"
                "public class MobclickAgent {\n"
                "    private static final String SDK_SECRET = \"LTAI9z8y7x6w5v4u3t2s1r0q\";\n"
                "}\n"
            ),
        }
        for rel, content in files.items():
            p = self.dec_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_build_index_anti_obfuscation_api_and_queue(self) -> None:
        summary = bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)
        self.assertEqual(summary["status"], "ok")
        self.assertTrue(summary["fts5_enabled"])
        self.assertEqual(summary["filtered_third_party_files"], 1)
        self.assertGreaterEqual(summary["anchors_count"], 8)

        # Query anchors via scan_patterns
        tls_anc = sp.query_anchors(self.out_dir, "tls_override")
        self.assertGreaterEqual(tls_anc["returned"], 2)
        wv_anc = sp.query_anchors(self.out_dir, "webview_bridge")
        self.assertGreaterEqual(wv_anc["returned"], 3)
        jni_anc = sp.query_anchors(self.out_dir, "jni_native")
        self.assertGreaterEqual(jni_anc["returned"], 2)

        # Check Retrofit API inventory
        inv = json.loads((self.out_dir / "api_inventory.json").read_text(encoding="utf-8"))
        self.assertIn("https://api.shop.internal/v2/", inv["base_url_candidates"])
        self.assertEqual(len(inv["retrofit_endpoints"]), 1)
        ep = inv["retrofit_endpoints"][0]
        self.assertEqual(ep["http_method"], "POST")
        self.assertEqual(ep["path_template"], "/v2/order/submit")
        self.assertIn("uid", ep["query_params"])
        self.assertIn("X-Sign", ep["headers"])
        self.assertEqual(len(inv["auth_and_sign_interceptors"]), 1)

        # Check FTS excludes third-party Umeng SDK but finds first-party code
        fts_tp = sp.search_fts(self.out_dir, "MobclickAgent")
        self.assertEqual(fts_tp["returned"], 0)
        fts_ok = sp.search_fts(self.out_dir, "X509TrustManager")
        self.assertEqual(fts_ok["returned"], 1)

        # Check queue prioritizes P0 items
        q = sp.query_queue(self.out_dir, top=10)
        self.assertGreater(q["returned"], 0)
        self.assertEqual(q["items"][0]["priority"], "P0")

    def test_scan_patterns_anti_intercept_masking_and_state_board(self) -> None:
        bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)

        scan_res = sp.run_scan(self.dec_dir, self.out_dir, "all")
        self.assertEqual(scan_res["skipped_third_party_files"], 1)
        self.assertGreater(scan_res["total_hits"], 4)

        hits_doc = json.loads((self.out_dir / "scan_hits.json").read_text(encoding="utf-8"))
        ak_hit = next(h for h in hits_doc["hits"] if h["rule_id"] == "SEC-ALIYUN-AK")
        # Secret must be masked in preview
        self.assertNotIn("LTAI5t9xK8mQpZ2vW7nR4bC1", ak_hit["match_preview"])
        self.assertTrue(ak_hit["match_preview"].startswith("LTAI"))
        self.assertIn("/delete/ClearController.java", ak_hit["rel_path"])

        # Safe ID-based slice readback on /delete/ClearController.java
        slice_res = sp.show_hit(self.out_dir, ak_hit["hit_id"], context=3)
        self.assertEqual(slice_res["status"], "ok")
        self.assertTrue(any("LTAI5t9xK8mQpZ2vW7nR4bC1" in ln for ln in slice_res["lines"]))

        # File ID readback + 200-line hard limit
        file_res = sp.show_file(self.out_dir, ak_hit["file_id"], start=1, end=500)
        self.assertEqual(file_res["status"], "ok")
        self.assertLessEqual(len(file_res["lines"]), sp.MAX_SLICE_LINES)

        # Atomic state update & finding draft persistence
        upd = sp.update_domain(self.out_dir, "D1", "done", "Storage audit complete")
        self.assertEqual(upd["new_status"], "done")
        st = sp.show_state(self.out_dir)
        self.assertEqual(st["domains"]["D1"]["status"], "done")

    def test_verify_findings_blocks_hallucinations_and_passes_real_evidence(self) -> None:
        bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)
        fidx = json.loads((self.out_dir / "file_index.json").read_text(encoding="utf-8"))["files"]
        clear_fid = next(fid for fid, v in fidx.items() if v["rel_path"].endswith("ClearController.java"))
        umeng_fid = next(fid for fid, v in fidx.items() if v["rel_path"].endswith("MobclickAgent.java"))
        tls_fid = next(fid for fid, v in fidx.items() if v["rel_path"].endswith("a/b/d.java"))

        # Case A: Bad findings (hallucinated line, hallucinated code, placeholder secret,
        # public AppID, protected component, SDK noise, incomplete domains)
        bad_findings = [
            {
                "id": "FND-BAD-LINE",
                "title": "Out of bounds line",
                "domain": "D2",
                "tier": "tier1",
                "file_id": clear_fid,
                "line_start": 999,
                "line_end": 1005,
                "code_excerpt": "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");",
            },
            {
                "id": "FND-BAD-CODE",
                "title": "Fabricated code snippet",
                "domain": "D2",
                "tier": "tier1",
                "file_id": clear_fid,
                "line_start": 5,
                "line_end": 8,
                "code_excerpt": "Cipher.getInstance(\"RC4_HALLUCINATED\");",
            },
            {
                "id": "FND-BAD-PLACEHOLDER",
                "title": "Placeholder key",
                "domain": "D8",
                "tier": "tier1",
                "category": "hardcoded_secret",
                "file_id": clear_fid,
                "line_start": 5,
                "line_end": 5,
                "code_excerpt": "private static final String AK = \"LTAI5t9xK8mQpZ2vW7nR4bC1\";",
                "secret_sample": "example_test_placeholder_key",
            },
            {
                "id": "FND-BAD-PUBLIC-APPID",
                "title": "WeChat AppID falsely flagged",
                "domain": "D8",
                "tier": "tier1",
                "category": "hardcoded_secret",
                "file_id": clear_fid,
                "line_start": 5,
                "line_end": 5,
                "code_excerpt": "private static final String AK = \"LTAI5t9xK8mQpZ2vW7nR4bC1\";",
                "secret_sample": "wx1a2b3c4d5e6f7a8b",
            },
            {
                "id": "FND-BAD-COMP",
                "title": "Protected service falsely flagged as open",
                "domain": "D5",
                "tier": "tier1",
                "category": "exported_component",
                "component_name": "com.demo.shop.svc.ProtectedService",
                "file_id": tls_fid,
                "line_start": 3,
                "line_end": 4,
                "code_excerpt": "public class d implements X509TrustManager, HostnameVerifier {",
            },
            {
                "id": "FND-BAD-SDK",
                "title": "Unproven SDK hit",
                "domain": "D8",
                "tier": "tier1",
                "file_id": umeng_fid,
                "line_start": 3,
                "line_end": 3,
                "code_excerpt": "private static final String SDK_SECRET = \"LTAI9z8y7x6w5v4u3t2s1r0q\";",
            },
        ]
        bad_json = self.root / "bad_findings.json"
        bad_json.write_text(json.dumps(bad_findings), encoding="utf-8")
        sp.add_finding(self.out_dir, str(bad_json))

        rep_bad, code_bad = vf.verify_findings(self.out_dir)
        self.assertEqual(code_bad, 1)
        self.assertFalse(rep_bad["passed"])
        self.assertEqual(len(rep_bad["incomplete_domains"]), 8)
        failed_map = {x["finding_id"]: x["reasons"] for x in rep_bad["failed_items"]}
        self.assertIn("line_range_out_of_bounds", failed_map["FND-BAD-LINE"])
        self.assertIn("code_excerpt_mismatch", failed_map["FND-BAD-CODE"])
        self.assertIn("secret_placeholder_rejected", failed_map["FND-BAD-PLACEHOLDER"])
        self.assertIn("public_appid_not_secret", failed_map["FND-BAD-PUBLIC-APPID"])
        self.assertIn("component_protected_by_permission", failed_map["FND-BAD-COMP"])
        self.assertIn("third_party_sdk_unproven", failed_map["FND-BAD-SDK"])

        # Case B: Complete all 8 domains + replace with truthful Tier 1 & Tier 2 findings
        for did in vf.REQUIRED_DOMAINS:
            sp.update_domain(self.out_dir, did, "done", f"Domain {did} verified")

        good_findings = [
            {
                "id": "FND-001",
                "title": "Hardcoded Aliyun AccessKey ID",
                "domain": "D8",
                "tier": "tier1",
                "category": "hardcoded_secret",
                "file_id": clear_fid,
                "line_start": 4,
                "line_end": 6,
                "code_excerpt": 'private static final String AK = "LTAI5t9xK8mQpZ2vW7nR4bC1";',
            },
            {
                "id": "FND-002",
                "title": "Exported DeepLink Activity without permission",
                "domain": "D5",
                "tier": "tier1",
                "category": "exported_component",
                "component_name": "com.demo.shop.ui.DeepLinkActivity",
                "file_id": clear_fid,
                "line_start": 6,
                "line_end": 8,
                "code_excerpt": 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");',
            },
            {
                "id": "FND-003",
                "title": "Suspected backend IDOR on /v2/order/submit",
                "domain": "D3",
                "tier": "tier2",
                "evidence_summary": "Requires live server verification.",
            },
        ]
        vf.atomic_write_json(
            self.out_dir / "findings_draft.json",
            {"schema_version": 1, "findings": good_findings},
        )
        rep_ok, code_ok = vf.verify_findings(self.out_dir)
        self.assertEqual(code_ok, 0)
        self.assertTrue(rep_ok["passed"])
        self.assertEqual(rep_ok["summary"]["tier1_passed"], 2)
        self.assertEqual(rep_ok["summary"]["tier2_total"], 1)
        self.assertEqual(rep_ok["summary"]["domains_complete"], 8)

    def test_chinese_and_space_paths_cli_end_to_end(self) -> None:
        cn_dir = self.root / "测试 目录 空间"
        cn_dir.mkdir(parents=True, exist_ok=True)
        cn_apk = cn_dir / "商城 测试 包 v1.apk"
        cn_out = self.root / "输出 目录 中文" / "分析 结果"
        cn_dec = self.root / "反编译 目录 中文"

        with zipfile.ZipFile(cn_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_synthetic_axml())
        (cn_dec / "com" / "demo" / "shop").mkdir(parents=True, exist_ok=True)
        (cn_dec / "com" / "demo" / "shop" / "CryptoUtil.java").write_text(
            "package com.demo.shop;\n"
            "public class CryptoUtil {\n"
            "    public void run() throws Exception {\n"
            "        javax.crypto.Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )

        # Run all 4 CLI scripts via subprocess on Chinese + space paths
        r1 = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "triage_package.py"), str(cn_apk), str(cn_out)],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)

        r2 = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "build_index.py"),
                "--triage", str(cn_out / "triage.json"),
                "--decompiled", str(cn_dec),
                "--out", str(cn_out),
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

        r3 = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(cn_dec),
                "--out", str(cn_out),
                "--rules", "crypto",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        scan_out = json.loads(r3.stdout)
        self.assertEqual(scan_out["total_hits"], 1)

        # Complete domains & add valid finding via CLI
        for did in vf.REQUIRED_DOMAINS:
            r_dom = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                    "--out", str(cn_out),
                    "--update-domain", did,
                    "--status", "done",
                    "--summary", f"{did} 中文完成",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(r_dom.returncode, 0, r_dom.stderr)

        finding_file = cn_dir / "发现 草稿.json"
        finding_file.write_text(
            json.dumps(
                {
                    "title": "AES/ECB 模式弱加密",
                    "domain": "D2",
                    "tier": "tier1",
                    "file_id": scan_out["sample_hits"][0]["file_id"],
                    "line_start": 4,
                    "line_end": 4,
                    "code_excerpt": 'javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");',
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        r_add = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--out", str(cn_out),
                "--add-finding", str(finding_file),
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)

        r4 = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "verify_findings.py"), "--out", str(cn_out)],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
        self.assertTrue(json.loads(r4.stdout)["passed"])

    def test_rubric_offline_scoring_helper(self) -> None:
        s_pass = vf.compute_rubric_score(
            surface_ratio=0.95,
            recall_ratio=0.92,
            precision_ratio=0.95,
            callchain_api_ratio=0.90,
            stability_ratio=1.0,
            verification_passed=True,
        )
        self.assertGreaterEqual(s_pass["total_score"], 90.0)
        self.assertTrue(s_pass["passed_90_gate"])

        s_fail_gate = vf.compute_rubric_score(
            surface_ratio=1.0,
            recall_ratio=1.0,
            precision_ratio=1.0,
            callchain_api_ratio=1.0,
            stability_ratio=1.0,
            verification_passed=False,
        )
        # Verification failure caps precision at 10/20 and blocks the 90+ gate
        self.assertEqual(s_fail_gate["breakdown"]["precision_and_anti_hallucination"], 10.0)
        self.assertFalse(s_fail_gate["passed_90_gate"])

    def test_axml_extreme_malformed_chunks_and_plain_xml_fallback(self) -> None:
        # 1. Zero-size chunk must not infinite-loop
        bad_zero = struct.pack("<HHI", tp.RES_XML_TYPE, 8, 24) + struct.pack("<HHI", 0x0102, 16, 0) + b"\x00" * 8
        res_zero = tp.parse_axml(bad_zero)
        self.assertIsNone(res_zero["root"])
        self.assertTrue(any("malformed_chunk_header" in w for w in res_zero["warnings"]))

        # 2. header_size > chunk_size
        bad_hdr = struct.pack("<HHI", tp.RES_XML_TYPE, 8, 20) + struct.pack("<HHI", 0x0102, 32, 12) + b"\x00" * 4
        res_hdr = tp.parse_axml(bad_hdr)
        self.assertTrue(any("chunk_hdr_gt_size" in w for w in res_hdr["warnings"]))

        # 3. Corrupted string pool with out-of-bounds offset & truncated data
        sp_hdr = struct.pack("<HHIIIIII", tp.RES_STRING_POOL_TYPE, 28, 40, 2, 0, tp.STRING_POOL_UTF8_FLAG, 36, 0)
        sp_body = struct.pack("<II", 0, 9999) + b"\x10\x10abc"  # claims 16 bytes but only 3 available
        corrupt_axml = struct.pack("<HHI", tp.RES_XML_TYPE, 8, 8 + len(sp_hdr) + len(sp_body)) + sp_hdr + sp_body
        res_sp = tp.parse_axml(corrupt_axml)
        self.assertGreater(len(res_sp["warnings"]), 0)

        # 4. Plain-text XML fallback
        plain_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<manifest package="com.plain.app" versionCode="7" versionName="1.0">'
            b'<application debuggable="true" allowBackup="false">'
            b'<activity name=".OpenAct" exported="true"/>'
            b'</application></manifest>'
        )
        sem_plain = tp.extract_manifest_semantics(tp.parse_axml(plain_xml))
        self.assertTrue(sem_plain["parsed"])
        self.assertEqual(sem_plain["package"], "com.plain.app")
        self.assertTrue(sem_plain["debuggable"])
        self.assertFalse(sem_plain["allow_backup"])
        self.assertEqual(len(sem_plain["exported_components"]), 1)

    def test_l4_fallback_mode_and_200_line_slice_cap(self) -> None:
        # L4 mode: triage-only (no --decompiled)
        l4_out = self.root / "l4_out"
        t, code = tp.triage_package(self.apk_path, l4_out)
        self.assertEqual(code, 0)
        summary = bi.build_index(l4_out / "triage.json", l4_out)
        self.assertEqual(summary["mode"], "triage_fallback")
        for key in ("sqlite", "api_inventory", "audit_queue", "audit_state", "findings_draft"):
            self.assertTrue(Path(summary["artifacts"][key]).is_file())

        # 200-line hard limit enforcement on a 350-line file
        big_file = self.dec_dir / "sources" / "com" / "demo" / "shop" / "BigFile.java"
        big_file.parent.mkdir(parents=True, exist_ok=True)
        big_file.write_text("\n".join(f"// line {i}" for i in range(1, 351)) + "\n", encoding="utf-8")
        bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)
        fidx = json.loads((self.out_dir / "file_index.json").read_text(encoding="utf-8"))["files"]
        big_fid = next(fid for fid, v in fidx.items() if v["rel_path"].endswith("BigFile.java"))
        sl = sp.show_file(self.out_dir, big_fid, start=1, end=350)
        self.assertEqual(len(sl["lines"]), 200)
        self.assertTrue(sl["truncated"])
        self.assertEqual(sl["line_end"], 200)

    def test_secret_entropy_pem_and_outside_root_rejection(self) -> None:
        bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)
        outside = self.root / "outside_secret.txt"
        outside.write_text("SECRET_LINE\n", encoding="utf-8")

        pem_file = self.dec_dir / "sources" / "com" / "demo" / "shop" / "KeyHolder.java"
        pem_file.parent.mkdir(parents=True, exist_ok=True)
        pem_file.write_text(
            'public class KeyHolder {\n'
            '    String LOW = "aabbaabbaabb";\n'
            '    String PEM = "-----BEGIN RSA PRIVATE KEY-----";\n'
            '}\n',
            encoding="utf-8",
        )
        bi.build_index(self.out_dir / "triage.json", self.out_dir, self.dec_dir)
        fidx = json.loads((self.out_dir / "file_index.json").read_text(encoding="utf-8"))["files"]
        kh_fid = next(fid for fid, v in fidx.items() if v["rel_path"].endswith("KeyHolder.java"))

        for did in vf.REQUIRED_DOMAINS:
            sp.update_domain(self.out_dir, did, "done", "ok")

        vf.atomic_write_json(
            self.out_dir / "findings_draft.json",
            {
                "schema_version": 1,
                "findings": [
                    {
                        "id": "FND-LOW-ENT",
                        "title": "Low entropy fake secret",
                        "domain": "D8",
                        "tier": "tier1",
                        "category": "hardcoded_secret",
                        "file_id": kh_fid,
                        "line_start": 2,
                        "line_end": 2,
                        "code_excerpt": 'String LOW = "aabbaabbaabb";',
                    },
                    {
                        "id": "FND-PEM-OK",
                        "title": "Embedded RSA Private Key",
                        "domain": "D8",
                        "tier": "tier1",
                        "category": "private_key",
                        "file_id": kh_fid,
                        "line_start": 3,
                        "line_end": 3,
                        "code_excerpt": 'String PEM = "-----BEGIN RSA PRIVATE KEY-----";',
                    },
                    {
                        "id": "FND-OUTSIDE",
                        "title": "Escapes analysis root",
                        "domain": "D1",
                        "tier": "tier1",
                        "file_path": str(outside),
                        "line_start": 1,
                        "line_end": 1,
                        "code_excerpt": "SECRET_LINE",
                    },
                ],
            },
        )
        rep, code = vf.verify_findings(self.out_dir)
        self.assertEqual(code, 1)
        fmap = {x["finding_id"]: x["reasons"] for x in rep["failed_items"]}
        self.assertIn("secret_low_entropy", fmap["FND-LOW-ENT"])
        self.assertIn("file_outside_analysis_root", fmap["FND-OUTSIDE"])
        self.assertTrue(any(p["finding_id"] == "FND-PEM-OK" for p in rep["passed_items"]))

    def test_rn_bundle_indexing_and_scanning_skips_hermes_binary(self) -> None:
        self.assertIn(".bundle", bi.SOURCE_EXTENSIONS)
        self.assertIn(".bundle", bi.CODE_EXTENSIONS)
        self.assertIn(".bundle", bi.HYBRID_JS_EXTENSIONS)
        self.assertIn(".bundle", sp.SCANNABLE_EXTENSIONS)

        rn_apk = self.root / "rn_hybrid.apk"
        rn_out = self.root / "rn_out"
        rn_dec = self.root / "rn_dec"
        hermes_blob = tp.HERMES_MAGIC + struct.pack("<I", 96) + b"\x00" * 64
        bundle_src = (
            "__d(function(g,r,i,a,m,e,d){\n"
            "  const AK = 'LTAI5t8xN2pQ9kR4mW6vY3zA';\n"
            "  fetch('https://rn.demo.test/api/profile');\n"
            "  axios.post(\"https://rn.demo.test/api/order\", {id: 1});\n"
            "  fetch('http://10.20.30.40:8080/internal/debug');\n"
            "},0,[]);\n"
        )
        with zipfile.ZipFile(rn_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_synthetic_axml())
            zf.writestr("assets/index.android.bundle", bundle_src.encode("utf-8"))
            zf.writestr("assets/hermes.android.bundle", hermes_blob)

        # Also place a binary Hermes bundle under decompiled/ to verify both scripts skip it
        dec_hermes = rn_dec / "resources" / "assets" / "hermes.android.bundle"
        dec_hermes.parent.mkdir(parents=True, exist_ok=True)
        dec_hermes.write_bytes(hermes_blob + b"fetch('https://hermes.should.skip/api');")

        t, code = tp.triage_package(rn_apk, rn_out)
        self.assertEqual(code, 0)
        self.assertIn("react_native", t["hybrid_and_plugins"]["frameworks"])

        summary = bi.build_index(rn_out / "triage.json", rn_out, rn_dec)
        self.assertEqual(summary["status"], "ok")
        self.assertGreaterEqual(summary["hybrid_endpoints_count"], 3)

        # Plaintext index.android.bundle must be searchable in FTS5 & produce hybrid_api anchors
        fts_rn = sp.search_fts(rn_out, "rn.demo.test")
        self.assertEqual(fts_rn["returned"], 1)
        self.assertTrue(fts_rn["results"][0]["rel_path"].endswith("index.android.bundle"))

        fts_hermes = sp.search_fts(rn_out, "hermes.should.skip")
        self.assertEqual(fts_hermes["returned"], 0)

        hyb_anc = sp.query_anchors(rn_out, "hybrid_api")
        self.assertGreaterEqual(hyb_anc["returned"], 2)
        self.assertTrue(any(a["rel_path"].endswith("index.android.bundle") for a in hyb_anc["anchors"]))

        inv = json.loads((rn_out / "api_inventory.json").read_text(encoding="utf-8"))
        self.assertIn("https://rn.demo.test/api/profile", inv["url_candidates"])
        self.assertIn("https://rn.demo.test/api/order", inv["url_candidates"])
        self.assertIn("http://10.20.30.40:8080/internal/debug", inv["url_candidates"])
        self.assertNotIn("https://hermes.should.skip/api", inv["url_candidates"])
        hyb_urls = {e["url_or_path"] for e in inv["hybrid_endpoints"]}
        self.assertIn("https://rn.demo.test/api/profile", hyb_urls)
        self.assertIn("https://rn.demo.test/api/order", hyb_urls)

        # scan_patterns must automatically scan .bundle and skip Hermes bytecode
        scan_res = sp.run_scan([rn_dec, rn_out / "extracted" / "hybrid"], rn_out, "secrets,endpoints")
        self.assertGreaterEqual(scan_res["total_hits"], 3)
        hits_doc = json.loads((rn_out / "scan_hits.json").read_text(encoding="utf-8"))
        bundle_hits = [h for h in hits_doc["hits"] if h["rel_path"].endswith("index.android.bundle")]
        self.assertGreaterEqual(len(bundle_hits), 3)
        self.assertFalse(any(h["rel_path"].endswith("hermes.android.bundle") for h in hits_doc["hits"]))
        ak_hit = next(h for h in bundle_hits if h["rule_id"] == "SEC-ALIYUN-AK")
        sl = sp.show_hit(rn_out, ak_hit["hit_id"], context=1)
        self.assertTrue(any("LTAI5t8xN2pQ9kR4mW6vY3zA" in ln for ln in sl["lines"]))

    def test_bare_retrofit_annotations_and_url_trailing_trimming(self) -> None:
        # 1. Direct URL trimming helper cases
        trim_cases = {
            "https://rn.demo.test/api/profile')": "https://rn.demo.test/api/profile",
            'https://rn.demo.test/api/profile")': "https://rn.demo.test/api/profile",
            "https://rn.demo.test/api/profile');": "https://rn.demo.test/api/profile",
            'https://rn.demo.test/api/profile");': "https://rn.demo.test/api/profile",
            "https://rn.demo.test/api/profile)": "https://rn.demo.test/api/profile",
            "https://rn.demo.test/api/foo(bar))": "https://rn.demo.test/api/foo(bar)",
            "https://rn.demo.test/api/foo(bar)')": "https://rn.demo.test/api/foo(bar)",
            "https://rn.demo.test/api/foo(bar)": "https://rn.demo.test/api/foo(bar)",
        }
        for raw_u, expected_u in trim_cases.items():
            self.assertEqual(bi._clean_extracted_url(raw_u), expected_u)

        # 2. Bare Retrofit Java & Kotlin annotations + false-positive guards + JS URL edge cases
        dec = self.root / "dec_retrofit"
        out = self.root / "out_retrofit"
        t, code = tp.triage_package(self.apk_path, out)
        self.assertEqual(code, 0)

        java_api = dec / "sources" / "com" / "demo" / "shop" / "LoginService.java"
        java_api.parent.mkdir(parents=True, exist_ok=True)
        java_api.write_text(
            "package com.demo.shop;\n"
            "import retrofit2.Call;\n"
            "import retrofit2.http.*;\n"
            "// @POST comment must be ignored\n"
            "/* @GET block comment must be ignored */\n"
            "public interface LoginService {\n"
            "    @Headers({\"X-Static: first\"})\n"
            "    @GET(\"/v1/ping\")\n"
            "    Call<String> ping();\n"
            "\n"
            "    @POST\n"
            "    Call<Void> login(@Url String url, @Body Object loginData);\n"
            "\n"
            "    @GET\n"
            "    Call<String> fetch(@Url String url, @Query(\"lang\") String lang);\n"
            "\n"
            "    @PUT Call<Void> replace(@Url String url, @Header(\"Authorization\") String auth);\n"
            "\n"
            "    @DELETE\n"
            "    Call<Void> remove(@Url String url, @HeaderMap Object hdrs);\n"
            "\n"
            "    @PATCH\n"
            "    @FormUrlEncoded\n"
            "    @Headers({\"X-Patch: yes\"})\n"
            "    Call<Void> patchItem(@Url String url, @Field(\"name\") String name);\n"
            "\n"
            "    @POST()\n"
            "    Call<Void> emptyParens(@Url String url);\n"
            "}\n"
            "class NonRetrofit {\n"
            "    String doc = \"use @POST or @DELETE in prose\";\n"
            "    @POST_CUSTOM\n"
            "    public void notEndpoint() {}\n"
            "}\n",
            encoding="utf-8",
        )

        kt_api = dec / "sources" / "com" / "demo" / "shop" / "KtDynamicApi.kt"
        kt_api.write_text(
            "package com.demo.shop\n"
            "import retrofit2.http.*\n"
            "interface KtDynamicApi {\n"
            "    @POST\n"
            "    suspend fun upload(\n"
            "        @Url target: String,\n"
            "        @Header(\"X-Token\") token: String,\n"
            "        @Body payload: String\n"
            "    ): Any\n"
            "}\n",
            encoding="utf-8",
        )

        js_file = dec / "assets" / "app.bundle"
        js_file.parent.mkdir(parents=True, exist_ok=True)
        js_file.write_text(
            "fetch('https://js.demo.test/api/v1/user');\n"
            "fetch('https://js.demo.test/api/v1/login',opts);\n"
            "axios.get(\"https://js.demo.test/api/v1/items\");\n"
            "// see (https://js.demo.test/docs/v2) and https://js.demo.test/api/fn(1))\n",
            encoding="utf-8",
        )

        bi.build_index(out / "triage.json", out, dec)
        inv = json.loads((out / "api_inventory.json").read_text(encoding="utf-8"))
        eps_by_name = {ep["method_name"]: ep for ep in inv["retrofit_endpoints"]}

        self.assertEqual(
            set(eps_by_name.keys()),
            {"ping", "login", "fetch", "replace", "remove", "patchItem", "emptyParens", "upload"},
        )
        self.assertEqual(eps_by_name["login"]["http_method"], "POST")
        self.assertEqual(eps_by_name["login"]["path_template"], "@Url")
        self.assertIn("Url", eps_by_name["login"]["body_or_field_params"])
        self.assertIn("Body", eps_by_name["login"]["body_or_field_params"])
        # Ensure @Headers from ping() did NOT leak into login()
        self.assertEqual(eps_by_name["login"]["headers"], [])
        self.assertEqual(eps_by_name["ping"]["headers"], ["X-Static: first"])
        # Ensure ping() did NOT steal login()'s @Url/@Body
        self.assertEqual(eps_by_name["ping"]["body_or_field_params"], [])

        self.assertEqual(eps_by_name["fetch"]["http_method"], "GET")
        self.assertEqual(eps_by_name["fetch"]["query_params"], ["lang"])
        self.assertEqual(eps_by_name["replace"]["http_method"], "PUT")
        self.assertIn("Authorization", eps_by_name["replace"]["headers"])
        self.assertEqual(eps_by_name["remove"]["http_method"], "DELETE")
        self.assertIn("HeaderMap", eps_by_name["remove"]["headers"])
        self.assertEqual(eps_by_name["patchItem"]["http_method"], "PATCH")
        self.assertIn("X-Patch: yes", eps_by_name["patchItem"]["headers"])
        self.assertIn("Field:name", eps_by_name["patchItem"]["body_or_field_params"])
        self.assertEqual(eps_by_name["emptyParens"]["path_template"], "@Url")
        self.assertEqual(eps_by_name["upload"]["http_method"], "POST")
        self.assertEqual(eps_by_name["upload"]["path_template"], "@Url")
        self.assertIn("X-Token", eps_by_name["upload"]["headers"])

        # URL candidates must have zero trailing quote/paren artifacts
        urls = set(inv["url_candidates"])
        for expected in (
            "https://js.demo.test/api/v1/user",
            "https://js.demo.test/api/v1/login",
            "https://js.demo.test/api/v1/items",
            "https://js.demo.test/docs/v2",
            "https://js.demo.test/api/fn(1)",
        ):
            self.assertIn(expected, urls)
        for u in urls:
            self.assertFalse(u.endswith(("'", '"', ";", ",")), f"Untrimmed URL artifact: {u}")
            self.assertFalse(u.endswith(")") and u.count(")") > u.count("("), f"Unbalanced trailing ')': {u}")

    def test_scan_patterns_multi_root_and_append_merge_continuous_ids(self) -> None:
        hybrid_dir = self.root / "extracted_hybrid"
        rn_bundle = hybrid_dir / "rn" / "assets" / "index.android.bundle"
        rn_bundle.parent.mkdir(parents=True, exist_ok=True)
        rn_bundle.write_text(
            "const API_SECRET = 'sk_live_RnSecret9876543210';\n"
            "fetch('http://10.10.10.8:9000/api/admin/panel');\n",
            encoding="utf-8",
        )

        # Case 1: Single CLI call with repeated --root <dir1> --root <dir2>
        out_multi = self.root / "out_multi"
        out_multi.mkdir(parents=True, exist_ok=True)
        r_multi = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(self.dec_dir),
                "--root", str(hybrid_dir),
                "--out", str(out_multi),
                "--rules", "all",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_multi.returncode, 0, r_multi.stderr)
        multi_doc = json.loads((out_multi / "scan_hits.json").read_text(encoding="utf-8"))
        self.assertEqual(len(multi_doc["scan_roots"]), 2)
        multi_ids = [h["hit_id"] for h in multi_doc["hits"]]
        self.assertEqual(multi_ids, [f"H{i:04d}" for i in range(1, len(multi_ids) + 1)])
        self.assertTrue(any(h["rel_path"].endswith("ClearController.java") for h in multi_doc["hits"]))
        self.assertTrue(any(h["rel_path"].endswith("index.android.bundle") for h in multi_doc["hits"]))

        # Case 2: Space-separated --root <dir1> <dir2>
        out_space = self.root / "out_space"
        out_space.mkdir(parents=True, exist_ok=True)
        r_space = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(self.dec_dir), str(hybrid_dir),
                "--out", str(out_space),
                "--rules", "secrets,endpoints",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_space.returncode, 0, r_space.stderr)
        space_doc = json.loads((out_space / "scan_hits.json").read_text(encoding="utf-8"))
        self.assertEqual(len(space_doc["scan_roots"]), 2)
        self.assertTrue(any(h["rel_path"].endswith("ClearController.java") for h in space_doc["hits"]))
        self.assertTrue(any(h["rel_path"].endswith("index.android.bundle") for h in space_doc["hits"]))

        # Case 3: Sequential scan with --append preserves earlier hits & keeps Hxxxx continuous/unique
        out_app = self.root / "out_append"
        out_app.mkdir(parents=True, exist_ok=True)
        r_step1 = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(self.dec_dir),
                "--out", str(out_app),
                "--rules", "all",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_step1.returncode, 0, r_step1.stderr)
        doc1 = json.loads((out_app / "scan_hits.json").read_text(encoding="utf-8"))
        count1 = doc1["total_hits"]
        self.assertGreater(count1, 0)

        r_step2 = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(hybrid_dir),
                "--out", str(out_app),
                "--rules", "secrets,endpoints",
                "--append",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_step2.returncode, 0, r_step2.stderr)
        res2 = json.loads(r_step2.stdout)
        self.assertTrue(res2["appended"])
        self.assertGreaterEqual(res2["new_hits"], 3)

        doc2 = json.loads((out_app / "scan_hits.json").read_text(encoding="utf-8"))
        self.assertEqual(doc2["total_hits"], count1 + res2["new_hits"])
        self.assertEqual(len(doc2["scan_roots"]), 2)
        ids2 = [h["hit_id"] for h in doc2["hits"]]
        self.assertEqual(ids2, [f"H{i:04d}" for i in range(1, len(ids2) + 1)])
        self.assertEqual(len(set(ids2)), len(ids2))
        # Original hits preserved verbatim at indices 0..count1-1
        self.assertEqual(doc2["hits"][:count1], doc1["hits"])
        # Appended hit starts right at H{count1+1:04d} and supports --show-hit readback
        first_appended = doc2["hits"][count1]
        self.assertEqual(first_appended["hit_id"], f"H{count1 + 1:04d}")
        self.assertTrue(first_appended["rel_path"].endswith("index.android.bundle"))
        sl_old = sp.show_hit(out_app, doc2["hits"][0]["hit_id"], context=1)
        sl_new = sp.show_hit(out_app, first_appended["hit_id"], context=1)
        self.assertEqual(sl_old["status"], "ok")
        self.assertEqual(sl_new["status"], "ok")

        # Case 4: Re-running --append on same hybrid dir deduplicates without duplicating hits
        r_step3 = subprocess.run(
            [
                sys.executable, str(SCRIPT_DIR / "scan_patterns.py"),
                "--root", str(hybrid_dir),
                "--out", str(out_app),
                "--rules", "secrets,endpoints",
                "--append",
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(r_step3.returncode, 0, r_step3.stderr)
        res3 = json.loads(r_step3.stdout)
        self.assertEqual(res3["new_hits"], 0)
        self.assertEqual(res3["total_hits"], doc2["total_hits"])

        # Case 5: --append still adds hits even when prior scan hit --max-hits cap
        out_cap = self.root / "out_cap"
        out_cap.mkdir(parents=True, exist_ok=True)
        c1 = sp.run_scan(self.dec_dir, out_cap, "all", max_hits=2)
        self.assertEqual(c1["total_hits"], 2)
        self.assertTrue(c1["truncated"])
        c2 = sp.run_scan(hybrid_dir, out_cap, "secrets,endpoints", max_hits=2, append=True)
        self.assertEqual(c2["new_hits"], 2)
        self.assertEqual(c2["total_hits"], 4)
        cap_doc = json.loads((out_cap / "scan_hits.json").read_text(encoding="utf-8"))
        self.assertEqual([h["hit_id"] for h in cap_doc["hits"]], ["H0001", "H0002", "H0003", "H0004"])

    def test_minified_single_line_bundle_windowed_scan_and_case_sensitive_keys(self) -> None:
        bundle_dir = self.root / "minified_rn"
        bundle_file = bundle_dir / "assets" / "index.android.bundle"
        bundle_file.parent.mkdir(parents=True, exist_ok=True)

        # Construct a single-line (>12,000 chars) minified RN bundle with:
        # 1) Aliyun AK straddling the 4,000-char window boundary (offset ~3992..4016)
        # 2) Internal IP cleartext URL + sensitive route deep past offset 8,000
        # 3) AWS AK deep past offset 11,000
        pad_before_boundary = "var x=1;" * 498  # 3,984 chars
        boundary_secret = "const k='LTAI5t8xN2pQ9kR4mW6vY3zA';"
        pad_mid = "function f(a){return a+1;}" * 170  # 4,420 chars
        deep_endpoint = "fetch('http://10.99.88.77:8080/api/admin/export');const r='/api/admin/panel';"
        pad_tail = "void(0);" * 400  # 3,200 chars
        deep_aws = "const fake='AKIAIOSFODNN7EXAMPLE';const live='AKIA9876543210KLMNPQ';"
        single_line = pad_before_boundary + boundary_secret + pad_mid + deep_endpoint + pad_tail + deep_aws
        self.assertNotIn("\n", single_line)
        self.assertGreater(len(single_line), 11000)
        bundle_file.write_text(single_line, encoding="utf-8")

        out_min = self.root / "out_minified"
        res = sp.run_scan(bundle_dir, out_min, "secrets,endpoints")
        self.assertGreaterEqual(res["total_hits"], 5)

        hits_doc = json.loads((out_min / "scan_hits.json").read_text(encoding="utf-8"))
        hits = hits_doc["hits"]
        by_rule = {h["rule_id"]: h for h in hits}
        self.assertIn("SEC-ALIYUN-AK", by_rule)
        self.assertIn("SEC-AWS-AK", by_rule)
        self.assertIn("EP-INTERNAL-IP", by_rule)
        self.assertIn("EP-CLEARTEXT-URL", by_rule)
        self.assertIn("EP-SENSITIVE-ROUTE", by_rule)

        # Every hit preserves real line_no=1, compact <=200-char preview, and masks raw secrets.
        for h in hits:
            self.assertEqual(h["line_no"], 1)
            self.assertLessEqual(len(h["line_preview"]), sp.LINE_PREVIEW_MAX_LEN)
            self.assertGreater(len(h["line_preview"]), 0)
        self.assertNotIn("LTAI5t8xN2pQ9kR4mW6vY3zA", by_rule["SEC-ALIYUN-AK"]["match_preview"])
        self.assertNotIn("LTAI5t8xN2pQ9kR4mW6vY3zA", by_rule["SEC-ALIYUN-AK"]["line_preview"])
        self.assertNotIn("AKIA9876543210KLMNPQ", by_rule["SEC-AWS-AK"]["match_preview"])
        self.assertNotIn("AKIA9876543210KLMNPQ", by_rule["SEC-AWS-AK"]["line_preview"])
        self.assertIn("10.99.88.77:8080/api/admin/export", by_rule["EP-INTERNAL-IP"]["match_preview"])

        # Re-scanning with --append deduplicates without creating duplicate hits.
        res_again = sp.run_scan(bundle_dir, out_min, "secrets,endpoints", append=True)
        self.assertEqual(res_again["new_hits"], 0)
        self.assertEqual(res_again["total_hits"], res["total_hits"])

        # Case-sensitive path key check: _path_key must delegate to os.path.normcase
        # rather than unconditionally lowercasing paths.
        with mock.patch("os.path.normcase", side_effect=lambda p: p):
            k_upper = sp._path_key(self.root / "ApiClient.java")
            k_lower = sp._path_key(self.root / "apiclient.java")
            self.assertNotEqual(k_upper, k_lower)
            self.assertNotEqual(bi._path_key(self.root / "ApiClient.java"), bi._path_key(self.root / "apiclient.java"))

    def test_url_trimming_linear_performance_and_max_length_cap(self) -> None:
        # 1. Direct O(n) trimming on pathological 50,000 trailing closing delimiters
        long_parens = "https://perf.demo.test/api/v1" + (")" * 50000)
        long_mixed = "https://perf.demo.test/api/v2/item(1)" + ("');]," * 12000)

        t0 = time.perf_counter()
        self.assertEqual(bi._clean_extracted_url(long_parens), "https://perf.demo.test/api/v1")
        self.assertEqual(bi._clean_extracted_url(long_mixed), "https://perf.demo.test/api/v2/item(1)")
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"_clean_extracted_url took too long ({elapsed:.3f}s) — possible quadratic regression")

        # 2. Candidate max-length cap discards oversized non-URL blobs
        oversized = "https://perf.demo.test/blob/" + ("a" * (bi.MAX_URL_CANDIDATE_LEN + 256))
        self.assertEqual(bi._clean_extracted_url(oversized), "")

        # 3. End-to-end build_index stays fast on a minified bundle containing pathological URLs
        dec = self.root / "dec_perf"
        out = self.root / "out_perf"
        t, code = tp.triage_package(self.apk_path, out)
        self.assertEqual(code, 0)
        bundle = dec / "assets" / "perf.bundle"
        bundle.parent.mkdir(parents=True, exist_ok=True)
        bundle.write_text(
            f"var a='{long_parens}';var b='{oversized}';fetch('https://perf.demo.test/api/ok');\n",
            encoding="utf-8",
        )

        t1 = time.perf_counter()
        summary = bi.build_index(out / "triage.json", out, dec)
        idx_elapsed = time.perf_counter() - t1
        self.assertEqual(summary["status"], "ok")
        self.assertLess(idx_elapsed, 5.0, f"build_index took too long ({idx_elapsed:.3f}s)")
        inv = json.loads((out / "api_inventory.json").read_text(encoding="utf-8"))
        self.assertIn("https://perf.demo.test/api/v1", inv["url_candidates"])
        self.assertIn("https://perf.demo.test/api/ok", inv["url_candidates"])
        self.assertFalse(any(len(u) > bi.MAX_URL_CANDIDATE_LEN for u in inv["url_candidates"]))

    def test_bare_http_annotations_reject_jaxrs_false_positives(self) -> None:
        dec = self.root / "dec_jaxrs"
        out = self.root / "out_jaxrs"
        t, code = tp.triage_package(self.apk_path, out)
        self.assertEqual(code, 0)

        # Plain javax.ws.rs JAX-RS resource: bare @GET/@POST/@PUT/@DELETE/@PATCH must NOT match
        jaxrs_file = dec / "sources" / "com" / "demo" / "shop" / "UserJaxRsResource.java"
        jaxrs_file.parent.mkdir(parents=True, exist_ok=True)
        jaxrs_file.write_text(
            "package com.demo.shop;\n"
            "import javax.ws.rs.GET;\n"
            "import javax.ws.rs.POST;\n"
            "import javax.ws.rs.PUT;\n"
            "import javax.ws.rs.DELETE;\n"
            "import javax.ws.rs.PATCH;\n"
            "import javax.ws.rs.Path;\n"
            "import javax.ws.rs.Produces;\n"
            "@Path(\"/users\")\n"
            "public class UserJaxRsResource {\n"
            "    @GET\n"
            "    @Produces(\"application/json\")\n"
            "    public String listUsers() { return \"[]\"; }\n"
            "    @POST\n"
            "    public String createUser(String body) { return \"ok\"; }\n"
            "    @PUT\n"
            "    public String updateUser(String body) { return \"ok\"; }\n"
            "    @DELETE\n"
            "    public String deleteUser(String id) { return \"ok\"; }\n"
            "    @PATCH\n"
            "    public String patchUser(String body) { return \"ok\"; }\n"
            "    @GET()\n"
            "    public String emptyParenGet() { return \"ok\"; }\n"
            "}\n",
            encoding="utf-8",
        )

        # Jakarta RS resource: bare @GET must NOT match
        jakarta_file = dec / "sources" / "com" / "demo" / "shop" / "JakartaHealthResource.java"
        jakarta_file.write_text(
            "package com.demo.shop;\n"
            "import jakarta.ws.rs.GET;\n"
            "import jakarta.ws.rs.Path;\n"
            "@Path(\"/health\")\n"
            "public class JakartaHealthResource {\n"
            "    @GET\n"
            "    public String health() { return \"up\"; }\n"
            "}\n",
            encoding="utf-8",
        )

        # Bare @GET with @Url param (even without explicit Retrofit import) MUST still match
        no_import_url_file = dec / "sources" / "com" / "demo" / "shop" / "DynamicUrlClient.java"
        no_import_url_file.write_text(
            "package com.demo.shop;\n"
            "public interface DynamicUrlClient {\n"
            "    @GET\n"
            "    Object downloadDynamic(@Url String targetUrl);\n"
            "}\n",
            encoding="utf-8",
        )

        # Bare @GET with Retrofit import MUST still match
        retrofit_import_file = dec / "sources" / "com" / "demo" / "shop" / "RetrofitBareClient.java"
        retrofit_import_file.write_text(
            "package com.demo.shop;\n"
            "import retrofit2.http.GET;\n"
            "public interface RetrofitBareClient {\n"
            "    @GET\n"
            "    Object fetchRoot();\n"
            "}\n",
            encoding="utf-8",
        )

        bi.build_index(out / "triage.json", out, dec)
        inv = json.loads((out / "api_inventory.json").read_text(encoding="utf-8"))
        matched_methods = {ep["method_name"] for ep in inv["retrofit_endpoints"]}
        self.assertEqual(matched_methods, {"downloadDynamic", "fetchRoot"})

        anc = sp.query_anchors(out, "retrofit_endpoint")
        anc_files = {a["rel_path"] for a in anc["anchors"]}
        self.assertFalse(any("JaxRsResource" in f or "JakartaHealthResource" in f for f in anc_files))
        self.assertEqual(anc["returned"], 2)

    def test_scan_full_line_no_boundary_false_positive_col_dedup_show_hit_and_preview_mask(self) -> None:
        bundle_dir = self.root / "r2_scan_regression"
        bundle_file = bundle_dir / "assets" / "app.bundle"
        bundle_file.parent.mkdir(parents=True, exist_ok=True)

        # 1. Construct a >25,000-char minified line that tests:
        #    a) No fake \b split at offset 4,000 (word-char prefix immediately before AKIA & suffix after LTAI)
        #    b) Long >300-char JWT straddling offset 4,000 is matched completely with exact col_start/col_end
        #    c) Two distinct AWS keys with identical masked display_match (AKIA************WXYZ) on same line
        #    d) Two distinct >160-char cleartext URLs sharing identical 140-char prefix on same line
        #    e) Non-secret endpoint flanked closely by Aliyun AK, AWS AK, and api_secret assignment
        jwt_hdr = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        jwt_pay = "eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAiLCJzY29wZSI6ImFkbWluIiwiZGF0YSI6\"".replace('"', "") + ("A" * 180)
        jwt_sig = "B" * 120
        long_jwt = f"{jwt_hdr}.{jwt_pay}.{jwt_sig}"
        self.assertGreater(len(long_jwt), 300)

        # Place fake glued tokens right around offset 4000 so legacy 4,000-char slicing would have caused false \b
        pad_1 = "a" * 3994
        glued_fake_aws = "PREFIXAKIA9876543210KLMNPQ"  # starts at 3994; AKIA starts at 4000 -> must NOT match
        pad_2 = ";" + ("b" * 100) + ";"
        jwt_part = f"const jwt='{long_jwt}';"
        pad_3 = "var p=0;" * 500  # 4,000 chars
        # Two distinct AWS keys masking to the EXACT same "AKIA************WXYZ"
        aws_k1 = "AKIA111111111111WXYZ"
        aws_k2 = "AKIA222222222222WXYZ"
        self.assertEqual(sp.mask_secret_value(aws_k1), sp.mask_secret_value(aws_k2))
        same_mask_part = f"const k1='{aws_k1}';const k2='{aws_k2}';"
        # Two distinct >160-char URLs sharing identical first 150 chars
        shared_url_prefix = "http://10.88.77.66:9090/v1/" + ("segment/" * 16)
        self.assertGreater(len(shared_url_prefix), 140)
        url_1 = shared_url_prefix + "alpha_endpoint"
        url_2 = shared_url_prefix + "beta_endpoint"
        same_prefix_urls = f"fetch('{url_1}');fetch('{url_2}');"
        pad_4 = "void(0);" * 1500  # 12,000 chars
        # Endpoint closely flanked by adjacent secrets (also tests clipped secret at preview edge)
        adj_aliyun = "LTAI5t8xN2pQ9kR4mW6vY3zA"
        adj_secret = "sk_live_RnSecret9876543210"
        adj_aws = "AKIA998877665544QRST"
        edge_aliyun = "LTAI7m6n5b4v3c2x1z9a8s7d"
        flanked = (
            f"const a='{adj_aliyun}';const api_secret='{adj_secret}';"
            f"fetch('http://10.44.55.66:8080/health');"
            f"const b='{adj_aws}';" + ("z" * 45) + f"const e='{edge_aliyun}';"
        )
        pad_5 = "nop();" * 800  # 4,800 chars

        line1 = (
            pad_1 + glued_fake_aws + pad_2 + jwt_part + pad_3
            + same_mask_part + same_prefix_urls + pad_4 + flanked + pad_5
        )
        line2 = "const shortA='AKIA333344445555ABCD';const shortB='LTAI9q8w7e6r5t4y3u2i1o0p';"
        self.assertGreater(len(line1), 20000)
        self.assertLessEqual(len(line2), sp.LINE_PREVIEW_MAX_LEN)
        bundle_file.write_text(line1 + "\n" + line2 + "\n", encoding="utf-8")

        out_r2 = self.root / "out_r2_scan"
        res = sp.run_scan(bundle_dir, out_r2, "secrets,endpoints")
        hits_doc = json.loads((out_r2 / "scan_hits.json").read_text(encoding="utf-8"))
        hits = hits_doc["hits"]

        # Every hit must persist exact col_start/col_end matching raw line slice
        lines = [line1, line2]
        for h in hits:
            self.assertIn("col_start", h)
            self.assertIn("col_end", h)
            self.assertIsInstance(h["col_start"], int)
            self.assertIsInstance(h["col_end"], int)
            self.assertGreaterEqual(h["col_start"], 0)
            self.assertGreater(h["col_end"], h["col_start"])
            self.assertLessEqual(h["col_end"], len(lines[h["line_no"] - 1]))

        # a) Glued token PREFIXAKIA... must NOT trigger SEC-AWS-AK
        glued_idx = line1.index("AKIA9876543210KLMNPQ")
        self.assertFalse(
            any(h["line_no"] == 1 and h["col_start"] == glued_idx for h in hits),
            "False word-boundary match occurred on glued token across offset 4000",
        )

        # b) Full >300-char JWT matched with exact span
        jwt_hits = [h for h in hits if h["rule_id"] == "SEC-JWT"]
        self.assertEqual(len(jwt_hits), 1)
        jwt_idx = line1.index(long_jwt)
        self.assertEqual(jwt_hits[0]["col_start"], jwt_idx)
        self.assertEqual(jwt_hits[0]["col_end"], jwt_idx + len(long_jwt))

        # c) Both AWS keys with identical masked display_match preserved via (file, line, rule, col_start, col_end)
        aws_line1_hits = [h for h in hits if h["rule_id"] == "SEC-AWS-AK" and h["line_no"] == 1]
        aws_cols = {(h["col_start"], h["col_end"]) for h in aws_line1_hits}
        self.assertIn((line1.index(aws_k1), line1.index(aws_k1) + len(aws_k1)), aws_cols)
        self.assertIn((line1.index(aws_k2), line1.index(aws_k2) + len(aws_k2)), aws_cols)

        # d) Both >160-char URLs with identical 140-char match_preview preserved
        ip_hits = [h for h in hits if h["rule_id"] == "EP-INTERNAL-IP" and h["line_no"] == 1]
        ip_cols = {(h["col_start"], h["col_end"]) for h in ip_hits}
        self.assertIn((line1.index(url_1), line1.index(url_1) + len(url_1)), ip_cols)
        self.assertIn((line1.index(url_2), line1.index(url_2) + len(url_2)), ip_cols)

        # --append must deduplicate cleanly on (file_key, line_no, rule_id, col_start, col_end)
        res_app = sp.run_scan(bundle_dir, out_r2, "secrets,endpoints", append=True)
        self.assertEqual(res_app["new_hits"], 0)
        self.assertEqual(res_app["total_hits"], res["total_hits"])

        # e) _build_line_preview masks ALL adjacent secrets on both long and short lines
        health_idx = line1.index("http://10.44.55.66:8080/health")
        health_hit = next(
            h for h in hits
            if h["rule_id"] == "EP-INTERNAL-IP" and h["col_start"] == health_idx
        )
        for raw_secret in (adj_aliyun, adj_secret, adj_aws, edge_aliyun, edge_aliyun[:10]):
            self.assertNotIn(raw_secret, health_hit["line_preview"])
        self.assertIn("http://10.44.55.66:8080/health", health_hit["line_preview"])

        line2_hits = [h for h in hits if h["line_no"] == 2]
        self.assertEqual(len(line2_hits), 2)
        for h2 in line2_hits:
            self.assertNotIn("AKIA333344445555ABCD", h2["line_preview"])
            self.assertNotIn("LTAI9q8w7e6r5t4y3u2i1o0p", h2["line_preview"])

        # f) --show-hit on >20,000-char minified line returns bounded char slice around col_start..col_end
        sl = sp.show_hit(out_r2, health_hit["hit_id"], context=2)
        self.assertEqual(sl["status"], "ok")
        self.assertTrue(sl["truncated"])
        self.assertEqual(sl["col_start"], health_idx)
        self.assertEqual(sl["col_end"], health_idx + len("http://10.44.55.66:8080/health"))
        self.assertIn("char_slice", sl)
        cs_info = sl["char_slice"]
        self.assertEqual(cs_info["line_len"], len(line1))
        self.assertEqual(cs_info["char_start"], health_idx - sp.HIT_SLICE_CHAR_CONTEXT)
        self.assertEqual(cs_info["char_end"], sl["col_end"] + sp.HIT_SLICE_CHAR_CONTEXT)
        hit_rendered = next(ln for ln in sl["lines"] if ln.startswith(">>>"))
        self.assertLess(len(hit_rendered), 1000)
        self.assertIn(f"[chars {cs_info['char_start']}..{cs_info['char_end']} of {len(line1)}, hit {sl['col_start']}..{sl['col_end']}]:", hit_rendered)
        self.assertIn("http://10.44.55.66:8080/health", hit_rendered)

        # CLI --show-hit must also produce bounded stdout (never dumps the >20KB line)
        cli_res = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "scan_patterns.py"), "--out", str(out_r2), "--show-hit", health_hit["hit_id"], "--context", "1"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
        self.assertLess(len(cli_res.stdout), 3000)

        # Also verify non-highlighted neighboring >20KB line is bounded when showing a short-line hit
        sl_short = sp.show_hit(out_r2, line2_hits[0]["hit_id"], context=1)
        for rendered_ln in sl_short["lines"]:
            self.assertLess(len(rendered_ln), sp.MAX_SHOW_LINE_LEN + 120)

    def test_retrofit_import_regex_linear_on_blank_lines_and_sqlite_init_cleanup(self) -> None:
        # 1. RETROFIT_IMPORT_RE must run in linear time on 50,000 blank lines (no ^\s* backtracking)
        blank_payload = ("\n" * 50000) + "public class Plain {}\n"
        t0 = time.perf_counter()
        self.assertIsNone(bi.RETROFIT_IMPORT_RE.search(blank_payload))
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5, f"RETROFIT_IMPORT_RE took too long ({elapsed:.3f}s)")

        self.assertIsNotNone(bi.RETROFIT_IMPORT_RE.search("    import retrofit2.http.GET;\n"))
        self.assertIsNotNone(bi.RETROFIT_IMPORT_RE.search("\timport static retrofit2.http.POST;\n"))

        # 2. init_sqlite closes connection BEFORE removing temporary DB when an error occurs post-connect
        real_connect = sqlite3.connect
        closed_events: List[str] = []

        class FailingInitConnection(sqlite3.Connection):
            def executescript(self, sql_script: str) -> sqlite3.Cursor:
                raise sqlite3.OperationalError("simulated schema init failure")

            def close(self) -> None:
                closed_events.append("closed")
                super().close()

        tmp_db = self.root / "fail_init.sqlite"
        with mock.patch("build_index.sqlite3.connect", side_effect=lambda *a, **kw: real_connect(*a, factory=FailingInitConnection, **kw)):
            with self.assertRaises(sqlite3.OperationalError):
                bi.init_sqlite(tmp_db)

        self.assertEqual(closed_events, ["closed"])
        self.assertFalse(tmp_db.exists(), "Temporary SQLite DB file leaked after init_sqlite failure")

        # Also verify build_index leaves zero .static_index.sqlite.*.tmp files behind on init failure
        fail_out = self.root / "fail_build_out"
        t, code = tp.triage_package(self.apk_path, fail_out)
        self.assertEqual(code, 0)
        closed_events.clear()
        with mock.patch("build_index.sqlite3.connect", side_effect=lambda *a, **kw: real_connect(*a, factory=FailingInitConnection, **kw)):
            with self.assertRaises(sqlite3.OperationalError):
                bi.build_index(fail_out / "triage.json", fail_out)
        self.assertEqual(closed_events, ["closed"])
        leftover_tmps = list(fail_out.glob(".static_index.sqlite.*.tmp"))
        self.assertEqual(leftover_tmps, [], f"Leftover temp SQLite files after build_index failure: {leftover_tmps}")


if __name__ == "__main__":
    unittest.main()
