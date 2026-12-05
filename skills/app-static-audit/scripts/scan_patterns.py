#!/usr/bin/env python3
"""
ARTEX APP Static Audit — Stage 2: Parameterized Scanner, Index Query,
Safe Slice Readback & State Board Manager (scan_patterns.py)

100% pure Python 3 standard library. Designed to eliminate built-in ARTEX
intercept false positives (never pass raw /delete, /clear, DROP TABLE, etc.
in tool_input; use preset names, Hxxxx hit IDs, and Fxxxx file IDs).

Four unified sub-modes:
  1. Parameterized Scan:
     --root <dir> [--root <dir2> ...] --out <out_dir> --rules all|secrets,endpoints,crypto,webview,storage,tls,ipc,sql,native [--append]
  2. Safe Slice Readback (hard cap 200 lines/call):
     --out <out_dir> --show-hit H0001 [--context 25]
     --out <out_dir> --show-file F0001 --start 1 --end 80
  3. SQLite Index & Queue Query:
     --out <out_dir> --query-anchors <kind|all> [--limit 50]
     --out <out_dir> --query-queue [--top 20] [--domain D5]
     --out <out_dir> --search-fts "<query>" [--limit 20]
  4. Persistent State Board & Finding Draft Management (anti-Compaction):
     --out <out_dir> --show-state
     --out <out_dir> --update-domain D1..D8 --status done|limited|in_progress|pending --summary "..."
     --out <out_dir> --add-finding <json_file_or_dash>
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sqlite3
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union


# ---------------------------------------------------------------------------
# Constants, UTF-8 I/O & Atomic JSON
# ---------------------------------------------------------------------------

MAX_SLICE_LINES = 200
MAX_SHOW_LINE_LEN = 1000
HIT_SLICE_CHAR_CONTEXT = 200
LINE_PREVIEW_MAX_LEN = 200
SECRET_MASK_CONTEXT_PAD = 1024
VALID_DOMAINS = frozenset({"D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8"})
VALID_STATUSES = frozenset({"pending", "in_progress", "done", "limited"})

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".java", ".kt", ".kts", ".smali", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".bundle", ".jsbundle",
        ".xml", ".json", ".plist", ".html", ".htm", ".properties", ".yml", ".yaml",
        ".gradle", ".c", ".h", ".cpp", ".cc", ".m", ".mm", ".swift", ".txt", ".cfg", ".ini",
    }
)

HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
HIT_ID_RE = re.compile(r"^H(\d+)$")


def _is_hermes_bytecode_file(path: Path) -> bool:
    """Return True if path begins with the Hermes HBC binary magic header."""
    try:
        with path.open("rb") as fh:
            return fh.read(len(HERMES_MAGIC)) == HERMES_MAGIC
    except OSError:
        return False


def _parse_hit_seq(hit_id: Any) -> int:
    m = HIT_ID_RE.match(str(hit_id or ""))
    return int(m.group(1)) if m else 0


def _path_key(path: Union[Path, str]) -> str:
    """Return a platform-appropriate canonical key (case-sensitive on POSIX, folded on Windows)."""
    return os.path.normcase(str(Path(path).resolve()))


def _normalize_root_dirs(root_dir: Union[Path, str, Sequence[Union[Path, str]]]) -> List[Path]:
    raw_items: List[Union[Path, str]]
    if isinstance(root_dir, (Path, str)):
        raw_items = [root_dir]
    else:
        raw_items = list(root_dir)
    if not raw_items:
        raise ValueError("At least one scan root is required")
    roots: List[Path] = []
    seen_keys: Set[str] = set()
    for item in raw_items:
        resolved = Path(item).resolve()
        if not resolved.is_dir():
            raise FileNotFoundError(f"Scan root not found: {resolved}")
        key = _path_key(resolved)
        if key not in seen_keys:
            seen_keys.add(key)
            roots.append(resolved)
    return roots

THIRD_PARTY_PATH_PREFIXES: Tuple[str, ...] = (
    "androidx/", "android/support/", "kotlin/", "kotlinx/", "java/", "javax/",
    "dalvik/", "sun/", "com/android/", "com/google/android/", "com/google/gson/",
    "com/google/protobuf/", "com/google/firebase/", "com/google/common/",
    "com/google/zxing/", "com/google/crypto/",
    "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "rx/", "org/apache/",
    "org/json/", "org/bouncycastle/", "org/spongycastle/", "org/slf4j/",
    "org/intellij/", "org/jetbrains/", "org/greenrobot/", "org/chromium/",
    "com/squareup/", "com/bumptech/glide/", "com/airbnb/lottie/",
    "com/facebook/react/", "com/facebook/fresco/", "com/facebook/soloader/",
    "com/facebook/yoga/", "io/flutter/", "io/netty/", "io/grpc/",
    "com/fasterxml/jackson/", "com/alibaba/fastjson/", "com/blankj/",
    "com/umeng/", "com/uc/crashsdk/", "com/efs/",
    "com/tencent/bugly/", "com/tencent/mm/opensdk/", "com/tencent/tbs/",
    "com/tencent/smtt/", "com/tencent/stat/", "com/tencent/tauth/",
    "com/tencent/connect/", "com/tencent/open/", "com/tencent/mars/",
    "com/tencent/wcdb/", "com/tencent/mmkv/", "com/tencent/qq/",
    "com/alipay/sdk/", "com/alipay/apmobilesecuritysdk/", "com/alipay/tscenter/",
    "com/taobao/accs/", "com/taobao/agoo/", "com/ut/mini/", "com/ut/device/",
    "com/alibaba/sdk/android/push/", "com/alibaba/mtl/", "com/ta/utdid2/",
    "cn/jpush/", "cn/jiguang/", "com/igexin/", "com/getui/",
    "com/baidu/location/", "com/baidu/mapapi/", "com/baidu/mobstat/",
    "com/baidu/lbsapi/", "com/amap/", "com/autonavi/",
    "com/huawei/hms/", "com/huawei/agconnect/", "com/hianalytics/",
    "com/xiaomi/mipush/", "com/xiaomi/push/", "com/meizu/cloud/pushsdk/",
    "com/heytap/msp/", "com/heytap/openid/", "com/vivo/push/",
    "com/bytedance/sdk/", "com/bytedance/embedapplog/", "com/ss/android/",
    "com/pgl/ssdk/", "com/kwad/sdk/", "com/qq/e/",
    "com/sensorsdata/", "com/growingio/", "com/qihoo360/",
    "com/sina/weibo/sdk/", "com/mob/", "com/bun/miitmdid/",
    "com/netease/nis/", "com/shuzilm/", "com/zx/sdk/",
)

NOISY_URL_DOMAINS: Tuple[str, ...] = (
    "schemas.android.com", "www.w3.org", "apache.org", "www.apache.org",
    "creativecommons.org", "xmlpull.org", "ns.adobe.com", "purl.org",
    "java.sun.com", "jcp.org", "mozilla.org", "opensource.org",
)

SECRET_PLACEHOLDER_MARKERS: Tuple[str, ...] = (
    "example", "placeholder", "your_", "your-", "changeme", "change_me",
    "replace_me", "dummy", "mock", "sample", "xxxx", "000000", "123456",
    "abcdef", "test_key", "test_secret", "fake_", "todo",
)


def configure_utf8_io() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _mask_secrets_in_span(line: str, span_start: int, span_end: int) -> str:
    """Return line[span_start:span_end] with all maskable secret/credential rules redacted."""
    if span_start >= span_end:
        return ""
    line_len = len(line)
    scan_start = max(0, span_start - SECRET_MASK_CONTEXT_PAD)
    scan_end = min(line_len, span_end + SECRET_MASK_CONTEXT_PAD)
    scan_text = line[scan_start:scan_end]

    replacements: List[Tuple[int, int, str]] = []
    for rule in _SECRET_MASK_RULES:
        sec_grp = rule.get("secret_group", 1)
        for sm in rule["regex"].finditer(scan_text):
            grp = sec_grp if (sm.lastindex and sec_grp <= sm.lastindex) else 0
            s_abs = scan_start + sm.start(grp)
            e_abs = scan_start + sm.end(grp)
            if e_abs <= span_start or s_abs >= span_end:
                continue
            val = sm.group(grp)
            if s_abs >= span_start and e_abs <= span_end:
                rep = mask_secret_value(val)
            else:
                rep = "***"
            replacements.append((max(s_abs, span_start), min(e_abs, span_end), rep))

    if not replacements:
        return line[span_start:span_end]

    replacements.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    out: List[str] = []
    cursor = span_start
    for s_pos, e_pos, rep in replacements:
        if s_pos < cursor:
            if e_pos <= cursor:
                continue
            out.append("***")
            cursor = e_pos
            continue
        if s_pos > cursor:
            out.append(line[cursor:s_pos])
        out.append(rep)
        cursor = e_pos
    if cursor < span_end:
        out.append(line[cursor:span_end])
    return "".join(out)


def _build_line_preview(
    line: str,
    col_start: int,
    col_end: int,
    matched_val: str,
    display_match: str,
    mask: bool,
) -> str:
    """Build a compact <=200-char preview centered on col_start..col_end with all secret rules masked."""
    line_len = len(line)
    if line_len <= LINE_PREVIEW_MAX_LEN:
        raw = _mask_secrets_in_span(line, 0, line_len).strip()
        if mask and matched_val and matched_val in raw:
            raw = raw.replace(matched_val, display_match)
        return raw[:LINE_PREVIEW_MAX_LEN]

    safe_match = _mask_secrets_in_span(line, col_start, col_end)
    if mask and matched_val and matched_val in safe_match:
        safe_match = safe_match.replace(matched_val, display_match)
    if len(safe_match) > LINE_PREVIEW_MAX_LEN - 6:
        safe_match = safe_match[: LINE_PREVIEW_MAX_LEN - 6]

    budget = max(0, LINE_PREVIEW_MAX_LEN - len(safe_match) - 6)
    before_budget = budget // 2
    after_budget = budget - before_budget

    left_start = max(0, col_start - before_budget)
    right_end = min(line_len, col_end + after_budget)
    left_ctx = _mask_secrets_in_span(line, left_start, col_start)
    right_ctx = _mask_secrets_in_span(line, col_end, right_end)
    if mask and matched_val:
        if matched_val in left_ctx:
            left_ctx = left_ctx.replace(matched_val, display_match)
        if matched_val in right_ctx:
            right_ctx = right_ctx.replace(matched_val, display_match)

    prefix = "..." if left_start > 0 else ""
    suffix = "..." if right_end < line_len else ""
    preview = f"{prefix}{left_ctx}{safe_match}{right_ctx}{suffix}".strip()
    if len(preview) > LINE_PREVIEW_MAX_LEN:
        preview = preview[:LINE_PREVIEW_MAX_LEN]
    return preview


def is_third_party_path(rel_path: str, app_package: str = "") -> bool:
    norm = rel_path.replace("\\", "/").lstrip("/")
    stripped = re.sub(
        r"^(?:sources|resources|smali(?:_classes\d+)?|src/main/(?:java|kotlin)|java|kotlin)/",
        "",
        norm,
    )
    if app_package:
        app_prefix = app_package.replace(".", "/").rstrip("/") + "/"
        if stripped.startswith(app_prefix) or norm.startswith(app_prefix):
            return False
    low = stripped.lower()
    for pref in THIRD_PARTY_PATH_PREFIXES:
        if low.startswith(pref):
            return True
    if "/node_modules/" in f"/{low}":
        return True
    return False


def mask_secret_value(val: str) -> str:
    """Mask secret literals so summaries never leak full live credentials."""
    s = val.strip()
    if len(s) <= 8:
        return "***"
    if len(s) <= 14:
        return f"{s[:3]}{'*' * (len(s) - 5)}{s[-2:]}"
    return f"{s[:4]}{'*' * min(12, len(s) - 8)}{s[-4:]}"


def _looks_like_placeholder(val: str) -> bool:
    low = val.lower()
    if any(m in low for m in SECRET_PLACEHOLDER_MARKERS):
        return True
    if len(set(low)) <= 2:
        return True
    return False


# ---------------------------------------------------------------------------
# High-Precision Built-In Rule Presets
# ---------------------------------------------------------------------------

RULE_PRESETS: Dict[str, List[Dict[str, Any]]] = {
    "secrets": [
        {
            "rule_id": "SEC-AWS-AK",
            "domain": "D8",
            "severity": "high",
            "regex": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
            "mask": True,
            "desc": "Potential AWS Access Key ID",
        },
        {
            "rule_id": "SEC-ALIYUN-AK",
            "domain": "D8",
            "severity": "high",
            "regex": re.compile(r"\b(LTAI[0-9A-Za-z]{12,24})\b"),
            "mask": True,
            "desc": "Potential Aliyun AccessKey ID",
        },
        {
            "rule_id": "SEC-TENCENT-AK",
            "domain": "D8",
            "severity": "high",
            "regex": re.compile(r"\b(AKID[0-9A-Za-z]{20,36})\b"),
            "mask": True,
            "desc": "Potential Tencent Cloud SecretId",
        },
        {
            "rule_id": "SEC-PRIVATE-KEY",
            "domain": "D8",
            "severity": "critical",
            "regex": re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
            "mask": False,
            "desc": "Embedded PEM Private Key header",
        },
        {
            "rule_id": "SEC-WEBHOOK",
            "domain": "D8",
            "severity": "high",
            "regex": re.compile(
                r"(https?://(?:oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9_-]{20,}|"
                r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9_-]{16,}|"
                r"open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9_-]{16,}|"
                r"hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+))"
            ),
            "mask": True,
            "desc": "Hardcoded enterprise bot webhook token",
        },
        {
            "rule_id": "SEC-JWT",
            "domain": "D8",
            "severity": "medium",
            "regex": re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
            "mask": True,
            "desc": "Hardcoded JWT token literal",
        },
        {
            "rule_id": "SEC-ASSIGNMENT",
            "domain": "D8",
            "severity": "high",
            "regex": re.compile(
                r"(?i)\b(?:api_?secret|access_?key_?secret|access_?secret|app_?secret|"
                r"secret_?key|aes_?key|des_?key|encrypt_?key|private_?key|client_?secret|"
                r"jwt_?secret|signing_?key|db_?password|admin_?password)\s*[:=]\s*[\"']([^\"'\s]{8,128})[\"']"
            ),
            "mask": True,
            "secret_group": 1,
            "desc": "Hardcoded secret/credential assignment",
        },
    ],
    "endpoints": [
        {
            "rule_id": "EP-CLEARTEXT-URL",
            "domain": "D4",
            "severity": "medium",
            "regex": re.compile(r"(http://[A-Za-z0-9._-]+(?::\d+)?(?:/[^\s\"'<>]*)?)"),
            "mask": False,
            "desc": "Cleartext HTTP endpoint literal",
        },
        {
            "rule_id": "EP-INTERNAL-IP",
            "domain": "D3",
            "severity": "medium",
            "regex": re.compile(
                r"(https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
                r"192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/[^\s\"'<>]*)?)"
            ),
            "mask": False,
            "desc": "Internal RFC1918 endpoint literal",
        },
        {
            "rule_id": "EP-RETROFIT",
            "domain": "D3",
            "severity": "info",
            "regex": re.compile(r"(@(?:GET|POST|PUT|DELETE|PATCH|HTTP)\s*\([^)]*\))"),
            "mask": False,
            "desc": "Retrofit HTTP API endpoint annotation",
        },
        {
            "rule_id": "EP-SENSITIVE-ROUTE",
            "domain": "D3",
            "severity": "medium",
            "regex": re.compile(
                r"([\"'](?:/api(?:/v\d+)?)?/(?:admin|debug|actuator|swagger|graphql|internal|test|console)[^\"'\s]*[\"'])"
            ),
            "mask": False,
            "desc": "Sensitive/internal API route literal",
        },
    ],
    "crypto": [
        {
            "rule_id": "CRY-WEAK-CIPHER",
            "domain": "D2",
            "severity": "high",
            "regex": re.compile(
                r"(Cipher\.getInstance\s*\(\s*\"(?:AES(?:/ECB(?:/[^\"]*)?)?|DES(?:/[^\"]*)?|DESede(?:/[^\"]*)?|RC4|Blowfish)\")"
            ),
            "mask": False,
            "desc": "Weak cipher or ECB mode",
        },
        {
            "rule_id": "CRY-STATIC-IV",
            "domain": "D2",
            "severity": "medium",
            "regex": re.compile(
                r"(new\s+IvParameterSpec\s*\(\s*(?:\"[^\"]+\"\.getBytes|new\s+byte\[\]\s*\{))"
            ),
            "mask": False,
            "desc": "Static/hardcoded IV in IvParameterSpec",
        },
        {
            "rule_id": "CRY-HARDCODED-KEYSPEC",
            "domain": "D2",
            "severity": "high",
            "regex": re.compile(
                r"(new\s+SecretKeySpec\s*\(\s*(?:\"[^\"]+\"\.getBytes|new\s+byte\[\]\s*\{))"
            ),
            "mask": False,
            "desc": "Hardcoded key bytes passed to SecretKeySpec",
        },
        {
            "rule_id": "CRY-WEAK-HASH",
            "domain": "D2",
            "severity": "low",
            "regex": re.compile(r"(MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\")"),
            "mask": False,
            "desc": "Weak cryptographic hash (MD5/SHA-1)",
        },
        {
            "rule_id": "CRY-STATIC-SEED",
            "domain": "D2",
            "severity": "medium",
            "regex": re.compile(r"(SecureRandom\b[^;\n]*\.setSeed\s*\()"),
            "mask": False,
            "desc": "Predictable SecureRandom.setSeed usage",
        },
    ],
    "webview": [
        {
            "rule_id": "WV-JSBRIDGE",
            "domain": "D5",
            "severity": "high",
            "regex": re.compile(r"(addJavascriptInterface\s*\(|@JavascriptInterface\b)"),
            "mask": False,
            "desc": "WebView JavaScript bridge exposure",
        },
        {
            "rule_id": "WV-FILE-ACCESS",
            "domain": "D5",
            "severity": "high",
            "regex": re.compile(
                r"(setAllowFileAccessFromFileURLs\s*\(\s*true|"
                r"setAllowUniversalAccessFromFileURLs\s*\(\s*true|"
                r"setAllowFileAccess\s*\(\s*true)"
            ),
            "mask": False,
            "desc": "Insecure WebView file:// access enabled",
        },
        {
            "rule_id": "WV-DEBUGGING",
            "domain": "D5",
            "severity": "medium",
            "regex": re.compile(r"(setWebContentsDebuggingEnabled\s*\(\s*true)"),
            "mask": False,
            "desc": "WebView remote debugging enabled",
        },
        {
            "rule_id": "WV-JS-EXEC",
            "domain": "D5",
            "severity": "medium",
            "regex": re.compile(r"(setJavaScriptEnabled\s*\(\s*true|loadUrl\s*\([^)]*javascript:|evaluateJavascript\s*\()"),
            "mask": False,
            "desc": "WebView JavaScript execution sink",
        },
    ],
    "storage": [
        {
            "rule_id": "STR-WORLD-MODE",
            "domain": "D1",
            "severity": "high",
            "regex": re.compile(r"\b(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE)\b"),
            "mask": False,
            "desc": "World-readable/writable file mode",
        },
        {
            "rule_id": "STR-EXTERNAL",
            "domain": "D1",
            "severity": "medium",
            "regex": re.compile(r"(Environment\.getExternalStorageDirectory\s*\(|getExternalFilesDir\s*\()"),
            "mask": False,
            "desc": "External storage access (check for sensitive data writes)",
        },
        {
            "rule_id": "STR-SENSITIVE-LOG",
            "domain": "D1",
            "severity": "medium",
            "regex": re.compile(
                r"(?i)(Log\.[dvie]\s*\([^;\n]*(?:token|password|passwd|secret|cookie|session|auth|privatekey))"
            ),
            "mask": False,
            "desc": "Potential sensitive credential logged via android.util.Log",
        },
        {
            "rule_id": "STR-SENSITIVE-PREFS",
            "domain": "D1",
            "severity": "medium",
            "regex": re.compile(
                r"(?i)(putString\s*\(\s*\"[^\"]*(?:token|password|passwd|secret|session|auth|key)[^\"]*\")"
            ),
            "mask": False,
            "desc": "Sensitive key persisted to SharedPreferences",
        },
        {
            "rule_id": "STR-FILEPROVIDER-ROOT",
            "domain": "D5",
            "severity": "high",
            "regex": re.compile(r"(<root-path\b|<(?:external-path|files-path|cache-path)[^>]*path\s*=\s*\"(?:/|\.|)\")"),
            "mask": False,
            "desc": "Over-broad FileProvider path exposure",
        },
    ],
    "tls": [
        {
            "rule_id": "TLS-TRUST-MANAGER",
            "domain": "D4",
            "severity": "high",
            "regex": re.compile(r"(\bimplements\s+[^{]*X509TrustManager\b|\bextends\s+X509ExtendedTrustManager\b|\bcheckServerTrusted\s*\()"),
            "mask": False,
            "desc": "Custom X509TrustManager implementation",
        },
        {
            "rule_id": "TLS-SSL-PROCEED",
            "domain": "D4",
            "severity": "high",
            "regex": re.compile(r"(\bonReceivedSslError\s*\(|\bhandler\.proceed\s*\(|\bSslErrorHandler\b[^;\n]*\.proceed\s*\()"),
            "mask": False,
            "desc": "WebView onReceivedSslError handler.proceed() SSL bypass",
        },
        {
            "rule_id": "TLS-HOSTNAME-VERIFIER",
            "domain": "D4",
            "severity": "high",
            "regex": re.compile(r"(\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bimplements\s+[^{]*HostnameVerifier\b|\bsetHostnameVerifier\s*\()"),
            "mask": False,
            "desc": "Custom/permissive HostnameVerifier",
        },
    ],
    "ipc": [
        {
            "rule_id": "IPC-INTENT-INPUT",
            "domain": "D5",
            "severity": "medium",
            "regex": re.compile(r"(getIntent\s*\(\)\.(?:getStringExtra|getParcelableExtra|getData|getExtras)\s*\()"),
            "mask": False,
            "desc": "Untrusted Intent data intake",
        },
        {
            "rule_id": "IPC-PENDING-INTENT",
            "domain": "D5",
            "severity": "medium",
            "regex": re.compile(r"(PendingIntent\.get(?:Activity|Service|Broadcast)\s*\([^;\n]*(?:FLAG_MUTABLE|new\s+Intent\s*\(\s*\)))"),
            "mask": False,
            "desc": "Potentially mutable/implicit PendingIntent",
        },
        {
            "rule_id": "IPC-PROVIDER-FILE",
            "domain": "D5",
            "severity": "high",
            "regex": re.compile(r"(public\s+ParcelFileDescriptor\s+openFile\s*\(|ParcelFileDescriptor\.open\s*\()"),
            "mask": False,
            "desc": "ContentProvider file descriptor handler (check path traversal)",
        },
        {
            "rule_id": "IPC-REDIRECT",
            "domain": "D5",
            "severity": "high",
            "regex": re.compile(r"(startActivity\s*\(\s*(?:\(Intent\)|.*Extra|.*Parcelable))"),
            "mask": False,
            "desc": "Potential Intent redirection via startActivity",
        },
    ],
    "sql": [
        {
            "rule_id": "SQL-RAW-CONCAT",
            "domain": "D6",
            "severity": "high",
            "regex": re.compile(r"((?:rawQuery|execSQL)\s*\([^;\n]*\+)"),
            "mask": False,
            "desc": "SQLite rawQuery/execSQL string concatenation (SQLi candidate)",
        },
        {
            "rule_id": "SQL-DYN-QUERY",
            "domain": "D6",
            "severity": "medium",
            "regex": re.compile(
                r"(?i)((?:SELECT\s+[^\"'\n]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\s+[^\"'\n]*[\"']\s*\+)"
            ),
            "mask": False,
            "desc": "Dynamic SQL statement built via string concatenation",
        },
    ],
    "native": [
        {
            "rule_id": "NAT-LOAD-LIB",
            "domain": "D7",
            "severity": "info",
            "regex": re.compile(r"(System\.loadLibrary\s*\(\s*\"[^\"]+\"\s*\)|System\.load\s*\()"),
            "mask": False,
            "desc": "Native shared library load point",
        },
        {
            "rule_id": "NAT-JNI-DECL",
            "domain": "D7",
            "severity": "info",
            "regex": re.compile(r"(\b(?:public|private|protected)\s+(?:static\s+)?native\s+[\w<>\[\], ?]+\s+\w+\s*\()"),
            "mask": False,
            "desc": "JNI native method declaration",
        },
        {
            "rule_id": "NAT-DEX-LOADER",
            "domain": "D6",
            "severity": "high",
            "regex": re.compile(r"(\b(?:DexClassLoader|InMemoryDexClassLoader|PathClassLoader)\s*\()"),
            "mask": False,
            "desc": "Dynamic DEX/class loading",
        },
        {
            "rule_id": "NAT-CMD-EXEC",
            "domain": "D6",
            "severity": "high",
            "regex": re.compile(r"(Runtime\.getRuntime\s*\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\()"),
            "mask": False,
            "desc": "OS command execution sink",
        },
    ],
}

ALL_PRESET_NAMES = tuple(RULE_PRESETS.keys())
_SECRET_MASK_RULES: Tuple[Dict[str, Any], ...] = tuple(
    rule
    for rules in RULE_PRESETS.values()
    for rule in rules
    if rule.get("mask")
)


# ---------------------------------------------------------------------------
# File Index Helpers
# ---------------------------------------------------------------------------

def _load_file_index(out_dir: Path) -> Dict[str, Any]:
    p = out_dir / "file_index.json"
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"schema_version": 1, "out_dir": str(out_dir.resolve()), "next_id": 1, "files": {}}


def _load_app_package(out_dir: Path) -> str:
    tp = out_dir / "triage.json"
    if not tp.is_file():
        return ""
    try:
        triage = json.loads(tp.read_text(encoding="utf-8"))
        if isinstance(triage.get("android"), dict):
            return (triage["android"].get("manifest") or {}).get("package", "") or ""
        if isinstance(triage.get("ios"), dict):
            return triage["ios"].get("bundle_id", "") or ""
        if isinstance(triage.get("harmony"), dict):
            return triage["harmony"].get("bundle_name", "") or ""
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Mode 1: Parameterized Scanning
# ---------------------------------------------------------------------------

def run_scan(
    root_dir: Union[Path, str, Sequence[Union[Path, str]]],
    out_dir: Path,
    rules_spec: str,
    *,
    include_third_party: bool = False,
    max_hits: int = 500,
    append: bool = False,
) -> Dict[str, Any]:
    root_dirs = _normalize_root_dirs(root_dir)
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Parse rule presets
    requested = [r.strip().lower() for r in rules_spec.split(",") if r.strip()]
    if not requested or "all" in requested:
        active_presets = list(ALL_PRESET_NAMES)
    else:
        unknown = [r for r in requested if r not in RULE_PRESETS]
        if unknown:
            raise ValueError(f"Unknown rule preset(s): {', '.join(unknown)}. Valid: all, {', '.join(ALL_PRESET_NAMES)}")
        active_presets = requested

    active_rules: List[Tuple[str, Dict[str, Any]]] = []
    for preset in active_presets:
        for rule in RULE_PRESETS[preset]:
            active_rules.append((preset, rule))

    app_package = _load_app_package(out_dir)
    fidx_doc = _load_file_index(out_dir)
    files_by_id: Dict[str, Dict[str, Any]] = fidx_doc.get("files", {})
    abs_to_fid: Dict[str, str] = {
        _path_key(v["abs_path"]): fid
        for fid, v in files_by_id.items()
        if v.get("abs_path")
    }
    next_id = int(fidx_doc.get("next_id", len(files_by_id) + 1))

    def _ensure_file_id(abs_p: Path, rel_p: str, is_tp: bool, size: int) -> str:
        nonlocal next_id
        resolved_p = abs_p.resolve()
        key = _path_key(resolved_p)
        if key in abs_to_fid:
            return abs_to_fid[key]
        fid = f"F{next_id:04d}"
        next_id += 1
        files_by_id[fid] = {
            "file_id": fid,
            "rel_path": rel_p,
            "abs_path": str(resolved_p),
            "origin": "scanned",
            "size": size,
            "kind": abs_p.suffix.lstrip(".") or "text",
            "is_third_party": is_tp,
        }
        abs_to_fid[key] = fid
        return fid

    hits_path = out_dir / "scan_hits.json"
    existing_hits: List[Dict[str, Any]] = []
    existing_roots: List[str] = []
    existing_presets: List[str] = []
    prev_scanned_files = 0
    prev_skipped_tp = 0
    prev_truncated = False

    if append and hits_path.is_file():
        prev_doc = json.loads(hits_path.read_text(encoding="utf-8"))
        existing_hits = list(prev_doc.get("hits") or [])
        prev_roots_raw = prev_doc.get("scan_roots")
        if isinstance(prev_roots_raw, list) and prev_roots_raw:
            existing_roots = [str(r) for r in prev_roots_raw if r]
        elif prev_doc.get("scan_root"):
            existing_roots = [str(prev_doc["scan_root"])]
        existing_presets = [str(p) for p in (prev_doc.get("presets") or []) if p]
        prev_scanned_files = int(prev_doc.get("scanned_files") or 0)
        prev_skipped_tp = int(prev_doc.get("skipped_third_party_files") or 0)
        prev_truncated = bool(prev_doc.get("truncated", False))

    hits: List[Dict[str, Any]] = list(existing_hits)
    new_hits: List[Dict[str, Any]] = []
    seen_hit_keys: Set[Tuple[str, int, str, int, int]] = set()
    legacy_seen_keys: Set[Tuple[str, int, str, str]] = set()
    max_hit_num = 0
    for h in hits:
        max_hit_num = max(max_hit_num, _parse_hit_seq(h.get("hit_id")))
        abs_h = h.get("abs_path")
        if not abs_h:
            continue
        file_key = _path_key(abs_h)
        ln_h = int(h.get("line_no") or 0)
        rid_h = str(h.get("rule_id") or "")
        if h.get("col_start") is not None and h.get("col_end") is not None:
            seen_hit_keys.add(
                (file_key, ln_h, rid_h, int(h["col_start"]), int(h["col_end"]))
            )
        else:
            legacy_seen_keys.add(
                (file_key, ln_h, rid_h, str(h.get("match_preview") or ""))
            )
    next_hit_num = max(max_hit_num, len(hits)) + 1

    scanned_files = 0
    skipped_third_party = 0
    truncated = False
    seen_file_keys: Set[str] = set()

    for cur_root in root_dirs:
        if truncated:
            break
        for dirpath, dirnames, filenames in os.walk(cur_root):
            dirnames[:] = sorted(
                d for d in dirnames if d not in (".git", "__pycache__", "node_modules", ".gradle", "build")
            )
            for fn in sorted(filenames):
                if len(new_hits) >= max_hits:
                    truncated = True
                    break
                abs_p = Path(dirpath) / fn
                ext = abs_p.suffix.lower()
                if ext not in SCANNABLE_EXTENSIONS:
                    continue
                if ext in (".bundle", ".jsbundle") and _is_hermes_bytecode_file(abs_p):
                    continue
                abs_resolved = abs_p.resolve()
                abs_key = _path_key(abs_resolved)
                if abs_key in seen_file_keys:
                    continue
                seen_file_keys.add(abs_key)
                try:
                    sz = abs_p.stat().st_size
                except OSError:
                    continue
                if sz == 0 or sz > 10 * 1024 * 1024:
                    continue
                rel_p = abs_p.relative_to(cur_root).as_posix()
                is_tp = is_third_party_path(rel_p, app_package=app_package)
                if is_tp and not include_third_party:
                    skipped_third_party += 1
                    continue

                try:
                    text = abs_p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                scanned_files += 1
                fid: Optional[str] = None

                for line_no, line in enumerate(text.splitlines(), start=1):
                    if len(new_hits) >= max_hits:
                        truncated = True
                        break
                    if not line or line.isspace():
                        continue
                    for preset, rule in active_rules:
                        if len(new_hits) >= max_hits:
                            truncated = True
                            break
                        for m in rule["regex"].finditer(line):
                            matched_val = m.group(rule.get("secret_group", 1)) if m.lastindex else m.group(0)
                            # Filter noisy URLs for endpoint rules
                            if preset == "endpoints" and any(dom in matched_val.lower() for dom in NOISY_URL_DOMAINS):
                                continue
                            # Filter obvious placeholders for secret rules
                            if preset == "secrets" and rule.get("mask") and _looks_like_placeholder(matched_val):
                                continue

                            display_match = mask_secret_value(matched_val) if rule.get("mask") else matched_val[:140]
                            col_start = m.start()
                            col_end = m.end()
                            hit_key = (abs_key, line_no, rule["rule_id"], col_start, col_end)
                            if hit_key in seen_hit_keys:
                                continue
                            if legacy_seen_keys and (abs_key, line_no, rule["rule_id"], display_match) in legacy_seen_keys:
                                continue
                            seen_hit_keys.add(hit_key)

                            if fid is None:
                                fid = _ensure_file_id(abs_p, rel_p, is_tp, sz)

                            preview = _build_line_preview(
                                line=line,
                                col_start=col_start,
                                col_end=col_end,
                                matched_val=matched_val,
                                display_match=display_match,
                                mask=bool(rule.get("mask")),
                            )

                            hid = f"H{next_hit_num:04d}"
                            next_hit_num += 1
                            rec = {
                                "hit_id": hid,
                                "preset": preset,
                                "rule_id": rule["rule_id"],
                                "domain": rule["domain"],
                                "severity": rule["severity"],
                                "desc": rule["desc"],
                                "file_id": fid,
                                "rel_path": rel_p,
                                "abs_path": str(abs_resolved),
                                "line_no": line_no,
                                "col_start": col_start,
                                "col_end": col_end,
                                "match_preview": display_match,
                                "line_preview": preview,
                            }
                            hits.append(rec)
                            new_hits.append(rec)
                            if len(new_hits) >= max_hits:
                                truncated = True
                                break
                    if truncated:
                        break
            if truncated:
                break

    all_scan_roots: List[str] = []
    seen_root_keys: Set[str] = set()
    for r_str in existing_roots + [str(r) for r in root_dirs]:
        rk = os.path.normcase(r_str)
        if rk not in seen_root_keys:
            seen_root_keys.add(rk)
            all_scan_roots.append(r_str)

    merged_presets: List[str] = []
    for p_name in existing_presets + active_presets:
        if p_name not in merged_presets:
            merged_presets.append(p_name)

    by_preset: Counter[str] = Counter(str(h.get("preset", "")) for h in hits)
    by_rule: Counter[str] = Counter(str(h.get("rule_id", "")) for h in hits)
    total_scanned_files = prev_scanned_files + scanned_files
    total_skipped_tp = prev_skipped_tp + skipped_third_party
    total_truncated = bool(prev_truncated or truncated)

    # Persist updated file_index.json & scan_hits.json
    fidx_doc["next_id"] = next_id
    fidx_doc["files"] = files_by_id
    fidx_doc.setdefault("scan_roots", [])
    existing_fidx_roots = {os.path.normcase(str(x)) for x in fidx_doc["scan_roots"]}
    for r in root_dirs:
        r_str = str(r)
        if os.path.normcase(r_str) not in existing_fidx_roots:
            fidx_doc["scan_roots"].append(r_str)
            existing_fidx_roots.add(os.path.normcase(r_str))
    atomic_write_json(out_dir / "file_index.json", fidx_doc)

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    hits_doc = {
        "schema_version": 1,
        "generated_at": now_iso,
        "scan_root": all_scan_roots[0],
        "scan_roots": all_scan_roots,
        "presets": merged_presets,
        "scanned_files": total_scanned_files,
        "skipped_third_party_files": total_skipped_tp,
        "truncated": total_truncated,
        "total_hits": len(hits),
        "by_preset": dict(by_preset),
        "by_rule": dict(by_rule),
        "hits": hits,
    }
    atomic_write_json(hits_path, hits_doc)

    sample_source = new_hits if (append and new_hits) else hits
    return {
        "status": "ok",
        "scan_root": all_scan_roots[0],
        "scan_roots": all_scan_roots,
        "appended": append,
        "new_hits": len(new_hits),
        "presets": merged_presets,
        "scanned_files": total_scanned_files,
        "skipped_third_party_files": total_skipped_tp,
        "total_hits": len(hits),
        "truncated": total_truncated,
        "by_preset": dict(by_preset),
        "by_rule": dict(by_rule),
        "sample_hits": [
            {
                "hit_id": h["hit_id"],
                "rule_id": h["rule_id"],
                "severity": h["severity"],
                "file_id": h["file_id"],
                "line_no": h["line_no"],
                "match_preview": h["match_preview"],
            }
            for h in sample_source[:25]
        ],
        "scan_hits_json": str(hits_path),
    }


# ---------------------------------------------------------------------------
# Mode 2: Safe Slice Readback (Anti-Intercept)
# ---------------------------------------------------------------------------

def _read_file_slice(
    abs_path: Path,
    start_line: int,
    end_line: int,
    highlight_line: Optional[int] = None,
    highlight_col_start: Optional[int] = None,
    highlight_col_end: Optional[int] = None,
) -> Dict[str, Any]:
    if not abs_path.is_file():
        raise FileNotFoundError(f"Indexed file not found on disk: {abs_path}")

    lines = abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    s = max(1, start_line)
    e = min(total, max(s, end_line)) if total > 0 else 0
    truncated = False
    if e >= s and (e - s + 1) > MAX_SLICE_LINES:
        e = s + MAX_SLICE_LINES - 1
        truncated = True

    rendered: List[str] = []
    char_slice_info: Optional[Dict[str, int]] = None
    line_char_truncated = False
    for ln in range(s, e + 1):
        marker = ">>>" if highlight_line == ln else "   "
        raw_line = lines[ln - 1]
        line_len = len(raw_line)
        if line_len > MAX_SHOW_LINE_LEN:
            line_char_truncated = True
            if highlight_line == ln and highlight_col_start is not None:
                cs = max(0, min(int(highlight_col_start), line_len))
                ce = max(cs, min(int(highlight_col_end if highlight_col_end is not None else cs), line_len))
                c_start = max(0, cs - HIT_SLICE_CHAR_CONTEXT)
                c_end = min(line_len, ce + HIT_SLICE_CHAR_CONTEXT)
                if c_end - c_start > MAX_SHOW_LINE_LEN:
                    c_end = min(line_len, c_start + MAX_SHOW_LINE_LEN)
                seg = raw_line[c_start:c_end]
                prefix = "..." if c_start > 0 else ""
                suffix = "..." if c_end < line_len else ""
                char_slice_info = {
                    "line_no": ln,
                    "line_len": line_len,
                    "char_start": c_start,
                    "char_end": c_end,
                    "col_start": cs,
                    "col_end": ce,
                }
                rendered.append(
                    f"{marker} L{ln:04d} [chars {c_start}..{c_end} of {line_len}, hit {cs}..{ce}]: "
                    f"{prefix}{seg}{suffix}"
                )
            else:
                c_end = MAX_SHOW_LINE_LEN
                seg = raw_line[:c_end]
                rendered.append(
                    f"{marker} L{ln:04d} [chars 0..{c_end} of {line_len}]: {seg}..."
                )
        else:
            rendered.append(f"{marker} L{ln:04d}: {raw_line}")

    res: Dict[str, Any] = {
        "line_start": s,
        "line_end": e,
        "total_lines": total,
        "truncated": truncated or line_char_truncated,
        "lines": rendered,
    }
    if char_slice_info is not None:
        res["char_slice"] = char_slice_info
    return res


def show_hit(out_dir: Path, hit_id: str, context: int = 25) -> Dict[str, Any]:
    hits_path = out_dir / "scan_hits.json"
    if not hits_path.is_file():
        raise FileNotFoundError(f"scan_hits.json not found in {out_dir}")
    hits_doc = json.loads(hits_path.read_text(encoding="utf-8"))
    target = next((h for h in hits_doc.get("hits", []) if h.get("hit_id") == hit_id), None)
    if not target:
        raise KeyError(f"Hit ID not found: {hit_id}")

    ctx = max(0, min(context, (MAX_SLICE_LINES - 1) // 2))
    ln = int(target["line_no"])
    col_start = target.get("col_start")
    col_end = target.get("col_end")
    sl = _read_file_slice(
        Path(target["abs_path"]),
        ln - ctx,
        ln + ctx,
        highlight_line=ln,
        highlight_col_start=int(col_start) if col_start is not None else None,
        highlight_col_end=int(col_end) if col_end is not None else None,
    )
    out: Dict[str, Any] = {
        "status": "ok",
        "hit_id": hit_id,
        "rule_id": target["rule_id"],
        "domain": target["domain"],
        "severity": target["severity"],
        "file_id": target["file_id"],
        "rel_path": target["rel_path"],
        "hit_line": ln,
        **sl,
    }
    if col_start is not None:
        out["col_start"] = int(col_start)
    if col_end is not None:
        out["col_end"] = int(col_end)
    return out


def show_file(out_dir: Path, file_id: str, start: int = 1, end: int = 100) -> Dict[str, Any]:
    fidx_doc = _load_file_index(out_dir)
    rec = (fidx_doc.get("files") or {}).get(file_id)
    if not rec:
        raise KeyError(f"File ID not found in file_index.json: {file_id}")
    sl = _read_file_slice(Path(rec["abs_path"]), start, end)
    return {
        "status": "ok",
        "file_id": file_id,
        "rel_path": rec["rel_path"],
        "kind": rec.get("kind"),
        "is_third_party": rec.get("is_third_party", False),
        **sl,
    }


# ---------------------------------------------------------------------------
# Mode 3: SQLite Index & Audit Queue Query
# ---------------------------------------------------------------------------

def query_anchors(out_dir: Path, kind: str, limit: int = 50) -> Dict[str, Any]:
    db_path = out_dir / "static_index.sqlite"
    if not db_path.is_file():
        raise FileNotFoundError(f"static_index.sqlite not found in {out_dir}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        if kind.lower() == "all":
            rows = conn.execute(
                "SELECT anchor_id, file_id, rel_path, kind, domain, symbol, detail, line_no "
                "FROM anchors ORDER BY domain, kind, file_id, line_no LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT anchor_id, file_id, rel_path, kind, domain, symbol, detail, line_no "
                "FROM anchors WHERE kind = ? ORDER BY file_id, line_no LIMIT ?",
                (kind, limit),
            ).fetchall()
        counts = dict(
            conn.execute("SELECT kind, COUNT(*) FROM anchors GROUP BY kind").fetchall()
        )
    finally:
        conn.close()
    return {
        "status": "ok",
        "filter_kind": kind,
        "returned": len(rows),
        "available_kinds": counts,
        "anchors": [dict(r) for r in rows],
    }


def query_queue(out_dir: Path, top: int = 20, domain: Optional[str] = None) -> Dict[str, Any]:
    qp = out_dir / "audit_queue.json"
    if not qp.is_file():
        raise FileNotFoundError(f"audit_queue.json not found in {out_dir}")
    doc = json.loads(qp.read_text(encoding="utf-8"))
    items = doc.get("items", [])
    if domain:
        dom = domain.upper()
        items = [it for it in items if it.get("domain") == dom]
    return {
        "status": "ok",
        "total_matched": len(items),
        "returned": min(len(items), top),
        "items": items[:top],
    }


def search_fts(out_dir: Path, query: str, limit: int = 20) -> Dict[str, Any]:
    db_path = out_dir / "static_index.sqlite"
    if not db_path.is_file():
        raise FileNotFoundError(f"static_index.sqlite not found in {out_dir}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        meta_row = conn.execute("SELECT value FROM meta WHERE key = 'fts5_enabled'").fetchone()
        fts5_enabled = bool(meta_row and meta_row["value"] == "1")
        results: List[Dict[str, Any]] = []

        if fts5_enabled:
            try:
                rows = conn.execute(
                    "SELECT file_id, rel_path, snippet(code_fts, 2, '<<', '>>', '...', 24) AS snippet "
                    "FROM code_fts WHERE code_fts MATCH ? LIMIT ?",
                    (query, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                # Escape special FTS5 operators by quoting as phrase
                safe_q = '"' + query.replace('"', '""') + '"'
                rows = conn.execute(
                    "SELECT file_id, rel_path, snippet(code_fts, 2, '<<', '>>', '...', 24) AS snippet "
                    "FROM code_fts WHERE code_fts MATCH ? LIMIT ?",
                    (safe_q, limit),
                ).fetchall()
            results = [dict(r) for r in rows]
        else:
            like_q = f"%{query}%"
            rows = conn.execute(
                "SELECT file_id, rel_path, content FROM code_plain WHERE content LIKE ? LIMIT ?",
                (like_q, limit),
            ).fetchall()
            low_q = query.lower()
            for r in rows:
                snippet = ""
                for ln, line in enumerate(r["content"].splitlines(), start=1):
                    if low_q in line.lower():
                        snippet = f"L{ln}: {line.strip()[:180]}"
                        break
                results.append(
                    {"file_id": r["file_id"], "rel_path": r["rel_path"], "snippet": snippet}
                )
    finally:
        conn.close()

    return {
        "status": "ok",
        "query": query,
        "fts5_enabled": fts5_enabled,
        "returned": len(results),
        "results": results,
    }


# ---------------------------------------------------------------------------
# Mode 4: Persistent State Board & Findings Draft Management
# ---------------------------------------------------------------------------

def show_state(out_dir: Path) -> Dict[str, Any]:
    sp = out_dir / "audit_state.json"
    dp = out_dir / "findings_draft.json"
    if not sp.is_file():
        raise FileNotFoundError(f"audit_state.json not found in {out_dir}")
    state = json.loads(sp.read_text(encoding="utf-8"))
    findings: List[Dict[str, Any]] = []
    if dp.is_file():
        findings = json.loads(dp.read_text(encoding="utf-8")).get("findings", [])

    tier_counts = Counter(f.get("tier", "unknown") for f in findings)
    domain_board = {
        did: {
            "masvs_id": d.get("masvs_id"),
            "status": d.get("status"),
            "summary": d.get("summary", ""),
        }
        for did, d in state.get("domains", {}).items()
    }
    return {
        "status": "ok",
        "package_filename": state.get("package_filename"),
        "stop_loss_recommended": state.get("stop_loss_recommended", False),
        "domains": domain_board,
        "findings_count": len(findings),
        "findings_by_tier": dict(tier_counts),
    }


def update_domain(out_dir: Path, domain_id: str, status: str, summary: str) -> Dict[str, Any]:
    did = domain_id.upper()
    if did not in VALID_DOMAINS:
        raise ValueError(f"Invalid domain '{domain_id}'. Must be one of {sorted(VALID_DOMAINS)}")
    st = status.lower()
    if st not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Must be one of {sorted(VALID_STATUSES)}")

    sp = out_dir / "audit_state.json"
    if not sp.is_file():
        raise FileNotFoundError(f"audit_state.json not found in {out_dir} (run build_index.py first)")

    state = json.loads(sp.read_text(encoding="utf-8"))
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    domains = state.setdefault("domains", {})
    if did not in domains:
        domains[did] = {"id": did, "masvs_id": did, "name": did}
    domains[did]["status"] = st
    domains[did]["summary"] = summary.strip()
    domains[did]["updated_at"] = now_iso
    state["updated_at"] = now_iso
    atomic_write_json(sp, state)

    return {
        "status": "ok",
        "domain": did,
        "new_status": st,
        "summary": domains[did]["summary"],
        "updated_at": now_iso,
    }


def add_finding(out_dir: Path, finding_source: str) -> Dict[str, Any]:
    if finding_source == "-":
        raw_text = sys.stdin.read()
    else:
        raw_text = Path(finding_source).read_text(encoding="utf-8")

    payload = json.loads(raw_text)
    incoming: List[Dict[str, Any]] = payload if isinstance(payload, list) else [payload]

    dp = out_dir / "findings_draft.json"
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    if dp.is_file():
        doc = json.loads(dp.read_text(encoding="utf-8"))
    else:
        doc = {"schema_version": 1, "created_at": now_iso, "updated_at": now_iso, "findings": []}

    findings: List[Dict[str, Any]] = doc.setdefault("findings", [])
    existing_by_id = {f.get("id"): idx for idx, f in enumerate(findings) if f.get("id")}

    added_ids: List[str] = []
    for item in incoming:
        if not isinstance(item, dict):
            raise ValueError("Each finding entry must be a JSON object")
        for req in ("title", "domain", "tier"):
            if not item.get(req):
                raise ValueError(f"Finding missing required field: {req}")
        dom = str(item["domain"]).upper()
        if dom not in VALID_DOMAINS:
            raise ValueError(f"Finding has invalid domain '{dom}'")
        item["domain"] = dom
        tier = str(item["tier"]).lower()
        if tier not in ("tier1", "tier2"):
            raise ValueError(f"Finding tier must be 'tier1' or 'tier2', got '{tier}'")
        item["tier"] = tier

        fid = item.get("id")
        if not fid:
            seq = len(findings) + 1
            while f"FND-{seq:03d}" in existing_by_id:
                seq += 1
            fid = f"FND-{seq:03d}"
            item["id"] = fid

        item["recorded_at"] = now_iso
        if fid in existing_by_id:
            findings[existing_by_id[fid]] = item
        else:
            existing_by_id[fid] = len(findings)
            findings.append(item)
        added_ids.append(fid)

    doc["updated_at"] = now_iso
    atomic_write_json(dp, doc)
    return {
        "status": "ok",
        "added_or_updated": added_ids,
        "total_findings": len(findings),
        "findings_draft_json": str(dp),
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scan_patterns.py",
        description=(
            "ARTEX Stage 2 unified static audit utility: parameterized rule scanning "
            "(anti-intercept), safe ID-based slice readback, SQLite index/queue queries, "
            "and atomic MASVS 8-domain state board persistence."
        ),
    )
    p.add_argument("--out", required=True, help="Analysis output directory")

    # Mode 1: Parameterized scan
    p.add_argument(
        "--root",
        action="extend",
        nargs="+",
        default=None,
        help="One or more directory roots to scan with --rules (repeatable or space-separated)",
    )
    p.add_argument(
        "--rules",
        default=None,
        help="Comma-separated rule presets: all | secrets,endpoints,crypto,webview,storage,tls,ipc,sql,native",
    )
    p.add_argument("--include-third-party", action="store_true", help="Include third-party SDK files during scan")
    p.add_argument("--max-hits", type=int, default=500, help="Maximum scan hits to record per scan invocation")
    p.add_argument(
        "--append",
        action="store_true",
        help="Merge new scan hits into existing scan_hits.json instead of overwriting (continuous Hxxxx IDs)",
    )

    # Mode 2: Safe slice readback
    p.add_argument("--show-hit", default=None, help="Safely inspect source slice around hit ID (e.g. H0001)")
    p.add_argument("--context", type=int, default=25, help="Context lines before/after hit line")
    p.add_argument("--show-file", default=None, help="Safely read indexed file slice by file ID (e.g. F0001)")
    p.add_argument("--start", type=int, default=1, help="Start line (1-based) for --show-file")
    p.add_argument("--end", type=int, default=100, help="End line (1-based, max 200 lines per read) for --show-file")

    # Mode 3: SQLite index & queue queries
    p.add_argument("--query-anchors", default=None, help="Query anti-obfuscation anchors by kind or 'all'")
    p.add_argument("--query-queue", action="store_true", help="Query prioritized audit_queue.json")
    p.add_argument("--top", type=int, default=20, help="Top N queue items to return")
    p.add_argument("--domain", default=None, help="Optional domain filter (D1..D8) for --query-queue")
    p.add_argument("--search-fts", default=None, help="Full-text search across first-party code index")
    p.add_argument("--limit", type=int, default=30, help="Result limit for --query-anchors / --search-fts")

    # Mode 4: State board & finding draft persistence
    p.add_argument("--show-state", action="store_true", help="Show OWASP MASVS D1–D8 state board summary")
    p.add_argument("--update-domain", default=None, help="Update MASVS domain status (D1..D8)")
    p.add_argument("--status", default=None, help="New domain status: pending | in_progress | done | limited")
    p.add_argument("--summary", default="", help="Summary/reason for --update-domain")
    p.add_argument("--add-finding", default=None, help="Path to finding JSON file (or '-' for stdin) to persist")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    configure_utf8_io()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    out_dir = Path(args.out).resolve()

    try:
        if args.rules is not None:
            if not args.root:
                raise ValueError("--rules requires --root <dir>")
            res = run_scan(
                [Path(r) for r in args.root],
                out_dir,
                args.rules,
                include_third_party=args.include_third_party,
                max_hits=args.max_hits,
                append=args.append,
            )
        elif args.show_hit:
            res = show_hit(out_dir, args.show_hit, context=args.context)
        elif args.show_file:
            res = show_file(out_dir, args.show_file, start=args.start, end=args.end)
        elif args.query_anchors:
            res = query_anchors(out_dir, args.query_anchors, limit=args.limit)
        elif args.query_queue:
            res = query_queue(out_dir, top=args.top, domain=args.domain)
        elif args.search_fts:
            res = search_fts(out_dir, args.search_fts, limit=args.limit)
        elif args.show_state:
            res = show_state(out_dir)
        elif args.update_domain:
            if not args.status:
                raise ValueError("--update-domain requires --status")
            res = update_domain(out_dir, args.update_domain, args.status, args.summary)
        elif args.add_finding:
            res = add_finding(out_dir, args.add_finding)
        else:
            parser.print_help()
            return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
