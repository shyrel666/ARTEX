#!/usr/bin/env python3
"""
ARTEX APP Static Audit — Stage 1: Structural Pre-Index Engine (build_index.py)

100% pure Python 3 standard library (sqlite3 + FTS5 with automatic fallback).
Produces:
  1. <out_dir>/static_index.sqlite  (meta, files, anchors, code_fts or code_plain)
  2. <out_dir>/api_inventory.json   (Retrofit/OkHttp/Hybrid API contract & base URLs)
  3. <out_dir>/audit_queue.json     (Bidirectional entry-surface + sink priority queue)
  4. <out_dir>/audit_state.json     (Persistent OWASP MASVS 8-domain D1–D8 state board)
  5. <out_dir>/findings_draft.json  (Initialized if absent; preserved across re-index)
  6. Updates <out_dir>/file_index.json with stable Fxxxx IDs for all indexed files.

Supports both:
  - L4 fallback mode: --triage <out_dir>/triage.json --out <out_dir>
  - L3/L1 decompiled mode: --triage ... --decompiled <dir> --out <out_dir>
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
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union


# ---------------------------------------------------------------------------
# UTF-8 & Atomic JSON Helpers
# ---------------------------------------------------------------------------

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


def _path_key(path: Union[Path, str]) -> str:
    """Return a platform-appropriate canonical key (case-sensitive on POSIX, folded on Windows)."""
    return os.path.normcase(str(Path(path).resolve()))


# ---------------------------------------------------------------------------
# Domestic & Common Third-Party SDK Noise Filter
# ---------------------------------------------------------------------------

THIRD_PARTY_PATH_PREFIXES: Tuple[str, ...] = (
    # Android / Kotlin / Java / Jetpack / Google
    "androidx/", "android/support/", "kotlin/", "kotlinx/", "java/", "javax/",
    "dalvik/", "sun/", "com/android/", "com/google/android/", "com/google/gson/",
    "com/google/protobuf/", "com/google/firebase/", "com/google/common/",
    "com/google/zxing/", "com/google/crypto/",
    # Common networking / reactive / UI libraries
    "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "rx/", "org/apache/",
    "org/json/", "org/bouncycastle/", "org/spongycastle/", "org/slf4j/",
    "org/intellij/", "org/jetbrains/", "org/greenrobot/", "org/chromium/",
    "com/squareup/", "com/bumptech/glide/", "com/airbnb/lottie/",
    "com/facebook/react/", "com/facebook/fresco/", "com/facebook/soloader/",
    "com/facebook/yoga/", "io/flutter/", "io/netty/", "io/grpc/",
    "com/fasterxml/jackson/", "com/alibaba/fastjson/", "com/blankj/",
    # Domestic Chinese SDKs (push, analytics, ads, map, payment, login)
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
    "example.com", "example.org", "localhost.localdomain",
)

SOURCE_EXTENSIONS: Set[str] = {
    ".java", ".kt", ".kts", ".smali", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".bundle", ".jsbundle",
    ".xml", ".json", ".plist", ".html", ".htm", ".c", ".h", ".cpp", ".cc", ".m", ".mm", ".swift",
}

CODE_EXTENSIONS: Set[str] = {
    ".java", ".kt", ".kts", ".smali", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".bundle", ".jsbundle",
    ".c", ".h", ".cpp", ".cc", ".m", ".mm", ".swift",
}

HYBRID_JS_EXTENSIONS: Set[str] = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".bundle", ".jsbundle",
}

HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


def _is_hermes_bytecode_file(path: Path) -> bool:
    """Return True if path begins with the Hermes HBC binary magic header."""
    try:
        with path.open("rb") as fh:
            return fh.read(len(HERMES_MAGIC)) == HERMES_MAGIC
    except OSError:
        return False


def is_third_party_path(rel_path: str, app_package: str = "") -> bool:
    """Return True if rel_path belongs to a known third-party SDK (never filtering app_package)."""
    norm = rel_path.replace("\\", "/").lstrip("/")
    # Strip common decompiler prefixes such as sources/, smali/, smali_classes2/, src/main/java/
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


# ---------------------------------------------------------------------------
# OWASP MASVS 8-Domain Definitions
# ---------------------------------------------------------------------------

MASVS_DOMAINS: List[Dict[str, str]] = [
    {
        "id": "D1",
        "masvs_id": "MASVS-STORAGE",
        "name": "本地存储与数据泄漏",
        "scope": "SharedPreferences / SQLite / 外部存储 / 敏感日志 / allowBackup / 剪贴板 / WebView 缓存",
    },
    {
        "id": "D2",
        "masvs_id": "MASVS-CRYPTO",
        "name": "密码学实现与密钥管理",
        "scope": "硬编码加密密钥 / AES-ECB / 静态 IV / 弱哈希(MD5/SHA1) / 不安全随机数 / 自研加密",
    },
    {
        "id": "D3",
        "masvs_id": "MASVS-AUTH",
        "name": "认证、会话与 API 鉴权契约",
        "scope": "Token 持久化与刷新 / 本地鉴权与生物识别绕过 / Retrofit-OkHttp API 与请求签名算法",
    },
    {
        "id": "D4",
        "masvs_id": "MASVS-NETWORK",
        "name": "网络安全与传输保护",
        "scope": "明文 HTTP / usesCleartextTraffic / NSC 用户证书信任 / 自定义 TrustManager 与 HostnameVerifier / Pinning",
    },
    {
        "id": "D5",
        "masvs_id": "MASVS-PLATFORM",
        "name": "平台交互、组件暴露与 WebView",
        "scope": "Exported Activity/Service/Receiver/Provider / DeepLink / Intent 重定向 / WebView JSBridge 与文件访问",
    },
    {
        "id": "D6",
        "masvs_id": "MASVS-CODE",
        "name": "代码质量、注入与构建配置",
        "scope": "debuggable / SQL 注入 / 路径穿越 / Zip Slip / 反序列化 / 动态代码加载(DexClassLoader) / 命令执行",
    },
    {
        "id": "D7",
        "masvs_id": "MASVS-RESILIENCE",
        "name": "加固、签名、防篡改与 Native .so",
        "scope": "商业加壳与止损边界 / v1-v3 签名与 Debug 证书 / PIE-ARC / JNI Java_* 与 Native 敏感逻辑桥接",
    },
    {
        "id": "D8",
        "masvs_id": "MASVS-PRIVACY-SUPPLYCHAIN",
        "name": "硬编码云密钥、混合框架与供应链边界",
        "scope": "AK/SK/私钥/Webhook 凭据 / RN-UniApp-Cordova-Flutter 跨端资产 / 嵌套插件与第三方 SDK 隔离",
    },
]


# ---------------------------------------------------------------------------
# Anti-Obfuscation Anchor Patterns (Survive ProGuard / R8 Renaming)
# ---------------------------------------------------------------------------

ANCHOR_RULES: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "component_inheritance",
        re.compile(
            r"\b(?:extends|implements|:)\s+(?:[\w.<>,\s]*?\b)?"
            r"(Activity|AppCompatActivity|FragmentActivity|ComponentActivity|"
            r"Service|IntentService|JobIntentService|BroadcastReceiver|"
            r"ContentProvider|FileProvider|Application)\b"
        ),
        "D5",
    ),
    (
        "webview_bridge",
        re.compile(
            r"(@JavascriptInterface\b|extends\s+WebViewClient\b|extends\s+WebChromeClient\b|"
            r"\baddJavascriptInterface\s*\(|\bsetAllowFileAccessFromFileURLs\s*\(\s*true|"
            r"\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true|\bsetWebContentsDebuggingEnabled\s*\(\s*true|"
            r"\bsetJavaScriptEnabled\s*\(\s*true)"
        ),
        "D5",
    ),
    (
        "tls_override",
        re.compile(
            r"(\bimplements\s+[^{]*\bX509TrustManager\b|\bextends\s+X509ExtendedTrustManager\b|"
            r"\bimplements\s+[^{]*\bHostnameVerifier\b|\bonReceivedSslError\s*\(|"
            r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bcheckServerTrusted\s*\(|"
            r"\bSslErrorHandler\b[^;\n]*\.proceed\s*\(|\bhandler\.proceed\s*\()"
        ),
        "D4",
    ),
    (
        "http_interceptor",
        re.compile(
            r"(\bimplements\s+[^{]*\bInterceptor\b|\bextends\s+Interceptor\b|"
            r"\bCertificatePinner\b|\baddInterceptor\s*\(|\baddNetworkInterceptor\s*\()"
        ),
        "D3",
    ),
    (
        "jni_native",
        re.compile(
            r"(\bpublic\s+(?:static\s+)?native\s+[\w<>\[\], ?]+\s+(\w+)\s*\(|"
            r"\bprivate\s+(?:static\s+)?native\s+[\w<>\[\], ?]+\s+(\w+)\s*\(|"
            r"\bprotected\s+(?:static\s+)?native\s+[\w<>\[\], ?]+\s+(\w+)\s*\(|"
            r"\bexternal\s+fun\s+(\w+)\s*\(|"
            r"\bSystem\.loadLibrary\s*\(\s*\"([^\"]+)\"\s*\)|"
            r"\bSystem\.load\s*\(\s*([^)]+)\))"
        ),
        "D7",
    ),
    (
        "crypto_sink",
        re.compile(
            r"(\bCipher\.getInstance\s*\([^)]*\)|\bSecretKeySpec\s*\(|\bIvParameterSpec\s*\(|"
            r"\bMessageDigest\.getInstance\s*\([^)]*\)|\bMac\.getInstance\s*\([^)]*\)|"
            r"\bSecureRandom\b[^;\n]*\.setSeed\s*\(|\bPBEKeySpec\s*\()"
        ),
        "D2",
    ),
    (
        "storage_sink",
        re.compile(
            r"(\bgetSharedPreferences\s*\(|\bopenOrCreateDatabase\s*\(|\bSQLiteDatabase\b|"
            r"\brawQuery\s*\(|\bexecSQL\s*\(|\bgetExternalStorageDirectory\s*\(|"
            r"\bMODE_WORLD_READABLE\b|\bMODE_WORLD_WRITEABLE\b)"
        ),
        "D1",
    ),
    (
        "ipc_deeplink",
        re.compile(
            r"(\bgetIntent\s*\(\)|\bgetQueryParameter\s*\(|\bgetStringExtra\s*\(|"
            r"\bgetParcelableExtra\s*\(|\bopenFile\s*\(\s*Uri\b|\bPendingIntent\.get\w+\s*\(|"
            r"\bDexClassLoader\s*\(|\bRuntime\.getRuntime\s*\(\)\.exec\s*\()"
        ),
        "D5",
    ),
    (
        "hybrid_api",
        re.compile(
            r"(\buni\.request\s*\(|\bwx\.request\s*\(|\baxios\.(?:get|post|put|patch|request)\s*\(|"
            r"\bfetch\s*\(\s*['\"`][^'\"`]{3,}|\bXMLHttpRequest\b|\bwindow\.postMessage\s*\(|"
            r"\binnerHTML\s*=|\bdangerouslySetInnerHTML\b)"
        ),
        "D8",
    ),
]

RETROFIT_IMPORT_RE = re.compile(r"(?m)^[ \t]*import\s+(?:static\s+)?retrofit2?\.")
RETROFIT_METHOD_RE = re.compile(
    r"(?<![A-Za-z0-9_])@(retrofit2\.http\.)?(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\b(?:\s*\(([^)]*)\))?"
)
RETROFIT_HEADERS_RE = re.compile(r"@(?:retrofit2\.http\.)?Headers\s*\(([^)]*)\)")
RETROFIT_PARAM_RE = re.compile(
    r"@(?:retrofit2\.http\.)?(HeaderMap|Header|QueryMap|Query|Path|FieldMap|Field|Body|Part|Url)\b\s*(?:\(\s*\"([^\"]*)\"\s*\))?"
)
BASE_URL_RE = re.compile(
    r"(?:\.baseUrl\s*\(\s*\"(https?://[^\"\\\s]+)\"|"
    r"(?:BASE_URL|API_URL|API_BASE|SERVER_URL|API_HOST|HOST_URL)\s*=\s*\"(https?://[^\"\\\s]+)\")"
)
URL_LITERAL_RE = re.compile(r"https?://[A-Za-z0-9._-]+(?::\d+)?(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?")
MAX_URL_CANDIDATE_LEN = 2048
CLASS_DECL_RE = re.compile(r"\b(?:class|interface|object|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)")
METHOD_SIG_RE = re.compile(
    r"(?:public|private|protected|suspend|fun|\w+<[^>]+>|\w+\[\]|\w+)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)"
)
HYBRID_REQ_URL_RE = re.compile(
    r"(?:url\s*:\s*|fetch\s*\(\s*|axios\.\w+\s*\(\s*)['\"`]((?:https?://|/)[^'\"`\s]{2,180})['\"`]"
)


def _clean_extracted_url(url: str, max_len: int = MAX_URL_CANDIDATE_LEN) -> str:
    """Trim trailing quote, delimiter, or unbalanced closing-bracket artifacts in O(n)."""
    s = url.strip()
    if not s:
        return ""
    open_paren = s.count("(")
    close_paren = s.count(")")
    open_brack = s.count("[")
    close_brack = s.count("]")
    end = len(s)
    while end > 0:
        last = s[end - 1]
        if last in ("'", '"', "`", ";", ","):
            end -= 1
        elif last == ")" and close_paren > open_paren:
            close_paren -= 1
            end -= 1
        elif last == "]" and close_brack > open_brack:
            close_brack -= 1
            end -= 1
        else:
            break
    cleaned = s[:end]
    if max_len > 0 and len(cleaned) > max_len:
        return ""
    return cleaned


def _is_in_code_position(line: str, pos: int) -> bool:
    """Return True if index `pos` in `line` is outside string literals and comments."""
    in_quote: Optional[str] = None
    esc = False
    i = 0
    while i < pos:
        ch = line[i]
        if in_quote is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        if ch == "/" and i + 1 < len(line):
            nxt = line[i + 1]
            if nxt == "/":
                return False
            if nxt == "*":
                end_blk = line.find("*/", i + 2)
                if end_blk == -1 or end_blk >= pos:
                    return False
                i = end_blk + 2
                continue
        i += 1
    return in_quote is None


def _strip_trailing_line_comment(segment: str) -> str:
    """Remove an unquoted trailing `// ...` comment from a single source line slice."""
    in_quote: Optional[str] = None
    esc = False
    for i, ch in enumerate(segment):
        if in_quote is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch == "/" and i + 1 < len(segment) and segment[i + 1] == "/":
            return segment[:i]
    return segment


def _is_noisy_url(url: str) -> bool:
    low = url.lower()
    return any(dom in low for dom in NOISY_URL_DOMAINS)


# ---------------------------------------------------------------------------
# SQLite Schema & FTS5 Probing
# ---------------------------------------------------------------------------

def init_sqlite(db_path: Path) -> Tuple[sqlite3.Connection, bool]:
    """Create fresh static_index.sqlite with FTS5 (or graceful code_plain fallback)."""
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.executescript(
            """
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE files (
                file_id TEXT PRIMARY KEY,
                rel_path TEXT NOT NULL,
                abs_path TEXT NOT NULL,
                kind TEXT NOT NULL,
                is_third_party INTEGER NOT NULL,
                lines INTEGER NOT NULL,
                size INTEGER NOT NULL
            );
            CREATE INDEX idx_files_rel ON files(rel_path);
            CREATE INDEX idx_files_tp ON files(is_third_party);

            CREATE TABLE anchors (
                anchor_id TEXT PRIMARY KEY,
                file_id TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                kind TEXT NOT NULL,
                domain TEXT NOT NULL,
                symbol TEXT NOT NULL,
                detail TEXT NOT NULL,
                line_no INTEGER NOT NULL
            );
            CREATE INDEX idx_anchors_kind ON anchors(kind);
            CREATE INDEX idx_anchors_domain ON anchors(domain);
            CREATE INDEX idx_anchors_file ON anchors(file_id);
            """
        )

        fts5_enabled = False
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE code_fts USING fts5("
                "file_id UNINDEXED, rel_path UNINDEXED, content, tokenize='unicode61')"
            )
            fts5_enabled = True
        except sqlite3.OperationalError:
            conn.execute(
                "CREATE TABLE code_plain ("
                "file_id TEXT PRIMARY KEY, rel_path TEXT NOT NULL, content TEXT NOT NULL)"
            )
        return conn, fts5_enabled
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        try:
            db_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Source Walker, Anchor Extractor & Retrofit/OkHttp API Reconstructor
# ---------------------------------------------------------------------------

def _iter_source_files(root: Path, origin: str) -> Iterable[Tuple[Path, str, str]]:
    """Yield (abs_path, rel_posix_path, origin) for indexable text/source files."""
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in (".git", "__pycache__", "node_modules", ".gradle", "build")
        )
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            ext = p.suffix.lower()
            if ext not in SOURCE_EXTENSIONS:
                continue
            if ext in (".bundle", ".jsbundle") and _is_hermes_bytecode_file(p):
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if sz == 0 or sz > 10 * 1024 * 1024:
                continue
            rel = p.relative_to(root).as_posix()
            yield p, rel, origin


def extract_retrofit_endpoints(
    text: str,
    lines: List[str],
    file_id: str,
    rel_path: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extract Retrofit interface endpoints & anchor records from a single Java/Kotlin file."""
    endpoints: List[Dict[str, Any]] = []
    anchors: List[Dict[str, Any]] = []
    if "@" not in text:
        return endpoints, anchors

    has_retrofit_import = bool(RETROFIT_IMPORT_RE.search(text))
    current_class = Path(rel_path).stem
    for idx, line in enumerate(lines, start=1):
        cm = CLASS_DECL_RE.search(line)
        if cm:
            current_class = cm.group(1)

        stripped_line = line.lstrip()
        if stripped_line.startswith(("//", "/*", "*")):
            continue

        rm = RETROFIT_METHOD_RE.search(line)
        if not rm:
            continue
        if not _is_in_code_position(line, rm.start()):
            continue

        is_qualified_retrofit = bool(rm.group(1))
        http_method = rm.group(2).upper()
        is_bare = rm.group(3) is None
        if is_bare:
            if http_method == "HTTP":
                continue
            after_ann = line[rm.end():]
            if after_ann and not after_ann[0].isspace() and not after_ann.startswith(("/", "*")):
                continue

        raw_arg = (rm.group(3) or "").strip()
        path_template = ""
        m_str = re.search(r"\"([^\"]*)\"", raw_arg)
        if m_str:
            path_template = m_str.group(1)
        elif raw_arg:
            path_template = raw_arg

        # Inspect contiguous annotation lines before this annotation for @Headers
        pre_lines: List[str] = []
        for prev_i in range(idx - 2, max(-1, idx - 6), -1):
            prev_s = lines[prev_i].strip()
            if not prev_s:
                continue
            if prev_s.startswith("@"):
                pre_lines.append(lines[prev_i])
            else:
                break
        pre_lines.reverse()
        pre_prefix = line[:rm.start()]
        if pre_prefix.strip():
            pre_lines.append(pre_prefix)
        pre_block = "\n".join(pre_lines)
        post_block = "\n".join(lines[idx - 1 : min(len(lines), idx + 8)])
        headers: List[str] = []
        for hm in RETROFIT_HEADERS_RE.finditer(pre_block):
            headers.extend(re.findall(r"\"([^\"]+)\"", hm.group(1)))

        method_name = "unknown"
        params_raw: Optional[str] = None
        # Find the first method signature after annotation(s) using balanced parenthesis scanning
        # so nested parameter annotations like @Header("X-Sign") / @Query("uid") do not truncate params.
        same_line_tail = _strip_trailing_line_comment(line[rm.end():]).strip()
        sig_lines = lines[idx : min(len(lines), idx + 15)]
        sig_text = (f"{same_line_tail}\n" if same_line_tail else "") + "\n".join(sig_lines)
        # Skip any intervening method-level annotations like @FormUrlEncoded / @Multipart / @Headers(...)
        scan_pos = 0
        while scan_pos < len(sig_text):
            m_ws = re.match(r"\s+", sig_text[scan_pos:])
            if m_ws:
                scan_pos += m_ws.end()
                continue
            if sig_text[scan_pos] == "@":
                # Skip annotation name and optional balanced (...)
                m_ann = re.match(r"@[A-Za-z_][A-Za-z0-9_.]*\s*", sig_text[scan_pos:])
                if not m_ann:
                    break
                scan_pos += m_ann.end()
                if scan_pos < len(sig_text) and sig_text[scan_pos] == "(":
                    depth = 0
                    in_str = False
                    esc = False
                    while scan_pos < len(sig_text):
                        ch = sig_text[scan_pos]
                        scan_pos += 1
                        if in_str:
                            if esc:
                                esc = False
                            elif ch == "\\":
                                esc = True
                            elif ch == '"':
                                in_str = False
                        else:
                            if ch == '"':
                                in_str = True
                            elif ch == "(":
                                depth += 1
                            elif ch == ")":
                                depth -= 1
                                if depth == 0:
                                    break
                continue
            break

        between_block = sig_text[:scan_pos]
        for hm in RETROFIT_HEADERS_RE.finditer(between_block):
            headers.extend(re.findall(r"\"([^\"]+)\"", hm.group(1)))

        rest_sig = sig_text[scan_pos:]
        mm = re.search(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", rest_sig)
        if mm:
            # Ensure no statement/block terminator appears before the method signature
            terminator = re.search(r"[;{}]", rest_sig[:mm.start()])
            if terminator:
                mm = None
        if mm:
            method_name = mm.group(1)
            open_idx = mm.end() - 1
            depth = 0
            in_str = False
            esc = False
            p_start = open_idx + 1
            p_end = len(rest_sig)
            for p_i in range(open_idx, len(rest_sig)):
                ch = rest_sig[p_i]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            p_end = p_i
                            break
            params_raw = rest_sig[p_start:p_end]

        if is_bare and method_name == "unknown":
            continue

        query_params: List[str] = []
        path_params: List[str] = []
        header_params: List[str] = []
        body_or_field_params: List[str] = []

        param_source = params_raw if params_raw is not None else post_block
        for pm in RETROFIT_PARAM_RE.finditer(param_source):
            ann = pm.group(1)
            val = pm.group(2) or ann
            if ann in ("Query", "QueryMap"):
                query_params.append(val)
            elif ann == "Path":
                path_params.append(val)
            elif ann in ("Header", "HeaderMap"):
                header_params.append(val)
            elif ann in ("Body", "Field", "FieldMap", "Part", "Url"):
                body_or_field_params.append(f"{ann}:{val}" if val != ann else ann)

        if not path_template and "Url" in body_or_field_params:
            path_template = "@Url"

        # Tighten bare / empty-arg HTTP method annotations (@GET/@POST/@PUT/@DELETE/@PATCH/...)
        # so plain JAX-RS / Jakarta RS annotations without Retrofit imports or @Url parameters
        # are not falsely indexed as Retrofit client endpoints.
        has_url_param = "Url" in body_or_field_params
        if (is_bare or not raw_arg) and not (has_retrofit_import or is_qualified_retrofit or has_url_param):
            continue

        ep = {
            "http_method": http_method,
            "path_template": path_template,
            "interface_name": current_class,
            "method_name": method_name,
            "file_id": file_id,
            "rel_path": rel_path,
            "line_no": idx,
            "headers": sorted(set(headers + header_params)),
            "query_params": sorted(set(query_params)),
            "path_params": sorted(set(path_params)),
            "body_or_field_params": sorted(set(body_or_field_params)),
        }
        endpoints.append(ep)
        if path_template == "@Url":
            sym = f"{http_method} {method_name} (@Url)"
        else:
            sym = f"{http_method} {path_template or method_name}"
        detail_target = f"{http_method} {path_template}".strip()
        anchors.append(
            {
                "file_id": file_id,
                "rel_path": rel_path,
                "kind": "retrofit_endpoint",
                "domain": "D3",
                "symbol": sym,
                "detail": f"{current_class}.{method_name} -> {detail_target}",
                "line_no": idx,
            }
        )
    return endpoints, anchors


# ---------------------------------------------------------------------------
# Bidirectional Priority Audit Queue Builder
# ---------------------------------------------------------------------------

def _priority_label(score: int) -> str:
    if score >= 80:
        return "P0"
    if score >= 55:
        return "P1"
    return "P2"


def build_audit_queue(
    triage: Dict[str, Any],
    anchors: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Build risk-ranked audit queue merging triage entry surfaces + code sink anchors."""
    items: List[Dict[str, Any]] = []
    exported_comp_names: Set[str] = set()

    # 1. Triage entry-surface items (Android)
    android = triage.get("android")
    if isinstance(android, dict):
        manifest = android.get("manifest") or {}
        if manifest.get("debuggable"):
            items.append(
                {
                    "score": 95,
                    "domain": "D6",
                    "source": "triage",
                    "kind": "manifest_debuggable",
                    "title": "Application android:debuggable=true",
                    "file_id": None,
                    "rel_path": "AndroidManifest.xml",
                    "line_no": 0,
                    "detail": "Debuggable flag enabled in AndroidManifest.xml",
                    "recommended_action": "Confirm release/debug build status and record Tier 1 evidence from manifest.",
                }
            )
        if manifest.get("allow_backup"):
            items.append(
                {
                    "score": 65,
                    "domain": "D1",
                    "source": "triage",
                    "kind": "manifest_allow_backup",
                    "title": "Application android:allowBackup=true",
                    "file_id": None,
                    "rel_path": "AndroidManifest.xml",
                    "line_no": 0,
                    "detail": "ADB backup permitted unless restricted by fullBackupContent / dataExtractionRules.",
                    "recommended_action": "Check whether sensitive SharedPreferences/SQLite data is excluded from backup.",
                }
            )
        if manifest.get("uses_cleartext_traffic"):
            items.append(
                {
                    "score": 78,
                    "domain": "D4",
                    "source": "triage",
                    "kind": "manifest_cleartext",
                    "title": "Cleartext HTTP traffic allowed (usesCleartextTraffic=true)",
                    "file_id": None,
                    "rel_path": "AndroidManifest.xml",
                    "line_no": 0,
                    "detail": "App permits plaintext HTTP traffic globally.",
                    "recommended_action": "Check api_inventory.json for http:// endpoints and NSC overrides.",
                }
            )

        nsc = android.get("network_security_config")
        if isinstance(nsc, dict) and nsc.get("trusts_user_certs"):
            items.append(
                {
                    "score": 76,
                    "domain": "D4",
                    "source": "triage",
                    "kind": "nsc_user_certs",
                    "title": "Network Security Config trusts user-installed CAs",
                    "file_id": None,
                    "rel_path": nsc.get("source_entry", "network_security_config.xml"),
                    "line_no": 0,
                    "detail": "<certificates src=\"user\"/> allows MITM with user CA.",
                    "recommended_action": "Verify whether restricted to debug-overrides or active in release base-config.",
                }
            )

        signing = android.get("signing") or {}
        if signing.get("is_debug_cert"):
            items.append(
                {
                    "score": 88,
                    "domain": "D7",
                    "source": "triage",
                    "kind": "debug_certificate",
                    "title": "APK signed with Android Debug certificate",
                    "file_id": None,
                    "rel_path": "META-INF/",
                    "line_no": 0,
                    "detail": "Signature block contains Android Debug certificate markers.",
                    "recommended_action": "Confirm debug signing key usage as Tier 1 finding in D7.",
                }
            )
        if signing.get("v1_only_janus_risk"):
            items.append(
                {
                    "score": 68,
                    "domain": "D7",
                    "source": "triage",
                    "kind": "v1_only_signing",
                    "title": "APK uses v1 JAR signing only (Janus risk on older Android)",
                    "file_id": None,
                    "rel_path": "META-INF/",
                    "line_no": 0,
                    "detail": "Missing APK Signature Scheme v2/v3.",
                    "recommended_action": "Cross-check minSdkVersion and record signing weakness in D7.",
                }
            )

        for comp in manifest.get("exported_components", []):
            cname = comp.get("name", "")
            exported_comp_names.add(cname)
            if comp.get("is_launcher") and not comp.get("deeplinks"):
                continue
            ctype = comp.get("type", "component")
            has_perm = bool(comp.get("permission") or comp.get("read_permission") or comp.get("write_permission"))
            score = 86 if (ctype == "provider" and not has_perm) else (82 if not has_perm else 52)
            if comp.get("deeplinks"):
                score = max(score, 84)
            items.append(
                {
                    "score": score,
                    "domain": "D5",
                    "source": "triage",
                    "kind": f"exported_{ctype}",
                    "title": f"Exported {ctype}: {cname}",
                    "file_id": None,
                    "rel_path": cname.replace(".", "/") + ".java",
                    "line_no": 0,
                    "detail": (
                        f"exported={comp.get('exported')} ({comp.get('exported_source')}), "
                        f"permission={comp.get('permission')}, deeplinks={comp.get('deeplinks')}"
                    ),
                    "recommended_action": "Inspect component entry handler (onCreate/onReceive/query/openFile) for untrusted Intent/URI input.",
                }
            )

    # 2. Triage entry-surface items (iOS)
    ios = triage.get("ios")
    if isinstance(ios, dict):
        ats = ios.get("ats") or {}
        if ats.get("NSAllowsArbitraryLoads"):
            items.append(
                {
                    "score": 82,
                    "domain": "D4",
                    "source": "triage",
                    "kind": "ios_ats_arbitrary_loads",
                    "title": "iOS ATS NSAllowsArbitraryLoads=true",
                    "file_id": None,
                    "rel_path": "Info.plist",
                    "line_no": 0,
                    "detail": "App Transport Security globally relaxed.",
                    "recommended_action": "Verify exception domains and cleartext endpoints.",
                }
            )
        ent = ios.get("entitlements") or {}
        if ent.get("get-task-allow"):
            items.append(
                {
                    "score": 85,
                    "domain": "D6",
                    "source": "triage",
                    "kind": "ios_get_task_allow",
                    "title": "iOS Entitlement get-task-allow=true (debuggable)",
                    "file_id": None,
                    "rel_path": "embedded.mobileprovision",
                    "line_no": 0,
                    "detail": "Debugger attachment allowed via provisioning entitlements.",
                    "recommended_action": "Verify build profile and record in D6.",
                }
            )
        macho = ios.get("macho") or {}
        if macho.get("valid") and macho.get("pie_enabled") is False:
            items.append(
                {
                    "score": 70,
                    "domain": "D7",
                    "source": "triage",
                    "kind": "ios_no_pie",
                    "title": "iOS Mach-O compiled without PIE (ASLR disabled)",
                    "file_id": None,
                    "rel_path": ios.get("executable", "Mach-O"),
                    "line_no": 0,
                    "detail": "MH_PIE flag absent on one or more Mach-O slices.",
                    "recommended_action": "Document missing binary hardening in D7.",
                }
            )

    # 3. Triage entry-surface items (HarmonyOS)
    harmony = triage.get("harmony")
    if isinstance(harmony, dict):
        for ab in harmony.get("exported_abilities", []):
            has_perm = bool(ab.get("permissions"))
            items.append(
                {
                    "score": 80 if not has_perm else 55,
                    "domain": "D5",
                    "source": "triage",
                    "kind": "harmony_exported_ability",
                    "title": f"HarmonyOS Exported Ability: {ab.get('name')}",
                    "file_id": None,
                    "rel_path": "module.json",
                    "line_no": 0,
                    "detail": f"type={ab.get('type')}, permissions={ab.get('permissions')}",
                    "recommended_action": "Audit exported Ability want/URI handling.",
                }
            )

    # 4. Non-third-party native .so libraries
    seen_so: Set[str] = set()
    for lib in triage.get("native_libraries", []):
        if lib.get("is_third_party"):
            continue
        sname = lib.get("name", "")
        if sname in seen_so:
            continue
        seen_so.add(sname)
        items.append(
            {
                "score": 74,
                "domain": "D7",
                "source": "triage",
                "kind": "custom_native_so",
                "title": f"Custom Native Library: {sname} ({lib.get('abi')})",
                "file_id": None,
                "rel_path": lib.get("path", sname),
                "line_no": 0,
                "detail": f"size={lib.get('size')} bytes; audit exported JNI symbols, keys, and signing logic.",
                "recommended_action": "Inspect via ghidra-mcp or readelf/nm/strings on extracted .so.",
            }
        )

    # 5. Hybrid framework surfaces
    hybrid = triage.get("hybrid_and_plugins") or {}
    for fw in hybrid.get("frameworks", []):
        items.append(
            {
                "score": 72,
                "domain": "D8",
                "source": "triage",
                "kind": f"hybrid_{fw}",
                "title": f"Hybrid / Cross-Platform Framework Detected: {fw}",
                "file_id": None,
                "rel_path": f"extracted/hybrid/{fw}",
                "line_no": 0,
                "detail": f"Audit extracted plaintext JS/HTML/config bundles or AOT binary for {fw}.",
                "recommended_action": "Run scan_patterns.py on extracted hybrid assets and inspect JSBridge calls.",
            }
        )

    # 6. Code Sink / Anti-Obfuscation Anchors
    anchor_scores = {
        "tls_override": 92,
        "webview_bridge": 89,
        "jni_native": 80,
        "crypto_sink": 77,
        "ipc_deeplink": 75,
        "storage_sink": 70,
        "http_interceptor": 74,
        "retrofit_endpoint": 62,
        "hybrid_api": 64,
        "component_inheritance": 60,
    }
    anchor_actions = {
        "tls_override": "Verify whether checkServerTrusted / verify / onReceivedSslError bypasses TLS certificate validation.",
        "webview_bridge": "Trace URL origin checks, @JavascriptInterface exposed methods, and file:// access flags.",
        "jni_native": "Map Java native method to exported JNI symbol in corresponding .so library.",
        "crypto_sink": "Check cipher mode (ECB?), key origin (hardcoded?), IV randomness, and weak digest usage.",
        "ipc_deeplink": "Trace untrusted Intent/URI input to file/SQL/WebView/startActivity sinks.",
        "storage_sink": "Check whether credentials/tokens/PII are stored unencrypted or in world/external storage.",
        "http_interceptor": "Inspect request signing, auth header injection, and bypassable client-side tokens.",
        "retrofit_endpoint": "Review API endpoint auth headers, sensitive paths, and business logic parameters.",
        "hybrid_api": "Review hybrid JS API endpoints, hardcoded secrets, and DOM/eval sinks.",
        "component_inheritance": "Correlate with exported components in triage.json to check exposure.",
    }

    # Deduplicate anchors per (file_id, kind) keeping highest-signal earliest hit (up to 3 per file/kind)
    per_file_kind: Dict[Tuple[str, str], int] = {}
    for anc in anchors:
        key = (anc["file_id"], anc["kind"])
        cnt = per_file_kind.get(key, 0)
        if cnt >= 2:
            continue
        per_file_kind[key] = cnt + 1
        base_score = anchor_scores.get(anc["kind"], 50)
        # Boost if class matches an exported component
        rel_dot = anc["rel_path"].replace("/", ".")
        if any(comp and comp in rel_dot for comp in exported_comp_names):
            base_score = min(98, base_score + 10)
        items.append(
            {
                "score": base_score,
                "domain": anc["domain"],
                "source": "anchor",
                "kind": anc["kind"],
                "title": f"[{anc['kind']}] {anc['symbol']} ({Path(anc['rel_path']).name}:{anc['line_no']})",
                "file_id": anc["file_id"],
                "rel_path": anc["rel_path"],
                "line_no": anc["line_no"],
                "detail": anc["detail"],
                "recommended_action": anchor_actions.get(anc["kind"], "Inspect anchor context via scan_patterns.py --show-file."),
            }
        )

    items.sort(key=lambda x: (-x["score"], x["domain"], x["rel_path"], x["line_no"]))
    ranked: List[Dict[str, Any]] = []
    for idx, item in enumerate(items[:300], start=1):
        ranked.append(
            {
                "queue_id": f"Q{idx:04d}",
                "priority": _priority_label(item["score"]),
                **item,
            }
        )
    return ranked


# ---------------------------------------------------------------------------
# Persistent OWASP MASVS 8-Domain State Board Initializer
# ---------------------------------------------------------------------------

def init_audit_state(triage: Dict[str, Any]) -> Dict[str, Any]:
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    stop_loss = bool((triage.get("stop_loss") or {}).get("recommended"))
    stop_reasons = (triage.get("stop_loss") or {}).get("reasons") or []
    stop_reason_str = "; ".join(stop_reasons) if stop_reasons else "Protected binary prevents full static code recovery"

    # When strong packer / encrypted IPA stop-loss triggers, pre-mark code-heavy domains as limited
    code_only_domains = {"D1", "D2", "D3", "D6"}

    domains: Dict[str, Dict[str, Any]] = {}
    for d in MASVS_DOMAINS:
        did = d["id"]
        if stop_loss and did in code_only_domains:
            status = "limited"
            summary = f"受限止损：{stop_reason_str}（仅审外围配置/明文资源，未做脱壳）"
        else:
            status = "pending"
            summary = ""
        domains[did] = {
            "id": did,
            "masvs_id": d["masvs_id"],
            "name": d["name"],
            "scope": d["scope"],
            "status": status,
            "summary": summary,
            "updated_at": now,
        }

    return {
        "schema_version": 1,
        "created_at": now,
        "updated_at": now,
        "package_filename": (triage.get("package") or {}).get("filename", ""),
        "package_format": (triage.get("package") or {}).get("format", ""),
        "stop_loss_recommended": stop_loss,
        "domains": domains,
    }


# ---------------------------------------------------------------------------
# Main Index Builder
# ---------------------------------------------------------------------------

def build_index(
    triage_path: Path,
    out_dir: Path,
    decompiled_dir: Optional[Path] = None,
    *,
    reset_state: bool = False,
) -> Dict[str, Any]:
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    triage_path = triage_path.resolve()
    if not triage_path.is_file():
        raise FileNotFoundError(f"triage.json not found: {triage_path}")

    triage = json.loads(triage_path.read_text(encoding="utf-8"))
    app_package = ""
    if isinstance(triage.get("android"), dict):
        app_package = (triage["android"].get("manifest") or {}).get("package", "") or ""
    elif isinstance(triage.get("ios"), dict):
        app_package = triage["ios"].get("bundle_id", "") or ""
    elif isinstance(triage.get("harmony"), dict):
        app_package = triage["harmony"].get("bundle_name", "") or ""

    # Load or initialize file_index.json to preserve existing Fxxxx IDs
    file_index_path = out_dir / "file_index.json"
    if file_index_path.is_file():
        file_index_doc = json.loads(file_index_path.read_text(encoding="utf-8"))
    else:
        file_index_doc = {"schema_version": 1, "out_dir": str(out_dir), "next_id": 1, "files": {}}

    files_by_id: Dict[str, Dict[str, Any]] = file_index_doc.get("files", {})
    abs_to_fid: Dict[str, str] = {
        _path_key(v["abs_path"]): fid
        for fid, v in files_by_id.items()
        if v.get("abs_path")
    }
    next_id = int(file_index_doc.get("next_id", len(files_by_id) + 1))

    def _register_file(abs_p: Path, rel_p: str, origin: str, kind: str, is_tp: bool, size: int) -> str:
        nonlocal next_id
        resolved_p = abs_p.resolve()
        key = _path_key(resolved_p)
        if key in abs_to_fid:
            fid = abs_to_fid[key]
            files_by_id[fid]["is_third_party"] = is_tp
            return fid
        fid = f"F{next_id:04d}"
        next_id += 1
        files_by_id[fid] = {
            "file_id": fid,
            "rel_path": rel_p,
            "abs_path": str(resolved_p),
            "origin": origin,
            "size": size,
            "kind": kind,
            "is_third_party": is_tp,
        }
        abs_to_fid[key] = fid
        return fid

    # Gather files to index from extracted/ and optional --decompiled
    sources_to_index: List[Tuple[Path, str, str]] = []
    extracted_dir = out_dir / "extracted"
    if extracted_dir.is_dir():
        for abs_p, rel_p, origin in _iter_source_files(extracted_dir, "extracted"):
            sources_to_index.append((abs_p, f"extracted/{rel_p}", origin))

    decompiled_root_str = ""
    if decompiled_dir is not None:
        decompiled_dir = decompiled_dir.resolve()
        if not decompiled_dir.is_dir():
            raise FileNotFoundError(f"Decompiled directory not found: {decompiled_dir}")
        decompiled_root_str = str(decompiled_dir)
        for abs_p, rel_p, origin in _iter_source_files(decompiled_dir, "decompiled"):
            sources_to_index.append((abs_p, rel_p, origin))

    db_path = out_dir / "static_index.sqlite"
    with tempfile.NamedTemporaryFile(
        dir=str(out_dir),
        prefix=f".{db_path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp_db_fh:
        tmp_db_path = Path(tmp_db_fh.name)
    conn: Optional[sqlite3.Connection] = None
    try:
        conn, fts5_enabled = init_sqlite(tmp_db_path)

        all_anchors: List[Dict[str, Any]] = []
        retrofit_endpoints: List[Dict[str, Any]] = []
        auth_interceptors: List[Dict[str, Any]] = []
        hybrid_endpoints: List[Dict[str, Any]] = []
        base_url_candidates: Set[str] = set()
        url_candidates: Set[str] = set()

        # Seed URL candidates from triage DEX strings
        if isinstance(triage.get("android"), dict):
            dex_strings = (triage["android"].get("dex") or {}).get("interesting_strings") or []
            for s in dex_strings:
                if len(url_candidates) >= 2000:
                    break
                for um in URL_LITERAL_RE.finditer(s):
                    cleaned_u = _clean_extracted_url(um.group(0))
                    if cleaned_u and not _is_noisy_url(cleaned_u):
                        url_candidates.add(cleaned_u)
                        if len(url_candidates) >= 2000:
                            break

        anchor_seq = 1
        indexed_files_count = 0
        third_party_files_count = 0
        fts_indexed_count = 0

        for abs_p, rel_p, origin in sources_to_index:
            ext = abs_p.suffix.lower()
            is_tp = (origin == "decompiled") and is_third_party_path(rel_p, app_package=app_package)
            size = abs_p.stat().st_size
            fid = _register_file(abs_p, rel_p, origin, ext.lstrip(".") or "text", is_tp, size)

            if is_tp:
                third_party_files_count += 1
                conn.execute(
                    "INSERT OR REPLACE INTO files(file_id, rel_path, abs_path, kind, is_third_party, lines, size) "
                    "VALUES (?, ?, ?, ?, 1, 0, ?)",
                    (fid, rel_p, str(abs_p.resolve()), ext.lstrip(".") or "text", size),
                )
                continue

            try:
                text = abs_p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = text.splitlines()
            indexed_files_count += 1

            conn.execute(
                "INSERT OR REPLACE INTO files(file_id, rel_path, abs_path, kind, is_third_party, lines, size) "
                "VALUES (?, ?, ?, ?, 0, ?, ?)",
                (fid, rel_p, str(abs_p.resolve()), ext.lstrip(".") or "text", len(lines), size),
            )

            # Full-text index only first-party code / hybrid scripts / XML configs
            if fts5_enabled:
                conn.execute(
                    "INSERT INTO code_fts(file_id, rel_path, content) VALUES (?, ?, ?)",
                    (fid, rel_p, text),
                )
            else:
                conn.execute(
                    "INSERT OR REPLACE INTO code_plain(file_id, rel_path, content) VALUES (?, ?, ?)",
                    (fid, rel_p, text),
                )
            fts_indexed_count += 1

            # Extract base URLs & general URLs
            for bm in BASE_URL_RE.finditer(text):
                u = _clean_extracted_url(bm.group(1) or bm.group(2) or "")
                if u and not _is_noisy_url(u):
                    base_url_candidates.add(u)
                    if len(url_candidates) < 2000:
                        url_candidates.add(u)
            if len(url_candidates) < 2000:
                for um in URL_LITERAL_RE.finditer(text):
                    cleaned_u = _clean_extracted_url(um.group(0))
                    if cleaned_u and not _is_noisy_url(cleaned_u):
                        url_candidates.add(cleaned_u)
                        if len(url_candidates) >= 2000:
                            break

            # Extract anchors line-by-line
            if ext in CODE_EXTENSIONS:
                for line_no, line in enumerate(lines, start=1):
                    for kind, rx, domain in ANCHOR_RULES:
                        m = rx.search(line)
                        if not m:
                            continue
                        # Pick most informative non-empty capture group as symbol
                        sym = next((g for g in m.groups()[1:] if g), None) or m.group(1) or m.group(0)
                        sym = sym.strip()[:120]
                        detail = line.strip()[:240]
                        aid = f"A{anchor_seq:05d}"
                        anchor_seq += 1
                        anc_rec = {
                            "anchor_id": aid,
                            "file_id": fid,
                            "rel_path": rel_p,
                            "kind": kind,
                            "domain": domain,
                            "symbol": sym,
                            "detail": detail,
                            "line_no": line_no,
                        }
                        all_anchors.append(anc_rec)
                        conn.execute(
                            "INSERT INTO anchors(anchor_id, file_id, rel_path, kind, domain, symbol, detail, line_no) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (aid, fid, rel_p, kind, domain, sym, detail, line_no),
                        )
                        if kind == "http_interceptor":
                            low_text = text.lower()
                            auth_hints = [
                                kw for kw in ("authorization", "x-sign", "signature", "token", "hmac", "nonce", "timestamp")
                                if kw in low_text
                            ]
                            auth_interceptors.append(
                                {
                                    "file_id": fid,
                                    "rel_path": rel_p,
                                    "line_no": line_no,
                                    "detail": detail,
                                    "auth_sign_hints": auth_hints,
                                }
                            )

                # Retrofit annotations (Java / Kotlin)
                if ext in (".java", ".kt"):
                    eps, ep_anchors = extract_retrofit_endpoints(text, lines, fid, rel_p)
                    retrofit_endpoints.extend(eps)
                    for ea in ep_anchors:
                        aid = f"A{anchor_seq:05d}"
                        anchor_seq += 1
                        ea["anchor_id"] = aid
                        all_anchors.append(ea)
                        conn.execute(
                            "INSERT INTO anchors(anchor_id, file_id, rel_path, kind, domain, symbol, detail, line_no) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (aid, fid, rel_p, ea["kind"], ea["domain"], ea["symbol"], ea["detail"], ea["line_no"]),
                        )

                # Hybrid JS/TS/Bundle endpoint candidates
                if ext in HYBRID_JS_EXTENSIONS:
                    for line_no, line in enumerate(lines, start=1):
                        for hm in HYBRID_REQ_URL_RE.finditer(line):
                            ep_u = _clean_extracted_url(hm.group(1))
                            if ep_u and not _is_noisy_url(ep_u):
                                hybrid_endpoints.append(
                                    {
                                        "url_or_path": ep_u,
                                        "file_id": fid,
                                        "rel_path": rel_p,
                                        "line_no": line_no,
                                    }
                                )

        now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
        meta_rows = [
            ("schema_version", "1"),
            ("built_at", now_iso),
            ("fts5_enabled", "1" if fts5_enabled else "0"),
            ("package_name", app_package),
            ("decompiled_root", decompiled_root_str),
            ("out_dir", str(out_dir)),
        ]
        conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", meta_rows)
        conn.commit()
        conn.close()
        conn = None
        os.replace(tmp_db_path, db_path)
    except Exception:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        try:
            tmp_db_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    # Save updated file_index.json
    file_index_doc["next_id"] = next_id
    file_index_doc["files"] = files_by_id
    file_index_doc["decompiled_root"] = decompiled_root_str
    atomic_write_json(file_index_path, file_index_doc)

    # Save api_inventory.json
    for idx, ep in enumerate(retrofit_endpoints, start=1):
        ep["endpoint_id"] = f"API-{idx:04d}"
    api_inventory = {
        "schema_version": 1,
        "generated_at": now_iso,
        "package_name": app_package,
        "base_url_candidates": sorted(base_url_candidates),
        "retrofit_endpoints": retrofit_endpoints,
        "auth_and_sign_interceptors": auth_interceptors,
        "hybrid_endpoints": hybrid_endpoints[:300],
        "url_candidates": sorted(url_candidates)[:500],
    }
    atomic_write_json(out_dir / "api_inventory.json", api_inventory)

    # Save audit_queue.json
    queue_items = build_audit_queue(triage, all_anchors)
    audit_queue = {
        "schema_version": 1,
        "generated_at": now_iso,
        "total_items": len(queue_items),
        "items": queue_items,
    }
    atomic_write_json(out_dir / "audit_queue.json", audit_queue)

    # Initialize or preserve audit_state.json & findings_draft.json
    state_path = out_dir / "audit_state.json"
    if reset_state or not state_path.is_file():
        atomic_write_json(state_path, init_audit_state(triage))

    draft_path = out_dir / "findings_draft.json"
    if reset_state or not draft_path.is_file():
        atomic_write_json(
            draft_path,
            {
                "schema_version": 1,
                "created_at": now_iso,
                "updated_at": now_iso,
                "findings": [],
            },
        )

    return {
        "status": "ok",
        "mode": "decompiled" if decompiled_dir else "triage_fallback",
        "fts5_enabled": fts5_enabled,
        "indexed_first_party_files": indexed_files_count,
        "filtered_third_party_files": third_party_files_count,
        "fts_indexed_files": fts_indexed_count,
        "anchors_count": len(all_anchors),
        "retrofit_endpoints_count": len(retrofit_endpoints),
        "auth_interceptors_count": len(auth_interceptors),
        "hybrid_endpoints_count": len(hybrid_endpoints),
        "audit_queue_count": len(queue_items),
        "artifacts": {
            "sqlite": str(db_path),
            "api_inventory": str(out_dir / "api_inventory.json"),
            "audit_queue": str(out_dir / "audit_queue.json"),
            "audit_state": str(state_path),
            "findings_draft": str(draft_path),
            "file_index": str(file_index_path),
        },
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="build_index.py",
        description=(
            "ARTEX Stage 1 structural pre-index engine: builds SQLite FTS5 anti-obfuscation "
            "anchor index, Retrofit/OkHttp api_inventory.json, prioritized audit_queue.json, "
            "and persistent OWASP MASVS 8-domain audit_state.json."
        ),
    )
    p.add_argument("--triage", required=True, help="Path to <out_dir>/triage.json")
    p.add_argument("--decompiled", default=None, help="Optional decompiled source directory (L3/L1)")
    p.add_argument("--out", required=True, help="Output analysis directory")
    p.add_argument("--reset-state", action="store_true", help="Reset audit_state.json and findings_draft.json")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    configure_utf8_io()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        summary = build_index(
            Path(args.triage),
            Path(args.out),
            Path(args.decompiled) if args.decompiled else None,
            reset_state=args.reset_state,
        )
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
