#!/usr/bin/env python3
"""
ARTEX APP Static Audit — Stage 3: Mechanical Anti-Hallucination Verifier (verify_findings.py)

100% pure Python 3 standard library. Deterministic final quality gate before
emitting an audit report:
  1. Verifies every Tier 1 finding in <out_dir>/findings_draft.json:
     - File existence & strict containment inside allowed analysis directories
     - Exact line range bounds + whitespace-normalized code_excerpt truthfulness (0% hallucination)
     - Third-party SDK noise exclusion (unless call chain from app code is proven)
     - Exported component / permission cross-check against <out_dir>/triage.json
     - Hardcoded secret format, Shannon entropy, placeholder & benign public AppID exclusion
  2. Verifies OWASP MASVS D1–D8 completeness in <out_dir>/audit_state.json
     (no domain remains 'pending' or 'in_progress'; 'limited' must include a reason).
  3. Writes <out_dir>/verification_report.json and returns exit code 0 iff passed,
     else exit code 1.
  4. Provides offline 100-point Benchmark Rubric scoring helper (SPEC §5).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REQUIRED_DOMAINS: Tuple[str, ...] = ("D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8")

COMPONENT_CATEGORIES = frozenset(
    {
        "exported_component", "exported_activity", "exported_service",
        "exported_receiver", "exported_provider", "ipc_exposure",
        "deeplink", "provider_exposure", "harmony_exported_ability",
    }
)

SECRET_CATEGORIES = frozenset(
    {
        "hardcoded_secret", "secret", "credential", "api_key",
        "private_key", "cloud_key", "webhook_secret",
    }
)

PLACEHOLDER_PATTERNS: Tuple[str, ...] = (
    "example", "placeholder", "your_", "your-", "changeme", "change_me",
    "replace_me", "dummy", "mock", "sample", "demo", "xxxx", "000000",
    "123456", "abcdef", "test_key", "test_secret", "test_token", "fake_",
    "todo", "insert_here", "my_secret",
)

# Public non-secret client identifiers commonly misreported as hardcoded secrets
PUBLIC_APPID_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("wechat_public_appid", re.compile(r"^wx[0-9a-f]{16}$", re.IGNORECASE)),
    ("qq_or_numeric_appid", re.compile(r"^\d{6,14}$")),
)

PUBLIC_ID_CONTEXT_RE = re.compile(
    r"(?i)\b(?:umeng|bugly|wx_?app_?id|wechat_?app_?id|qq_?app_?id|amap_?key|"
    r"baidu_?map|jpush_?appkey|app_?id|application_?id|sentry_?dsn)\b"
)

THIRD_PARTY_PATH_PREFIXES: Tuple[str, ...] = (
    "androidx/", "android/support/", "kotlin/", "kotlinx/", "java/", "javax/",
    "dalvik/", "sun/", "com/android/", "com/google/android/", "com/google/gson/",
    "com/google/protobuf/", "com/google/firebase/", "com/google/common/",
    "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "org/apache/",
    "org/json/", "org/bouncycastle/", "com/squareup/", "com/bumptech/glide/",
    "com/facebook/react/", "io/flutter/",
    "com/umeng/", "com/tencent/bugly/", "com/tencent/mm/opensdk/",
    "com/tencent/tbs/", "com/tencent/smtt/", "com/alipay/sdk/",
    "com/taobao/accs/", "com/ut/mini/", "cn/jpush/", "cn/jiguang/",
    "com/igexin/", "com/getui/", "com/baidu/location/", "com/baidu/mapapi/",
    "com/amap/", "com/autonavi/", "com/huawei/hms/", "com/xiaomi/mipush/",
    "com/bytedance/sdk/", "com/ss/android/", "com/sensorsdata/",
    "com/growingio/", "com/qihoo360/", "com/sina/weibo/sdk/", "com/mob/",
)

LINE_PREFIX_RE = re.compile(r"^(?:>>>|\s)*L\d{1,6}:\s?")
QUOTED_LITERAL_RE = re.compile(r"[\"']([^\"']{6,200})[\"']")
HIGH_CONF_AK_RE = re.compile(r"^(?:AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{12,24}|AKID[0-9A-Za-z]{20,36})$")
PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


# ---------------------------------------------------------------------------
# Helpers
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
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_ws(line: str) -> str:
    cleaned = LINE_PREFIX_RE.sub("", line)
    return " ".join(cleaned.strip().split())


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
    return any(low.startswith(p) for p in THIRD_PARTY_PATH_PREFIXES) or "/node_modules/" in f"/{low}"


def _path_within_any(target: Path, roots: List[Path]) -> bool:
    try:
        resolved = target.resolve()
    except OSError:
        return False
    for r in roots:
        try:
            resolved.relative_to(r.resolve())
            return True
        except ValueError:
            continue
    return False


# ---------------------------------------------------------------------------
# Secret Validation
# ---------------------------------------------------------------------------

def validate_secret_candidate(
    finding: Dict[str, Any],
    code_excerpt: str,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate a hardcoded secret finding.
    Returns (ok, error_code, detail).
    """
    if PEM_PRIVATE_KEY_RE.search(code_excerpt) or PEM_PRIVATE_KEY_RE.search(str(finding.get("secret_sample", ""))):
        return True, None, None

    candidate = str(finding.get("secret_sample", "") or "").strip()
    if not candidate:
        # Extract candidate quoted literals from code_excerpt
        lits = QUOTED_LITERAL_RE.findall(code_excerpt)
        if lits:
            # Prefer highest-entropy literal or cloud AK match
            ak_hit = next((s for s in lits if HIGH_CONF_AK_RE.match(s)), None)
            candidate = ak_hit or max(lits, key=lambda s: (shannon_entropy(s), len(s)))

    if not candidate:
        return False, "secret_value_missing", "No secret_sample or quoted literal found in code_excerpt"

    low = candidate.lower()
    # Placeholder rejection
    for pat in PLACEHOLDER_PATTERNS:
        if pat in low:
            return False, "secret_placeholder_rejected", f"Candidate matches placeholder pattern '{pat}'"

    # Check if excerpt/title indicates a public non-secret AppID
    combined_ctx = f"{finding.get('title', '')} {code_excerpt}"
    for label, rx in PUBLIC_APPID_PATTERNS:
        if rx.match(candidate):
            return False, "public_appid_not_secret", f"Candidate matches benign public identifier ({label})"
    if PUBLIC_ID_CONTEXT_RE.search(combined_ctx) and not re.search(
        r"(?i)\b(?:secret|private|sk|access_?key_?secret|password|token)\b", combined_ctx
    ):
        return False, "public_appid_not_secret", "Context indicates public analytics/SDK AppID rather than secret credential"

    if len(candidate) < 8:
        return False, "secret_too_short", f"Candidate length {len(candidate)} < 8"

    ent = shannon_entropy(candidate)
    if HIGH_CONF_AK_RE.match(candidate):
        if ent < 2.5 or len(set(candidate)) <= 3:
            return False, "secret_low_entropy", f"Cloud AK candidate has suspiciously low entropy ({ent:.2f})"
        return True, None, None

    if ent < 3.0:
        return False, "secret_low_entropy", f"Shannon entropy {ent:.2f} < 3.0 bits/char"

    return True, None, None


# ---------------------------------------------------------------------------
# Exported Component Cross-Check
# ---------------------------------------------------------------------------

def validate_exported_component(
    finding: Dict[str, Any],
    triage: Optional[Dict[str, Any]],
) -> Tuple[bool, Optional[str], Optional[str]]:
    """Cross-check an exported component finding against triage.json."""
    if not triage:
        return False, "triage_missing_for_component_check", "triage.json is required to verify exported components"

    comp_name = str(finding.get("component_name", "") or "").strip()
    if not comp_name:
        return False, "component_name_missing", "Exported component Tier 1 finding must specify 'component_name'"

    # Android check
    android = triage.get("android")
    if isinstance(android, dict):
        manifest = android.get("manifest") or {}
        pkg = manifest.get("package", "") or ""
        comps = manifest.get("components") or []
        norm_target = f"{pkg}{comp_name}" if comp_name.startswith(".") and pkg else comp_name
        match = next(
            (c for c in comps if c.get("name") == norm_target or c.get("name") == comp_name or c.get("name", "").endswith(f".{comp_name}")),
            None,
        )
        if not match:
            return False, "component_not_found_in_manifest", f"Component '{comp_name}' not present in triage.json"
        if not match.get("exported") or not match.get("enabled", True):
            return (
                False,
                "component_not_exported_or_disabled",
                f"Component '{match['name']}' has exported={match.get('exported')}, enabled={match.get('enabled')}",
            )
        perm = match.get("permission")
        perm_level = str(match.get("permission_level") or "")
        # If component requires a permission (or both read & write permissions for provider) and no bypass is proven
        is_protected = bool(perm) or (
            match.get("type") == "provider" and bool(match.get("read_permission")) and bool(match.get("write_permission"))
        )
        if is_protected and not finding.get("permission_bypass_proven"):
            return (
                False,
                "component_protected_by_permission",
                f"Component '{match['name']}' is guarded by permission='{perm or match.get('read_permission')}' (level={perm_level}); prove bypass or downgrade to tier2",
            )
        return True, None, None

    # HarmonyOS check
    harmony = triage.get("harmony")
    if isinstance(harmony, dict):
        all_ab = (harmony.get("abilities") or []) + (harmony.get("extension_abilities") or [])
        match = next((a for a in all_ab if a.get("name") == comp_name), None)
        if not match:
            return False, "component_not_found_in_manifest", f"Ability '{comp_name}' not present in HarmonyOS triage.json"
        if not match.get("exported"):
            return False, "component_not_exported_or_disabled", f"Ability '{comp_name}' is not exported"
        if match.get("permissions") and not finding.get("permission_bypass_proven"):
            return False, "component_protected_by_permission", f"Ability '{comp_name}' requires permissions={match.get('permissions')}"
        return True, None, None

    return True, None, None


# ---------------------------------------------------------------------------
# Main Verification Engine
# ---------------------------------------------------------------------------

def verify_findings(out_dir: Path) -> Tuple[Dict[str, Any], int]:
    """Run full mechanical verification on <out_dir>. Returns (report_dict, exit_code)."""
    out_dir = out_dir.resolve()
    draft_path = out_dir / "findings_draft.json"
    state_path = out_dir / "audit_state.json"
    fidx_path = out_dir / "file_index.json"
    triage_path = out_dir / "triage.json"

    triage: Optional[Dict[str, Any]] = None
    app_package = ""
    if triage_path.is_file():
        triage = json.loads(triage_path.read_text(encoding="utf-8"))
        if isinstance(triage.get("android"), dict):
            app_package = (triage["android"].get("manifest") or {}).get("package", "") or ""
        elif isinstance(triage.get("ios"), dict):
            app_package = triage["ios"].get("bundle_id", "") or ""
        elif isinstance(triage.get("harmony"), dict):
            app_package = triage["harmony"].get("bundle_name", "") or ""

    fidx_doc: Dict[str, Any] = {}
    files_by_id: Dict[str, Dict[str, Any]] = {}
    allowed_roots: List[Path] = [out_dir]
    if fidx_path.is_file():
        fidx_doc = json.loads(fidx_path.read_text(encoding="utf-8"))
        files_by_id = fidx_doc.get("files") or {}
        dec_root = fidx_doc.get("decompiled_root")
        if dec_root:
            allowed_roots.append(Path(dec_root))
        for sr in fidx_doc.get("scan_roots") or []:
            allowed_roots.append(Path(sr))

    # 1. Check 8-domain audit_state.json completeness
    incomplete_domains: List[Dict[str, str]] = []
    if not state_path.is_file():
        for did in REQUIRED_DOMAINS:
            incomplete_domains.append({"domain": did, "status": "missing", "reason": "audit_state.json not found"})
    else:
        state_doc = json.loads(state_path.read_text(encoding="utf-8"))
        domains_map = state_doc.get("domains") or {}
        for did in REQUIRED_DOMAINS:
            entry = domains_map.get(did)
            if not isinstance(entry, dict):
                incomplete_domains.append({"domain": did, "status": "missing", "reason": "Domain missing from audit_state.json"})
                continue
            st = str(entry.get("status", "pending")).lower()
            summary = str(entry.get("summary", "") or "").strip()
            if st not in ("done", "limited"):
                incomplete_domains.append({"domain": did, "status": st, "reason": f"Domain {did} is still '{st}'"})
            elif st == "limited" and not summary:
                incomplete_domains.append({"domain": did, "status": st, "reason": f"Domain {did} marked 'limited' without justification summary"})

    # 2. Load findings_draft.json
    findings: List[Dict[str, Any]] = []
    if draft_path.is_file():
        draft_doc = json.loads(draft_path.read_text(encoding="utf-8"))
        findings = draft_doc.get("findings") or []

    passed_items: List[Dict[str, Any]] = []
    failed_items: List[Dict[str, Any]] = []
    downgrade_suggestions: List[Dict[str, Any]] = []
    tier1_total = 0
    tier2_total = 0

    for idx, f in enumerate(findings, start=1):
        fid_label = str(f.get("id") or f"FND-IDX-{idx}")
        tier = str(f.get("tier", "")).lower()

        if tier == "tier2":
            tier2_total += 1
            passed_items.append({"finding_id": fid_label, "tier": "tier2", "title": f.get("title", "")})
            continue

        if tier != "tier1":
            failed_items.append(
                {
                    "finding_id": fid_label,
                    "title": f.get("title", ""),
                    "reasons": ["invalid_tier"],
                    "details": [f"Finding tier must be 'tier1' or 'tier2', got '{tier}'"],
                }
            )
            continue

        tier1_total += 1
        reasons: List[str] = []
        details: List[str] = []

        # Resolve file via file_id or file_path
        resolved_path: Optional[Path] = None
        rel_path_str = str(f.get("file_path") or "")
        file_id = f.get("file_id")
        if file_id and file_id in files_by_id:
            rec = files_by_id[file_id]
            resolved_path = Path(rec["abs_path"])
            if not rel_path_str:
                rel_path_str = str(rec.get("rel_path") or "")
        elif rel_path_str:
            cand = Path(rel_path_str)
            if cand.is_absolute():
                resolved_path = cand
            else:
                # Search across allowed roots
                for root in allowed_roots:
                    trial = root / cand
                    if trial.is_file():
                        resolved_path = trial
                        break
                if resolved_path is None:
                    resolved_path = out_dir / cand

        if resolved_path is None or not resolved_path.is_file():
            reasons.append("file_not_found")
            details.append(f"Target file does not exist (file_id={file_id}, file_path={rel_path_str})")
        elif not _path_within_any(resolved_path, allowed_roots):
            reasons.append("file_outside_analysis_root")
            details.append(f"Target file escapes allowed analysis roots: {resolved_path}")
        else:
            # Check third-party SDK noise gate
            if is_third_party_path(rel_path_str, app_package=app_package):
                if not (f.get("call_chain_proven") is True and str(f.get("caller_evidence") or "").strip()):
                    reasons.append("third_party_sdk_unproven")
                    details.append(
                        f"File '{rel_path_str}' is inside a third-party SDK without proven app-code reachability"
                    )
                    downgrade_suggestions.append(
                        {
                            "finding_id": fid_label,
                            "suggested_tier": "tier2",
                            "reason": "Third-party SDK file without proven first-party call chain",
                        }
                    )

            # Check line bounds and exact code_excerpt match
            line_start = f.get("line_start")
            line_end = f.get("line_end")
            code_excerpt = str(f.get("code_excerpt") or "")

            if not isinstance(line_start, int) or not isinstance(line_end, int) or line_start < 1 or line_end < line_start:
                reasons.append("invalid_line_range")
                details.append(f"Invalid line_start={line_start}, line_end={line_end}")
            elif not code_excerpt.strip():
                reasons.append("missing_code_excerpt")
                details.append("Tier 1 finding must provide non-empty code_excerpt")
            else:
                file_lines = resolved_path.read_text(encoding="utf-8", errors="replace").splitlines()
                total_lines = len(file_lines)
                if line_start > total_lines or line_end > total_lines:
                    reasons.append("line_range_out_of_bounds")
                    details.append(
                        f"Requested lines {line_start}..{line_end} exceed file length ({total_lines} lines)"
                    )
                else:
                    slice_lines = file_lines[line_start - 1 : line_end]
                    norm_slice_lines = [_normalize_ws(ln) for ln in slice_lines]
                    norm_slice_joined = "\n".join(norm_slice_lines)
                    excerpt_lines = [
                        _normalize_ws(ln)
                        for ln in code_excerpt.splitlines()
                        if _normalize_ws(ln)
                    ]
                    if not excerpt_lines:
                        reasons.append("missing_code_excerpt")
                        details.append("code_excerpt contains no non-whitespace lines")
                    else:
                        unmatched = [
                            ex for ex in excerpt_lines
                            if not any(ex in sl for sl in norm_slice_lines) and ex not in norm_slice_joined
                        ]
                        if unmatched:
                            reasons.append("code_excerpt_mismatch")
                            details.append(
                                f"Code excerpt not found verbatim within lines {line_start}..{line_end}: {unmatched[0][:120]}"
                            )

        # Category-specific checks
        category = str(f.get("category") or "").lower().strip()
        if category in COMPONENT_CATEGORIES or f.get("component_name"):
            ok, err_code, err_detail = validate_exported_component(f, triage)
            if not ok and err_code:
                reasons.append(err_code)
                details.append(err_detail or err_code)
                if err_code == "component_protected_by_permission":
                    downgrade_suggestions.append(
                        {
                            "finding_id": fid_label,
                            "suggested_tier": "tier2",
                            "reason": err_detail,
                        }
                    )

        if category in SECRET_CATEGORIES or str(f.get("rule_id") or "").upper().startswith("SEC-"):
            ok, err_code, err_detail = validate_secret_candidate(f, str(f.get("code_excerpt") or ""))
            if not ok and err_code:
                reasons.append(err_code)
                details.append(err_detail or err_code)
                downgrade_suggestions.append(
                    {
                        "finding_id": fid_label,
                        "suggested_tier": "tier2",
                        "reason": err_detail,
                    }
                )

        if reasons:
            failed_items.append(
                {
                    "finding_id": fid_label,
                    "title": f.get("title", ""),
                    "domain": f.get("domain", ""),
                    "reasons": reasons,
                    "details": details,
                }
            )
        else:
            passed_items.append(
                {
                    "finding_id": fid_label,
                    "tier": "tier1",
                    "domain": f.get("domain", ""),
                    "title": f.get("title", ""),
                    "file_path": rel_path_str,
                    "line_start": f.get("line_start"),
                    "line_end": f.get("line_end"),
                }
            )

    passed = (len(failed_items) == 0) and (len(incomplete_domains) == 0)
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    report = {
        "schema_version": 1,
        "generated_at": now_iso,
        "out_dir": str(out_dir),
        "passed": passed,
        "summary": {
            "total_findings": len(findings),
            "tier1_total": tier1_total,
            "tier1_passed": tier1_total - len([x for x in failed_items if "invalid_tier" not in x["reasons"]]),
            "tier1_failed": len(failed_items),
            "tier2_total": tier2_total,
            "domains_complete": len(REQUIRED_DOMAINS) - len(incomplete_domains),
            "domains_incomplete": len(incomplete_domains),
        },
        "passed_items": passed_items,
        "failed_items": failed_items,
        "downgrade_suggestions": downgrade_suggestions,
        "incomplete_domains": incomplete_domains,
    }
    atomic_write_json(out_dir / "verification_report.json", report)
    return report, (0 if passed else 1)


# ---------------------------------------------------------------------------
# Offline 100-Point Benchmark Rubric Scoring Helper (SPEC §5)
# ---------------------------------------------------------------------------

RUBRIC_WEIGHTS: Dict[str, float] = {
    "surface_and_anti_obfuscation": 15.0,  # 1. 攻击面测绘与抗混淆定位 (15)
    "masvs_recall": 35.0,                  # 2. OWASP MASVS 8 域召回率 (35)
    "precision_and_anti_hallucination": 20.0,  # 3. 精准率与防幻觉门禁 (20)
    "callchain_and_api_inventory": 15.0,   # 4. 跨类/跨语言调用链与 API 契约还原 (15)
    "engineering_stability": 15.0,         # 5. 工程稳定性与既有业务零回归 (15)
}


def compute_rubric_score(
    *,
    surface_ratio: float,
    recall_ratio: float,
    precision_ratio: float,
    callchain_api_ratio: float,
    stability_ratio: float,
    verification_passed: bool = True,
) -> Dict[str, Any]:
    """
    Compute 100-point Benchmark Rubric score per SPEC §5.
    Each input ratio is clamped to [0.0, 1.0].
    If verification_passed is False, precision_and_anti_hallucination is capped at 50%.
    """
    def _clamp(v: float) -> float:
        return max(0.0, min(1.0, float(v)))

    r_surface = _clamp(surface_ratio)
    r_recall = _clamp(recall_ratio)
    r_precision = _clamp(precision_ratio)
    if not verification_passed:
        r_precision = min(r_precision, 0.5)
    r_callchain = _clamp(callchain_api_ratio)
    r_stability = _clamp(stability_ratio)

    breakdown = {
        "surface_and_anti_obfuscation": round(r_surface * RUBRIC_WEIGHTS["surface_and_anti_obfuscation"], 2),
        "masvs_recall": round(r_recall * RUBRIC_WEIGHTS["masvs_recall"], 2),
        "precision_and_anti_hallucination": round(r_precision * RUBRIC_WEIGHTS["precision_and_anti_hallucination"], 2),
        "callchain_and_api_inventory": round(r_callchain * RUBRIC_WEIGHTS["callchain_and_api_inventory"], 2),
        "engineering_stability": round(r_stability * RUBRIC_WEIGHTS["engineering_stability"], 2),
    }
    total = round(sum(breakdown.values()), 2)
    return {
        "total_score": total,
        "max_score": 100.0,
        "passed_90_gate": total >= 90.0 and verification_passed,
        "verification_passed": verification_passed,
        "breakdown": breakdown,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="verify_findings.py",
        description=(
            "ARTEX Stage 3 mechanical anti-hallucination verifier: validates Tier 1 "
            "file/line/code_excerpt truthfulness, manifest component permissions, "
            "secret entropy/placeholders, and OWASP MASVS D1–D8 completeness."
        ),
    )
    p.add_argument("--out", required=True, help="Analysis output directory")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    configure_utf8_io()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        report, code = verify_findings(Path(args.out))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
