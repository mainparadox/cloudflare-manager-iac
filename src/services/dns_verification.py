"""
Domain Ownership Verification (DNS TXT) Normalization, Audit & DoH Service.

ARCHITECTURE:
    Provides pure, UI-agnostic helpers for search engine and third-party DNS TXT
    verification records (Yandex Webmaster, Google Search Console, custom TXT):
    - Deterministic input normalization (auto-prefixing bare tokens, stripping
      accidental quotes/whitespace, deduplication).
    - Safety guard rejecting mail-authentication TXT records (SPF/DKIM/DMARC)
      from verification management.
    - Deterministic content-hashed HCL resource identifiers (`verify_<provider>_<hash8>`)
      so adding or removing one token never shifts or recreates sibling records.
    - Dual-resolver DNS-over-HTTPS (Cloudflare 1.1.1.1 + Google 8.8.8.8) propagation check.
    - Copyable fleet export (Markdown / BIND zone / CSV) for DNS migrations.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

VERIFICATION_PROVIDERS: tuple[str, ...] = ("yandex", "google", "custom")

PROVIDER_COMMENTS: Dict[str, str] = {
    "yandex": "Managed by IaC: Yandex Webmaster",
    "google": "Managed by IaC: Google Search Console",
    "custom": "Managed by IaC: Domain Verification",
}

# Mail and transport security TXT records must never be managed inside verification blocks.
_PROTECTED_TXT_PREFIXES: tuple[str, ...] = (
    "v=spf1",
    "v=dmarc1",
    "v=dkim1",
    "v=tlsrptv1",
    "v=stsv1",
)

# Common third-party ownership verification prefixes recognized during Cloudflare zone audits.
_CUSTOM_VERIFICATION_PREFIXES: tuple[str, ...] = (
    "facebook-domain-verification=",
    "mailru-domain:",
    "mailru-verification:",
    "ms=ms",
    "apple-domain-verification=",
    "google-gws-recovery-domain-verification=",
    "brevo-code:",
    "sendinblue-code:",
    "bing-site-verification=",
    "pinterest-site-verification=",
    "zoho-verification=",
    "atlassian-domain-verification=",
    "stripe-verification=",
    "vk-site-verification=",
)

_YANDEX_PREFIX_RE = re.compile(r"^yandex-verification\s*[:=]\s*(.*)$", re.IGNORECASE)
_GOOGLE_PREFIX_RE = re.compile(r"^google-site-verification\s*[:=]\s*(.*)$", re.IGNORECASE)


def strip_outer_quotes(raw: str) -> str:
    """
    Strips surrounding whitespace and accidental quote wrappers from a TXT value.

    Also unwraps multi-chunk RFC 1035 TXT strings returned by DoH resolvers
    (e.g. '"part1" "part2"' -> 'part1part2').
    """
    text = (raw or "").strip()
    if not text:
        return ""

    # Unwrap multi-chunk RFC 1035 quoted strings returned by DoH / DNS APIs
    if text.startswith('"') and text.endswith('"') and '" "' in text:
        chunks = re.findall(r'"((?:\\.|[^"\\])*)"', text)
        if chunks:
            text = "".join(c.replace('\\"', '"') for c in chunks).strip()

    quote_pairs = (('"', '"'), ("'", "'"), ("«", "»"), ("`", "`"))
    changed = True
    while changed and len(text) >= 2:
        changed = False
        for left, right in quote_pairs:
            if text.startswith(left) and text.endswith(right):
                text = text[len(left) : -len(right)].strip()
                changed = True
    return text


def is_protected_mail_txt(value: str) -> bool:
    """Returns True if the TXT payload belongs to SPF, DMARC, DKIM, or mail transport policies."""
    cleaned = strip_outer_quotes(value).lower()
    return any(cleaned.startswith(prefix) for prefix in _PROTECTED_TXT_PREFIXES)


def normalize_verification_value(provider: str, raw_value: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Normalizes a single user-provided verification token according to provider rules.

    :param provider: One of 'yandex', 'google', 'custom'.
    :param raw_value: Bare token or full TXT record string.
    :return: Tuple (normalized_string_or_none, error_code_or_none).
    """
    prov = (provider or "custom").strip().lower()
    if prov not in VERIFICATION_PROVIDERS:
        prov = "custom"

    cleaned = strip_outer_quotes(raw_value)
    if not cleaned:
        return None, "empty"

    if is_protected_mail_txt(cleaned):
        return None, "protected_mail"

    if prov == "yandex":
        if _GOOGLE_PREFIX_RE.match(cleaned):
            return None, "wrong_provider_google"
        m = _YANDEX_PREFIX_RE.match(cleaned)
        token = strip_outer_quotes(m.group(1)) if m else cleaned
        if not token:
            return None, "empty"
        normalized = f"yandex-verification: {token}"
    elif prov == "google":
        if _YANDEX_PREFIX_RE.match(cleaned):
            return None, "wrong_provider_yandex"
        m = _GOOGLE_PREFIX_RE.match(cleaned)
        token = strip_outer_quotes(m.group(1)) if m else cleaned
        if not token:
            return None, "empty"
        normalized = f"google-site-verification={token}"
    else:
        normalized = cleaned

    # Keep under RFC 1035 single-chunk 255-byte limit to avoid Cloudflare v5 chunk drift
    if len(normalized.encode("utf-8")) > 255:
        return None, "too_long"

    return normalized, None


def parse_verification_input(
    provider: str, raw_text: str
) -> Tuple[List[str], List[Tuple[str, str]]]:
    """
    Parses single- or multi-line user input into deduplicated normalized TXT strings.

    :return: Tuple (valid_normalized_list, rejected_list_of_(raw_line, error_code)).
    """
    valid: List[str] = []
    rejected: List[Tuple[str, str]] = []
    seen: set[str] = set()

    for line in (raw_text or "").splitlines():
        if not line.strip():
            continue
        norm, err = normalize_verification_value(provider, line)
        if err:
            rejected.append((line.strip(), err))
        elif norm and norm not in seen:
            seen.add(norm)
            valid.append(norm)

    return valid, rejected


def build_verification_tf_id(provider: str, content: str) -> str:
    """
    Builds a deterministic, HCL-safe Terraform resource name derived from content hash.

    Using a content hash prevents index-shift churn when removing an older token from a
    multi-token list and guarantees 1:1 deterministic mapping during `terraform import`.
    """
    prov = (provider or "custom").strip().lower()
    if prov not in VERIFICATION_PROVIDERS:
        prov = "custom"
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:8]
    return f"verify_{prov}_{digest}"


def normalize_verifications(raw_verifications: Any) -> List[Dict[str, str]]:
    """
    Normalizes a site's `verifications` mapping from config.yaml into render-ready TXT specs.

    Expected input shape:
        {
            "yandex": ["yandex-verification: ...", ...],
            "google": ["google-site-verification=...", ...],
            "custom": ["facebook-domain-verification=...", ...],
        }
    """
    if not isinstance(raw_verifications, dict):
        return []

    records: List[Dict[str, str]] = []
    seen_contents: set[str] = set()
    used_tf_ids: set[str] = set()

    for provider in VERIFICATION_PROVIDERS:
        raw_items = raw_verifications.get(provider)
        if isinstance(raw_items, str):
            raw_items = [raw_items]
        if not isinstance(raw_items, list):
            continue

        for item in raw_items:
            raw_val = item.get("content", "") if isinstance(item, dict) else str(item or "")
            norm, err = normalize_verification_value(provider, raw_val)
            if err or not norm or norm in seen_contents:
                continue

            base_tf_id = build_verification_tf_id(provider, norm)
            tf_id = base_tf_id
            suffix = 2
            while tf_id in used_tf_ids:
                tf_id = f"{base_tf_id}_{suffix}"
                suffix += 1

            seen_contents.add(norm)
            used_tf_ids.add(tf_id)
            records.append(
                {
                    "provider": provider,
                    "content": norm,
                    "tf_id": tf_id,
                    "comment": PROVIDER_COMMENTS[provider],
                }
            )

    return records


def classify_cloudflare_txt(content: str) -> str:
    """
    Classifies a live Cloudflare TXT record value for zone audits.

    Returns one of: 'yandex', 'google', 'custom_candidate', 'protected_mail', 'other'.
    """
    cleaned = strip_outer_quotes(content)
    lower = cleaned.lower()

    if is_protected_mail_txt(cleaned):
        return "protected_mail"
    if _YANDEX_PREFIX_RE.match(cleaned):
        return "yandex"
    if _GOOGLE_PREFIX_RE.match(cleaned):
        return "google"
    if any(lower.startswith(prefix) for prefix in _CUSTOM_VERIFICATION_PREFIXES):
        return "custom_candidate"
    return "other"


def is_apex_record(record_name: str, domain_puny: str) -> bool:
    """Checks whether a Cloudflare DNS record name corresponds to the zone apex (@)."""
    rec = (record_name or "").strip().lower().rstrip(".")
    dom = (domain_puny or "").strip().lower().rstrip(".")
    return rec == "@" or (bool(dom) and rec == dom)


def _query_doh_txt(url: str, domain_puny: str, timeout: float = 4.0) -> Tuple[bool, List[str], str]:
    """Queries a DNS-over-HTTPS JSON endpoint for apex TXT records."""
    try:
        resp = requests.get(
            url,
            params={"name": domain_puny, "type": "TXT"},
            headers={"Accept": "application/dns-json"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return False, [], f"HTTP {resp.status_code}"
        data = resp.json()
        answers = data.get("Answer") or []
        txt_values: List[str] = []
        for ans in answers:
            # DNS RR type 16 == TXT
            if ans.get("type") == 16 and ans.get("data"):
                txt_values.append(strip_outer_quotes(str(ans["data"])))
        return True, txt_values, ""
    except Exception as exc:
        return False, [], str(exc)


def check_dns_txt_doh(
    domain_puny: str,
    expected_contents: List[str],
    timeout: float = 4.0,
) -> Dict[str, Any]:
    """
    Verifies live public TXT propagation via Cloudflare (1.1.1.1) and Google (8.8.8.8) DoH.

    :param domain_puny: ASCII/Punycode domain name.
    :param expected_contents: Normalized verification TXT strings expected at apex.
    :return: Structured propagation report for UI rendering.
    """
    cf_ok, cf_txt, cf_err = _query_doh_txt("https://cloudflare-dns.com/dns-query", domain_puny, timeout=timeout)
    gg_ok, gg_txt, gg_err = _query_doh_txt("https://dns.google/resolve", domain_puny, timeout=timeout)

    cf_set = set(cf_txt)
    gg_set = set(gg_txt)

    checks: List[Dict[str, Any]] = []
    for content in expected_contents:
        in_cf = content in cf_set
        in_gg = content in gg_set
        if in_cf and in_gg:
            status = "both"
        elif in_cf or in_gg:
            status = "partial"
        else:
            status = "missing"
        checks.append(
            {
                "content": content,
                "in_cloudflare": in_cf,
                "in_google": in_gg,
                "status": status,
            }
        )

    return {
        "cloudflare": {"ok": cf_ok, "records": cf_txt, "error": cf_err},
        "google": {"ok": gg_ok, "records": gg_txt, "error": gg_err},
        "checks": checks,
    }


def format_migration_export(sites: Dict[str, Any], fmt: str = "markdown") -> str:
    """
    Exports all fleet verification TXT records into a portable format for DNS migration.

    Supported formats:
    - 'markdown': Human-readable table for documentation / wikis.
    - 'bind': Standard RFC 1035 zone TXT lines grouped by domain.
    - 'csv': Spreadsheet-friendly flat export.
    """
    rows: List[Tuple[str, str, str, str]] = []
    for domain, s_data in sites.items():
        if not isinstance(s_data, dict):
            continue
        verifs = normalize_verifications(s_data.get("verifications"))
        domain_puny = s_data.get("domain_puny", domain)
        for rec in verifs:
            rows.append((domain, domain_puny, rec["provider"], rec["content"]))

    if fmt == "bind":
        if not rows:
            return "; No verification TXT records configured.\n"
        lines: List[str] = []
        current_dom = None
        for domain, domain_puny, provider, content in rows:
            if domain != current_dom:
                if lines:
                    lines.append("")
                label = f"{domain} ({domain_puny})" if domain != domain_puny else domain
                lines.append(f"; === {label} ===")
                current_dom = domain
            escaped = content.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'@ 300 IN TXT "{escaped}" ; {provider}')
        return "\n".join(lines) + "\n"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["domain", "domain_puny", "type", "name", "provider", "content"])
        for domain, domain_puny, provider, content in rows:
            writer.writerow([domain, domain_puny, "TXT", "@", provider, content])
        return buf.getvalue()

    # Default: markdown table
    md_lines = [
        "| Domain | Provider | Type | Name | TXT Value |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    if not rows:
        md_lines.append("| — | — | — | — | — |")
    else:
        for domain, _puny, provider, content in rows:
            safe_val = content.replace("|", "\\|")
            md_lines.append(f"| `{domain}` | `{provider}` | `TXT` | `@` | `{safe_val}` |")
    return "\n".join(md_lines) + "\n"
