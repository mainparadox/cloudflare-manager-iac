"""
Cloudflare IaC Management Portal - Main Application.

ARCHITECTURE:
    Serves as the interactive control plane orchestrator for this Infrastructure-as-Data
    (IaD) platform. Integrates Streamlit (reactive web UI), Terraform v5.x (declarative
    engine), Jinja2 (HCL codegen), and the Cloudflare REST API v4 (telemetry & healing).
    
SEPARATION OF CONCERNS:
    - Pure ID-Driven Architecture: Zero hardcoded human-readable strings exist in source.
      All labels, descriptions, and notifications are resolved via the I18n subsystem.
    - SSOT Alignment: UI mutations update in-memory state, write back to `config.yaml`,
      and trigger idempotent, scoped Terraform runs with isolated blast radiuses.
"""

import ipaddress
import os
from pathlib import Path
import requests
import streamlit as st
import streamlit.components.v1 as components
from dotenv import load_dotenv

from src.api.cloudflare_client import CloudflareClient
from src.core.config_manager import ConfigManager
from src.core.i18n import I18n
from src.services.dns_verification import (
    VERIFICATION_PROVIDERS,
    build_verification_tf_id,
    check_dns_txt_doh,
    classify_cloudflare_txt,
    format_migration_export,
    is_apex_record,
    normalize_verification_value,
    normalize_verifications,
    parse_verification_input,
    strip_outer_quotes,
)
from src.services.template_engine import TemplateEngine, clean_subdomain_name, slugify_domain
from src.services.terraform_runner import TerraformRunner

# Load local environment secrets (.env) for development portability
load_dotenv()

# ARCHITECTURE: Base path definitions anchoring workspace isolation and shared caches
BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.yaml"
SITES_DIR = BASE_DIR / "sites"
SHARED_TF_DIR = BASE_DIR / "_shared_tf"
TEMPLATES_DIR = BASE_DIR / "_templates"
PLUGIN_CACHE_DIR = BASE_DIR / "tf_plugin_cache"
TF_EXE = BASE_DIR / "terraform.exe"
CF_ICON_PATH = BASE_DIR / "cloudflare.svg"

# WORKAROUND: Robust discovery of locales folder supporting both root and src/ layouts
LOCALES_DIR = BASE_DIR / "src" / "locales"
if not LOCALES_DIR.exists():
    LOCALES_DIR = BASE_DIR / "locales"

# Configure root Streamlit viewport with official Cloudflare SVG favicon
st.set_page_config(
    page_title="Cloudflare IaC Portal",
    layout="wide",
    page_icon=str(CF_ICON_PATH) if CF_ICON_PATH.exists() else "☁️",
)


def cf_cloud_svg(proxied: bool, width: int = 24, height: int = 14) -> str:
    """Renders Cloudflare-style DNS cloud SVG (orange #F38020 when proxied, grey #94A3B8 when DNS Only)."""
    color = "#F38020" if proxied else "#94A3B8"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 22" '
        f'width="{width}" height="{height}" style="vertical-align:middle;flex-shrink:0;">'
        f'<path fill="{color}" d="M32.6 11.4c-.4 0-.8.05-1.15.14C30.7 6.7 26.5 3 21.4 3'
        f'c-4.2 0-7.8 2.5-9.35 6.1-.8-.35-1.68-.55-2.6-.55-3.15 0-5.75 2.3-6.25 5.3'
        f'C1.35 14.4 0 16.1 0 18.1 0 20.25 1.75 22 3.9 22h28.7c3 0 5.4-2.35 5.4-5.3'
        f's-2.4-5.3-5.4-5.3z"/></svg>'
    )


def cf_cloud_badge(proxied: bool, label: str = "") -> str:
    """Renders a high-contrast orange/grey pill badge with Cloudflare SVG cloud."""
    if proxied:
        bg = "rgba(243, 128, 32, 0.14)"
        border = "rgba(243, 128, 32, 0.55)"
        fg = "#EA580C"
    else:
        bg = "rgba(148, 163, 184, 0.14)"
        border = "rgba(148, 163, 184, 0.45)"
        fg = "#64748B"
    svg = cf_cloud_svg(proxied, width=22, height=13)
    text_html = f'<span style="font-weight:600;font-size:12.5px;color:{fg};line-height:1;">{label}</span>' if label else ""
    return (
        f'<span style="display:inline-flex;align-items:center;gap:6px;padding:3px 10px;'
        f'border-radius:999px;background:{bg};border:1px solid {border};vertical-align:middle;">'
        f'{svg}{text_html}</span>'
    )


def verification_pill(label: str, present: bool) -> str:
    """Renders a compact status pill indicating search-engine TXT verification presence."""
    if present:
        bg = "rgba(22, 163, 74, 0.14)"
        border = "rgba(22, 163, 74, 0.45)"
        fg = "#15803D"
        icon = "✓"
    else:
        bg = "rgba(148, 163, 184, 0.12)"
        border = "rgba(148, 163, 184, 0.35)"
        fg = "#64748B"
        icon = "—"
    return (
        f'<span style="display:inline-flex;align-items:center;gap:4px;padding:2px 8px;'
        f'border-radius:999px;background:{bg};border:1px solid {border};'
        f'font-size:11.5px;font-weight:600;color:{fg};vertical-align:middle;">'
        f'{label} {icon}</span>'
    )


def cf_logo_html(size: int = 30) -> str:
    """Renders the local cloudflare.svg logo cleanly for inline header use."""
    if CF_ICON_PATH.exists():
        raw_svg = CF_ICON_PATH.read_text(encoding="utf-8", errors="ignore")
        start_idx = raw_svg.find("<svg")
        if start_idx != -1:
            svg_tag = raw_svg[start_idx:]
            svg_tag = svg_tag.replace('width="800px"', f'width="{size}px"').replace('height="800px"', f'height="{size}px"')
            return svg_tag
    return cf_cloud_svg(True, width=size, height=int(size * 0.58))

# WORKAROUND: Intercept solitary 'C' keydown and auto-dismiss Streamlit's cache modal
components.html(
    """
<script>
(function() {
    const pDoc = window.parent.document;
    const pWin = window.parent;

    // 1. Intercept 'c' key in capture phase on both document and window
    function blockKey(e) {
        if (e.key && e.key.toLowerCase() === 'c' && !e.ctrlKey && !e.metaKey && !e.altKey) {
            const el = pDoc.activeElement;
            const tag = el ? el.tagName : '';
            if (tag !== 'INPUT' && tag !== 'TEXTAREA' && !el.isContentEditable) {
                e.stopImmediatePropagation();
                e.stopPropagation();
                e.preventDefault();
            }
        }
    }
    pDoc.addEventListener('keydown', blockKey, true);
    pWin.addEventListener('keydown', blockKey, true);

    // 2. Safety Net: Instantly auto-dismiss modal if triggered
    const observer = new MutationObserver(() => {
        const modals = pDoc.querySelectorAll('[role="dialog"], [data-testid="stModal"]');
        modals.forEach(modal => {
            if (modal.innerText && modal.innerText.includes('Clear caches')) {
                const cancelBtn = Array.from(modal.querySelectorAll('button')).find(
                    b => b.innerText.trim().toLowerCase() === 'cancel'
                );
                if (cancelBtn) cancelBtn.click();
            }
        });
    });
    observer.observe(pDoc.body, { childList: true, subtree: true });
})();
</script>
""",
    height=1,
)


def detect_browser_language(default_lang: str = "ru") -> str:
    """
    Inspects incoming HTTP Accept-Language headers to negotiate user locale.

    ARCHITECTURE:
        Extracts client headers injected by reverse proxies or browser contexts.
        Enables seamless zero-click onboarding into the engineer's native language.

    :param default_lang: Fallback ISO language identifier if negotiation yields no match.
    :return: Resolved language code ('ru' or 'en').
    """
    try:
        if hasattr(st, "context") and hasattr(st.context, "headers"):
            accept_lang = st.context.headers.get("Accept-Language", "").lower()
            if any(lang in accept_lang for lang in ["ru", "be"]):
                return "ru"
            if "en" in accept_lang:
                return "en"
    except Exception:
        # Silently degrade to default locale on headless runs or mock contexts
        pass
    return default_lang


# Initialize session state locale with browser auto-detection
if "locale" not in st.session_state:
    st.session_state.locale = detect_browser_language(default_lang="ru")

# Bootstrap foundational core engine singletons
i18n = I18n(LOCALES_DIR, default_locale=st.session_state.locale)
config_mgr = ConfigManager(CONFIG_FILE)
template_engine = TemplateEngine(TEMPLATES_DIR, SITES_DIR, SHARED_TF_DIR)
tf_runner = TerraformRunner(TF_EXE, BASE_DIR, SHARED_TF_DIR, PLUGIN_CACHE_DIR, i18n)

# API client initialization; supports explicit account targeting via .env
api_token = os.getenv("CLOUDFLARE_API_TOKEN", "")
account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "")
cf_client = CloudflareClient(api_token, account_id=account_id) if api_token else None


def get_safe_index(options_list, value, default_val):
    """
    Safely resolves selectbox array indices, mitigating ValueError crashes on schema drift.

    :param options_list: Target list of available choices.
    :param value: Candidate selection value.
    :param default_val: Fallback option if value is not present in list.
    :return: Zero-based integer index.
    """
    if value in options_list:
        return options_list.index(value)
    return options_list.index(default_val) if default_val in options_list else 0


@st.cache_data(ttl=60)
def check_hashicorp_access():
    """
    Probes connectivity to HashiCorp's official registry endpoint.

    ARCHITECTURE:
        Used for proactive network diagnostic checks. Engineers operating under
        geo-blocks, strict corporate egress firewalls, or regional ISP filtering
        are alerted immediately, triggering the automated Terraform mirror subsystem.

    :return: True if registry is reachable via low-latency HEAD request, else False.
    """
    try:
        res = requests.head("https://registry.terraform.io", timeout=1.5)
        return res.status_code < 400
    except requests.RequestException:
        return False


HASHICORP_MIRRORS = {
    "Selectel (Default)": "https://tf-proxy.selectel.ru/mirror/v1/",
    "TF.org.ru": "https://nm.tf.org.ru/",
    "NationalCDN": "https://registry.nationalcdn.ru/",
    "Yandex Cloud": "https://terraform-mirror.yandexcloud.net/",
    "Comcloud": "https://registry.comcloud.xyz/",
}


def is_valid_ipv4(value: str) -> bool:
    """Validates strict IPv4 address syntax before persisting or calling Cloudflare APIs."""
    try:
        ipaddress.IPv4Address((value or "").strip())
        return True
    except Exception:
        return False


def build_tf_env_with_mirror() -> dict:
    """
    Writes or clears local terraform.rc based on network mirror state and returns
    the isolated Terraform process environment across all portal tabs.
    """
    use_mirror = st.session_state.get("mirror_checkbox_key")
    if use_mirror is None:
        use_mirror = not check_hashicorp_access()
        st.session_state.mirror_checkbox_key = use_mirror

    mirror_name = st.session_state.get("mirror_selectbox_key", "Selectel (Default)")
    selected_mirror = HASHICORP_MIRRORS.get(mirror_name, HASHICORP_MIRRORS["Selectel (Default)"])

    cli_config_path = BASE_DIR / "terraform.rc"
    if use_mirror and selected_mirror:
        rc_content = f"""provider_installation {{
  network_mirror {{
    url = "{selected_mirror}"
    include = ["registry.terraform.io/*/*"]
  }}
  direct {{
    exclude = ["registry.terraform.io/*/*"]
  }}
}}"""
        with open(cli_config_path, "w", encoding="utf-8") as f:
            f.write(rc_content)
    else:
        if cli_config_path.exists():
            cli_config_path.unlink()

    return tf_runner.build_env(api_token, use_mirror=use_mirror, cli_config_path=cli_config_path)


def get_site_verifications_map(site_data: dict) -> dict:
    """Returns a normalized {provider: [values]} dict for a site entry."""
    grouped = {prov: [] for prov in VERIFICATION_PROVIDERS}
    for rec in normalize_verifications(site_data.get("verifications")):
        grouped[rec["provider"]].append(rec["content"])
    return grouped


def save_site_verifications(domain: str, verif_map: dict) -> None:
    """Persists cleaned verification lists into config.yaml (omitting empty sections)."""
    cleaned = {}
    for prov in VERIFICATION_PROVIDERS:
        items = [v for v in verif_map.get(prov, []) if v]
        if items:
            cleaned[prov] = items
    if cleaned:
        st.session_state.config["sites"][domain]["verifications"] = cleaned
    else:
        st.session_state.config["sites"][domain].pop("verifications", None)
    config_mgr.save_config(st.session_state.config)


def collect_verification_targets(site_data: dict, site_dir: Path, tf_env: dict) -> list:
    """
    Collects the union of desired and currently-tracked `verify_*` Terraform addresses.

    Targeting this union ensures `terraform plan` and `terraform apply` handle additions,
    updates, and removals of verification TXT records without touching any other resources.
    """
    desired = {
        f"cloudflare_dns_record.{rec['tf_id']}"
        for rec in normalize_verifications(site_data.get("verifications"))
    }
    tracked = {
        addr
        for addr in tf_runner.list_state_resources(site_dir, tf_env)
        if addr.startswith("cloudflare_dns_record.verify_")
    }
    return sorted(desired | tracked)


def audit_domain_cloudflare_txt(domain: str, site_data: dict, tf_env: dict) -> dict:
    """
    Audits live Cloudflare apex TXT records against config.yaml and local Terraform state.

    Classifies each record so unmanaged mail records (SPF/DKIM/DMARC) are shown read-only
    while recognized verification tokens can be imported safely into config and state.
    """
    zone_id = site_data.get("zone_id", "")
    if not cf_client or not zone_id:
        return {"ok": False, "error": i18n.t("verifications.audit_no_token")}

    ok, remote_records, err = cf_client.list_dns_records(zone_id, record_type="TXT")
    if not ok:
        return {"ok": False, "error": err}

    domain_puny = site_data.get("domain_puny", domain)
    site_dir = SITES_DIR / site_data.get("folder_name", domain)
    state_addrs = set(tf_runner.list_state_resources(site_dir, tf_env))
    configured = normalize_verifications(site_data.get("verifications"))
    configured_by_content = {r["content"]: r for r in configured}

    unmanaged_verifs = []
    unlinked_state = []
    protected_records = []

    for rec in remote_records:
        if not is_apex_record(rec.get("name", ""), domain_puny):
            continue
        raw_content = strip_outer_quotes(str(rec.get("content", "")))
        rec_id = str(rec.get("id", "")).strip()
        if not raw_content:
            continue

        kind = classify_cloudflare_txt(raw_content)
        if kind in ("protected_mail", "other"):
            protected_records.append({"content": raw_content, "kind": kind})
            continue

        provider = "custom" if kind == "custom_candidate" else kind
        norm_val, norm_err = normalize_verification_value(provider, raw_content)
        if norm_err or not norm_val:
            protected_records.append({"content": raw_content, "kind": "other"})
            continue

        if norm_val in configured_by_content:
            tf_id = configured_by_content[norm_val]["tf_id"]
            addr = f"cloudflare_dns_record.{tf_id}"
            if addr not in state_addrs and rec_id:
                unlinked_state.append(
                    {
                        "provider": configured_by_content[norm_val]["provider"],
                        "content": norm_val,
                        "record_id": rec_id,
                        "resource_addr": addr,
                        "import_id": f"{zone_id}/{rec_id}",
                    }
                )
        else:
            tf_id = build_verification_tf_id(provider, norm_val)
            unmanaged_verifs.append(
                {
                    "provider": provider,
                    "content": norm_val,
                    "record_id": rec_id,
                    "resource_addr": f"cloudflare_dns_record.{tf_id}",
                    "import_id": f"{zone_id}/{rec_id}",
                }
            )

    return {
        "ok": True,
        "unmanaged_verifs": unmanaged_verifs,
        "unlinked_state": unlinked_state,
        "protected_records": protected_records,
    }


def render_domain_verifications_manager(domain: str, key_prefix: str = "tab") -> None:
    """
    Renders the interactive DNS TXT verification manager for a single domain.

    Includes list/delete, auto-normalizing add input with live preview, Cloudflare API
    audit/import wizard, scoped `terraform plan` / `apply` (-target), and DoH check.
    """
    site_data = st.session_state.config.get("sites", {}).get(domain, {})
    if not site_data:
        return

    verif_records = normalize_verifications(site_data.get("verifications"))
    verif_map = get_site_verifications_map(site_data)
    notice_key = f"{key_prefix}_verif_notice_{domain}"

    if notice_key in st.session_state:
        n_kind, n_msg = st.session_state.pop(notice_key)
        if n_kind == "success":
            st.success(n_msg)
        elif n_kind == "warning":
            st.warning(n_msg)
        else:
            st.info(n_msg)

    provider_labels = {
        "yandex": i18n.t("verifications.provider_yandex"),
        "google": i18n.t("verifications.provider_google"),
        "custom": i18n.t("verifications.provider_custom"),
    }

    if not verif_records:
        st.info(i18n.t("verifications.empty_info"))
    else:
        for idx, rec in enumerate(verif_records):
            c_prov, c_val, c_del = st.columns([1.8, 5.2, 0.7])
            with c_prov:
                st.markdown(f"**{provider_labels.get(rec['provider'], rec['provider'])}**")
            with c_val:
                st.code(rec["content"], language="text")
            with c_del:
                if st.button(
                    "🗑️",
                    key=f"{key_prefix}_del_verif_{domain}_{idx}_{rec['tf_id']}",
                    help=i18n.t("verifications.delete_help"),
                    use_container_width=True,
                ):
                    updated_map = get_site_verifications_map(site_data)
                    updated_map[rec["provider"]] = [
                        v for v in updated_map[rec["provider"]] if v != rec["content"]
                    ]
                    save_site_verifications(domain, updated_map)
                    st.session_state[notice_key] = (
                        "info",
                        i18n.t("verifications.deleted_info").format(value=rec["content"]),
                    )
                    st.rerun()

    # Reactive quick-add section with live normalization preview
    st.markdown(f"**{i18n.t('verifications.add_title')}**")
    add_c1, add_c2 = st.columns([1.8, 4.2])
    with add_c1:
        chosen_prov = st.selectbox(
            i18n.t("verifications.provider_label"),
            options=list(VERIFICATION_PROVIDERS),
            format_func=lambda p: provider_labels[p],
            key=f"{key_prefix}_verif_prov_{domain}",
        )

    placeholder_map = {
        "yandex": i18n.t("verifications.input_placeholder_yandex"),
        "google": i18n.t("verifications.input_placeholder_google"),
        "custom": i18n.t("verifications.input_placeholder_custom"),
    }
    input_key = f"{key_prefix}_verif_input_{domain}"
    clear_key = f"{key_prefix}_verif_clear_{domain}"
    if st.session_state.pop(clear_key, False):
        st.session_state[input_key] = ""

    with add_c2:
        raw_verif_input = st.text_area(
            i18n.t("verifications.input_label"),
            placeholder=placeholder_map[chosen_prov],
            height=74,
            key=input_key,
        )

    parsed_valid, parsed_rejected = parse_verification_input(chosen_prov, raw_verif_input)
    if parsed_valid:
        preview_lines = "\n".join(parsed_valid)
        st.caption(i18n.t("verifications.preview_label"))
        st.code(preview_lines, language="text")

    err_i18n_map = {
        "empty": "verifications.err_empty",
        "protected_mail": "verifications.err_protected_mail",
        "wrong_provider_google": "verifications.err_wrong_provider_google",
        "wrong_provider_yandex": "verifications.err_wrong_provider_yandex",
        "too_long": "verifications.err_too_long",
    }
    for bad_line, err_code in parsed_rejected:
        st.error(f"`{bad_line}` — {i18n.t(err_i18n_map.get(err_code, 'verifications.err_empty'))}")

    if st.button(
        i18n.t("verifications.add_btn"),
        key=f"{key_prefix}_verif_add_btn_{domain}",
    ):
        if not parsed_valid:
            if not parsed_rejected:
                st.error(i18n.t("verifications.err_empty"))
        else:
            existing_all = {r["content"] for r in verif_records}
            added_items = []
            for item in parsed_valid:
                if item not in existing_all:
                    verif_map[chosen_prov].append(item)
                    existing_all.add(item)
                    added_items.append(item)

            if added_items:
                save_site_verifications(domain, verif_map)
                st.session_state[clear_key] = True
                st.session_state[notice_key] = (
                    "success",
                    i18n.t("verifications.added_success").format(count=len(added_items), domain=domain),
                )
                st.rerun()
            else:
                st.info(i18n.t("verifications.already_exists_info"))

    # Action bar: Cloudflare API Audit/Import, Scoped Plan, Scoped Apply, Live DoH Check
    st.markdown(f"**{i18n.t('verifications.actions_title')}**")
    b1, b2, b3, b4 = st.columns(4)
    with b1:
        do_audit = st.button(
            i18n.t("verifications.btn_audit_cf"),
            key=f"{key_prefix}_verif_audit_btn_{domain}",
            use_container_width=True,
        )
    with b2:
        do_plan = st.button(
            i18n.t("verifications.btn_plan_txt"),
            key=f"{key_prefix}_verif_plan_btn_{domain}",
            use_container_width=True,
        )
    with b3:
        do_apply = st.button(
            i18n.t("verifications.btn_apply_txt"),
            type="primary",
            key=f"{key_prefix}_verif_apply_btn_{domain}",
            use_container_width=True,
        )
    with b4:
        do_doh = st.button(
            i18n.t("verifications.btn_check_doh"),
            key=f"{key_prefix}_verif_doh_btn_{domain}",
            use_container_width=True,
        )

    audit_state_key = f"verif_audit_result_{domain}"
    if do_audit:
        tf_env = build_tf_env_with_mirror()
        with st.spinner("Auditing Cloudflare TXT records..."):
            st.session_state[audit_state_key] = audit_domain_cloudflare_txt(domain, site_data, tf_env)

    audit_res = st.session_state.get(audit_state_key)
    if audit_res:
        if not audit_res.get("ok"):
            st.error(i18n.t("verifications.audit_err").format(err=audit_res.get("error", "")))
        else:
            st.markdown(f"##### {i18n.t('verifications.audit_title')}")
            protected_list = audit_res.get("protected_records", [])
            unmanaged_list = audit_res.get("unmanaged_verifs", [])
            unlinked_list = audit_res.get("unlinked_state", [])

            st.caption(i18n.t("verifications.audit_protected_info").format(count=len(protected_list)))
            if protected_list:
                with st.expander(i18n.t("verifications.audit_protected_expander").format(count=len(protected_list))):
                    for p_rec in protected_list:
                        st.code(p_rec["content"], language="text")

            if unmanaged_list:
                st.warning(i18n.t("verifications.audit_unmanaged_title").format(count=len(unmanaged_list)))
                selected_imports = []
                for u_idx, item in enumerate(unmanaged_list):
                    default_checked = item["provider"] in ("yandex", "google")
                    chk = st.checkbox(
                        f"[{provider_labels[item['provider']]}] `{item['content']}`",
                        value=default_checked,
                        key=f"{key_prefix}_imp_chk_{domain}_{u_idx}_{item['record_id']}",
                    )
                    if chk:
                        selected_imports.append(item)

                if selected_imports and st.button(
                    i18n.t("verifications.audit_import_btn").format(count=len(selected_imports)),
                    key=f"{key_prefix}_imp_exec_{domain}",
                ):
                    updated_map = get_site_verifications_map(site_data)
                    existing_all = {r["content"] for r in verif_records}
                    import_pairs = []
                    for item in selected_imports:
                        if item["content"] not in existing_all:
                            updated_map[item["provider"]].append(item["content"])
                            existing_all.add(item["content"])
                        if item["record_id"]:
                            import_pairs.append((item["resource_addr"], item["import_id"]))
                    save_site_verifications(domain, updated_map)

                    fresh_site = st.session_state.config["sites"][domain]
                    tf_env = build_tf_env_with_mirror()
                    with st.spinner("Importing records into Terraform state..."):
                        template_engine.ensure_shared_terraform(tf_runner, tf_env)
                        site_dir = template_engine.generate_tf_files(domain, fresh_site, global_defaults)
                        log_win = st.empty()
                        imp_ok, _ = tf_runner.import_resources_batch(site_dir, tf_env, import_pairs, log_win)

                    st.session_state.pop(audit_state_key, None)
                    if imp_ok:
                        st.session_state[notice_key] = (
                            "success",
                            i18n.t("verifications.audit_import_success").format(count=len(selected_imports)),
                        )
                    else:
                        st.session_state[notice_key] = (
                            "warning",
                            i18n.t("verifications.audit_import_partial").format(count=len(selected_imports)),
                        )
                    st.rerun()

            if unlinked_list:
                st.warning(i18n.t("verifications.audit_state_unlinked").format(count=len(unlinked_list)))
                if st.button(
                    i18n.t("verifications.audit_link_state_btn").format(count=len(unlinked_list)),
                    key=f"{key_prefix}_link_state_{domain}",
                ):
                    tf_env = build_tf_env_with_mirror()
                    import_pairs = [(x["resource_addr"], x["import_id"]) for x in unlinked_list]
                    with st.spinner("Linking existing TXT records to Terraform state..."):
                        template_engine.ensure_shared_terraform(tf_runner, tf_env)
                        site_dir = template_engine.generate_tf_files(domain, site_data, global_defaults)
                        log_win = st.empty()
                        imp_ok, _ = tf_runner.import_resources_batch(site_dir, tf_env, import_pairs, log_win)
                    st.session_state.pop(audit_state_key, None)
                    if imp_ok:
                        st.session_state[notice_key] = (
                            "success",
                            i18n.t("verifications.audit_import_success").format(count=len(unlinked_list)),
                        )
                    else:
                        st.session_state[notice_key] = (
                            "warning",
                            i18n.t("verifications.audit_import_partial").format(count=len(unlinked_list)),
                        )
                    st.rerun()

            if not unmanaged_list and not unlinked_list:
                st.success(i18n.t("verifications.audit_all_synced"))

    if do_plan:
        tf_env = build_tf_env_with_mirror()
        with st.spinner("Running terraform plan (TXT only)..."):
            template_engine.ensure_shared_terraform(tf_runner, tf_env)
            site_dir = template_engine.generate_tf_files(domain, site_data, global_defaults)
            targets = collect_verification_targets(site_data, site_dir, tf_env)

        if not targets:
            st.info(i18n.t("verifications.plan_no_targets"))
        else:
            log_win = st.empty()
            plan_code, _ = tf_runner.plan_site(site_dir, tf_env, log_win, targets=targets)
            if plan_code == 0:
                st.success(i18n.t("verifications.plan_no_changes"))
            elif plan_code == 2:
                st.warning(i18n.t("verifications.plan_has_changes"))
            else:
                st.error(i18n.t("verifications.plan_error"))

    if do_apply:
        tf_env = build_tf_env_with_mirror()
        with st.spinner("Applying TXT verification records via Terraform..."):
            template_engine.ensure_shared_terraform(tf_runner, tf_env)
            site_dir = template_engine.generate_tf_files(domain, site_data, global_defaults)
            targets = collect_verification_targets(site_data, site_dir, tf_env)

        if not targets:
            st.info(i18n.t("verifications.apply_no_targets"))
        else:
            log_win = st.empty()
            ok, _ = tf_runner.apply_targets(
                domain=domain,
                site_data=site_data,
                site_dir=site_dir,
                tf_env=tf_env,
                cf_client=cf_client,
                log_window=log_win,
                targets=targets,
            )
            st.session_state.pop(audit_state_key, None)
            if ok:
                st.balloons()
                st.success(i18n.t("verifications.apply_success").format(domain=domain))
            else:
                st.error(i18n.t("verifications.apply_error").format(domain=domain))

    if do_doh:
        expected = [r["content"] for r in verif_records]
        if not expected:
            st.info(i18n.t("verifications.doh_empty"))
        else:
            domain_puny = site_data.get("domain_puny", domain)
            with st.spinner(f"Querying DoH 1.1.1.1 & 8.8.8.8 for {domain_puny}..."):
                report = check_dns_txt_doh(domain_puny, expected)

            st.markdown(f"##### {i18n.t('verifications.doh_title')}")
            if not report["cloudflare"]["ok"]:
                st.warning(
                    i18n.t("verifications.doh_resolver_err").format(
                        resolver="Cloudflare 1.1.1.1", err=report["cloudflare"]["error"]
                    )
                )
            if not report["google"]["ok"]:
                st.warning(
                    i18n.t("verifications.doh_resolver_err").format(
                        resolver="Google 8.8.8.8", err=report["google"]["error"]
                    )
                )

            all_ready = True
            for chk in report["checks"]:
                cf_mark = "✅ 1.1.1.1" if chk["in_cloudflare"] else "❌ 1.1.1.1"
                gg_mark = "✅ 8.8.8.8" if chk["in_google"] else "❌ 8.8.8.8"
                if chk["status"] == "both":
                    st.success(f"`{chk['content']}` — {cf_mark} | {gg_mark}")
                elif chk["status"] == "partial":
                    all_ready = False
                    st.warning(f"`{chk['content']}` — {cf_mark} | {gg_mark} ({i18n.t('verifications.doh_partial')})")
                else:
                    all_ready = False
                    st.error(f"`{chk['content']}` — {cf_mark} | {gg_mark} ({i18n.t('verifications.doh_missing')})")

            if all_ready:
                st.success(i18n.t("verifications.doh_ready_all"))

            live_union = sorted(set(report["cloudflare"]["records"]) | set(report["google"]["records"]))
            if live_union:
                with st.expander(i18n.t("verifications.doh_all_live_records").format(count=len(live_union))):
                    for txt_val in live_union:
                        st.code(txt_val, language="text")


# State initialization: Ensure single source of truth is loaded in session state
if "config" not in st.session_state:
    st.session_state.config = config_mgr.load_config()
if "saved_redirect_state" not in st.session_state:
    st.session_state.saved_redirect_state = False

config = st.session_state.config
sites = config.get("sites", {})
global_defaults = config.get("global_defaults", {})


# --- SIDEBAR (PURE ID-DRIVEN) ---
st.sidebar.markdown(
    f'<div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">'
    f'{cf_logo_html(32)}'
    f'<span style="font-size:22px;font-weight:700;line-height:1.1;">CF Manager</span>'
    f'</div>',
    unsafe_allow_html=True,
)

# Language switcher with instant reactive rerun trigger
lang_options = {"ru": "🇷🇺 Русский", "en": "🇬🇧 English"}
chosen_lang = st.sidebar.selectbox(
    i18n.t("nav.language"),
    options=list(lang_options.keys()),
    format_func=lambda x: lang_options[x],
    index=0 if st.session_state.locale == "ru" else 1,
)

if chosen_lang != st.session_state.locale:
    st.session_state.locale = chosen_lang
    i18n.set_locale(chosen_lang)
    st.rerun()

# Dynamic navigation mapped to dot-notation i18n keys
menu_ids = ["dashboard", "add_domain", "zone_settings", "verifications", "waf", "tools"]
active_tab = st.sidebar.radio(
    i18n.t("nav.navigation"),
    options=menu_ids,
    format_func=lambda k: i18n.t(f"menu.{k}"),
)


# ==============================================================================
# 1. TAB: DASHBOARD
# ==============================================================================
if active_tab == "dashboard":
    hdr_col, sync_col = st.columns([4, 1.3])
    with hdr_col:
        st.header(i18n.t("dashboard.title"))
    with sync_col:
        st.write("")
        missing_ns_sites = [
            (k, v.get("zone_id"))
            for k, v in sites.items()
            if v.get("zone_id") and not v.get("name_servers")
        ]
        if cf_client and missing_ns_sites:
            if st.button(i18n.t("dashboard.sync_ns_btn"), use_container_width=True):
                updated_cnt = 0
                with st.spinner("Syncing nameservers from Cloudflare API..."):
                    for d_name, z_id in missing_ns_sites:
                        ok, ns_list, err = cf_client.get_zone_nameservers(z_id)
                        if ok and ns_list:
                            st.session_state.config["sites"][d_name]["name_servers"] = ns_list
                            updated_cnt += 1
                        elif not ok:
                            st.warning(i18n.t("dashboard.sync_ns_err").format(domain=d_name, err=err))
                if updated_cnt > 0:
                    config_mgr.save_config(st.session_state.config)
                    st.success(i18n.t("dashboard.sync_ns_done").format(count=updated_cnt))
                    st.rerun()
                else:
                    st.info(i18n.t("dashboard.sync_ns_uptodate"))

    main_sites = {k: v for k, v in sites.items() if v.get("type") == "main"}

    # Render primary infrastructure cards with hierarchical topology visualization
    for main_domain, main_data in main_sites.items():
        status_icon = "🟢" if main_data.get("active") else "🔴"
        folder_name = main_data.get("folder_name", main_domain)
        cert_path = SITES_DIR / folder_name / "ssl" / "cert.pem"

        # NOTE: Real-time certificate presence audit directly from local workspace state
        if main_data.get("has_custom_ssl"):
            ssl_badge = f"`{i18n.t('dashboard.custom_ssl')}`"
        elif cert_path.exists():
            ssl_badge = f"`{i18n.t('dashboard.origin_ssl')}`"
        else:
            ssl_badge = f"`{i18n.t('dashboard.no_ssl')}`"

        with st.container(border=True):
            cms_title = main_data.get('cms', 'unknown').upper()
            eff_settings = global_defaults.copy()
            if main_data.get("custom_settings"):
                eff_settings.update(main_data["custom_settings"])
            is_root_proxied = bool(eff_settings.get("proxied", True))
            root_proxy_lbl = i18n.t("subdomains.proxied_badge") if is_root_proxied else i18n.t("subdomains.dns_only_badge")
            root_proxy_pill = cf_cloud_badge(is_root_proxied, root_proxy_lbl)
            site_verif_map = get_site_verifications_map(main_data)
            ya_pill = verification_pill(i18n.t("dashboard.verif_yandex_short"), bool(site_verif_map["yandex"]))
            gg_pill = verification_pill(i18n.t("dashboard.verif_google_short"), bool(site_verif_map["google"]))

            st.markdown(
                f'<div style="display:flex;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:6px;">'
                f'<span style="font-size:20px;font-weight:700;">{status_icon} 🏢 {main_domain}</span>'
                f'<code style="font-size:12px;">[{cms_title}]</code>'
                f'<code style="font-size:12px;">{ssl_badge.strip("`")}</code>'
                f'{root_proxy_pill}'
                f'{ya_pill}'
                f'{gg_pill}'
                f'</div>',
                unsafe_allow_html=True,
            )

            ip_lbl = i18n.t("dashboard.ip_label")
            zone_lbl = i18n.t("dashboard.zone_label")
            folder_lbl = i18n.t("dashboard.folder_label")
            caption_parts = [
                f"**{ip_lbl}** `{main_data.get('ip')}`",
                f"**{zone_lbl}** `{main_data.get('zone_id')}`",
                f"**{folder_lbl}** `{folder_name}`",
            ]
            main_ns = main_data.get("name_servers", [])
            if main_ns:
                ns_lbl = i18n.t("dashboard.ns_label")
                ns_formatted = ", ".join(f"`{ns}`" for ns in main_ns)
                caption_parts.append(f"**{ns_lbl}** {ns_formatted}")
            st.caption(" | ".join(caption_parts))

            # Custom subdomains summary badges with orange/grey SVG clouds
            site_subs = main_data.get("subdomains", [])
            if site_subs:
                sub_chips = []
                for s_item in site_subs:
                    if isinstance(s_item, str):
                        s_name, s_type, s_content, s_proxied = s_item, "A", "", True
                    else:
                        s_name = s_item.get("name", "")
                        s_type = str(s_item.get("type", "A")).upper()
                        s_content = (s_item.get("content") or s_item.get("ip") or "").strip()
                        s_proxied = bool(s_item.get("proxied", True))
                    if not s_name:
                        continue
                    target_suffix = f" → {s_content}" if s_content else ""
                    chip_text = f"{s_name}.{main_domain} ({s_type}{target_suffix})"
                    sub_chips.append(cf_cloud_badge(s_proxied, chip_text))
                if sub_chips:
                    sub_lbl = i18n.t("dashboard.subdomains_label")
                    st.markdown(
                        f'<div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin:4px 0 6px 18px;">'
                        f'<span style="font-size:13px;font-weight:600;">🌐 {sub_lbl}</span>'
                        + "".join(sub_chips)
                        + "</div>",
                        unsafe_allow_html=True,
                    )

            # Topology tree: Correlate and display 301/302 mirrors subordinate to this primary tenant
            mirrors = {k: v for k, v in sites.items() if v.get("type") == "redirect" and v.get("target_site") == main_domain}
            if mirrors:
                for m_domain, m_data in mirrors.items():
                    m_status = "🟢" if m_data.get("active") else "🔴"
                    t_path = m_data.get("target_path", "")
                    redir_text = i18n.t("dashboard.redirect_to")
                    m_ns = m_data.get("name_servers", [])
                    ns_suffix = ""
                    if m_ns:
                        ns_lbl = i18n.t("dashboard.ns_label")
                        ns_suffix = f" &nbsp;|&nbsp; 🧭 **{ns_lbl}** " + ", ".join(f"`{ns}`" for ns in m_ns)
                    st.markdown(f"&nbsp;&nbsp;&nbsp;&nbsp; └── {m_status} ↪️ **{m_domain}** ({redir_text} **{main_domain}{t_path}**){ns_suffix}")


# ==============================================================================
# 2. TAB: ZONE SETTINGS
# ==============================================================================
elif active_tab == "zone_settings":
    st.title(i18n.t("zone_settings.title"))

    col_select, col_check = st.columns([3, 1])
    with col_check:
        st.write("")
        st.write("")

        def save_redirect_toggle():
            # State synchronization callback to preserve filter toggles across reruns
            st.session_state.saved_redirect_state = st.session_state.toggle_widget_key

        show_redirects = st.checkbox(
            i18n.t("zone_settings.only_redirects"),
            value=st.session_state.saved_redirect_state,
            key="toggle_widget_key",
            on_change=save_redirect_toggle,
        )

    # Sentinel identifiers for batch global policy management vs granular tenant overrides
    GLOBAL_MAIN = "__GLOBAL_MAIN__"
    GLOBAL_REDIRECT = "__GLOBAL_REDIRECT__"

    if show_redirects:
        target_options = [GLOBAL_REDIRECT] + [k for k, v in sites.items() if v.get("type") == "redirect"]
    else:
        target_options = [GLOBAL_MAIN] + [k for k, v in sites.items() if v.get("type") == "main"]

    def format_target(x):
        if x == GLOBAL_MAIN:
            return i18n.t("zone_settings.all_main")
        if x == GLOBAL_REDIRECT:
            return i18n.t("zone_settings.all_redirects")
        return x

    target = st.selectbox(i18n.t("zone_settings.select_target"), target_options, format_func=format_target) if target_options else None

    st.markdown("---")
    if not target:
        st.info(i18n.t("zone_settings.no_sites"))
        st.stop()

    is_global = target in [GLOBAL_MAIN, GLOBAL_REDIRECT]

    if is_global:
        site_type = "redirect" if show_redirects else "main"
        site_data = {}
    else:
        site_data = sites.get(target, {})
        site_type = site_data.get("type", "main")

    # Inherit and overlay site-specific overrides on top of baseline global parameters
    if is_global and site_type == "main":
        current_settings = global_defaults.copy()
        st.info(i18n.t("zone_settings.global_info"))
    elif not is_global:
        current_settings = global_defaults.copy()
        if "custom_settings" in site_data and site_data["custom_settings"]:
            current_settings.update(site_data["custom_settings"])

        if site_type == "main":
            warn_col, btn_col = st.columns([4, 1])
            with warn_col:
                st.warning(i18n.t("zone_settings.custom_info").format(domain=target))
            with btn_col:
                # Provide instant atomic reset of tenant overrides back to global baseline
                if st.button(i18n.t("zone_settings.reset_btn"), use_container_width=True):
                    st.session_state.config["sites"][target]["custom_settings"] = {}
                    config_mgr.save_config(st.session_state.config)
                    st.rerun()

    # Default to False so redirect targets do not raise NameError during Terraform execution
    force_reissue_ssl = False

    if site_type == "main":
        # Form encapsulation batches inputs, preventing expensive intermediate reruns
        with st.form("zone_settings_form"):
            current_ip = site_data.get("ip", "")
            new_ip = current_ip
            if not is_global:
                new_ip = st.text_input(
                    i18n.t("zone_settings.server_ip_field"),
                    value=current_ip,
                    help=i18n.t("zone_settings.server_ip_help"),
                ).strip()
                st.markdown("---")
            col1, col2 = st.columns(2)

            with col1:
                cur_root_proxied = bool(current_settings.get("proxied", True))
                cur_proxy_lbl = i18n.t("subdomains.proxied_badge") if cur_root_proxied else i18n.t("subdomains.dns_only_badge")
                st.markdown(cf_cloud_badge(cur_root_proxied, cur_proxy_lbl), unsafe_allow_html=True)
                root_proxied = st.toggle(
                    i18n.t("zone_settings.proxied_label"),
                    value=cur_root_proxied,
                    help=i18n.t("zone_settings.proxied_help"),
                )
                if not root_proxied:
                    st.warning(i18n.t("zone_settings.proxied_off_warn"))
                always_https = st.toggle(
                    i18n.t("zone_settings.always_https_label"),
                    value=current_settings.get("always_https", True)
                )
                browser_check = st.toggle(
                    i18n.t("zone_settings.browser_check_label"), 
                    value=current_settings.get("browser_check", True)
                )
                email_obfus = st.toggle(
                    i18n.t("zone_settings.email_obfus_label"), 
                    value=current_settings.get("email_obfuscation", True)
                )

            with col2:
                sec_options = ["off", "essentially_off", "low", "medium", "high", "under_attack"]
                sec_val = current_settings.get("security_level", "medium")
                security_level = st.selectbox(
                    i18n.t("zone_settings.security_level_label"), 
                    options=sec_options, 
                    index=get_safe_index(sec_options, sec_val, "medium")
                )

                tls_options = ["1.0", "1.1", "1.2", "1.3"]
                tls_val = current_settings.get("min_tls_version", "1.2")
                min_tls = st.selectbox(
                    i18n.t("zone_settings.min_tls_label"), 
                    options=tls_options, 
                    index=get_safe_index(tls_options, tls_val, "1.2")
                )

                geo_keys = ["by_ru_eu", "by_ru", "by_only"]
                current_geo = current_settings.get("geo_filter", "by_ru_eu")
                geo_filter = st.selectbox(
                    i18n.t("zone_settings.geo_filter_label"),
                    options=geo_keys,
                    format_func=lambda x: i18n.t(f"zone_settings.geo_options.{x}"),
                    index=get_safe_index(geo_keys, current_geo, "by_ru_eu"),
                )

            force_geo = True
            force_all_reset = False
            if is_global:
                st.write("---")
                force_geo = st.checkbox(i18n.t("zone_settings.force_geo_checkbox"), value=True)
                force_all_reset = st.checkbox(i18n.t("zone_settings.force_all_reset_checkbox"), value=False)
                if force_all_reset:
                    st.error(i18n.t("zone_settings.force_reset_warn"))

            submitted = st.form_submit_button(i18n.t("zone_settings.save_btn"))

        # ARCHITECTURE (Reactive UI Outside st.form):
        # SSL toggle and certificate reissuance controls are deliberately placed outside
        # `st.form`. Streamlit forms block immediate UI updates until form submission.
        # Placing SSL toggles outside allows instant reactive re-rendering (e.g., dynamically
        # toggling between external cert indicators and Origin CA generation controls).
        st.markdown("---")
        st.markdown(f"#### {i18n.t('ssl_block.title')}")
        force_reissue_ssl = False

        if is_global:
            mass_issue_ssl = st.checkbox(i18n.t("ssl_block.mass_issue"), value=False)
            force_reissue_ssl = st.checkbox(i18n.t("ssl_block.force_reissue"), value=False)
            if mass_issue_ssl:
                st.info(i18n.t("ssl_block.mass_issue_info"))
        else:
            site_folder = site_data.get("folder_name", target)
            cert_file = SITES_DIR / site_folder / "ssl" / "cert.pem"
            cert_exists = cert_file.exists()

            custom_ssl_val = site_data.get("has_custom_ssl", False)
            custom_ssl_toggle = st.checkbox(i18n.t("ssl_block.custom_ssl_toggle"), value=custom_ssl_val)
            if custom_ssl_toggle != custom_ssl_val:
                # Immediate state mutation and persistence upon checkbox interaction
                st.session_state.config["sites"][target]["has_custom_ssl"] = custom_ssl_toggle
                config_mgr.save_config(st.session_state.config)
                st.rerun()

            if cert_exists:
                st.success(i18n.t("ssl_block.issued_success"))
                force_reissue_ssl = st.checkbox(i18n.t("ssl_block.reissue_single"), value=False)
            elif not custom_ssl_toggle:
                st.info(i18n.t("ssl_block.not_issued_info"))

        if submitted:
            if not is_global and not new_ip:
                st.error(i18n.t("zone_settings.err_empty_ip"))
                st.stop()
            if not is_global and not is_valid_ipv4(new_ip):
                st.error(i18n.t("add_domain.err_invalid_ip"))
                st.stop()
            new_settings = {
                "proxied": root_proxied,
                "always_https": always_https,
                "browser_check": browser_check,
                "email_obfuscation": email_obfus,
                "security_level": security_level,
                "min_tls_version": min_tls,
                "geo_filter": geo_filter,
                "challenge_ttl": current_settings.get("challenge_ttl", 31536000),
            }

            if is_global:
                # Propagate baseline settings globally across the infrastructure state
                st.session_state.config["global_defaults"] = new_settings
                if mass_issue_ssl:
                    for s_name, s_data in st.session_state.config["sites"].items():
                        if s_data.get("type") == "main" and not s_data.get("has_custom_ssl"):
                            s_data["origin_ca"] = True

                if force_all_reset:
                    for site_name, s_data in st.session_state.config["sites"].items():
                        if "custom_settings" in s_data:
                            saved_geo = None
                            if force_geo and "geo_filter" in s_data["custom_settings"]:
                                saved_geo = s_data["custom_settings"]["geo_filter"]
                            s_data["custom_settings"] = {}
                            if saved_geo:
                                s_data["custom_settings"]["geo_filter"] = saved_geo
                elif not force_geo:
                    for site_name, s_data in st.session_state.config["sites"].items():
                        if "custom_settings" in s_data and "geo_filter" in s_data["custom_settings"]:
                            del s_data["custom_settings"]["geo_filter"]
            else:
                st.session_state.config["sites"][target]["ip"] = new_ip
                # Compute and store minimal delta overrides against global defaults
                defaults_ref = {"proxied": True, **global_defaults}
                custom = {k: v for k, v in new_settings.items() if v != defaults_ref.get(k)}
                st.session_state.config["sites"][target]["custom_settings"] = custom
                st.session_state.config["sites"][target]["has_custom_ssl"] = custom_ssl_toggle
                if not custom_ssl_toggle:
                    st.session_state.config["sites"][target]["origin_ca"] = True

            config_mgr.save_config(st.session_state.config)
            st.success(i18n.t("zone_settings.saved_success"))

            # Provide granular feedback on fleet-wide override mutations
            if is_global:
                if force_all_reset:
                    if force_geo:
                        st.warning(i18n.t("zone_settings.sync_geo_preserved"))
                    else:
                        st.warning(i18n.t("zone_settings.sync_all_wiped"))
                elif not force_geo:
                    st.warning(i18n.t("zone_settings.sync_geo_reset"))
                else:
                    st.info(i18n.t("zone_settings.sync_defaults_updated"))

        with st.expander(i18n.t("zone_settings.background_settings_title")):
            st.markdown(i18n.t("zone_settings.background_settings_desc"))

        # In-browser certificate inspection for rapid operations and debugging
        if not is_global:
            site_folder = site_data.get("folder_name", target)
            cert_path = SITES_DIR / site_folder / "ssl" / "cert.pem"
            key_path = SITES_DIR / site_folder / "ssl" / "key.pem"

            if cert_path.exists() and key_path.exists():
                with st.expander(i18n.t("zone_settings.view_keys_expander")):
                    st.success(i18n.t("zone_settings.view_keys_success"))
                    with open(cert_path, "r", encoding="utf-8") as f:
                        cert_content = f.read()
                    with open(key_path, "r", encoding="utf-8") as f:
                        key_content = f.read()

                    st.markdown(f"**{i18n.t('zone_settings.cert_label')}**")
                    st.code(cert_content, language="text")
                    st.markdown(f"**{i18n.t('zone_settings.key_label')}**")
                    st.code(key_content, language="text")

            # REACTIVE SUBDOMAINS MANAGEMENT (OUTSIDE MAIN ZONE FORM)
            st.markdown("---")
            with st.container(border=True):
                st.markdown(f"#### {i18n.t('subdomains.title')}")
                st.caption(i18n.t("subdomains.caption"))

                site_subdomains = list(site_data.get("subdomains", []))
                main_site_ip = site_data.get("ip", "")

                if not site_subdomains:
                    st.info(i18n.t("subdomains.empty_info"))
                else:
                    for idx, raw_sub in enumerate(site_subdomains):
                        if isinstance(raw_sub, str):
                            s_name, s_type, s_content, s_proxied = raw_sub, "A", "", True
                        else:
                            s_name = str(raw_sub.get("name", ""))
                            s_type = str(raw_sub.get("type", "A")).upper()
                            s_content = str(raw_sub.get("content") or raw_sub.get("ip") or "").strip()
                            s_proxied = bool(raw_sub.get("proxied", True))

                        c_host, c_target, c_proxy, c_switch, c_del = st.columns([2.8, 2.2, 1.5, 0.8, 0.6])
                        with c_host:
                            st.markdown(f"**`{s_name}.{target}`** &nbsp; `[{s_type}]`")
                        with c_target:
                            if s_content:
                                st.markdown(f"`{s_content}`")
                            else:
                                st.caption(i18n.t("subdomains.inherit_ip").format(ip=main_site_ip))
                        with c_proxy:
                            badge_lbl = i18n.t("subdomains.proxied_badge") if s_proxied else i18n.t("subdomains.dns_only_badge")
                            st.markdown(cf_cloud_badge(s_proxied, badge_lbl), unsafe_allow_html=True)
                        with c_switch:
                            new_proxied = st.toggle(
                                badge_lbl,
                                value=s_proxied,
                                key=f"toggle_proxy_{target}_{idx}",
                                help=i18n.t("subdomains.toggle_proxy_help"),
                                label_visibility="collapsed",
                            )
                            if new_proxied != s_proxied:
                                updated_list = []
                                for j, item in enumerate(site_subdomains):
                                    norm_item = {"name": item, "type": "A", "content": "", "proxied": True} if isinstance(item, str) else dict(item)
                                    if j == idx:
                                        norm_item["proxied"] = new_proxied
                                    updated_list.append(norm_item)
                                st.session_state.config["sites"][target]["subdomains"] = updated_list
                                config_mgr.save_config(st.session_state.config)
                                st.session_state[f"sub_notice_{target}"] = ("info", i18n.t("subdomains.apply_proxy_hint"))
                                st.rerun()
                        with c_del:
                            if st.button("🗑️", key=f"del_sub_{target}_{idx}", help=i18n.t("subdomains.delete_help"), use_container_width=True):
                                updated_list = [item for j, item in enumerate(site_subdomains) if j != idx]
                                st.session_state.config["sites"][target]["subdomains"] = updated_list
                                config_mgr.save_config(st.session_state.config)
                                st.session_state[f"sub_notice_{target}"] = ("info", i18n.t("subdomains.deleted_info").format(fqdn=f"{s_name}.{target}"))
                                st.rerun()

                if f"sub_notice_{target}" in st.session_state:
                    n_kind, n_msg = st.session_state.pop(f"sub_notice_{target}")
                    if n_kind == "success":
                        st.success(n_msg)
                    else:
                        st.info(n_msg)

                with st.form(f"add_subdomain_inline_{target}", clear_on_submit=True):
                    st.markdown(f"**{i18n.t('subdomains.add_title')}**")
                    f_col1, f_col2, f_col3, f_col4 = st.columns([2.2, 1.1, 2.5, 1.2])
                    with f_col1:
                        inline_sub_name = st.text_input(i18n.t("subdomains.name_input"), placeholder="shop")
                    with f_col2:
                        inline_sub_type = st.selectbox(i18n.t("subdomains.type_input"), options=["A", "CNAME"])
                    with f_col3:
                        inline_sub_content = st.text_input(i18n.t("subdomains.content_input"), placeholder=main_site_ip)
                    with f_col4:
                        st.write("")
                        st.write("")
                        inline_sub_proxied = st.checkbox(i18n.t("subdomains.proxied_input"), value=True)

                    if st.form_submit_button(i18n.t("subdomains.add_btn")):
                        cleaned_sub = clean_subdomain_name(inline_sub_name, target)
                        cleaned_content = inline_sub_content.strip()
                        existing_names = {
                            clean_subdomain_name(s if isinstance(s, str) else s.get("name", ""), target)
                            for s in site_subdomains
                        }
                        if not cleaned_sub:
                            st.error(i18n.t("add_domain.err_subdomain_empty"))
                        elif cleaned_sub in ("@", "www"):
                            st.error(i18n.t("add_domain.err_subdomain_reserved"))
                        elif cleaned_sub in existing_names:
                            st.error(i18n.t("add_domain.err_subdomain_exists").format(sub=cleaned_sub, domain=target))
                        elif inline_sub_type == "CNAME" and not cleaned_content:
                            st.error(i18n.t("add_domain.err_cname_empty"))
                        elif inline_sub_type == "A" and cleaned_content and not is_valid_ipv4(cleaned_content):
                            st.error(i18n.t("add_domain.err_invalid_ip"))
                        else:
                            new_sub_entry = {
                                "name": cleaned_sub,
                                "type": inline_sub_type,
                                "content": cleaned_content,
                                "proxied": inline_sub_proxied,
                            }
                            updated_list = [
                                {"name": s, "type": "A", "content": "", "proxied": True} if isinstance(s, str) else dict(s)
                                for s in site_subdomains
                            ]
                            updated_list.append(new_sub_entry)
                            st.session_state.config["sites"][target]["subdomains"] = updated_list
                            config_mgr.save_config(st.session_state.config)
                            st.session_state[f"sub_notice_{target}"] = ("success", i18n.t("subdomains.added_success").format(fqdn=f"{cleaned_sub}.{target}"))
                            st.rerun()

    elif site_type == "redirect":
        if is_global:
            st.info(i18n.t("zone_settings.redirect_global_info"))
        else:
            t_main = site_data.get("target_site", "unknown")
            t_path = site_data.get("target_path", "")
            st.info(i18n.t("zone_settings.redirect_single_info").format(domain=target, target=t_main, path=t_path))

    # DOMAIN OWNERSHIP VERIFICATION (DNS TXT) PANEL FOR BOTH MAIN SITES AND REDIRECTS
    if not is_global:
        site_verifs = normalize_verifications(site_data.get("verifications"))
        with st.expander(
            i18n.t("verifications.zone_expander_title").format(count=len(site_verifs)),
            expanded=False,
        ):
            st.caption(i18n.t("verifications.block_caption"))
            render_domain_verifications_manager(target, key_prefix="zs")

    # PERSISTENT NAMESERVERS PANEL (AVAILABLE FOR BOTH MAIN SITES AND REDIRECTS)
    if not is_global:
        site_ns = list(site_data.get("name_servers", []))
        with st.expander(i18n.t("ns_block.title"), expanded=(site_type == "redirect" or not site_ns)):
            st.caption(i18n.t("ns_block.caption"))
            if site_ns:
                ns_cols = st.columns(min(len(site_ns), 2) or 1)
                for idx, ns_host in enumerate(site_ns):
                    with ns_cols[idx % len(ns_cols)]:
                        st.code(ns_host, language="text")
                ns_btn_label = i18n.t("ns_block.refresh_btn")
            else:
                st.info(i18n.t("ns_block.empty_info"))
                ns_btn_label = i18n.t("ns_block.fetch_btn")

            if st.button(ns_btn_label, key=f"fetch_ns_{target}"):
                z_id = site_data.get("zone_id", "")
                if not cf_client or not z_id:
                    st.error(i18n.t("ns_block.no_zone_err"))
                else:
                    ok, fetched_ns, err = cf_client.get_zone_nameservers(z_id)
                    if ok and fetched_ns:
                        st.session_state.config["sites"][target]["name_servers"] = fetched_ns
                        config_mgr.save_config(st.session_state.config)
                        st.success(i18n.t("ns_block.fetched_ok").format(domain=target))
                        st.rerun()
                    else:
                        st.error(i18n.t("ns_block.fetch_err").format(err=err or "Empty response"))

    # TERRAFORM RUNNER EXECUTION ORCHESTRATOR
    st.markdown("---")
    st.subheader(i18n.t("zone_settings.apply_title"))

    # Dynamic network mirror configuration to bypass geo-restrictions and ISP outages
    with st.expander(i18n.t("network.title"), expanded=True):
        hashicorp_accessible = check_hashicorp_access()

        if "mirror_checkbox_key" not in st.session_state:
            st.session_state.mirror_checkbox_key = not hashicorp_accessible

        if hashicorp_accessible:
            st.success(i18n.t("network.vpn_ok"))
        else:
            st.warning(i18n.t("network.vpn_blocked"))

        use_mirror = st.checkbox(i18n.t("network.use_mirror"), key="mirror_checkbox_key")

        selected_mirror = None
        if use_mirror:
            if "mirror_selectbox_key" not in st.session_state:
                st.session_state.mirror_selectbox_key = "Selectel (Default)"

            mirror_name = st.selectbox(i18n.t("network.select_mirror"), options=list(HASHICORP_MIRRORS.keys()), key="mirror_selectbox_key")
            selected_mirror = HASHICORP_MIRRORS[mirror_name]
        else:
            st.info(i18n.t("network.direct_download"))

        def on_recheck_click():
            # Invalidate cached connectivity check to trigger fresh probe
            check_hashicorp_access.clear()
            is_accessible_now = check_hashicorp_access()
            st.session_state.mirror_checkbox_key = not is_accessible_now

        st.button(i18n.t("network.recheck_btn"), use_container_width=True, on_click=on_recheck_click)

    if st.button(i18n.t("zone_settings.apply_btn"), type="primary"):
        # Resolve target batch or single site
        if is_global:
            if site_type == "main":
                targets_to_apply = {k: v for k, v in sites.items() if v.get("type") == "main"}.items()
            else:
                targets_to_apply = {k: v for k, v in sites.items() if v.get("type") == "redirect"}.items()
        else:
            targets_to_apply = {target: site_data}.items()

        # Build isolated process environment with centralized provider cache and active mirror config
        tf_env = build_tf_env_with_mirror()

        with st.spinner("Checking Terraform plugins..."):
            template_engine.ensure_shared_terraform(tf_runner, tf_env)

        # Execution pipeline: Iterate across targets maintaining isolated blast radiuses
        for domain, data in targets_to_apply:
            if data.get("active"):
                st.markdown(i18n.t("zone_settings.processing_site").format(domain=domain))
                site_dir = template_engine.generate_tf_files(domain, data, global_defaults, force_reissue_ssl)
                st.success(i18n.t("zone_settings.generated_success").format(folder=data.get('folder_name', domain)))

                # Reactive stdout streaming sink for Terraform CLI logs
                log_window = st.empty()
                success, final_log = tf_runner.apply_site_with_healing(
                    domain=domain,
                    site_data=data,
                    site_dir=site_dir,
                    tf_env=tf_env,
                    cf_client=cf_client,
                    log_window=log_window,
                    generate_callback=template_engine.generate_tf_files,
                    global_defaults=global_defaults,
                    force_reissue_ssl=force_reissue_ssl,
                )

                if success:
                    st.balloons()
                    st.success(i18n.t("zone_settings.deploy_success").format(domain=domain))
                    cert_check_path = site_dir / "ssl" / "cert.pem"
                    if cert_check_path.exists():
                        st.info(i18n.t("zone_settings.deploy_cert_info").format(folder=data.get('folder_name', domain)))
                else:
                    st.error(i18n.t("zone_settings.deploy_error").format(domain=domain))

        st.info(i18n.t("zone_settings.process_completed"))


# ==============================================================================
# 3. TAB: ADD DOMAIN
# ==============================================================================
elif active_tab == "add_domain":
    st.title(i18n.t("add_domain.title"))

    with st.container(border=True):
        type_options = ["main", "redirect", "subdomain"]
        chosen_type = st.radio(
            i18n.t("add_domain.site_type_label"),
            options=type_options,
            format_func=lambda x: i18n.t(f"add_domain.type_{x}"),
            horizontal=True,
        )
        is_main = chosen_type == "main"
        is_subdomain = chosen_type == "subdomain"

        st.markdown("---")

        if is_subdomain:
            main_sites_list = [k for k, v in sites.items() if v.get("type") == "main"]
            if not main_sites_list:
                st.error(i18n.t("add_domain.no_main_sites_err"))
                submit_subdomain = False
            else:
                col_s1, col_s2 = st.columns(2)
                with col_s1:
                    parent_site = st.selectbox(i18n.t("add_domain.parent_site_label"), main_sites_list)
                    sub_rec_type = st.selectbox(i18n.t("add_domain.subdomain_type_label"), options=["A", "CNAME"])
                with col_s2:
                    raw_sub_input = st.text_input(i18n.t("add_domain.subdomain_name_label"), placeholder="shop")
                    preview_sub = clean_subdomain_name(raw_sub_input, parent_site)
                    if preview_sub:
                        st.info(i18n.t("add_domain.subdomain_preview").format(fqdn=f"{preview_sub}.{parent_site}", parent=parent_site))

                parent_ip = sites[parent_site].get("ip", "")
                if sub_rec_type == "A":
                    sub_content_input = st.text_input(
                        i18n.t("add_domain.subdomain_ip_label").format(ip=parent_ip),
                        placeholder=parent_ip,
                    ).strip()
                else:
                    sub_content_input = st.text_input(
                        i18n.t("add_domain.subdomain_cname_label"),
                        placeholder="target.service.com",
                    ).strip()

                sub_proxied_input = st.checkbox(i18n.t("add_domain.subdomain_proxied_label"), value=True)
                submit_subdomain = st.button(i18n.t("add_domain.submit_subdomain_btn"), type="primary", use_container_width=True)

            submit_domain = False
        else:
            submit_subdomain = False
            domain_input = st.text_input(i18n.t("add_domain.domain_label")).strip().lower()

            if is_main:
                cms_options = {
                    "joomla": "Joomla",
                    "wordpress": "WordPress",
                    "prestashop_1_7": "PrestaShop 1.7 / 8.0+",
                    "prestashop_1_6": "PrestaShop 1.6",
                    "html/other": "HTML / Other",
                }
                cms_type = st.selectbox(i18n.t("add_domain.cms_label"), options=list(cms_options.keys()), format_func=lambda x: cms_options[x])
                target_site = None
                target_path = ""
            else:
                cms_type = None
                main_sites_list = [k for k, v in sites.items() if v.get("type") == "main"]
                if not main_sites_list:
                    st.error(i18n.t("add_domain.no_main_sites_err"))
                    target_site = None
                    target_path = ""
                else:
                    col_r1, col_r2 = st.columns(2)
                    with col_r1:
                        target_site = st.selectbox(i18n.t("add_domain.target_site_label"), main_sites_list)
                    with col_r2:
                        target_path = st.text_input(i18n.t("add_domain.target_path_label")).strip()

            if not is_main and target_site:
                # Pre-fill origin IP from target main site so redirects cannot accidentally miss an IP
                default_redir_ip = sites.get(target_site, {}).get("ip", "")
                server_ip = st.text_input(
                    i18n.t("add_domain.server_ip_label"),
                    value=default_redir_ip,
                    placeholder="198.51.100.10",
                    key=f"add_redirect_ip_{target_site}",
                ).strip()
            else:
                server_ip = st.text_input(
                    i18n.t("add_domain.server_ip_label"),
                    placeholder="198.51.100.10",
                    key="add_main_ip",
                ).strip()

            bulk_subdomains_input = ""
            has_custom_ssl_choice = False
            if is_main:
                bulk_subdomains_input = st.text_input(
                    i18n.t("add_domain.subdomains_bulk_label"),
                    placeholder="shop, lk, crm",
                ).strip()
                ssl_strategies = ["origin", "custom"]
                chosen_ssl = st.radio(
                    i18n.t("add_domain.ssl_choice_label"),
                    options=ssl_strategies,
                    format_func=lambda x: i18n.t(f"add_domain.ssl_choice_{x}")
                )
                has_custom_ssl_choice = chosen_ssl == "custom"

            st.markdown("---")
            st.subheader(i18n.t("add_domain.cf_integration_title"))

            methods = ["auto", "manual"]
            creation_method = st.radio(
                i18n.t("add_domain.creation_method_label"),
                options=methods,
                format_func=lambda x: i18n.t(f"add_domain.method_{x}")
            )

            manual_zone_id = ""
            if creation_method == "manual":
                manual_zone_id = st.text_input(i18n.t("add_domain.manual_zone_input"))

            submit_domain = st.button(i18n.t("add_domain.submit_btn"), type="primary", use_container_width=True)

    # Встроенная памятка для пользователя по дожиму безопасности
    with st.expander(i18n.t("add_domain.manual_hardening_expander")):
        st.markdown(i18n.t("add_domain.manual_hardening_content"))

    if is_subdomain and submit_subdomain:
        cleaned_sub = clean_subdomain_name(raw_sub_input, parent_site)
        existing_subs = list(st.session_state.config["sites"][parent_site].get("subdomains", []))
        existing_names = {
            clean_subdomain_name(s if isinstance(s, str) else s.get("name", ""), parent_site)
            for s in existing_subs
        }

        if not cleaned_sub:
            st.error(i18n.t("add_domain.err_subdomain_empty"))
        elif cleaned_sub in ("@", "www"):
            st.error(i18n.t("add_domain.err_subdomain_reserved"))
        elif cleaned_sub in existing_names:
            st.error(i18n.t("add_domain.err_subdomain_exists").format(sub=cleaned_sub, domain=parent_site))
        elif sub_rec_type == "CNAME" and not sub_content_input:
            st.error(i18n.t("add_domain.err_cname_empty"))
        elif sub_rec_type == "A" and sub_content_input and not is_valid_ipv4(sub_content_input):
            st.error(i18n.t("add_domain.err_invalid_ip"))
        else:
            normalized_list = [
                {"name": s, "type": "A", "content": "", "proxied": True} if isinstance(s, str) else dict(s)
                for s in existing_subs
            ]
            normalized_list.append(
                {
                    "name": cleaned_sub,
                    "type": sub_rec_type,
                    "content": sub_content_input,
                    "proxied": sub_proxied_input,
                }
            )
            st.session_state.config["sites"][parent_site]["subdomains"] = normalized_list
            config_mgr.save_config(st.session_state.config)

            fqdn = f"{cleaned_sub}.{parent_site}"
            st.session_state["last_added_target"] = parent_site
            st.balloons()
            st.success(i18n.t("add_domain.success_subdomain_added").format(fqdn=fqdn, parent=parent_site))

    if submit_domain:
        if not domain_input or not server_ip:
            st.error(i18n.t("add_domain.err_empty_fields"))
        elif not is_valid_ipv4(server_ip):
            st.error(i18n.t("add_domain.err_invalid_ip"))
        elif not is_main and not target_site:
            st.error(i18n.t("add_domain.err_no_target_site"))
        elif domain_input in sites:
            st.error(i18n.t("add_domain.err_domain_exists").format(domain=domain_input))
        else:
            # ARCHITECTURE: Standardize on ASCII Punycode for Cloudflare DNS zone registration
            try:
                domain_puny = domain_input.encode("idna").decode("utf-8")
            except Exception:
                domain_puny = domain_input

            zone_id = ""
            success_creation = True
            ns_list_for_ui = []

            if creation_method == "manual":
                if not manual_zone_id:
                    st.error(i18n.t("add_domain.err_manual_zone_empty"))
                    success_creation = False
                else:
                    zone_id = manual_zone_id
                    # Auto-fetch assigned Cloudflare nameservers when API token is available
                    if cf_client:
                        ok_ns, fetched_ns, _ = cf_client.get_zone_nameservers(zone_id)
                        if ok_ns and fetched_ns:
                            ns_list_for_ui = fetched_ns
            else:
                with st.spinner("Provisioning zone via Cloudflare API..."):
                    if not cf_client:
                        st.error(i18n.t("add_domain.err_no_token"))
                        success_creation = False
                    else:
                        acc_id = cf_client.get_account_id()
                        if not acc_id:
                            st.error(i18n.t("add_domain.err_no_acc_id"))
                            success_creation = False
                        else:
                            is_ok, z_id, ns_list, msg = cf_client.create_zone(domain_puny, acc_id)
                            if is_ok:
                                zone_id = z_id
                                ns_list_for_ui = ns_list
                            else:
                                st.error(i18n.t("add_domain.err_cf_create").format(msg=msg))
                                success_creation = False

            if success_creation and zone_id:
                # Transliterate Cyrillic domain to Latin slug for OS filesystem paths
                folder_name = slugify_domain(domain_input)
                new_site_data = {
                    "type": "main" if is_main else "redirect",
                    "active": True,
                    "ip": server_ip,
                    "zone_id": zone_id,
                    "domain_puny": domain_puny,
                }
                if ns_list_for_ui:
                    new_site_data["name_servers"] = ns_list_for_ui

                if is_main:
                    new_site_data["cms"] = cms_type
                    new_site_data["folder_name"] = folder_name
                    new_site_data["has_custom_ssl"] = has_custom_ssl_choice
                    new_site_data["origin_ca"] = not has_custom_ssl_choice
                    new_site_data["custom_settings"] = {}
                    if bulk_subdomains_input:
                        parsed_subs = []
                        seen_bulk = set()
                        for token in bulk_subdomains_input.split(","):
                            c_sub = clean_subdomain_name(token, domain_input)
                            if c_sub and c_sub not in ("@", "www") and c_sub not in seen_bulk:
                                seen_bulk.add(c_sub)
                                parsed_subs.append({"name": c_sub, "type": "A", "content": "", "proxied": True})
                        if parsed_subs:
                            new_site_data["subdomains"] = parsed_subs
                else:
                    new_site_data["target_site"] = target_site
                    if target_path and not target_path.startswith("/"):
                        target_path = "/" + target_path
                    new_site_data["target_path"] = target_path
                    new_site_data["folder_name"] = f"redirect-{folder_name}"
                    new_site_data["custom_settings"] = {}

                # Atomic persistence to single source of truth (SSOT)
                st.session_state.config["sites"][domain_input] = new_site_data
                config_mgr.save_config(st.session_state.config)
                st.session_state["last_added_target"] = domain_input

                st.balloons()
                st.success(i18n.t("add_domain.success_domain_added").format(domain=domain_input))

    # INSTANT TERRAFORM DEPLOY & PERSISTENT NS PANEL FOR JUST-ADDED DOMAIN/SUBDOMAIN
    last_added = st.session_state.get("last_added_target")
    if last_added and last_added in st.session_state.config.get("sites", {}):
        last_data = st.session_state.config["sites"][last_added]
        st.markdown("---")
        with st.container(border=True):
            st.subheader(i18n.t("add_domain.quick_deploy_title").format(domain=last_added))
            st.caption(i18n.t("add_domain.quick_deploy_caption"))

            last_ns = last_data.get("name_servers", [])
            if last_ns:
                st.info(i18n.t("add_domain.ns_notice"))
                ns_cols = st.columns(min(len(last_ns), 2) or 1)
                for idx, ns_host in enumerate(last_ns):
                    with ns_cols[idx % len(ns_cols)]:
                        st.code(ns_host, language="text")

            if st.button(
                i18n.t("add_domain.quick_deploy_btn").format(domain=last_added),
                type="primary",
                use_container_width=True,
                key=f"quick_deploy_{last_added}",
            ):
                tf_env = build_tf_env_with_mirror()
                with st.spinner("Checking Terraform plugins..."):
                    template_engine.ensure_shared_terraform(tf_runner, tf_env)

                st.markdown(i18n.t("zone_settings.processing_site").format(domain=last_added))
                site_dir = template_engine.generate_tf_files(last_added, last_data, global_defaults, False)
                st.success(i18n.t("zone_settings.generated_success").format(folder=last_data.get("folder_name", last_added)))

                log_window = st.empty()
                success, _ = tf_runner.apply_site_with_healing(
                    domain=last_added,
                    site_data=last_data,
                    site_dir=site_dir,
                    tf_env=tf_env,
                    cf_client=cf_client,
                    log_window=log_window,
                    generate_callback=template_engine.generate_tf_files,
                    global_defaults=global_defaults,
                    force_reissue_ssl=False,
                )
                if success:
                    st.balloons()
                    st.success(i18n.t("zone_settings.deploy_success").format(domain=last_added))
                    cert_check_path = site_dir / "ssl" / "cert.pem"
                    if cert_check_path.exists():
                        st.info(i18n.t("zone_settings.deploy_cert_info").format(folder=last_data.get("folder_name", last_added)))
                else:
                    st.error(i18n.t("zone_settings.deploy_error").format(domain=last_added))


# ==============================================================================
# 4. TAB: DOMAIN VERIFICATIONS (DNS TXT)
# ==============================================================================
elif active_tab == "verifications":
    st.title(i18n.t("verifications.title"))
    st.caption(i18n.t("verifications.subtitle"))

    all_domains = list(sites.keys())
    if not all_domains:
        st.info(i18n.t("verifications.no_sites"))
        st.stop()

    # --- SECTION 1: FLEET PORTFOLIO SUMMARY, BULK AUDIT & MIGRATION EXPORT ---
    with st.container(border=True):
        st.subheader(i18n.t("verifications.fleet_title"))
        st.caption(i18n.t("verifications.fleet_caption"))

        total_domains = len(all_domains)
        yandex_count = 0
        google_count = 0
        total_txt_count = 0
        fleet_rows = []

        for d_name, d_data in sites.items():
            v_map = get_site_verifications_map(d_data)
            has_ya = bool(v_map["yandex"])
            has_gg = bool(v_map["google"])
            if has_ya:
                yandex_count += 1
            if has_gg:
                google_count += 1
            all_vals = v_map["yandex"] + v_map["google"] + v_map["custom"]
            total_txt_count += len(all_vals)
            fleet_rows.append(
                {
                    "domain": d_name,
                    "type": d_data.get("type", "main"),
                    "has_yandex": has_ya,
                    "has_google": has_gg,
                    "yandex_cnt": len(v_map["yandex"]),
                    "google_cnt": len(v_map["google"]),
                    "custom_cnt": len(v_map["custom"]),
                    "values_preview": " | ".join(all_vals) if all_vals else "—",
                }
            )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric(i18n.t("verifications.metric_domains"), total_domains)
        m2.metric(i18n.t("verifications.metric_yandex"), f"{yandex_count} / {total_domains}")
        m3.metric(i18n.t("verifications.metric_google"), f"{google_count} / {total_domains}")
        m4.metric(i18n.t("verifications.metric_total_txt"), total_txt_count)

        filter_opts = ["all", "missing_yandex", "missing_google", "main_only", "redirects_only"]
        chosen_filter = st.radio(
            i18n.t("verifications.filter_label"),
            options=filter_opts,
            format_func=lambda f: i18n.t(f"verifications.filter_{f}"),
            horizontal=True,
            key="verif_fleet_filter",
        )

        filtered_rows = []
        for row in fleet_rows:
            if chosen_filter == "missing_yandex" and row["has_yandex"]:
                continue
            if chosen_filter == "missing_google" and row["has_google"]:
                continue
            if chosen_filter == "main_only" and row["type"] != "main":
                continue
            if chosen_filter == "redirects_only" and row["type"] != "redirect":
                continue
            filtered_rows.append(
                {
                    i18n.t("verifications.col_domain"): row["domain"],
                    i18n.t("verifications.col_type"): row["type"],
                    i18n.t("verifications.col_yandex"): f"✅ ({row['yandex_cnt']})" if row["has_yandex"] else "—",
                    i18n.t("verifications.col_google"): f"✅ ({row['google_cnt']})" if row["has_google"] else "—",
                    i18n.t("verifications.col_custom"): str(row["custom_cnt"]) if row["custom_cnt"] else "—",
                    i18n.t("verifications.col_values"): row["values_preview"],
                }
            )

        st.dataframe(filtered_rows, use_container_width=True, hide_index=True)

        # Fleet-wide audit against Cloudflare API for pre-existing verification TXT records
        if st.button(i18n.t("verifications.bulk_audit_btn"), key="verif_bulk_audit_btn"):
            if not cf_client:
                st.error(i18n.t("verifications.audit_no_token"))
            else:
                tf_env = build_tf_env_with_mirror()
                bulk_findings = {}
                with st.spinner(i18n.t("verifications.bulk_audit_spinner")):
                    for d_name, d_data in sites.items():
                        if not d_data.get("zone_id"):
                            continue
                        res = audit_domain_cloudflare_txt(d_name, d_data, tf_env)
                        if res.get("ok") and (res["unmanaged_verifs"] or res["unlinked_state"]):
                            bulk_findings[d_name] = res
                st.session_state["verif_bulk_audit_findings"] = bulk_findings

        bulk_findings = st.session_state.get("verif_bulk_audit_findings")
        if bulk_findings is not None:
            if not bulk_findings:
                st.success(i18n.t("verifications.bulk_audit_clean"))
            else:
                total_unmanaged = sum(
                    len([x for x in v["unmanaged_verifs"] if x["provider"] in ("yandex", "google")])
                    + len(v["unlinked_state"])
                    for v in bulk_findings.values()
                )
                st.warning(
                    i18n.t("verifications.bulk_audit_found").format(
                        domains=len(bulk_findings), records=total_unmanaged
                    )
                )
                for d_name, res in bulk_findings.items():
                    items_txt = [
                        f"`{x['content']}`"
                        for x in (res["unmanaged_verifs"] + res["unlinked_state"])
                    ]
                    if items_txt:
                        st.markdown(f"- **{d_name}**: " + ", ".join(items_txt))

                if total_unmanaged > 0 and st.button(
                    i18n.t("verifications.bulk_import_btn"),
                    type="primary",
                    key="verif_bulk_import_exec",
                ):
                    tf_env = build_tf_env_with_mirror()
                    imported_total = 0
                    log_win = st.empty()
                    with st.spinner("Importing discovered TXT records across fleet..."):
                        template_engine.ensure_shared_terraform(tf_runner, tf_env)
                        for d_name, res in bulk_findings.items():
                            d_data = st.session_state.config["sites"].get(d_name)
                            if not d_data:
                                continue
                            v_map = get_site_verifications_map(d_data)
                            existing_all = {r["content"] for r in normalize_verifications(d_data.get("verifications"))}
                            pairs = []

                            for item in res["unmanaged_verifs"]:
                                if item["provider"] not in ("yandex", "google"):
                                    continue
                                if item["content"] not in existing_all:
                                    v_map[item["provider"]].append(item["content"])
                                    existing_all.add(item["content"])
                                if item["record_id"]:
                                    pairs.append((item["resource_addr"], item["import_id"]))
                                imported_total += 1

                            for item in res["unlinked_state"]:
                                if item["record_id"]:
                                    pairs.append((item["resource_addr"], item["import_id"]))
                                imported_total += 1

                            save_site_verifications(d_name, v_map)
                            if pairs:
                                fresh_site = st.session_state.config["sites"][d_name]
                                site_dir = template_engine.generate_tf_files(d_name, fresh_site, global_defaults)
                                tf_runner.import_resources_batch(site_dir, tf_env, pairs, log_win)

                    st.session_state.pop("verif_bulk_audit_findings", None)
                    st.success(i18n.t("verifications.bulk_import_done").format(count=imported_total))
                    st.rerun()

        # Portable migration export (Markdown / BIND zone / CSV)
        with st.expander(i18n.t("verifications.export_expander"), expanded=False):
            exp_fmt = st.radio(
                i18n.t("verifications.export_format_label"),
                options=["markdown", "bind", "csv"],
                format_func=lambda x: {"markdown": "Markdown", "bind": "BIND Zone (.txt)", "csv": "CSV"}[x],
                horizontal=True,
                key="verif_export_fmt",
            )
            exported_text = format_migration_export(sites, fmt=exp_fmt)
            code_lang = "markdown" if exp_fmt == "markdown" else ("text" if exp_fmt == "bind" else "csv")
            ext_map = {"markdown": "md", "bind": "zone.txt", "csv": "csv"}
            st.code(exported_text, language=code_lang)
            st.download_button(
                label=i18n.t("verifications.export_download_btn"),
                data=exported_text.encode("utf-8"),
                file_name=f"dns_verifications.{ext_map[exp_fmt]}",
                mime="text/plain",
                key="verif_export_dl",
            )

    # --- SECTION 2: SINGLE-DOMAIN MANAGEMENT ---
    st.markdown("---")
    with st.container(border=True):
        st.subheader(i18n.t("verifications.domain_section_title"))

        def format_verif_domain(d_name: str) -> str:
            d_data = sites.get(d_name, {})
            v_map = get_site_verifications_map(d_data)
            ya_ic = "✅" if v_map["yandex"] else "—"
            gg_ic = "✅" if v_map["google"] else "—"
            d_type = d_data.get("type", "main")
            ya_lbl = i18n.t("dashboard.verif_yandex_short")
            gg_lbl = i18n.t("dashboard.verif_google_short")
            return f"{d_name} [{d_type}]  ({ya_lbl}: {ya_ic} | {gg_lbl}: {gg_ic})"

        selected_verif_domain = st.selectbox(
            i18n.t("verifications.select_domain"),
            options=all_domains,
            format_func=format_verif_domain,
            key="verif_selected_domain",
        )

        st.caption(i18n.t("verifications.block_caption"))
        render_domain_verifications_manager(selected_verif_domain, key_prefix="tab")


# ==============================================================================
# 5. TAB: WAF & FIREWALL
# ==============================================================================
elif active_tab == "waf":
    st.title(i18n.t("waf.title"))

    main_sites_list = [k for k, v in sites.items() if v.get("type") == "main"]
    if not main_sites_list:
        st.warning(i18n.t("waf.no_main_sites"))
        st.stop()

    selected_site = st.selectbox(i18n.t("waf.select_site"), main_sites_list)
    site_data = sites[selected_site]
    cms = site_data.get("cms", "joomla").lower()
    custom_waf = site_data.get("custom_waf", {})

    st.markdown("---")

    # IP WHITELIST SECTION
    with st.container(border=True):
        st.subheader(i18n.t("waf.whitelist_title"))
        st.caption(i18n.t("waf.whitelist_caption"))

        current_ips = site_data.get("whitelist_ips", [])
        ips_str = ", ".join(current_ips) if current_ips else ""

        col_ip, col_btn = st.columns([3, 1])
        with col_ip:
            new_ips_input = st.text_input(i18n.t("waf.whitelist_input"), value=ips_str, placeholder="e.g. 198.51.100.10, 203.0.113.50")
        with col_btn:
            st.write("")
            st.write("")
            # Automated public IP discovery to streamline engineer onboarding
            if st.button(i18n.t("waf.my_ip_btn"), use_container_width=True):
                try:
                    my_ip = requests.get("https://api.ipify.org", timeout=2).text.strip()
                    if my_ip:
                        existing = [x.strip() for x in new_ips_input.split(",") if x.strip()]
                        if my_ip not in existing:
                            existing.append(my_ip)
                        new_ips_input = ", ".join(existing)
                        st.info(i18n.t("waf.my_ip_info").format(ip=my_ip))
                except Exception:
                    st.error(i18n.t("waf.my_ip_err"))

        if st.button(i18n.t("waf.whitelist_save_btn")):
            parsed_ips = [x.strip() for x in new_ips_input.split(",") if x.strip()]
            st.session_state.config["sites"][selected_site]["whitelist_ips"] = parsed_ips
            config_mgr.save_config(st.session_state.config)
            st.success(i18n.t("waf.whitelist_saved_success").format(domain=selected_site))
            st.rerun()

    # 5-RULE COMPREHENSIVE WAF SUITE
    st.markdown("---")
    st.subheader(i18n.t("waf.waf_rules_title").format(cms=cms.upper()))
    st.caption(i18n.t("waf.waf_rules_caption"))

    # ARCHITECTURE (Cloudflare Free Tier Expression Engine Constraints):
    # The Cloudflare Free plan strictly disallows regex evaluation operators (e.g. `matches`).
    # Passing regex operators returns HTTP 400 'cannot use matches operator with free plan'.
    # To maintain enterprise-grade security on Free tier zones, all signatures are decomposed
    # into chains of `contains`, `eq`, `lower()`, and grouped boolean logic (`and`, `or`, `not`).
    default_r2 = '(http.user_agent eq "") or (http.user_agent contains "python") or (http.user_agent contains "wget/") or (lower(http.request.uri.path) contains "/etc/passwd") or (lower(http.request.uri.query) contains "union select") or (lower(http.request.uri.query) contains "<script>") or (http.request.uri.path contains "../") or (http.request.uri.path contains "/.env") or (http.request.uri.path contains "/.git") or ( (lower(http.request.uri.path) contains ".sql" or lower(http.request.uri.path) contains ".bak" or lower(http.request.uri.path) contains ".log" or lower(http.request.uri.path) contains ".tar" or lower(http.request.uri.path) contains ".gz" or lower(http.request.uri.path) contains ".zip") and not (http.request.uri.path contains "/administrator/") and not (http.request.uri.path contains "/wp-admin/") and not (http.request.uri.query contains "controller=Admin") )'
    default_r3 = "(cf.threat_score gt 14)"

    # CMS-specific vulnerability signatures and admin panel protection
    if cms == "joomla":
        default_r4 = '(http.request.uri.path contains "/configuration.php") or (http.request.uri.path contains "htaccess.txt") or ( (lower(http.request.uri.path) contains "/images/") and (lower(http.request.uri.path) contains ".php") )'
        default_r5 = '(http.request.uri.path contains "/administrator/") and (http.request.method eq "GET")'
        default_rl = '(http.request.uri.path contains "/administrator/") and (http.request.method eq "POST")'
    elif cms == "wordpress":
        default_r4 = '(http.request.uri.path contains "/wp-config.php") or (http.request.uri.path contains "xmlrpc.php") or ( (lower(http.request.uri.path) contains "/wp-content/uploads/") and (lower(http.request.uri.path) contains ".php") )'
        default_r5 = '((http.request.uri.path contains "/wp-login.php") or (http.request.uri.path contains "/wp-admin/")) and (http.request.method eq "GET")'
        default_rl = '(http.request.uri.path contains "/wp-login.php")'
    else:
        default_r4 = '(http.request.uri.path contains "/app/config/parameters.php") or (http.request.uri.path contains "/vendor/") or (http.request.uri.path contains "/var/logs/")'
        default_r5 = '(http.request.uri.query contains "controller=AdminLogin") and (http.request.method eq "GET")'
        default_rl = '(http.request.uri.path contains "/login")'

    expr_label = i18n.t("waf.expression_label")

    if cms == "joomla":
        with st.expander(i18n.t("waf.joomla_tuf_title"), expanded=False):
            st.markdown(i18n.t("waf.joomla_tuf_action"))
            st.write(i18n.t("waf.joomla_tuf_desc"))

    with st.expander(i18n.t("waf.rule_1_title"), expanded=False):
        st.markdown(i18n.t("waf.rule_1_action"))
        st.write(i18n.t("waf.rule_1_desc"))

    with st.expander(i18n.t("waf.rule_2_title"), expanded=True):
        st.markdown(i18n.t("waf.rule_2_action"))
        r2_val = st.text_area(expr_label, value=custom_waf.get("rule_2", default_r2), height=180, key=f"r2_{selected_site}")

    with st.expander(i18n.t("waf.rule_3_title"), expanded=False):
        st.markdown(i18n.t("waf.rule_3_action"))
        r3_val = st.text_area(expr_label, value=custom_waf.get("rule_3", default_r3), height=70, key=f"r3_{selected_site}")

    r4_title = i18n.t("waf.rule_4_title").format(cms=cms.upper())
    with st.expander(r4_title, expanded=True):
        st.markdown(i18n.t("waf.rule_4_action"))
        r4_val = st.text_area(expr_label, value=custom_waf.get("rule_4", default_r4), height=120, key=f"r4_{selected_site}")

    with st.expander(i18n.t("waf.rule_5_title"), expanded=True):
        st.markdown(i18n.t("waf.rule_5_action"))
        r5_val = st.text_area(expr_label, value=custom_waf.get("rule_5", default_r5), height=80, key=f"r5_{selected_site}")

    with st.expander(i18n.t("waf.rate_limit_title"), expanded=False):
        st.markdown(i18n.t("waf.rate_limit_action"))
        rl_val = st.text_area(expr_label, value=custom_waf.get("rule_rate_limit", default_rl), height=80, key=f"rl_{selected_site}")

    col_save, col_reset = st.columns([2, 1])
    with col_save:
        if st.button(i18n.t("waf.save_waf_btn"), use_container_width=True):
            st.session_state.config["sites"][selected_site]["custom_waf"] = {
                "rule_2": r2_val,
                "rule_3": r3_val,
                "rule_4": r4_val,
                "rule_5": r5_val,
                "rule_rate_limit": rl_val,
            }
            config_mgr.save_config(st.session_state.config)
            st.success(i18n.t("waf.waf_saved_success").format(domain=selected_site))
            st.rerun()

    with col_reset:
        if st.button(i18n.t("waf.reset_waf_btn"), use_container_width=True):
            if "custom_waf" in st.session_state.config["sites"][selected_site]:
                del st.session_state.config["sites"][selected_site]["custom_waf"]
                config_mgr.save_config(st.session_state.config)
                st.info(i18n.t("waf.waf_reset_info"))
                st.rerun()

    st.markdown("---")
    st.subheader(i18n.t("waf.apply_waf_title").format(domain=selected_site))
    st.caption(i18n.t("waf.apply_waf_caption"))

    if st.button(i18n.t("waf.apply_waf_btn"), type="primary", use_container_width=True):
        st.session_state.config["sites"][selected_site]["custom_waf"] = {
            "rule_2": r2_val,
            "rule_3": r3_val,
            "rule_4": r4_val,
            "rule_5": r5_val,
            "rule_rate_limit": rl_val,
        }
        config_mgr.save_config(st.session_state.config)

        current_site_data = st.session_state.config["sites"][selected_site]
        tf_env = build_tf_env_with_mirror()

        with st.spinner("Checking Terraform plugins..."):
            template_engine.ensure_shared_terraform(tf_runner, tf_env)

        with st.spinner("Deploying WAF..."):
            site_dir = template_engine.generate_tf_files(selected_site, current_site_data, global_defaults)
            log_win = st.empty()
            # Provision WAF updates through self-healing reconciliation loop
            success, final_log = tf_runner.apply_site_with_healing(
                domain=selected_site,
                site_data=current_site_data,
                site_dir=site_dir,
                tf_env=tf_env,
                cf_client=cf_client,
                log_window=log_win,
                generate_callback=template_engine.generate_tf_files,
                global_defaults=global_defaults,
            )
            if success:
                st.balloons()
                st.success(i18n.t("waf.apply_waf_success").format(domain=selected_site))
            else:
                st.error(i18n.t("waf.apply_waf_error"))


# ==============================================================================
# 5. TAB: ADMIN TOOLS (CACHE PURGE & CASCADE DECOMMISSIONING)
# ==============================================================================
elif active_tab == "tools":
    import shutil
    import time

    st.title(i18n.t("tools.title"))

    # --- 1. EDGE CACHE PURGE (REST API) ---
    with st.container(border=True):
        st.subheader(i18n.t("tools.purge_title"))
        st.caption(i18n.t("tools.purge_caption"))

        main_sites_list = [k for k, v in sites.items() if v.get("type") == "main"]
        PURGE_ALL_KEY = "__ALL_MAIN__"
        purge_targets = [PURGE_ALL_KEY] + main_sites_list

        def format_purge_target(x):
            if x == PURGE_ALL_KEY:
                return i18n.t("tools.all_main_sites")
            raw_subs = sites.get(x, {}).get("subdomains", [])
            sub_names = [
                (s if isinstance(s, str) else str(s.get("name", ""))).strip()
                for s in raw_subs
            ]
            sub_names = [s for s in sub_names if s]
            return f"{x} (+ {', '.join(sub_names)})" if sub_names else x

        selected_purge = st.selectbox(i18n.t("tools.select_purge_target"), purge_targets, format_func=format_purge_target)

        purge_mode = "all"
        purge_urls_raw = ""
        if selected_purge != PURGE_ALL_KEY:
            purge_mode = st.radio(
                i18n.t("tools.purge_mode_label"),
                options=["all", "urls"],
                format_func=lambda m: i18n.t(f"tools.purge_mode_{m}"),
                horizontal=True,
                key="purge_mode_radio",
            )
            if purge_mode == "urls":
                purge_urls_raw = st.text_area(
                    i18n.t("tools.purge_urls_label"),
                    placeholder=f"https://{selected_purge}/style.css\nhttps://sub.{selected_purge}/index.html",
                    height=100,
                    key="purge_urls_textarea",
                )

        purge_btn_label = i18n.t("tools.purge_urls_btn") if purge_mode == "urls" else i18n.t("tools.purge_btn")
        if st.button(purge_btn_label, type="primary"):
            if not cf_client:
                st.error(i18n.t("tools.no_token"))
            elif purge_mode == "urls":
                urls = [
                    line.strip()
                    for line in purge_urls_raw.splitlines()
                    if line.strip().startswith(("http://", "https://"))
                ]
                if not urls:
                    st.error(i18n.t("tools.purge_urls_err"))
                else:
                    z_id = sites[selected_purge].get("zone_id")
                    ok, err = cf_client.purge_cache(z_id, purge_everything=False, files=urls)
                    if ok:
                        st.success(i18n.t("tools.purge_urls_success").format(domain=selected_purge, count=len(urls)))
                        st.balloons()
                    else:
                        st.error(i18n.t("tools.purge_err").format(domain=selected_purge, err=err))
                        if "auth" in err.lower():
                            st.info(i18n.t("tools.purge_auth_hint"))
            else:
                if selected_purge == PURGE_ALL_KEY:
                    zones_to_purge = [(k, v.get("zone_id")) for k, v in sites.items() if v.get("type") == "main"]
                else:
                    zones_to_purge = [(selected_purge, sites[selected_purge].get("zone_id"))]

                any_ok = False
                any_auth_err = False
                for domain_name, z_id in zones_to_purge:
                    if z_id:
                        ok, err = cf_client.purge_cache(z_id, purge_everything=True)
                        if ok:
                            any_ok = True
                            st.success(i18n.t("tools.purge_success").format(domain=domain_name))
                        else:
                            if "auth" in err.lower():
                                any_auth_err = True
                            st.error(i18n.t("tools.purge_err").format(domain=domain_name, err=err))
                if any_auth_err:
                    st.info(i18n.t("tools.purge_auth_hint"))
                if any_ok:
                    st.balloons()

    # --- 2. CLOUDFLARE PROXY PAUSE / RESUME (REST API) ---
    st.markdown("---")
    with st.container(border=True):
        st.markdown(
            f'<div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">'
            f'{cf_cloud_svg(True, width=28, height=16)}'
            f'<h3 style="margin:0;padding:0;">{i18n.t("tools.proxy_pause_title")}</h3>'
            f'</div>',
            unsafe_allow_html=True,
        )
        st.caption(i18n.t("tools.proxy_pause_caption"))
        st.info(i18n.t("tools.proxy_ssl_note"))

        PROXY_ALL_KEY = "__ALL_MAIN_PROXY__"
        proxy_targets = [PROXY_ALL_KEY] + main_sites_list

        def format_proxy_target(x):
            return i18n.t("tools.all_main_sites") if x == PROXY_ALL_KEY else x

        selected_proxy_target = st.selectbox(
            i18n.t("tools.select_proxy_target"),
            proxy_targets,
            format_func=format_proxy_target,
            key="proxy_pause_target_select",
        )

        col_p1, col_p2, col_p3 = st.columns(3)
        with col_p1:
            do_pause_proxy = st.button(i18n.t("tools.proxy_pause_btn"), use_container_width=True)
        with col_p2:
            do_resume_proxy = st.button(i18n.t("tools.proxy_resume_btn"), type="primary", use_container_width=True)
        with col_p3:
            do_check_proxy = st.button(i18n.t("tools.proxy_check_btn"), use_container_width=True)

        if do_pause_proxy or do_resume_proxy or do_check_proxy:
            if not cf_client:
                st.error(i18n.t("tools.no_token"))
            else:
                if selected_proxy_target == PROXY_ALL_KEY:
                    target_zones = [(k, v.get("zone_id")) for k, v in sites.items() if v.get("type") == "main"]
                else:
                    target_zones = [(selected_proxy_target, sites[selected_proxy_target].get("zone_id"))]

                if do_check_proxy:
                    st.markdown(f"**{i18n.t('tools.proxy_status_title')}**")
                    for domain_name, z_id in target_zones:
                        if not z_id:
                            continue
                        ok, is_paused, err = cf_client.get_zone_status(z_id)
                        if ok:
                            is_proxied_now = not is_paused
                            lbl = i18n.t("tools.proxy_status_active") if is_proxied_now else i18n.t("tools.proxy_status_paused")
                            st.markdown(
                                f'<div style="display:flex;align-items:center;gap:10px;margin:4px 0;">'
                                f'{cf_cloud_badge(is_proxied_now, lbl)} <strong>{domain_name}</strong>'
                                f'</div>',
                                unsafe_allow_html=True,
                            )
                        else:
                            st.error(i18n.t("tools.proxy_err").format(domain=domain_name, err=err))
                else:
                    target_paused = bool(do_pause_proxy)
                    for domain_name, z_id in target_zones:
                        if not z_id:
                            continue
                        ok, err = cf_client.set_zone_paused(z_id, paused=target_paused)
                        if ok:
                            is_proxied_now = not target_paused
                            lbl = i18n.t("tools.proxy_status_active") if is_proxied_now else i18n.t("tools.proxy_status_paused")
                            msg_key = "tools.proxy_paused_ok" if target_paused else "tools.proxy_resumed_ok"
                            st.markdown(
                                f'<div style="display:flex;align-items:center;gap:10px;margin:4px 0;">'
                                f'{cf_cloud_badge(is_proxied_now, lbl)} <span>{i18n.t(msg_key).format(domain=f"<strong>{domain_name}</strong>")}</span>'
                                f'</div>',
                                unsafe_allow_html=True,
                            )
                        else:
                            st.error(i18n.t("tools.proxy_err").format(domain=domain_name, err=err))

    # --- 3. TENANT DECOMMISSIONING & CASCADE REMOVAL ---
    st.markdown("---")
    with st.container(border=True):
        st.subheader(i18n.t("tools.decommission_title"))
        st.caption(i18n.t("tools.decommission_caption"))

        # Двухколоночный фильтр [3 : 1] точь-в-точь как в Настройках зоны
        col_del_sel, col_del_chk = st.columns([3, 1])
        with col_del_chk:
            st.write("")
            st.write("")
            del_show_redirects = st.checkbox(
                i18n.t("zone_settings.only_redirects"),
                key="del_redirect_filter_key",
            )

        with col_del_sel:
            if del_show_redirects:
                del_options = [k for k, v in sites.items() if v.get("type") == "redirect"]
            else:
                del_options = [k for k, v in sites.items() if v.get("type") == "main"]

            if not del_options:
                st.info(i18n.t("zone_settings.no_sites"))
                del_target = None
            else:
                del_target = st.selectbox(
                    i18n.t("tools.select_delete_target"),
                    del_options,
                    key="del_selector",
                )

        if del_target:
            del_data = sites.get(del_target, {})
            folder_name = del_data.get("folder_name", del_target)

            # Проверяем, привязаны ли к сайту зависимые зеркала (только для основных сайтов)
            bound_mirrors = [k for k, v in sites.items() if v.get("type") == "redirect" and v.get("target_site") == del_target]
            
            opt_cascade = False
            if bound_mirrors:
                st.warning(i18n.t("tools.mirrors_warning").format(mirrors=", ".join(bound_mirrors)))
                opt_cascade = st.checkbox(
                    i18n.t("tools.cascade_checkbox").format(mirrors=", ".join(bound_mirrors)),
                    value=True,
                )

            col_d1, col_d2 = st.columns(2)
            with col_d1:
                opt_tf = st.checkbox(i18n.t("tools.opt_destroy_tf"), value=True)
                opt_cf = st.checkbox(i18n.t("tools.opt_delete_zone_cf"), value=True)
            with col_d2:
                opt_files = st.checkbox(i18n.t("tools.opt_delete_files").format(folder=folder_name), value=True)

            confirm_input = st.text_input(
                i18n.t("tools.confirm_label").format(domain=del_target),
                placeholder=del_target,
            )

            # Запуск удаления с защитой от случайного клика
            if st.button(i18n.t("tools.delete_btn"), type="primary"):
                if confirm_input.strip() != del_target:
                    st.error(i18n.t("tools.err_confirm_mismatch"))
                else:
                    tf_env = build_tf_env_with_mirror()
                    log_window = st.empty()

                    # Формируем очередь на удаление: либо только 1 сайт, либо сайт + все его зеркала
                    targets_to_purge = [del_target]
                    if opt_cascade and bound_mirrors:
                        targets_to_purge.extend(bound_mirrors)

                    for target_item in targets_to_purge:
                        t_data = st.session_state.config["sites"].get(target_item, {})
                        t_folder = t_data.get("folder_name", target_item)
                        t_site_dir = SITES_DIR / t_folder
                        t_zone_id = t_data.get("zone_id", "")

                        if target_item != del_target:
                            st.markdown(i18n.t("tools.cascade_destroying").format(domain=target_item))

                        # 1. Terraform destroy (снос DNS, WAF, SSL, Redirects)
                        if opt_tf and t_site_dir.exists():
                            with st.spinner(f"Terraform destroy: {target_item}..."):
                                tf_runner.destroy_site(t_site_dir, tf_env, log_window)

                        # 2. Удаление зоны из Cloudflare через REST API
                        if opt_cf and cf_client and t_zone_id:
                            with st.spinner(f"Deleting Cloudflare zone: {target_item}..."):
                                cf_ok, cf_err = cf_client.delete_zone(t_zone_id)
                                if not cf_ok:
                                    st.warning(f"Cloudflare zone error ({target_item}): {cf_err}")

                        # 3. Физическое удаление папки с диска
                        if opt_files and t_site_dir.exists():
                            try:
                                shutil.rmtree(t_site_dir)
                            except Exception as e:
                                st.warning(f"Could not remove folder ({target_item}): {e}")

                        # 4. Вычищение из базы данных config.yaml
                        if target_item in st.session_state.config["sites"]:
                            del st.session_state.config["sites"][target_item]

                    # Сохраняем обновленную базу данных
                    config_mgr.save_config(st.session_state.config)

                    st.balloons()
                    st.success(i18n.t("tools.delete_success").format(domain=del_target))
                    time.sleep(1.5)
                    st.rerun()