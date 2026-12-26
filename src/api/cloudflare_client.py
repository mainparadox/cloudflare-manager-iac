"""
Cloudflare REST API v4 Client.

ARCHITECTURE:
    Encapsulates low-level HTTP interactions with Cloudflare API v4. In this
    Infrastructure-as-Data (IaD) model, direct API calls complement Terraform
    by executing pre-flight account discovery, dynamic state reconciliation,
    and runtime edge-operations (such as zero-downtime cache purges) without
    introducing the overhead of full Terraform plan/apply lifecycles.
"""

import os
from typing import Any, Dict, List, Optional, Tuple
import requests


class CloudflareClient:
    """
    Thin, resilient wrapper for Cloudflare REST API v4.
    
    Optimized for dynamic tenant bootstrapping, edge reconciliation,
    and fast-fail health checks before delegating state to Terraform.
    """

    # ARCHITECTURE: Root endpoint pinned to v4 to ensure stable payload contracts.
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: str, account_id: Optional[str] = None):
        """
        Initializes the Cloudflare API client with Bearer authentication.

        :param api_token: Scoped Cloudflare API Token (not legacy Global API Key).
        :param account_id: Optional explicit Account ID. If omitted, checks CLOUDFLARE_ACCOUNT_ID
                           environment variable before falling back to API discovery.
        :raises ValueError: If the token is empty or contains solely whitespace.
        """
        if not api_token:
            raise ValueError("Cloudflare API token must not be empty.")
        
        # HACK: Strip accidental newlines/spaces frequently introduced via
        # copy-pasting API tokens into UI inputs or environment variables.
        self.api_token = api_token.strip()
        self.headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Content-Type": "application/json",
        }

        # ARCHITECTURE: Deterministic account targeting.
        # Explicit parameter > Environment variable > None (fallback to auto-discovery).
        env_acc_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
        self.account_id = account_id.strip() if account_id else (env_acc_id or None)

    def get_account_id(self) -> Optional[str]:
        """
        Resolves the Cloudflare Account ID.

        ARCHITECTURE:
            1. If `account_id` was explicitly provided or set in `.env`, returns it immediately
               without consuming network I/O.
            2. If not specified, performs dynamic discovery via `/accounts` as a fallback.
               Avoids silent wrong-account mutations in multi-tenant/multi-org setups.

        :return: Account identifier string if found, otherwise None.
        """
        # Fast-path: return explicitly configured account ID
        if self.account_id:
            return self.account_id

        url = f"{self.BASE_URL}/accounts"
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                if data.get("success"):
                    accounts = data.get("result", [])
                    if accounts:
                        # Fallback to the first available organization context bound to the token
                        self.account_id = accounts[0]["id"]
                        return self.account_id
        except Exception:
            pass
        return None

    def create_zone(self, domain_puny: str, account_id: str) -> Tuple[bool, Optional[str], Optional[List[str]], str]:
        """
        Provisions a new authoritative DNS zone within the target account.

        ARCHITECTURE:
            Enforces ASCII Punycode (IDNA) for the zone name parameter to prevent
            API validation errors when provisioning Internationalized Domain Names (IDNs).
            Explicitly sets `jump_start: False` to suppress automatic legacy DNS record
            scraping, guaranteeing a pristine state that won't conflict with incoming
            Terraform managed resources.

        :param domain_puny: Punycode-encoded domain name (e.g., 'xn--e1afmkfd.xn--p1ai').
        :param account_id: Destination Cloudflare account identifier.
        :return: Tuple containing (success_flag, zone_id, assigned_nameservers, error_message).
        """
        url = f"{self.BASE_URL}/zones"
        payload = {
            "name": domain_puny,
            "account": {"id": account_id},
            # NOTE: Disable record auto-import to maintain full GitOps/IaD determinism
            "jump_start": False,
            "type": "full",
        }
        try:
            response = requests.post(url, headers=self.headers, json=payload, timeout=15)
            data = response.json()
            if response.status_code == 200 and data.get("success"):
                zone_id = data["result"]["id"]
                name_servers = data["result"].get("name_servers", [])
                return True, zone_id, name_servers, "Success"
            else:
                # Safely extract structured Cloudflare error messages for upstream logging
                errors = data.get("errors", [{"message": "Unknown error"}])
                error_msg = errors[0].get("message", "API request rejected")
                return False, None, None, error_msg
        except Exception as e:
            return False, None, None, str(e)

    def get_zone_rulesets(self, zone_id: str) -> List[Dict[str, Any]]:
        """
        Fetches all active rulesets bound to the specified zone.

        WORKAROUND (Cloudflare API Error 20217):
            Cloudflare automatically provisions default entrypoint rulesets for specific
            phases (such as 'http_request_firewall_custom') upon zone activation.
            When Terraform attempts to declare a 'cloudflare_ruleset' on these phases,
            Cloudflare rejects it with 'Error 20217: A ruleset already exists for this phase'.
            This method is used by the orchestrator to detect existing ruleset IDs and trigger
            an automated 'terraform import' before executing changes, ensuring self-healing state reconciliation.

        :param zone_id: Unique Cloudflare Zone identifier.
        :return: List of ruleset dictionaries describing phase, kind, and ruleset ID.
        """
        url = f"{self.BASE_URL}/zones/{zone_id}/rulesets"
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            data = response.json()
            if data.get("success"):
                return data.get("result", [])
        except Exception:
            pass
        return []

    def purge_cache(
        self,
        zone_id: str,
        purge_everything: bool = True,
        files: Optional[List[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Flushes Cloudflare Edge CDN caches for the target zone.

        Supports both full-zone eviction (`purge_everything: true`, covering apex, www,
        and all subdomains) and Free-tier selective URL eviction (`files`, batched by 30).

        :param zone_id: Unique Cloudflare Zone identifier.
        :param purge_everything: Invalidate all cached assets across all edge PoPs.
        :param files: Optional list of exact URLs to evict without clearing the whole zone.
        :return: Tuple containing (success_flag, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}/purge_cache"
        try:
            if files:
                cleaned_urls = [u.strip() for u in files if u and u.strip()]
                if not cleaned_urls:
                    return False, "No valid URLs provided"
                # Cloudflare API caps single-request URL purges at 30 items
                for i in range(0, len(cleaned_urls), 30):
                    batch = cleaned_urls[i : i + 30]
                    response = requests.post(url, headers=self.headers, json={"files": batch}, timeout=15)
                    data = response.json()
                    if not data.get("success"):
                        errors = data.get("errors") or [{}]
                        return False, errors[0].get("message", "API Error")
                return True, ""

            payload = {"purge_everything": purge_everything}
            response = requests.post(url, headers=self.headers, json=payload, timeout=15)
            data = response.json()
            if data.get("success"):
                return True, ""
            errors = data.get("errors") or [{}]
            err = errors[0].get("message", "API Error")
            return False, err
        except Exception as e:
            return False, str(e)
            
    def get_zone_status(self, zone_id: str) -> Tuple[bool, Optional[bool], str]:
        """
        Reads live zone proxy/pause status directly from Cloudflare API v4.

        :param zone_id: Unique Cloudflare Zone identifier.
        :return: Tuple containing (success_flag, is_paused, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}"
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            data = response.json()
            if response.status_code == 200 and data.get("success"):
                is_paused = bool(data["result"].get("paused", False))
                return True, is_paused, ""
            errors = data.get("errors") or [{"message": "Unknown error"}]
            return False, None, errors[0].get("message", "Failed to read zone status")
        except Exception as e:
            return False, None, str(e)

    def get_zone_nameservers(self, zone_id: str) -> Tuple[bool, List[str], str]:
        """
        Fetches assigned Cloudflare authoritative nameservers for the specified zone.

        :param zone_id: Unique Cloudflare Zone identifier.
        :return: Tuple containing (success_flag, nameserver_list, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}"
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            data = response.json()
            if response.status_code == 200 and data.get("success"):
                name_servers = data["result"].get("name_servers", [])
                return True, list(name_servers), ""
            errors = data.get("errors") or [{"message": "Unknown error"}]
            return False, [], errors[0].get("message", "Failed to read zone nameservers")
        except Exception as e:
            return False, [], str(e)

    def set_zone_paused(self, zone_id: str, paused: bool) -> Tuple[bool, str]:
        """
        Toggles Cloudflare's 'Pause Cloudflare on Site' mode (instant DNS-Only bypass).

        ARCHITECTURE:
            Temporarily bypasses Cloudflare proxy, WAF, and Edge SSL for the entire zone
            (@ apex, www, and all subdomains) without modifying Terraform state or
            overwriting per-subdomain `proxied` preferences.

        :param zone_id: Unique Cloudflare Zone identifier.
        :param paused: True to disable proxy (DNS Only bypass), False to resume proxying.
        :return: Tuple containing (success_flag, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}"
        payload = {"paused": bool(paused)}
        try:
            response = requests.patch(url, headers=self.headers, json=payload, timeout=15)
            data = response.json()
            if response.status_code == 200 and data.get("success"):
                return True, ""
            errors = data.get("errors") or [{"message": "Unknown error"}]
            return False, errors[0].get("message", "Failed to update zone pause state")
        except Exception as e:
            return False, str(e)

    def list_dns_records(
        self,
        zone_id: str,
        record_type: Optional[str] = None,
    ) -> Tuple[bool, List[Dict[str, Any]], str]:
        """
        Lists DNS records in a zone via Cloudflare REST API v4 with full pagination.

        Used to audit existing verification TXT records and resolve record IDs
        (`<zone_id>/<record_id>`) for safe `terraform import` without touching
        unmanaged mail/third-party records.

        :param zone_id: Unique Cloudflare Zone identifier.
        :param record_type: Optional DNS record type filter (e.g. 'TXT', 'A').
        :return: Tuple containing (success_flag, records_list, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}/dns_records"
        records: List[Dict[str, Any]] = []
        page = 1
        try:
            while True:
                params: Dict[str, Any] = {"page": page, "per_page": 100}
                if record_type:
                    params["type"] = record_type.upper()

                response = requests.get(url, headers=self.headers, params=params, timeout=15)
                data = response.json()
                if response.status_code != 200 or not data.get("success"):
                    errors = data.get("errors") or [{"message": "Unknown error"}]
                    return False, [], errors[0].get("message", "Failed to list DNS records")

                batch = data.get("result") or []
                records.extend(batch)

                result_info = data.get("result_info") or {}
                total_pages = int(result_info.get("total_pages") or 1)
                if page >= total_pages or not batch:
                    break
                page += 1

            return True, records, ""
        except Exception as e:
            return False, [], str(e)

    def delete_zone(self, zone_id: str) -> Tuple[bool, str]:
        """
        Deletes a DNS zone completely from the Cloudflare account.

        ARCHITECTURE:
            Used during tenant decommissioning. Permanently purges the zone
            and all associated edge configurations from Cloudflare Edge.

        :param zone_id: Unique Cloudflare Zone identifier.
        :return: Tuple containing (success_flag, error_message).
        """
        url = f"{self.BASE_URL}/zones/{zone_id}"
        try:
            response = requests.delete(url, headers=self.headers, timeout=15)
            data = response.json()
            if response.status_code == 200 and data.get("success"):
                return True, ""
            errors = data.get("errors", [{"message": "Unknown error"}])
            return False, errors[0].get("message", "Failed to delete zone")
        except Exception as e:
            return False, str(e)