"""Structured output: JSON, YAML and HTML rendering."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

# The Jinja2 template ships inside the package, so HTML output works no matter
# which directory the tool is run from (the old default of "." only worked
# from the repository root).
_PACKAGE_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _PACKAGE_DIR.parent


def prepare_structured_output(
    domain: str,
    url_full: str,
    chain_info: list,
    cipher_used: str,
    protocol: str,
    conn_time: float,
    ip_address: str,
    handshake_data: dict,
    alerts: list,
    ephemeral: bool,
    trust_status: str,
    ocsp_responses: Optional[list] = None,
) -> Dict[str, Any]:
    """Build the serialisable results dictionary for one target."""
    return {
        "Connection": {
            "Domain": domain,
            "URL": url_full,
            "ServerIP": ip_address,
            "TLSVersion": protocol,
            "CipherUsed": cipher_used,
            "ConnectionTimeSec": conn_time,
            "EphemeralDetected": ephemeral,
        },
        "Certificates": [entry.export() for entry in chain_info],
        "Handshake": [
            {"Stage": label, "Direction": info["direction"], "Status": info["status"]}
            for label, info in handshake_data.items()
        ],
        "OCSP": ocsp_responses or [],
        "Security": alerts,
        "TrustStatus": trust_status,
    }


def output_as_json(data: Dict[str, Any]) -> str:
    """Return the analysis data as a JSON string."""
    return json.dumps(data, indent=4, ensure_ascii=False)


def output_as_yaml(data: Dict[str, Any]) -> str:
    """Return the analysis data as a YAML string."""
    if not HAS_YAML:
        raise RuntimeError("PyYAML is not installed. Cannot output YAML.")
    return yaml.dump(data, sort_keys=False, allow_unicode=True)


def output_as_html(
    data: Dict[str, Any],
    template_path: Optional[str] = None,
    template_name: str = "report_template.html",
) -> str:
    """Render an HTML report from the analysis data using a Jinja2 template.

    Supports single and bulk results; bulk results carry a ``BulkResults`` key.
    The template is looked up inside the package first, then at the repository
    root, then in the current directory.
    """
    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape
    except ImportError as exc:
        raise RuntimeError("Jinja2 is required for HTML output. Install it via pip.") from exc

    bulk_results = data.get("BulkResults") or [data]

    search_path: List[str] = [str(_PACKAGE_DIR), str(_REPO_ROOT), "."]
    if template_path:
        search_path.insert(0, template_path)

    env = Environment(
        loader=FileSystemLoader(search_path),
        autoescape=select_autoescape(["html", "xml"]),
    )
    try:
        template = env.get_template(template_name)
    except Exception as exc:
        raise RuntimeError(
            f"Template '{template_name}' not found in search path: {search_path}"
        ) from exc

    return template.render(bulk_results=bulk_results)
