"""Shared helpers and constants.

This module is intentionally free of any ``OpenSSL`` (pyOpenSSL) imports.
Certificates are handled as :class:`cryptography.x509.Certificate` objects
throughout the package, which removes the fragile pyOpenSSL / cryptography
ABI coupling that used to break the tool on new releases.
"""

import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

# Ordered TLS 1.3 handshake stages, their expected direction and the default
# status used before the curl trace is parsed.
HANDSHAKE_STAGE_CONFIG = [
    ("Client Hello", ["client hello"], "OUT", "pending"),
    ("Server Hello", ["server hello"], "IN", "pending"),
    ("Encrypted Extensions", ["encrypted extensions"], "IN", "pending"),
    ("Certificate", ["certificate"], "IN", "pending"),
    ("CERT Verify", ["cert verify"], "IN", "pending"),
    ("Change Cipher Spec", ["change cipher spec"], "OUT", "pending"),
    ("Finished", ["finished"], "OUT", "pending"),
    ("New Session Ticket", ["new session ticket"], "IN", "skipped"),
]

# Map the CLI ``--tlsv`` choices to concrete stdlib TLS versions so a forced
# version is actually enforced (min == max), unlike the old pyOpenSSL methods.
TLS_VERSIONS = {
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}

# Short labels for the most common X.509 name attributes.
_OID_LABELS = {
    NameOID.COMMON_NAME: "CN",
    NameOID.ORGANIZATION_NAME: "O",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
    NameOID.COUNTRY_NAME: "C",
    NameOID.LOCALITY_NAME: "L",
    NameOID.STATE_OR_PROVINCE_NAME: "ST",
    NameOID.EMAIL_ADDRESS: "emailAddress",
    NameOID.SERIAL_NUMBER: "serialNumber",
}

# Simple in-memory DNS cache (one process, one run).
dns_cache: Dict[str, str] = {}


def name_to_dict(name: x509.Name) -> Dict[str, str]:
    """Convert an X.509 name to an ordered ``{label: value}`` dict.

    Non-ASCII attribute values are preserved (the old code decoded as ASCII
    and crashed on accented organisation names). Repeated attributes such as
    multiple ``OU`` entries are joined with ``", "`` instead of being dropped.
    """
    out: Dict[str, str] = {}
    for attr in name:
        label = _OID_LABELS.get(attr.oid, attr.oid.dotted_string)
        value = attr.value
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if label in out:
            out[label] = f"{out[label]}, {value}"
        else:
            out[label] = value
    return out


def get_cert_fingerprint(cert: x509.Certificate) -> str:
    """Return the colon-separated, uppercase SHA-256 fingerprint of a cert."""
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def compute_days_left(expiry: datetime) -> str:
    """Return the number of whole days until ``expiry`` (UTC-aware)."""
    if expiry is None:
        return "N/A"
    now = datetime.now(timezone.utc)
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return str((expiry - now).days)


def resolve_ip(domain: str, port: int = 443) -> str:
    """Resolve ``domain`` to an IP address, preferring IPv4, with a fallback."""
    cache_key = f"{domain}:{port}"
    if cache_key in dns_cache:
        return dns_cache[cache_key]
    infos = socket.getaddrinfo(domain, port, proto=socket.IPPROTO_TCP)
    ip_addr = ""
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            ip_addr = sockaddr[0]
            break
    if not ip_addr and infos:
        ip_addr = infos[0][4][0]
    dns_cache[cache_key] = ip_addr
    return ip_addr


def host_matches(pattern: str, host: str) -> bool:
    """RFC 6125 style hostname match.

    A leading ``*.`` wildcard matches exactly one left-most label, so
    ``*.example.com`` matches ``api.example.com`` but not ``example.com``,
    ``a.b.example.com`` or ``notexample.com``. The old implementation used
    ``str.endswith`` and therefore accepted all three of those by mistake.
    """
    pattern = (pattern or "").strip().strip(".").lower()
    host = (host or "").strip().strip(".").lower()
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if "." not in host or not suffix:
            return False
        first, _, rest = host.partition(".")
        return bool(first) and rest == suffix
    return pattern == host


def is_ephemeral_handshake(cipher_name: str, protocol: str) -> bool:
    """Detect forward-secret key exchange from the negotiated cipher/protocol.

    Every TLS 1.3 suite is (EC)DHE, so 1.3 is always ephemeral; for earlier
    versions we look for an ECDHE/DHE token in the cipher name.
    """
    text = f"{cipher_name or ''} {protocol or ''}".upper()
    if "TLSV1.3" in text.replace(" ", ""):
        return True
    return any(token in text for token in ("ECDHE", "EECDH", "DHE", "EDH"))


OBSOLETE_PROTOCOLS = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}


def is_obsolete_protocol(protocol: str) -> bool:
    """Return True when ``protocol`` is an obsolete SSL/TLS version."""
    return (protocol or "").upper().replace(" ", "") in OBSOLETE_PROTOCOLS


WEAK_CIPHER_TOKENS: List[str] = [
    "RC4", "RC2", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON", "ADH", "PSK",
]
