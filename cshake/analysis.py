"""TLS handshake, certificate and revocation analysis.

The handshake is performed with Python's standard-library :mod:`ssl` module
(``get_unverified_chain`` gives the full peer chain on Python 3.13+), and every
certificate is a :class:`cryptography.x509.Certificate`. pyOpenSSL is no longer
used, which removes the dependency that broke the tool against recent
``cryptography`` releases.
"""

import logging
import select
import socket
import ssl
import subprocess
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from urllib.parse import urlparse

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID
from cryptography.x509.ocsp import OCSPCertStatus, OCSPResponseStatus

from .utils import (
    HANDSHAKE_STAGE_CONFIG,
    TLS_VERSIONS,
    WEAK_CIPHER_TOKENS,
    compute_days_left,
    get_cert_fingerprint,
    host_matches,
    is_obsolete_protocol,
    name_to_dict,
    resolve_ip,
)

logger = logging.getLogger(__name__)

# Cap CRL downloads so a hostile or misconfigured responder cannot exhaust
# memory with a multi-gigabyte list.
MAX_CRL_BYTES = 10 * 1024 * 1024

ocsp_session = requests.Session()
ocsp_session.headers.update({"Content-Type": "application/ocsp-request"})


@dataclass
class CertificateEntry:
    index: int
    subject: dict
    issuer: dict
    not_before: Optional[datetime]
    not_after: Optional[datetime]
    cert_obj: x509.Certificate

    def export(self) -> dict:
        return {
            "Index": self.index,
            "Subject": self.subject,
            "Issuer": self.issuer,
            "NotBefore": self.not_before.isoformat() if self.not_before else None,
            "NotAfter": self.not_after.isoformat() if self.not_after else None,
            "Fingerprint": get_cert_fingerprint(self.cert_obj),
            "DaysLeft": compute_days_left(self.not_after),
        }


def _cert_not_before(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def _cert_not_after(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def parse_and_validate_url(url_str: str) -> Tuple[str, int, str]:
    """Validate an HTTPS URL and return ``(host, port, stripped_url)``."""
    stripped = url_str.strip()
    parsed = urlparse(stripped)
    if parsed.scheme.lower() != "https":
        raise ValueError("URL scheme must be HTTPS.")
    if not parsed.hostname:
        raise ValueError(f"Invalid URL (no host): {url_str!r}")
    port = parsed.port or 443
    return parsed.hostname, port, stripped


def run_curl_single_shot(url_str: str, timeout: int = 15) -> str:
    """Run curl once and return its stderr trace.

    Unlike the previous version this does not raise on a non-zero exit code:
    a site with an expired or otherwise invalid certificate still produces a
    useful handshake trace, and analysing such sites is the whole point.
    """
    cmd = ["curl", "-vvv", "--silent", "--output", "/dev/null",
           "--max-time", str(timeout), url_str]
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=timeout + 5,
        )
    except subprocess.TimeoutExpired as exc:
        logger.warning("curl timed out after %ss for %s", timeout, url_str)
        return exc.stderr if isinstance(exc.stderr, str) else ""
    except FileNotFoundError:
        logger.warning("curl not found; skipping curl handshake trace")
        return ""
    return result.stderr or ""


def run_curl_realtime(url_str: str, timeout: int = 15) -> str:
    """Stream curl's stderr, bounded by ``timeout`` seconds.

    The old implementation ignored its ``timeout`` argument and could block
    forever; this one enforces a wall-clock deadline via ``select`` and also
    passes ``--max-time`` to curl itself.
    """
    cmd = ["curl", "-vvv", "--silent", "--output", "/dev/null",
           "--max-time", str(timeout), url_str]
    try:
        process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=1, text=True,
        )
    except FileNotFoundError:
        logger.warning("curl not found; skipping real-time handshake trace")
        return ""

    lines: List[str] = []
    deadline = time.monotonic() + timeout + 2  # grace over curl --max-time
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                break
            try:
                ready, _, _ = select.select([process.stderr], [], [], remaining)
            except (OSError, ValueError):
                ready = [process.stderr]  # select unusable; fall back to read
            if not ready:
                if process.poll() is not None:
                    break
                continue
            line = process.stderr.readline()
            if line == "":
                if process.poll() is not None:
                    break
                continue
            lines.append(line.rstrip("\n"))
    finally:
        try:
            if process.stderr:
                process.stderr.close()
        except Exception:  # pragma: no cover - best-effort cleanup
            pass
        if process.poll() is None:
            process.kill()
        process.wait()
    return "\n".join(lines)


def parse_curl_handshake(output: str) -> "OrderedDict":
    """Derive per-stage handshake status from a curl trace."""
    stages: "OrderedDict" = OrderedDict()
    for label, _, direction, default_status in HANDSHAKE_STAGE_CONFIG:
        stages[label] = {"direction": direction, "status": default_status}
    found_ticket = False
    for line in output.splitlines():
        lower = line.lower()
        for label, triggers, _, _ in HANDSHAKE_STAGE_CONFIG:
            if any(trigger in lower for trigger in triggers):
                stages[label]["status"] = "success"
                if label == "New Session Ticket":
                    found_ticket = True
    if not found_ticket:
        stages["New Session Ticket"]["status"] = "skipped"
    return stages


def detect_ephemeral_in_curl_output(curl_output: str) -> bool:
    """Detect ephemeral key exchange from a curl trace."""
    keywords = ("ecdhe", "dhe", "x25519", "x448")
    for line in curl_output.lower().splitlines():
        if "tlsv1.3" in line or any(kw in line for kw in keywords):
            return True
    return False


def perform_tls_handshake(
    domain: str,
    port: int = 443,
    tls_version: Optional[str] = None,
    timeout: int = 10,
) -> Tuple[List[CertificateEntry], str, str, float, str]:
    """Perform a TLS handshake and return the peer chain and metadata.

    Returns ``(chain, cipher_name, protocol, connection_time, server_ip)``.
    Certificate verification is intentionally disabled here so the chain can
    be retrieved even from hosts with invalid certificates; use
    :func:`verify_trust` for trust evaluation.
    """
    ip_addr = resolve_ip(domain, port)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if tls_version in TLS_VERSIONS:
        context.minimum_version = TLS_VERSIONS[tls_version]
        context.maximum_version = TLS_VERSIONS[tls_version]

    start_time = datetime.now()
    with socket.create_connection((ip_addr, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            cipher = tls.cipher()
            cipher_used = cipher[0] if cipher else ""
            protocol = cipher[1] if cipher else (tls.version() or "")
            der_chain = tls.get_unverified_chain() or []
            time_taken = (datetime.now() - start_time).total_seconds()

    parsed_chain: List[CertificateEntry] = []
    for idx, der in enumerate(der_chain):
        cert = x509.load_der_x509_certificate(bytes(der))
        parsed_chain.append(
            CertificateEntry(
                index=idx,
                subject=name_to_dict(cert.subject),
                issuer=name_to_dict(cert.issuer),
                not_before=_cert_not_before(cert),
                not_after=_cert_not_after(cert),
                cert_obj=cert,
            )
        )
    return parsed_chain, cipher_used, protocol, time_taken, ip_addr


# Backwards-compatible alias (the handshake no longer uses pyOpenSSL).
perform_openssl_handshake = perform_tls_handshake


def verify_trust(domain: str, ip_addr: str, port: int = 443, timeout: int = 10) -> str:
    """Verify the chain and hostname against the system trust store.

    Returns a human-readable status string. This performs a second, verifying
    handshake and is only called when the user passes ``--verify``.
    """
    context = ssl.create_default_context()
    target = ip_addr or domain
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain):
                return ("Trusted (certificate chain and hostname verified "
                        "against the system trust store)")
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", None) or str(exc)
        return f"NOT trusted: {reason}"
    except ssl.SSLError as exc:
        return f"NOT trusted: TLS error ({exc})"
    except OSError as exc:
        return f"Trust check failed (connection error: {exc})"


def extract_cert_metadata_crypto(
    cert: x509.Certificate,
) -> Tuple[x509.Certificate, List[str], List[str]]:
    """Return ``(cert, crl_urls, ocsp_urls)`` for a certificate."""
    crl_urls: List[str] = []
    try:
        cdp = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)
        for dp in cdp.value:
            for name in (dp.full_name or []):
                url = getattr(name, "value", None)
                if url:
                    crl_urls.append(url)
    except x509.ExtensionNotFound:
        pass

    ocsp_urls: List[str] = []
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        for desc in aia.value:
            if desc.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_urls.append(desc.access_location.value)
    except x509.ExtensionNotFound:
        pass
    return cert, crl_urls, ocsp_urls


def extract_subject_alt_names_crypto(cert: x509.Certificate) -> List[str]:
    """Return the DNS Subject Alternative Names of a certificate (lowercased)."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return [n.lower() for n in san.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        return []


def attempt_ocsp_check(
    leaf_cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    ocsp_urls: List[str],
) -> str:
    """Query OCSP responders for the leaf certificate's revocation status."""
    for ocsp_url in ocsp_urls:
        try:
            builder = ocsp.OCSPRequestBuilder().add_certificate(
                leaf_cert, issuer_cert, hashes.SHA256()
            )
            encoded = builder.build().public_bytes(serialization.Encoding.DER)
            resp = ocsp_session.post(ocsp_url, data=encoded, timeout=5)
            if resp.status_code != 200:
                logger.warning("OCSP %s returned HTTP %s", ocsp_url, resp.status_code)
                continue
            ocsp_resp = ocsp.load_der_ocsp_response(resp.content)
            if ocsp_resp.response_status != OCSPResponseStatus.SUCCESSFUL:
                logger.warning("OCSP %s unsuccessful: %s", ocsp_url, ocsp_resp.response_status)
                continue
            status = ocsp_resp.certificate_status
            if status == OCSPCertStatus.REVOKED:
                return f"Certificate REVOKED according to OCSP at {ocsp_url}"
            if status == OCSPCertStatus.GOOD:
                return f"Certificate GOOD according to OCSP at {ocsp_url}"
            return f"Certificate status UNKNOWN according to OCSP at {ocsp_url}"
        except Exception as exc:  # network/parse errors: try the next responder
            logger.exception("Error during OCSP check at %s: %s", ocsp_url, exc)
            continue
    return "OCSP check could not determine certificate status."


def check_crl_for_cert(leaf_cert: x509.Certificate, crl_urls: List[str]) -> List[str]:
    """Check the leaf's revocation status against its CRL distribution points."""
    messages: List[str] = []
    serial_number = leaf_cert.serial_number
    for url in crl_urls:
        try:
            response = requests.get(url, timeout=10, stream=True)
            if response.status_code != 200:
                messages.append(f"CRL URL {url} returned status code {response.status_code}")
                continue
            crl_data = bytearray()
            too_big = False
            for chunk in response.iter_content(65536):
                crl_data.extend(chunk)
                if len(crl_data) > MAX_CRL_BYTES:
                    too_big = True
                    break
            if too_big:
                messages.append(f"CRL at {url} exceeds {MAX_CRL_BYTES} bytes; skipped")
                continue
            try:
                crl = x509.load_der_x509_crl(bytes(crl_data))
            except Exception:
                crl = x509.load_pem_x509_crl(bytes(crl_data))
            revoked = crl.get_revoked_certificate_by_serial_number(serial_number)
            if revoked:
                messages.append(f"Certificate REVOKED according to CRL at {url}")
            else:
                messages.append(f"Certificate not revoked according to CRL at {url}")
        except Exception as exc:
            logger.exception("Error checking CRL at %s: %s", url, exc)
            messages.append(f"Error checking CRL at {url}: {exc}")
    return messages


def do_ocsp_and_crl_checks(chain: List[CertificateEntry]) -> List[str]:
    """Run both OCSP and CRL revocation checks for the leaf certificate."""
    if not chain or len(chain) < 2:
        return ["No leaf & issuer chain available for revocation checks."]
    leaf_entry, issuer_entry = chain[0], chain[1]
    leaf, crl_urls, ocsp_urls = extract_cert_metadata_crypto(leaf_entry.cert_obj)
    issuer, _, _ = extract_cert_metadata_crypto(issuer_entry.cert_obj)

    results: List[str] = []
    if ocsp_urls:
        results.append(f"OCSP: {attempt_ocsp_check(leaf, issuer, ocsp_urls)}")
    else:
        results.append("No OCSP URL found for the leaf certificate.")

    if crl_urls:
        results.extend(f"CRL: {msg}" for msg in check_crl_for_cert(leaf, crl_urls))
    else:
        results.append("No CRL distribution points found for the leaf certificate.")
    return results


def check_hostname(chain: List[CertificateEntry], domain: str) -> List[str]:
    """Verify the domain against the leaf's SAN (or CN when no SAN is present)."""
    if not chain:
        return []
    leaf = chain[0]
    san = extract_subject_alt_names_crypto(leaf.cert_obj)
    if san:
        names, source = san, "SAN"
    elif leaf.subject.get("CN"):
        names, source = [leaf.subject["CN"]], "CN (no SAN present)"
    else:
        names, source = [], "certificate"
    if any(host_matches(name, domain) for name in names):
        return []
    listed = ", ".join(names) if names else "none"
    return [f"Hostname mismatch: {domain} not covered by {source} ({listed})"]


def check_cipher_strength(cipher_str: str) -> List[str]:
    """Flag the negotiated cipher if it contains a known-weak primitive."""
    if not cipher_str:
        return []
    upper = cipher_str.upper()
    if any(token in upper for token in WEAK_CIPHER_TOKENS):
        return [f"Weak cipher: {cipher_str}"]
    return []


def check_protocol_version(protocol: str) -> List[str]:
    """Flag obsolete negotiated protocol versions (SSLv3, TLS 1.0/1.1)."""
    if is_obsolete_protocol(protocol):
        return [f"Obsolete protocol negotiated: {protocol}"]
    return []


def check_cert_expiration(chain: List[CertificateEntry]) -> List[str]:
    """Warn about expired certificates or ones expiring within 30 days."""
    warnings: List[str] = []
    now = datetime.now(timezone.utc)
    for entry in chain:
        expiry = entry.not_after
        if expiry is None:
            warnings.append(f"Could not determine NotAfter for cert index {entry.index}")
            continue
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        days_left = (expiry - now).days
        if days_left < 0:
            warnings.append(
                f"Cert index {entry.index} expired on {expiry.date()} ({-days_left} days ago)"
            )
        elif days_left < 30:
            warnings.append(
                f"Cert index {entry.index} expires soon (in {days_left} days, on {expiry.date()})"
            )
    return warnings


def security_checks(
    chain: List[CertificateEntry],
    cipher_str: str,
    protocol: str,
    domain: str,
    ephemeral: bool,
) -> List[str]:
    """Run all security checks and return the combined list of alerts."""
    alerts: List[str] = []
    alerts.extend(check_protocol_version(protocol))
    alerts.extend(check_cipher_strength(cipher_str))
    if not ephemeral:
        alerts.append(
            f"No forward secrecy: no ephemeral key exchange detected "
            f"({cipher_str or 'unknown cipher'})"
        )
    alerts.extend(check_cert_expiration(chain))
    alerts.extend(check_hostname(chain, domain))
    alerts.extend(do_ocsp_and_crl_checks(chain))
    return alerts
