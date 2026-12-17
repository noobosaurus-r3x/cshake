"""Unit tests for cshake's network-free logic."""

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cshake.analysis import (
    CertificateEntry,
    check_cert_expiration,
    check_cipher_strength,
    check_hostname,
    check_protocol_version,
    detect_ephemeral_in_curl_output,
    parse_and_validate_url,
    parse_curl_handshake,
)
from cshake.utils import (
    compute_days_left,
    get_cert_fingerprint,
    host_matches,
    is_ephemeral_handshake,
    is_obsolete_protocol,
    name_to_dict,
)

UTC = dt.timezone.utc


def make_cert(cn="example.com", sans=("example.com", "*.example.com"),
              org="Acme Café", not_before=None, not_after=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
    ])
    now = dt.datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or (now - dt.timedelta(days=1)))
        .not_valid_after(not_after or (now + dt.timedelta(days=365)))
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    return builder.sign(key, hashes.SHA256())


def entry_for(cert, index=0):
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=UTC)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=UTC)
    return CertificateEntry(index, name_to_dict(cert.subject), name_to_dict(cert.issuer),
                            not_before, not_after, cert)


# --- host_matches / wildcard correctness (the key security fix) ---

@pytest.mark.parametrize("pattern,host,expected", [
    ("example.com", "example.com", True),
    ("example.com", "EXAMPLE.COM", True),
    ("*.example.com", "api.example.com", True),
    ("*.example.com", "example.com", False),          # wildcard needs a label
    ("*.example.com", "a.b.example.com", False),       # wildcard = one label only
    ("*.example.com", "notexample.com", False),        # old endswith bug accepted this
    ("example.com", "evil.com", False),
    ("", "example.com", False),
])
def test_host_matches(pattern, host, expected):
    assert host_matches(pattern, host) is expected


def test_check_hostname_san_wildcard():
    chain = [entry_for(make_cert(cn="example.com", sans=("example.com", "*.example.com")))]
    assert check_hostname(chain, "example.com") == []
    assert check_hostname(chain, "api.example.com") == []
    assert check_hostname(chain, "a.b.example.com")  # mismatch -> non-empty
    assert check_hostname(chain, "evil.com")          # mismatch -> non-empty


def test_check_hostname_san_overrides_cn():
    # SAN present but does not cover the CN value -> CN must be ignored.
    chain = [entry_for(make_cert(cn="wrong.example", sans=("right.example",)))]
    assert check_hostname(chain, "right.example") == []
    assert check_hostname(chain, "wrong.example")     # mismatch -> non-empty


def test_check_hostname_cn_fallback_without_san():
    chain = [entry_for(make_cert(cn="cn-only.example", sans=()))]
    assert check_hostname(chain, "cn-only.example") == []


# --- certificate helpers ---

def test_name_to_dict_preserves_non_ascii():
    cert = make_cert(org="Acme Café")
    subject = name_to_dict(cert.subject)
    assert subject["CN"] == "example.com"
    assert subject["O"] == "Acme Café"


def test_fingerprint_format():
    fp = get_cert_fingerprint(make_cert())
    parts = fp.split(":")
    assert len(parts) == 32
    assert all(len(p) == 2 for p in parts)


def test_compute_days_left():
    future = dt.datetime.now(UTC) + dt.timedelta(days=10)
    assert int(compute_days_left(future)) >= 9
    assert compute_days_left(None) == "N/A"


def test_cert_expiration_flags_expired_and_soon():
    now = dt.datetime.now(UTC)
    expired = CertificateEntry(0, {}, {}, now - dt.timedelta(days=30),
                               now - dt.timedelta(days=5), None)
    soon = CertificateEntry(1, {}, {}, now - dt.timedelta(days=1),
                            now + dt.timedelta(days=10), None)
    healthy = CertificateEntry(2, {}, {}, now - dt.timedelta(days=1),
                               now + dt.timedelta(days=200), None)
    assert any("expired" in w for w in check_cert_expiration([expired]))
    assert any("expires soon" in w for w in check_cert_expiration([soon]))
    assert check_cert_expiration([healthy]) == []


# --- URL parsing ---

def test_parse_and_validate_url_ok():
    assert parse_and_validate_url("https://example.com") == ("example.com", 443, "https://example.com")
    host, port, _ = parse_and_validate_url("https://example.com:8443/path")
    assert (host, port) == ("example.com", 8443)


@pytest.mark.parametrize("bad", ["http://example.com", "ftp://example.com", "https://", "not-a-url"])
def test_parse_and_validate_url_rejects(bad):
    with pytest.raises(ValueError):
        parse_and_validate_url(bad)


# --- cipher / protocol / ephemeral ---

@pytest.mark.parametrize("cipher,weak", [
    ("ECDHE-RSA-AES256-GCM-SHA384", False),
    ("TLS_AES_256_GCM_SHA384", False),
    ("ECDHE-RSA-RC4-SHA", True),
    ("DES-CBC3-SHA", True),
    ("", False),
])
def test_check_cipher_strength(cipher, weak):
    assert bool(check_cipher_strength(cipher)) is weak


@pytest.mark.parametrize("proto,obsolete", [
    ("TLSv1.3", False), ("TLSv1.2", False),
    ("TLSv1.1", True), ("TLSv1", True), ("SSLv3", True),
])
def test_protocol_version(proto, obsolete):
    assert is_obsolete_protocol(proto) is obsolete
    assert bool(check_protocol_version(proto)) is obsolete


@pytest.mark.parametrize("cipher,proto,ephemeral", [
    ("TLS_AES_256_GCM_SHA384", "TLSv1.3", True),
    ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", True),
    ("AES128-SHA", "TLSv1.2", False),
])
def test_is_ephemeral_handshake(cipher, proto, ephemeral):
    assert is_ephemeral_handshake(cipher, proto) is ephemeral


def test_detect_ephemeral_in_curl_output():
    assert detect_ephemeral_in_curl_output("* TLSv1.3 (OUT), TLS handshake") is True
    assert detect_ephemeral_in_curl_output("ECDHE-RSA-AES128-GCM-SHA256") is True
    assert detect_ephemeral_in_curl_output("* some unrelated line") is False


# --- curl trace parsing ---

def test_parse_curl_handshake_stages():
    sample = "\n".join([
        "* TLSv1.3 (OUT), TLS handshake, Client hello (1):",
        "* TLSv1.3 (IN), TLS handshake, Server hello (2):",
        "* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):",
        "* TLSv1.3 (IN), TLS handshake, Certificate (11):",
        "* TLSv1.3 (IN), TLS handshake, Finished (20):",
    ])
    stages = parse_curl_handshake(sample)
    assert stages["Client Hello"]["status"] == "success"
    assert stages["Server Hello"]["status"] == "success"
    assert stages["Certificate"]["status"] == "success"
    assert stages["Finished"]["status"] == "success"
    # No ticket line -> skipped; stage never seen -> pending.
    assert stages["New Session Ticket"]["status"] == "skipped"
    assert stages["Change Cipher Spec"]["status"] == "pending"
