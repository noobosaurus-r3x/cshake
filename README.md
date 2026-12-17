# cshake

**A minimal yet practical command-line tool for advanced TLS handshake analysis.**
cshake performs in-depth certificate inspection, dual revocation checks (OCSP and CRL), ephemeral key detection, optional trust verification, and real-time or single-shot TLS stage logging via cURL. It also exposes machine-readable JSON/YAML/HTML output for automation or integration.

> **Note:** This tool is designed to be lightweight and practical—it does not replace more comprehensive scanners (e.g., sslyze) but offers a unique, interactive view of TLS handshakes.

---

## Table of Contents

1. [Features](#features)
2. [Use Cases](#use-cases)
3. [Quick Start](#quick-start)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Examples](#examples)
7. [Development](#development)
8. [Limitations](#limitations)
9. [License](#license)

---

## Features

- **TLS Handshake Analysis**
  - Single-shot or real-time cURL handshake analysis (e.g., Client Hello, Server Hello, etc.).
  - Standard-library `ssl` retrieval of the full certificate chain (leaf, intermediates) and the negotiated protocol and cipher. No pyOpenSSL dependency.

- **Security Checks**
  - Detection of weak ciphers (RC4, DES/3DES, MD5, NULL, EXPORT, anonymous, etc.).
  - Obsolete protocol detection (SSLv3, TLS 1.0/1.1).
  - Hostname validation against the certificate SAN (falling back to CN only when no SAN is present), with RFC 6125 wildcard matching.
  - Certificate expiration warnings (UTC-aware, flagged within 30 days).
  - Dual revocation checks: OCSP verification **and** CRL queries.

- **Trust Verification (optional)**
  - With `--verify`, the chain and hostname are validated against the system trust store and the result is reported (trusted / not trusted and why).

- **Ephemeral Key Detection**
  - Identifies forward-secret key exchange (ECDHE, DHE, X25519, X448, and every TLS 1.3 suite), from either the cURL trace or the negotiated cipher.

- **Output Flexibility**
  - Rich, interactive console output with tables and animations (powered by Rich).
  - Structured output in JSON, YAML, or HTML for CI pipelines or integration. Status messages go to stderr, so the structured payload on stdout stays clean and pipeable.

- **ASCII Visualization**
  - Optional step-by-step animation of the handshake stages (when not in real-time mode).

---

## Use Cases

cshake supports various professional use cases:

- **Cybersecurity & Penetration Testing:** Validates TLS configurations, detects weak ciphers, identifies expired certificates, and analyzes certificate chains to reveal misconfigurations.
- **IT Operations & System Administration:** Audits TLS settings on critical services, verifies certificate status, and ensures secure communication configurations across infrastructure.
- **OSINT & Incident Response:** Collects and analyzes TLS handshake data to aid investigations and track anomalies within certificate chains.
- **Compliance & Certificate Management:** Monitors certificate expirations and revocation statuses (OCSP and CRL) to maintain adherence to security standards.
- **Education & Research:** Visualizes TLS handshakes, certificate validations, and security checks, with structured output for training and study.

---

## Quick Start

1. **Clone the Repository**

```bash
git clone https://github.com/noobosaurus-r3x/cshake.git
cd cshake
```

2. **Install Dependencies**

```bash
pip install -r requirements.txt
```

3. **Run the Script**

```bash
python3 cshake.py https://example.com
```

---

## Installation

- **Python 3.13+** is required. cshake retrieves the full peer certificate chain through the standard-library `ssl` module (`SSLSocket.get_unverified_chain()`), which is available from Python 3.13 onward. This replaces the previous pyOpenSSL dependency, which broke against recent `cryptography` releases.
- Dependencies: `cryptography`, `requests`, `rich`, `jinja2`, and `PyYAML`.
- `cURL` must be on `PATH` for the handshake trace; if it is missing, cshake still performs the full `ssl`-based analysis and simply skips the trace.

Install as a package to get a `cshake` command on your `PATH`:

```bash
pip install .
cshake https://example.com
```

---

## Usage

```bash
python3 cshake.py [OPTIONS] https://your-https-site.com
# or, if installed as a package:
cshake [OPTIONS] https://your-https-site.com
```

### Arguments

- **`url`** (positional): An HTTPS URL (e.g., `https://example.com`). An explicit port is honored (e.g., `https://host:8443`).
- **`--input-file FILE`**: Analyze one HTTPS URL per line (bulk mode).

### Key Options

- **`-r`, `--realtime`** — Stream the TLS handshake trace from cURL in real time (bounded by `--timeout`).
- **`-v`, `--verbose`** — Display the categorized raw cURL trace (SSL/TLS, HTTP, errors).
- **`-a`, `--ascii`** — Animate the handshake stages (skipped when `--realtime` is used).
- **`--tlsv {1.2,1.3}`** — Force a specific TLS version (enforced as both the minimum and maximum).
- **`--verify`** — Verify the certificate chain and hostname against the system trust store.
- **`--timeout N`** — Per-connection timeout in seconds (default: 10).
- **`-f`, `--output-format {json,yaml,html}`** — Emit structured output and suppress the interactive view.
- **`-o`, `--outfile FILE`** — Write the structured output to a file instead of stdout.
- **`--minimal`** — Condensed output (summary and certificate chain only).
- **`-V`, `--version`** — Show the version and exit.
- **`-h`, `--help`** — Show usage help.

---

## Examples

1. **Basic Single-Shot Analysis**

```bash
python3 cshake.py https://example.com
```

Displays handshake details, certificate chain, and security alerts.

![Simple Command](screenshots/screenshot_Google.png)

2. **Real-Time Handshake Tracking with Verbose Output**

```bash
python3 cshake.py -r -v https://example.com
```

![RealTime and Verbose](screenshots/screenshot_Google_r_v.png)

3. **Trust Verification**

```bash
python3 cshake.py https://example.com --verify
```

4. **Structured Output**

```bash
# HTML
python3 cshake.py https://example.com -f html -o report.html

# YAML
python3 cshake.py https://example.com -f yaml -o report.yaml

# JSON (piped)
python3 cshake.py https://example.com -f json | jq .Connection
```

![HTML format](screenshots/screenshot_Google_html_com.png)
![HTML in Browser](screenshots/screenshot_Google_html_browser.png)
![json format](screenshots/screenshot_Google_json.png)

5. **Bulk Scanning**

```bash
python3 cshake.py --input-file urls.txt -f json -o results.json
```

---

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

The test suite covers the network-free logic (URL parsing, wildcard/SAN hostname matching, cipher and protocol checks, certificate parsing, expiration, and cURL-trace parsing). Continuous integration runs the tests on every push and pull request (see `.github/workflows/ci.yml`).

---

## Limitations

- **Trust Verification:** `--verify` relies on the host's system trust store. Without it, cshake retrieves and inspects the chain but reports trust as "Not verified".
- **OCSP/CRL Checks:** OCSP queries are basic (no responder-signature or nonce validation) and may return partial results from non-compliant responders. CRL queries run only when distribution points are present, and downloads are capped at 10 MB.
- **IPv6 Support:** DNS resolution prefers IPv4 (with an any-family fallback).
- **Parallel Processing:** URLs are processed sequentially. For large bulk scans, consider parallelizing externally.

---

## License

Distributed under the MIT License. See `LICENSE` for more details.

---
