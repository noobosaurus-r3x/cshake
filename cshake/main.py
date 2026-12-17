import argparse
import logging
import sys
from typing import Any, Dict, List

from rich.console import Console

from cshake import __version__
from cshake.analysis import (
    detect_ephemeral_in_curl_output,
    parse_and_validate_url,
    parse_curl_handshake,
    perform_tls_handshake,
    run_curl_realtime,
    run_curl_single_shot,
    security_checks,
    verify_trust,
)
from cshake.display import (
    display_chain_info,
    display_general_info,
    display_handshake_analysis,
    display_raw_curl_output,
    display_security_alerts,
    display_summary,
    visualize_handshake_ascii,
)
from cshake.output import (
    output_as_html,
    output_as_json,
    output_as_yaml,
    prepare_structured_output,
)
from cshake.utils import is_ephemeral_handshake

logger = logging.getLogger(__name__)
# Progress/status goes to stderr so stdout carries only the structured payload
# (JSON/YAML/HTML), keeping `cshake ... -f json > file` clean and pipeable.
console = Console(stderr=True)


def parse_arguments(argv: List[str] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cshake",
        description="Advanced TLS handshake analysis tool",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("url", nargs="?", help="Target URL (must be HTTPS)")
    parser.add_argument("--input-file", type=str, help="File containing URLs (one per line)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show raw cURL output")
    parser.add_argument("-r", "--realtime", action="store_true", help="Real-time cURL-based handshake")
    parser.add_argument("-a", "--ascii", action="store_true", help="ASCII animation after handshake analysis")
    parser.add_argument("--tlsv", choices=["1.2", "1.3"], default=None, help="Force a specific TLS version")
    parser.add_argument("--verify", action="store_true",
                        help="Verify the chain and hostname against the system trust store")
    parser.add_argument("--timeout", type=int, default=10, help="Per-connection timeout in seconds")
    parser.add_argument("-f", "--output-format", choices=["json", "yaml", "html"],
                        help="Emit structured output (suppresses the interactive console view)")
    parser.add_argument("--minimal", action="store_true", help="Display a condensed summary only")
    parser.add_argument("-o", "--outfile", type=str, help="Write structured output to this file")
    parser.add_argument("-V", "--version", action="version", version=f"cshake {__version__}")
    return parser.parse_args(argv)


def process_url(url: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Analyse a single URL and return the structured result."""
    domain, port, url_full = parse_and_validate_url(url)
    logger.info("Starting analysis for %s", url_full)
    console.print(f"[bold cyan]🔍 Analyzing TLS handshake for [underline]{url_full}[/underline][/bold cyan]")

    if args.realtime:
        console.print("[bold green]Using real-time cURL approach...[/bold green]")
        curl_output = run_curl_realtime(url_full, timeout=args.timeout)
    else:
        console.print("[bold green]Using single-shot cURL approach...[/bold green]")
        curl_output = run_curl_single_shot(url_full, timeout=args.timeout)

    handshake_data = parse_curl_handshake(curl_output)
    chain_info, cipher_used, protocol, conn_time, ip_address = perform_tls_handshake(
        domain, port=port, tls_version=args.tlsv, timeout=args.timeout
    )
    ephemeral = (
        detect_ephemeral_in_curl_output(curl_output)
        or is_ephemeral_handshake(cipher_used, protocol)
    )
    trust_status = (
        verify_trust(domain, ip_address, port=port, timeout=args.timeout)
        if args.verify else "Not verified (run with --verify)"
    )
    alerts = security_checks(chain_info, cipher_used, protocol, domain, ephemeral)

    structured = prepare_structured_output(
        domain, url_full, chain_info, cipher_used, protocol, conn_time, ip_address,
        handshake_data, alerts, ephemeral, trust_status,
    )
    # Preserve raw objects for interactive display only.
    structured["chain_obj"] = chain_info
    structured["curl_output"] = curl_output
    structured["handshake_data"] = handshake_data
    return structured


def process_urls(urls: List[str], args: argparse.Namespace) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for url in urls:
        try:
            results.append(process_url(url, args))
        except Exception as exc:
            logger.exception("Error processing %s: %s", url, exc)
            console.print(f"[bold red]Error processing {url}: {exc}[/bold red]")
    return results


def cleanup_structured_output(data: Dict[str, Any]) -> Dict[str, Any]:
    """Drop non-serialisable keys kept only for the interactive display."""
    cleaned = dict(data)
    for key in ("chain_obj", "curl_output", "handshake_data"):
        cleaned.pop(key, None)
    return cleaned


def _render_structured(results: List[Dict[str, Any]], fmt: str) -> str:
    if len(results) == 1:
        payload = cleanup_structured_output(results[0])
    else:
        payload = {"BulkResults": [cleanup_structured_output(r) for r in results]}
    if fmt == "json":
        return output_as_json(payload)
    if fmt == "yaml":
        return output_as_yaml(payload)
    return output_as_html(payload)


def _display_interactive(results: List[Dict[str, Any]], args: argparse.Namespace) -> None:
    for res in results:
        conn = res.get("Connection", {})
        domain = conn.get("Domain", "Unknown")
        chain_obj = res.get("chain_obj", [])
        console.print(f"[bold cyan]Result for {domain}[/bold cyan]")
        display_summary(
            chain_obj, conn.get("CipherUsed", ""), conn.get("TLSVersion", ""),
            conn.get("ConnectionTimeSec", 0), conn.get("ServerIP", ""),
            res.get("Security", []), domain,
        )
        if not args.minimal:
            display_general_info(
                chain_obj, conn.get("CipherUsed", ""), conn.get("TLSVersion", ""),
                conn.get("ConnectionTimeSec", 0), conn.get("ServerIP", ""),
                res.get("TrustStatus", ""),
            )
        display_chain_info(chain_obj, minimal=args.minimal)
        display_security_alerts(res.get("Security", []))
        if args.minimal:
            continue
        if args.verbose:
            display_raw_curl_output(res.get("curl_output", ""))
        if args.ascii and not args.realtime:
            visualize_handshake_ascii(res.get("handshake_data", {}))
        else:
            display_handshake_analysis(res.get("handshake_data", {}))


def output_results(results: List[Dict[str, Any]], args: argparse.Namespace) -> None:
    if not results:
        return
    if args.output_format:
        out_str = _render_structured(results, args.output_format)
        if args.outfile:
            with open(args.outfile, "w", encoding="utf-8") as handle:
                handle.write(out_str)
            console.print(f"[bold green]Output written to {args.outfile}[/bold green]")
        else:
            print(out_str)
    else:
        _display_interactive(results, args)


def main(argv: List[str] = None) -> None:
    try:
        args = parse_arguments(argv)
        urls: List[str] = []
        if args.input_file:
            with open(args.input_file, "r", encoding="utf-8") as handle:
                urls = [line.strip() for line in handle if line.strip()]
        elif args.url:
            urls = [args.url]
        else:
            raise ValueError("Either a URL or --input-file must be provided.")
        results = process_urls(urls, args)
        if not results:
            sys.exit(2)
        output_results(results, args)
        sys.exit(0)
    except KeyboardInterrupt:
        logger.info("Cancelled by user")
        console.print("[red]Cancelled by user[/red]")
        sys.exit(130)
    except Exception as exc:
        logger.exception("Error: %s", exc)
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
