#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TodoAquíMismo DSGVO & DMARC CLI (Open-Core Lite, MIT, Pure Python stdlib)."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

USER_AGENT = "todoaquimismo-dsgvo-dmarc-cli/1.0 (+https://todoaquimismo.de)"
US_CDNS = ("cdn.tailwindcss.com", "unpkg.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "code.jquery.com")
RBL_ZONES = ("zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org")
_DOMAIN_RX = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")


def is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any((ip.is_private, ip.is_loopback, ip.is_link_local, ip.is_multicast, ip.is_reserved, ip.is_unspecified, not ip.is_global))


def validate_public_domain(raw: str, resolver: Optional[Callable[[str], List[str]]] = None) -> str:
    host = raw.strip().lower()
    if "://" in host:
        p = urllib.parse.urlsplit(host)
        if p.scheme not in ("http", "https"):
            raise ValueError("Forbidden scheme")
        host = (p.hostname or "").lower()
    host = host.rstrip(".")
    if host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError("Forbidden internal hostname")
    if not _DOMAIN_RX.match(host):
        raise ValueError("Invalid public domain")
    ips = resolver(host) if resolver else [sa[0] for _f, _t, _p, _c, sa in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
    if not ips or any(is_forbidden_ip(ip) for ip in ips):
        raise ValueError("Blocked private/loopback IP")
    return host


def audit_dsgvo_html(domain: str, html: str, headers: Dict[str, str]) -> Dict[str, Any]:
    low = html.lower()
    h = {k.lower(): v for k, v in headers.items()}
    findings: List[str] = []
    score = 100
    if "fonts.googleapis.com" in low or "fonts.gstatic.com" in low:
        score -= 22
        findings.append("External Google Fonts detected (GDPR/DSGVO risk)")
    cdns = [c for c in US_CDNS if c in low]
    if cdns:
        score -= 15
        findings.append(f"External US CDNs detected: {', '.join(cdns)}")
    for hdr, pts in (("strict-transport-security", 10), ("content-security-policy", 12), ("x-content-type-options", 8), ("referrer-policy", 8)):
        if not h.get(hdr):
            score -= pts
            findings.append(f"Missing security header: {hdr}")
    return {"domain": domain, "score": max(0, score), "findings": findings}


def _dig(name: str, rdtype: str) -> List[str]:
    try:
        r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", rdtype, name], capture_output=True, text=True, timeout=3, check=False)
        return [x.strip() for x in r.stdout.splitlines() if x.strip()] if r.returncode == 0 else []
    except Exception:
        return []


def audit_dmarc(domain: str, dns_fn: Callable[[str, str], List[str]] = _dig) -> Dict[str, Any]:
    mx = dns_fn(domain, "MX")
    txt = [t.strip('"') for t in dns_fn(domain, "TXT")]
    dmarc = [t.strip('"') for t in dns_fn(f"_dmarc.{domain}", "TXT")]
    spf_rec = next((t for t in txt if t.lower().startswith("v=spf1")), "")
    dmarc_rec = next((t for t in dmarc if "v=dmarc1" in t.lower()), "")
    score = 100
    findings: List[str] = []
    if not mx:
        score -= 25
        findings.append("Missing MX records")
    if not spf_rec:
        score -= 25
        findings.append("Missing SPF record")
    if not dmarc_rec:
        score -= 25
        findings.append("Missing DMARC record")
    elif "p=none" in dmarc_rec.lower():
        score -= 12
        findings.append("DMARC policy is p=none (monitoring only)")
    return {"domain": domain, "score": max(0, score), "mx": mx, "spf": spf_rec, "dmarc": dmarc_rec, "findings": findings}


def run_live_audit(raw_domain: str) -> Dict[str, Any]:
    dom = validate_public_domain(raw_domain)
    req = urllib.request.Request(f"https://{dom}/", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=5) as resp:
        html = resp.read(512 * 1024).decode("utf-8", errors="replace")
        hdrs = dict(resp.headers.items())
    return {"dsgvo": audit_dsgvo_html(dom, html, hdrs), "email_health": audit_dmarc(dom)}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="GDPR/DSGVO & DMARC/SPF CLI Auditor (0 dependencies)")
    ap.add_argument("domain", help="Public domain to audit (e.g. example.com)")
    args = ap.parse_args(argv)
    print(json.dumps(run_live_audit(args.domain), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
