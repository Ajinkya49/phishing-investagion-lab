
#!/usr/bin/env python3

import os
import re
import json
import ssl
import socket
import requests
import whois
import dns.resolver

from datetime import datetime
from urllib.parse import urlparse


# ==========================================
# PHISHING DOMAIN THREAT INTELLIGENCE TOOL
# ==========================================

VT_API_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 10


def normalize_domain(value):
    """Extract and normalize hostname from URL or domain."""

    value = value.strip()

    if not value:
        raise ValueError("No domain provided")

    parsed = urlparse(
        value if "://" in value else "//" + value
    )

    domain = parsed.hostname

    if not domain:
        raise ValueError("Invalid domain")

    domain = domain.rstrip(".").encode("idna").decode("ascii").lower()

    if len(domain) > 253 or "." not in domain:
        raise ValueError("Invalid domain format")

    if not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        domain
    ):
        raise ValueError("Invalid domain format")

    return domain


# ==========================================
# VIRUSTOTAL INVESTIGATION
# ==========================================

def virustotal_lookup(domain):

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {"error": "VT_API_KEY environment variable is missing"}

    url = f"{VT_API_URL}/domains/{domain}"

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=TIMEOUT
        )

        if response.status_code != 200:
            return {
                "error": "VirusTotal request failed",
                "status_code": response.status_code,
                "message": response.text[:500]
            }

        data = response.json()["data"]["attributes"]

        stats = data.get("last_analysis_stats", {})

        return {
            "reputation": data.get("reputation"),
            "analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "categories": data.get("categories", {}),
            "last_analysis_date": data.get("last_analysis_date")
        }

    except requests.RequestException as error:
        return {"error": str(error)}

    except (ValueError, KeyError, TypeError) as error:
        return {"error": str(error)}


# ==========================================
# WHOIS INVESTIGATION
# ==========================================

def whois_lookup(domain):

    try:
        result = whois.whois(domain)

        return {
            "registrar": str(result.registrar),
            "creation_date": str(result.creation_date),
            "expiration_date": str(result.expiration_date),
            "updated_date": str(result.updated_date),
            "name_servers": str(result.name_servers),
            "status": str(result.status),
            "emails": str(result.emails)
        }

    except Exception as error:
        return {"error": str(error)}


# ==========================================
# DNS INVESTIGATION
# ==========================================

def dns_lookup(domain):

    records = {}

    record_types = [
        "A", "AAAA", "MX", "NS", "TXT", "CAA"
    ]

    for record_type in record_types:

        try:
            answers = dns.resolver.resolve(
                domain,
                record_type,
                lifetime=TIMEOUT
            )

            records[record_type] = [
                str(answer) for answer in answers
            ]

        except Exception:
            records[record_type] = []

    return records


# ==========================================
# SSL CERTIFICATE INVESTIGATION
# ==========================================

def ssl_lookup(domain):

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443),
            timeout=TIMEOUT
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=domain
            ) as secure_socket:

                cert = secure_socket.getpeercert()

                return {
                    "subject": str(cert.get("subject")),
                    "issuer": str(cert.get("issuer")),
                    "valid_from": cert.get("notBefore"),
                    "valid_until": cert.get("notAfter"),
                    "subject_alt_names": [
                        name for kind, name
                        in cert.get("subjectAltName", [])
                        if kind == "DNS"
                    ]
                }

    except Exception as error:
        return {"error": str(error)}


# ==========================================
# HTTP INVESTIGATION
# ==========================================

def http_lookup(domain):

    results = {}

    for scheme in ["http", "https"]:

        url = f"{scheme}://{domain}"

        try:
            response = requests.get(
                url,
                timeout=TIMEOUT,
                allow_redirects=True,
                stream=True,
                headers={
                    "User-Agent": "Domain-Threat-Intelligence-Lab/1.0"
                }
            )

            results[scheme] = {
                "status_code": response.status_code,
                "final_url": response.url,
                "redirects": [
                    item.url for item in response.history
                ],
                "server": response.headers.get("Server"),
                "content_type": response.headers.get("Content-Type")
            }

            response.close()

        except requests.RequestException as error:
            results[scheme] = {"error": str(error)}

    return results


# ==========================================
# THREAT ASSESSMENT
# ==========================================

def assess_threat(vt):

    if vt.get("error"):
        return "INCONCLUSIVE - VirusTotal data unavailable"

    malicious = vt.get("malicious", 0)
    suspicious = vt.get("suspicious", 0)

    if malicious > 0:
        return "WARNING - Malicious detections reported"

    if suspicious > 0:
        return "CAUTION - Suspicious detections reported"

    return "NO MALICIOUS DETECTIONS REPORTED - Not proof of safety"


# ==========================================
# SAVE INVESTIGATION REPORT
# ==========================================

def save_report(domain, report):

    os.makedirs("reports", exist_ok=True)

    filename = (
        "reports/"
        + domain.replace(".", "_")
        + "_threat_report.json"
    )

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, default=str)

    return filename


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("\n========================================")
    print("  DOMAIN THREAT INTELLIGENCE SYSTEM")
    print("  PHISHING INVESTIGATION LAB")
    print("========================================\n")

    try:
        raw_input = input(
            "Enter domain to investigate: "
        )

        domain = normalize_domain(raw_input)

    except ValueError as error:
        print(f"\nInvalid input: {error}")
        return

    print(f"\nTarget Domain: {domain}")
    print("\nStarting investigation...\n")

    report = {
        "target": domain,
        "investigation_time": datetime.now().astimezone().isoformat()
    }

    print("[1/5] VirusTotal investigation...")
    report["virustotal"] = virustotal_lookup(domain)

    print("[2/5] WHOIS investigation...")
    report["whois"] = whois_lookup(domain)

    print("[3/5] DNS investigation...")
    report["dns"] = dns_lookup(domain)

    print("[4/5] SSL certificate investigation...")
    report["ssl"] = ssl_lookup(domain)

    print("[5/5] HTTP investigation...")
    report["http"] = http_lookup(domain)

    report["assessment"] = assess_threat(
        report["virustotal"]
    )

    filename = save_report(domain, report)

    print("\n========================================")
    print("       INVESTIGATION COMPLETE")
    print("========================================")

    print("\nTarget:", domain)

    vt = report["virustotal"]

    if "error" not in vt:
        print("\nVirusTotal Results:")
        print("Malicious:", vt["malicious"])
        print("Suspicious:", vt["suspicious"])
        print("Harmless:", vt["harmless"])
        print("Undetected:", vt["undetected"])
    else:
        print("\nVirusTotal Error:", vt["error"])

    print("\nThreat Assessment:")
    print(report["assessment"])

    print("\nReport saved:", filename)

    print("\n========================================")


if __name__ == "__main__":
    main()
