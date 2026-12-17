
import os
import sys
import json
import requests
from pathlib import Path
from urllib.parse import urlparse

# Step 1: Load API key
API_KEY = os.getenv("URLHAUS_AUTH_KEY")

if not API_KEY:
    print("[!] URLhaus Auth-Key not configured.")
    sys.exit(1)

# Step 2: API configuration
API_URL = "https://urlhaus-api.abuse.ch/v1/url/"

headers = {
    "Auth-Key": API_KEY
}

# Step 3: Get URL from analyst
target_url = input(
    "Enter URL to investigate: "
).strip()

parsed = urlparse(target_url)

if parsed.scheme not in ("http", "https") or not parsed.hostname:
    print("[!] Please enter a valid HTTP or HTTPS URL.")
    sys.exit(1)

# Step 4: Query URLhaus
print("\n[+] Connecting to URLhaus...")
print("[+] Investigating:", target_url)

try:
    response = requests.post(
        API_URL,
        headers=headers,
        data={"url": target_url},
        timeout=20
    )

    if response.status_code != 200:
        print("[!] API request failed:", response.status_code)
        sys.exit(1)

    result = response.json()
    status = result.get("query_status")

    # Step 5: Interpret results
    print("\n========== URLHAUS REPORT ==========")
    print("URL:", target_url)
    print("Query status:", status)

    if status == "ok":
        print("\n[!] URL FOUND IN URLHAUS")

        print("Threat:", result.get("threat", "Unknown"))
        print("URL status:", result.get("url_status", "Unknown"))
        print("Date added:", result.get("date_added", "Unknown"))
        print("Host:", result.get("host", "Unknown"))
        print("Reporter:", result.get("reporter", "Unknown"))
        print("Tags:", result.get("tags", []))
        print("Reference:", result.get("urlhaus_reference", "Unknown"))

    elif status == "no_results":
        print("\n[+] URL NOT FOUND IN URLHAUS")
        print("No matching database entry was returned.")

    else:
        print("\n[!] Unexpected API response:", result)

    # Step 6: Save JSON report
    report = {
        "investigated_url": target_url,
        "source": "URLhaus",
        "query_status": status,
        "api_response": result
    }

    output_dir = Path("iocs")
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "urlhaus_report.json"

    output_file.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n[+] Report saved:", output_file)
    print("\n========== INVESTIGATION COMPLETE ==========")

except requests.RequestException as error:
    print("[!] Network error:", error)

except ValueError:
    print("[!] Could not parse API response.")
