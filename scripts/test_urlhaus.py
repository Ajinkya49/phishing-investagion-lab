
import os
import requests
import sys

API_KEY = os.getenv("URLHAUS_AUTH_KEY")

if not API_KEY:
    print("[!] URLhaus Auth-Key is missing.")
    sys.exit(1)

API_URL = "https://urlhaus-api.abuse.ch/v1/url/"

# Safe, public test URL
test_url = "https://example.com/"

headers = {
    "Auth-Key": API_KEY
}

data = {
    "url": test_url
}

print("\n[+] Connecting to URLhaus...")
print("[+] Testing API authentication...")

try:
    response = requests.post(
        API_URL,
        headers=headers,
        data=data,
        timeout=20
    )

    print("\nHTTP Status:", response.status_code)

    if response.status_code == 200:
        result = response.json()

        print("API Status:", result.get("query_status"))

        if result.get("query_status") == "no_results":
            print("[+] API connection successful!")
            print("[+] Test URL was not found in URLhaus.")

        elif result.get("query_status") == "ok":
            print("[+] API connection successful!")
            print("[!] URL has a URLhaus database entry.")

        else:
            print("[!] API returned:", result)

    else:
        print("[!] API request failed.")
        print(response.text[:500])

except requests.RequestException as error:
    print("[!] Connection error:", error)

except ValueError:
    print("[!] Invalid JSON response from API.")

