
#!/usr/bin/env python3

import os
import re
import sys
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
EMAIL_FILE = BASE_DIR / "emails" / "sample_email.eml"


def main():

    print("\n========== EMAIL INVESTIGATION ==========")

    # Check email file
    if not EMAIL_FILE.exists():
        print(f"[ERROR] Email file not found: {EMAIL_FILE}")
        return

    if EMAIL_FILE.stat().st_size == 0:
        print("[ERROR] Email file is empty.")
        return

    # Parse email
    try:
        with open(EMAIL_FILE, "rb") as file:
            message = BytesParser(
                policy=policy.default
            ).parse(file)

    except Exception as error:
        print("[ERROR] Cannot parse email:", error)
        return

    # Extract headers
    sender = message.get("From", "Not available")
    recipient = message.get("To", "Not available")
    reply_to = message.get("Reply-To", "Not available")
    subject = message.get("Subject", "Not available")
    date = message.get("Date", "Not available")
    auth = message.get_all("Authentication-Results", [])

    # Extract body
    body = ""

    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = message.get_content()
        except Exception:
            body = ""

    # Extract URLs
    urls = re.findall(
        r'https?://[^\s<>"\']+',
        body
    )

    print("\n[+] EMAIL DETAILS")
    print("Sender:", sender)
    print("Recipient:", recipient)
    print("Reply-To:", reply_to)
    print("Subject:", subject)
    print("Date:", date)

    print("\n[+] AUTHENTICATION RESULTS")

    auth_text = " ".join(str(item) for item in auth)

    print(auth_text if auth_text else "Not available")

    print("\n[+] URL INVESTIGATION")

    if urls:
        for url in urls:
            url = url.rstrip(".,;)")
            parsed = urlparse(url)

            print("URL:", url)
            print("Domain:", parsed.hostname)
    else:
        print("No URLs found.")

    print("\n[+] BASIC INVESTIGATION FLAGS")

    sender_address = parseaddr(str(sender))[1].lower()
    reply_address = parseaddr(str(reply_to))[1].lower()

    if reply_address and sender_address and sender_address != reply_address:
        print("[!] Sender and Reply-To addresses differ.")

    auth_lower = auth_text.lower()

    if re.search(r'\bspf\s*=\s*fail\b', auth_lower):
        print("[!] SPF authentication failure.")

    if re.search(r'\bdkim\s*=\s*none\b', auth_lower):
        print("[!] DKIM signature not reported.")

    if re.search(r'\bdmarc\s*=\s*fail\b', auth_lower):
        print("[!] DMARC authentication failure.")

    print("\nEmail file:", EMAIL_FILE)
    print("\n========== INVESTIGATION COMPLETE ==========")


if __name__ == "__main__":
    main()
