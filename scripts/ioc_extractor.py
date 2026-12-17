
import re
import json
import ipaddress

from pathlib import Path
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

# Step 1: Read the sample email
email_path = Path("emails/sample_ioc_email.eml")

with email_path.open("rb") as file:
    message = BytesParser(
        policy=policy.default
    ).parse(file)

# Step 2: Extract plain text from the email
body_parts = []

for part in message.walk():
    if part.get_content_type() == "text/plain":
        if part.get_content_disposition() != "attachment":
            body_parts.append(part.get_content())

body = "\n".join(body_parts)

# Step 3: Extract URLs
url_pattern = r'https?://[^\s<>"\']+'
urls = re.findall(url_pattern, body)

# Remove common trailing punctuation
urls = [url.rstrip(".,;:!?)]}") for url in urls]

# Step 4: Extract domains from URLs
domains = set()

for url in urls:
    parsed = urlparse(url)
    if parsed.hostname:
        domains.add(parsed.hostname.lower())

# Step 5: Extract and validate IPv4 addresses
ip_pattern = r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'
ip_candidates = re.findall(ip_pattern, body)

ips = set()

for candidate in ip_candidates:
    try:
        ipaddress.IPv4Address(candidate)
        ips.add(candidate)
    except ipaddress.AddressValueError:
        pass

# Step 6: Extract file hashes
md5_pattern = r'(?i)\b[a-f0-9]{32}\b'
sha1_pattern = r'(?i)\b[a-f0-9]{40}\b'
sha256_pattern = r'(?i)\b[a-f0-9]{64}\b'

md5_hashes = set(re.findall(md5_pattern, body))
sha1_hashes = set(re.findall(sha1_pattern, body))
sha256_hashes = set(re.findall(sha256_pattern, body))

# Step 7: Create IOC report
report = {
    "source_email": str(email_path),
    "urls": urls,
    "domains": sorted(domains),
    "ip_addresses": sorted(ips),
    "hashes": {
        "MD5": sorted(md5_hashes),
        "SHA1": sorted(sha1_hashes),
        "SHA256": sorted(sha256_hashes)
    }
}

# Step 8: Display results
print("\n========== IOC EXTRACTION REPORT ==========")

print("\nURLs:")
for item in urls:
    print(" -", item)

print("\nDomains:")
for item in sorted(domains):
    print(" -", item)

print("\nIP Addresses:")
for item in sorted(ips):
    print(" -", item)

print("\nMD5:")
for item in sorted(md5_hashes):
    print(" -", item)

print("\nSHA1:")
for item in sorted(sha1_hashes):
    print(" -", item)

print("\nSHA256:")
for item in sorted(sha256_hashes):
    print(" -", item)

# Step 9: Save the report as JSON
output_path = Path("iocs/extracted_iocs.json")

output_path.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print("\nReport saved to:", output_path)
print("\n========== INVESTIGATION COMPLETE ==========")
