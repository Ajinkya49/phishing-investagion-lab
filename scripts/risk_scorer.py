
import json
import ipaddress
from pathlib import Path
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

# Project files
ioc_file = Path("iocs/extracted_iocs.json")
urlhaus_file = Path("iocs/urlhaus_report.json")
email_file = Path("emails/sample_ioc_email.eml")
vt_file = Path("iocs/virustotal_report.json")

score = 0
findings = []

# Function to add risk findings
def add_finding(description, points):
    global score
    score += points
    findings.append({
        "finding": description,
        "points": points
    })


# Step 1: Load IOC report
if not ioc_file.exists():
    raise SystemExit("[!] IOC report missing. Run IOC extractor first.")

with ioc_file.open(encoding="utf-8") as file:
    iocs = json.load(file)

urls = iocs.get("urls", [])


# Step 2: Check URLhaus report
if urlhaus_file.exists():
    with urlhaus_file.open(encoding="utf-8") as file:
        urlhaus = json.load(file)

    if urlhaus.get("query_status") == "ok":
        add_finding("URL listed in URLhaus", 40)
else:
    print("[!] URLhaus report missing. URLhaus score skipped.")


# Step 3: Check VirusTotal report
if vt_file.exists():
    with vt_file.open(encoding="utf-8") as file:
        vt = json.load(file)

    stats = vt.get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0:
        add_finding("VirusTotal malicious detections", 30)

    elif suspicious > 0:
        add_finding("VirusTotal suspicious detections", 15)

else:
    print("[!] VirusTotal report missing. VT score skipped.")


# Step 4: Check for IP address in URL
for url in urls:
    hostname = urlparse(url).hostname

    if hostname:
        try:
            ipaddress.ip_address(hostname)
            add_finding("URL uses an IP address", 10)
            break

        except ValueError:
            pass


# Step 5: Compare sender domain with link domain
if email_file.exists():

    with email_file.open("rb") as file:
        message = BytesParser(
            policy=policy.default
        ).parse(file)

    sender = message.get("From", "")
    sender_domain = sender.rsplit("@", 1)[-1].strip(" >").lower()

    link_domains = {
        urlparse(url).hostname.lower()
        for url in urls
        if urlparse(url).hostname
    }

    if sender_domain and link_domains:

        if not any(
            domain == sender_domain
            for domain in link_domains
        ):
            add_finding(
                "Sender domain differs from link domain",
                15
            )

else:
    print("[!] Email sample missing. Sender comparison skipped.")


# Step 6: Calculate final score
score = min(score, 100)


# Step 7: Classify risk
if 0 <= score <= 24:
    risk = "LOW"

elif 25 <= score <= 49:
    risk = "MEDIUM"

elif 50 <= score <= 74:
    risk = "HIGH"

else:
    risk = "CRITICAL"


# Step 8: Generate JSON report
report = {
    "risk_score": score,
    "risk_level": risk,
    "findings": findings,
    "note": "Training heuristic only. Missing intelligence is not evidence of safety."
}

output = Path("iocs/risk_report.json")
output.parent.mkdir(parents=True, exist_ok=True)

output.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)


# Step 9: Display investigation report
print("\n========== PHISHING RISK REPORT ==========")

print("\nRisk Score:", score, "/ 100")
print("Risk Level:", risk)

print("\nFindings:")

if findings:
    for item in findings:
        print(
            "-",
            item["finding"],
            ": +",
            item["points"],
            "points"
        )
else:
    print("- No configured risk rules were triggered.")

print("\nReport saved:", output)

print("\n========== INVESTIGATION COMPLETE ==========")
