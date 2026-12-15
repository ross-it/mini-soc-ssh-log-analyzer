import re
from collections import Counter
from pathlib import Path

LOG_FILE = Path("sample_logs/auth.log")
REPORT_FILE = Path("reports/analysis_report.txt")

failed_pattern = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)"
)

accepted_pattern = re.compile(
    r"Accepted password for (\S+) from ([\d.]+)"
)

failed_attempts = Counter()
events = []
failed_ips = set()
successful_after_failure = []

with LOG_FILE.open("r", encoding="utf-8") as file:
    for line in file:
        failed = failed_pattern.search(line)
        accepted = accepted_pattern.search(line)

        if failed:
            username, ip = failed.groups()
            failed_attempts[ip] += 1
            failed_ips.add(ip)

            events.append(
                f"FAILED LOGIN | User: {username} | IP: {ip}"
            )

        elif accepted:
            username, ip = accepted.groups()

            events.append(
                f"SUCCESSFUL LOGIN | User: {username} | IP: {ip}"
            )

            if ip in failed_ips:
                successful_after_failure.append(ip)

REPORT_FILE.parent.mkdir(exist_ok=True)

with REPORT_FILE.open("w", encoding="utf-8") as report:
    report.write("SOC SSH LOG ANALYSIS REPORT\n")
    report.write("=" * 35 + "\n\n")

    report.write("EVENTS:\n")
    for event in events:
        report.write(event + "\n")

    report.write("\nFAILED LOGIN SUMMARY:\n")

    for ip, count in failed_attempts.items():
        report.write(f"{ip}: {count} failed attempts\n")

    report.write("\nPOTENTIALLY SUSPICIOUS IPs:\n")

    suspicious = [
        ip for ip, count in failed_attempts.items()
        if count >= 3
    ]

    for ip in suspicious:
        report.write(f"{ip}: {failed_attempts[ip]} attempts\n")

    report.write("\nSUCCESS AFTER FAILED LOGIN:\n")

    for ip in sorted(set(successful_after_failure)):
        report.write(f"{ip}\n")

print("Analysis completed!")
print(f"Report saved to: {REPORT_FILE}")
print("\nPotentially suspicious IP addresses:")

for ip in suspicious:
    print(f"{ip}: {failed_attempts[ip]} failed attempts")