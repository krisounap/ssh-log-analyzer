import re
from collections import Counter

LOG_FILE = "sample_auth.log"
THRESHOLD = 3   # how many failed attempts are considered suspicious

# regex, that finds "Failed password" line and catches th IP-address
FAILED_PATTERN = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")

def analyze_log(file_path, threshold):
    failed_ips = Counter()

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                match = FAILED_PATTERN.search(line)
                if match:
                    ip = match.group(1)
                    failed_ips[ip] += 1
    except FileNotFoundError:
        print(f"Error: File {file_path} not found.")
        return
    
    print("SSH LOG SECURITY REPORT:")
    print(f"Analyzed file: {file_path}")
    print(f"Threshold: {threshold} failed attempts\n")

    found_suspicious = False 
    for ip, count in failed_ips.most_common():
        if count >= threshold:
            print(f"ALERT {ip} -> {count} failed attempts")
            found_suspicious = True

    if not found_suspicious:
        print("No suspicious brute-force patterns found.")


if __name__ == "__main__":
    analyze_log(LOG_FILE, THRESHOLD)

