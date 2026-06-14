import re
import os
import json
import datetime
from urllib.parse import urlparse

LOG_FILE = "url_history.txt"

SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly"
]

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "bank",
    "free",
    "gift",
    "winner",
    "claim",
    "bonus",
    "reward"
]

# ==========================
# SAVE HISTORY
# ==========================

def save_history(report):

    with open(LOG_FILE, "a") as file:

        file.write(
            json.dumps(report)
        )

        file.write("\n")

# ==========================
# VIEW HISTORY
# ==========================

def view_history():

    if not os.path.exists(LOG_FILE):

        print("No history found")

        return

    print("\n===== HISTORY =====\n")

    with open(LOG_FILE, "r") as file:

        for line in file:

            try:

                data = json.loads(line)

                print(
                    "URL:",
                    data["url"]
                )

                print(
                    "Risk:",
                    data["risk"]
                )

                print(
                    "Status:",
                    data["status"]
                )

                print("-" * 40)

            except:
                pass

# ==========================
# URL VALIDATION
# ==========================

def validate_url(url):

    parsed = urlparse(url)

    return all(
        [parsed.scheme,
         parsed.netloc]
    )

# ==========================
# CHECK HTTPS
# ==========================

def https_check(url):

    if url.startswith(
        "https://"
    ):
        return True

    return False

# ==========================
# IP ADDRESS CHECK
# ==========================

def contains_ip(url):

    pattern = (
        r"(\d{1,3}\.){3}"
        r"\d{1,3}"
    )

    return bool(
        re.search(
            pattern,
            url
        )
    )

# ==========================
# SHORTENER CHECK
# ==========================

def shortener_check(url):

    for item in SHORTENERS:

        if item in url:

            return item

    return None

# ==========================
# SUSPICIOUS WORD CHECK
# ==========================

def suspicious_words(url):

    found = []

    text = url.lower()

    for word in SUSPICIOUS_WORDS:

        if word in text:

            found.append(word)

    return found

# ==========================
# URL LENGTH CHECK
# ==========================

def long_url(url):

    return len(url) > 75

# ==========================
# ANALYZE URL
# ==========================

def analyze_url(url):

    score = 0

    findings = []

    if not validate_url(url):

        findings.append(
            "Invalid URL"
        )

        score += 50

    if not https_check(url):

        findings.append(
            "No HTTPS"
        )

        score += 15

    shortener = (
        shortener_check(url)
    )

    if shortener:

        findings.append(
            f"URL Shortener: "
            f"{shortener}"
        )

        score += 20

    if contains_ip(url):

        findings.append(
            "IP Address Found"
        )

        score += 25

    words = suspicious_words(
        url
    )

    if words:

        findings.append(
            "Suspicious Words: "
            + ", ".join(words)
        )

        score += len(words) * 5

    if long_url(url):

        findings.append(
            "Very Long URL"
        )

        score += 10

    if "@" in url:

        findings.append(
            "@ Symbol Present"
        )

        score += 15

    if score < 20:

        status = "Safe"

    elif score < 50:

        status = (
            "Suspicious"
        )

    else:

        status = (
            "High Risk"
        )

    report = {

        "timestamp":
        str(
            datetime.datetime.now()
        ),

        "url": url,

        "risk": score,

        "status": status,

        "findings": findings
    }

    return report

# ==========================
# DISPLAY REPORT
# ==========================

def display_report(report):

    print("\n")
    print("=" * 50)

    print(
        "URL SAFETY REPORT"
    )

    print("=" * 50)

    print(
        "Risk Score:",
        report["risk"]
    )

    print(
        "Status:",
        report["status"]
    )

    print(
        "\nFindings:"
    )

    if report["findings"]:

        for item in (
            report["findings"]
        ):

            print(
                "-",
                item
            )

    else:

        print(
            "No Issues Found"
        )

# ==========================
# RECOMMENDATIONS
# ==========================

def recommendations(score):

    print(
        "\nRecommendations:"
    )

    if score < 20:

        print(
            "URL appears safe."
        )

    elif score < 50:

        print(
            "Verify before "
            "opening."
        )

    else:

        print(
            "Avoid visiting "
            "this URL."
        )

        print(
            "Possible phishing "
            "or malicious site."
        )

# ==========================
# SCAN URL
# ==========================

def scan_url():

    url = input(
        "\nEnter URL: "
    )

    report = analyze_url(
        url
    )

    display_report(
        report
    )

    recommendations(
        report["risk"]
    )

    save_history(
        report
    )

# ==========================
# SAMPLE TEST
# ==========================

def sample_test():

    sample = (
        "http://bit.ly/"
        "freegift-login"
    )

    report = analyze_url(
        sample
    )

    display_report(
        report
    )

# ==========================
# MENU
# ==========================

def menu():

    while True:

        print("\n")
        print("=" * 50)

        print(
            "URL SAFETY ANALYZER"
        )

        print("=" * 50)

        print(
            "1. Scan URL"
        )

        print(
            "2. View History"
        )

        print(
            "3. Sample Test"
        )

        print(
            "4. Exit"
        )

        choice = input(
            "\nChoose: "
        )

        if choice == "1":

            scan_url()

        elif choice == "2":

            view_history()

        elif choice == "3":

            sample_test()

        elif choice == "4":

            print(
                "Exiting..."
            )

            break

        else:

            print(
                "Invalid Choice"
            )

# ==========================
# MAIN
# ==========================

if __name__ == "__main__":

    print("\n")
    print("=" * 50)

    print(
        "CYBER SECURITY PROJECT"
    )

    print(
        "URL SAFETY ANALYZER"
    )

    print("=" * 50)

    menu()