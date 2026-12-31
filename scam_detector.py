import argparse
from analyzer import analyze
from scoring import risk_level, ADVICE
from url_checker import check_url

DEMO_MESSAGES = [
    # 1 — SBI account-blocked KYC scam with a link
    (
        "SBI ALERT: Dear Customer, your SBI account has been blocked due to KYC pending. "
        "Update immediately to avoid permanent closure. Click here: http://sbi-kyc-update.tk/verify"
    ),
    # 2 — Prize scam asking for UPI PIN and processing fee
    (
        "Congratulations! You have won Rs 10,00,000 in our Lucky Draw! "
        "To claim your prize, send your UPI PIN and pay a processing fee of Rs 500 via gift card. "
        "Act now — offer expires today!"
    ),
    # 3 — Genuine HDFC OTP notice
    (
        "HDFC Bank: Your OTP for login is 847291. Valid for 10 minutes. "
        "Do not share this OTP with anyone. If you did not request this, call 1800-266-4332."
    ),
    # 4 — Lunch invitation
    (
        "Hey, are you free for lunch tomorrow? There's a new place that opened near the office. "
        "Let me know!"
    ),
]

def print_report(text):
    score, level, reasons = analyze(text)
    print("=" * 60)
    print(f"MESSAGE PREVIEW: {text[:80]}{'...' if len(text) > 80 else ''}")
    print(f"SCORE : {score}/100")
    print(f"LEVEL : {level}")
    if reasons:
        print("REASONS:")
        for r in reasons:
            print(f"  • {r}")
    else:
        print("REASONS: None")
    print(f"ADVICE: {ADVICE[level]}")
    print("=" * 60)
    print()

def read_message():
    print("Paste your message below. Type END on a new line when done:")
    lines = []
    while True:
        line = input()
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser(description="Scam message detector")
    parser.add_argument("--demo", action="store_true", help="Run demo messages")
    args = parser.parse_args()
    if args.demo:
        for msg in DEMO_MESSAGES:
            print_report(msg)
    else:
        text = read_message()
        print_report(text)

if __name__ == "__main__":
    main()
