LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

ADVICE = {
    "CRITICAL": "Do not click any link or reply. Delete the message and report it.",
    "HIGH":     "Treat as a likely scam. Do not share codes, passwords, or money.",
    "MEDIUM":   "Be cautious. Verify the sender through the official app or website.",
    "LOW":      "No strong scam signals found, but stay alert with unexpected messages.",
}

def cap_score(s):
    return max(0, min(100, s))

def risk_level(s):
    if s >= 75:
        return "CRITICAL"
    if s >= 50:
        return "HIGH"
    if s >= 25:
        return "MEDIUM"
    return "LOW"
bggz
 sfg 


