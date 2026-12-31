import re
from rules import load_rules

def rule_score(text):
    lowered = text.lower()
    text_rules, attachment_rule = load_rules()
    score = 0
    reasons = []
    for rule in text_rules:
        m = rule["pattern"].search(lowered)
        if m:
            score += rule["weight"]
            reasons.append(f'{rule["name"]}: found "{m.group(0)}"')
    m = attachment_rule["pattern"].search(text)
    if m:
        score += attachment_rule["weight"]
        reasons.append(f'{attachment_rule["name"]}: file "{m.group(0)}" can run code on your device')
    return score, reasons

def style_score(text):
    score = 0
    reasons = []
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 30 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.6:
        score += 5
        reasons.append("Mostly uppercase letters, a common pressure tactic")
    excl = text.count("!")
    if excl >= 3:
        score += 5
        reasons.append(f"Excessive exclamation marks ({excl})")
    return score, reasons
