from scoring import LEVELS
from storage import all_scores
from config import SCAM_THRESHOLD


def summary():
    rows = all_scores()
    total = len(rows)
    flagged = sum(1 for r in rows if r["score"] >= SCAM_THRESHOLD)
    avg = round(sum(r["score"] for r in rows) / total, 1) if total else 0
    by_level = {lvl: 0 for lvl in LEVELS}
    for r in rows:
        lvl = r.get("level", "LOW")
        if lvl in by_level:
            by_level[lvl] += 1
    return {
        "total": total,
        "flagged": flagged,
        "average_score": avg,
        "by_level": by_level,
    }
