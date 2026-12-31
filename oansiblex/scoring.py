from .common import *  # noqa: F401,F403


# ═══════════════════════════════════════════════════════════════
# SCORE
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 72: return "B"
    if score >= 58: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    per_rule: Dict[str, int] = {}
    penalty = 0.0
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        # diminishing penalty for repeats of the same rule
        penalty += _SEV_PENALTY.get(f["severity"], 0) / (1 + n * 0.5)
    score = max(0, round(100 - penalty))
    grade = _letter(score)
    if counts["critical"] and grade in ("A+", "A", "B", "C", "D"):
        grade = "E" if score >= 30 else "F"
    elif counts["high"] >= 4 and grade in ("A+", "A", "B", "C"):
        grade = "D"
    elif counts["high"] and grade == "A+":
        grade = "A"
    return {"score": score, "grade": grade, "counts": counts}
