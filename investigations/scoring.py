def score_ioc(results):
    points = 0
    reasons = []

    # AbuseIPDB
    abuse = results.get("abuseipdb", {})
    if "data" in abuse:
        s = abuse["data"].get("abuseConfidenceScore", 0)
        if s >= 75:
            points += 40
            reasons.append(f"AbuseIPDB confidence score is high ({s}) (+40)")
        elif s >= 25:
            points += 20
            reasons.append(f"AbuseIPDB confidence score is moderate ({s}) (+20)")

    # VirusTotal
    vt = results.get("virustotal", {})
    try:
        stats = vt["data"]["attributes"]["last_analysis_stats"]
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        if mal >= 5:
            points += 50
            reasons.append(f"VirusTotal: {mal} engines flagged it malicious (+50)")
        elif mal >= 1:
            points += 25
            reasons.append(f"VirusTotal: {mal} engines flagged it malicious (+25)")
        if sus >= 3:
            points += 10
            reasons.append(f"VirusTotal: {sus} engines flagged it suspicious (+10)")
    except (KeyError, TypeError):
        pass

    # OTX
    otx = results.get("otx", {})
    pulses = otx.get("pulse_info", {}).get("count", 0)
    if pulses >= 5:
        points += 20
        reasons.append(f"OTX: found in {pulses} threat reports (+20)")
    elif pulses >= 1:
        points += 10
        reasons.append(f"OTX: found in {pulses} threat reports (+10)")

    points = min(points, 100)

    if points >= 60:
        verdict = "malicious"
    elif points >= 20:
        verdict = "suspicious"
    else:
        verdict = "benign"

    if not reasons:
        reasons.append("No threat indicators found in any source")

    return {"score": points, "verdict": verdict, "reasons": reasons}