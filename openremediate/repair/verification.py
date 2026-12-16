def verification_verdict(report, *, check_required):
    """Evaluate scanner and behavior evidence independently of the CLI exit code."""
    scanner = report["scanner"]
    if "imported_analyzer" in scanner:
        return {"status": "unavailable", "reasons": [scanner["reason"]]}

    analyzer = "Semgrep"
    reasons = []
    if report["patch_application"]["status"] != "applied":
        reasons.append("The patch did not apply.")

    if report.get("verification_basis") == "behavior":
        if report["checks"]["base"]["status"] != "failed":
            reasons.append("The maintainer check must fail on the base revision.")
        if report["checks"]["patched"]["status"] != "passed":
            reasons.append("The maintainer check must pass on the patched revision.")
        return {"status": "unverified" if reasons else "verified", "reasons": reasons}
    if scanner["status"] != "completed":
        reasons.append(f"The {analyzer} rescan was {scanner['status']}.")
        for evidence in (scanner, scanner.get("base", {}), scanner.get("patched", {})):
            if "diagnostic" in evidence:
                reasons.append(evidence["diagnostic"])
    else:
        if scanner["base"]["status"] != "present":
            reasons.append(scanner["base"].get(
                "diagnostic", "The original finding was not confirmed on the base checkout.",
            ))
        if scanner["patched"]["status"] == "present":
            reasons.append("The original finding persists after the patch.")
        elif scanner["patched"]["status"] != "absent":
            reasons.append("The rescan did not confirm that the original finding cleared.")
        if scanner["new_findings"] is None:
            reasons.append("The rescan could not compare findings in the checked scope.")
        elif scanner["new_findings"]:
            reasons.append("The patched rescan found new findings or matches it could not link to the base.")
    if scanner.get("suppression_added"):
        reasons.append(f"The patch adds a {analyzer} warning suppression.")

    if check_required:
        if report["checks"]["base"]["status"] in {"error", "timed_out"}:
            reasons.append("The required behavior check could not complete on the base checkout.")
        if report["checks"]["patched"]["status"] != "passed":
            reasons.append("The required behavior check did not pass on the patched checkout.")

    return {"status": "unverified" if reasons else "verified", "reasons": reasons}
