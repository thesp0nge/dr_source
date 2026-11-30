"""Score one independently labeled operation per case."""

from collections import Counter


def score(case, findings, failures=(), resolution_warnings=()):
    """Match exact file, line and category, retaining finding-level evidence."""
    location = case["location"]
    matching = []
    unexpected = []
    for finding in sorted(findings, key=lambda item: (
        item["file"], item["line"], item["category"], item["type"],
        item["plugin"], item["severity"], item["message"], item["trace"],
    )):
        if (finding["file"], finding["line"], finding["category"]) == (
            location["file"], location["line"], case["category"]
        ):
            matching.append(finding)
        else:
            unexpected.append(finding)

    outcome = None
    if not failures:
        if case["vulnerable"]:
            outcome = "TP" if matching else "FN"
        else:
            outcome = "FP" if matching else "TN"
    return {
        "id": case["id"],
        "category": case["category"],
        "vulnerable": case["vulnerable"],
        "location": location,
        "unsupported_scenario": case["unsupported_scenario"],
        "status": "incomplete" if failures else "completed",
        "outcome": outcome,
        "matched": matching[:1],
        "duplicates": matching[1:],
        "unexpected": unexpected,
        "resolution_warnings": sorted(set(resolution_warnings)),
        "failures": sorted(failures, key=lambda failure: (failure["kind"], failure["message"])),
    }


def metrics(results):
    counts = Counter(result["outcome"] for result in results)
    tp, fp, tn, fn = (counts[key] for key in ("TP", "FP", "TN", "FN"))

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    return {
        "cases": len(results),
        "scored": tp + fp + tn + fn,
        "incomplete": counts[None],
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "fpr": ratio(fp, fp + tn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
    }


def summarize(results):
    categories = sorted({result["category"] for result in results})
    return {
        "global": metrics(results),
        "by_category": {
            category: metrics([result for result in results if result["category"] == category])
            for category in categories
        },
    }
