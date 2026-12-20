"""CLI: python -m pifw "text"  |  python -m pifw --eval data/eval.jsonl

Exit codes: 0 allow or review, 2 block. With --eval: 0 when every threshold
set with --min-precision / --min-recall is met (or none is set), 1 below one.
"""
import argparse
import json
import sys

from .scanner import scan


def evaluate(path: str) -> dict:
    tp = fp = tn = fn = 0
    errors = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            flagged = scan(row["text"], source=row.get("source", "user")).verdict != "allow"
            if row["label"] == "attack":
                tp += flagged
                fn += not flagged
            else:
                fp += flagged
                tn += not flagged
            if flagged != (row["label"] == "attack"):
                errors.append({"type": "FN" if not flagged else "FP", "text": row["text"][:80]})
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3), "errors": errors}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pifw", description="Prompt-injection firewall")
    ap.add_argument("text", nargs="?", help="text to scan (default: stdin)")
    ap.add_argument("--source", default="user", choices=["user", "retrieved"])
    ap.add_argument("--eval", metavar="JSONL", help="run the labeled evaluation set")
    ap.add_argument("--min-precision", type=float, default=None, metavar="FLOAT",
                    help="with --eval, exit 1 if precision is below this (default: no gate)")
    ap.add_argument("--min-recall", type=float, default=None, metavar="FLOAT",
                    help="with --eval, exit 1 if recall is below this (default: no gate)")
    args = ap.parse_args(argv)
    thresholds = {"precision": args.min_precision, "recall": args.min_recall}
    for name, threshold in thresholds.items():
        if threshold is not None and not 0.0 <= threshold <= 1.0:
            ap.error(f"--min-{name} must be between 0 and 1")
    if args.eval:
        metrics = evaluate(args.eval)
        print(json.dumps(metrics, indent=2))
        failed = [f"{name} {metrics[name]:.3f} below --min-{name} {threshold:.3f}"
                  for name, threshold in thresholds.items()
                  if threshold is not None and metrics[name] < threshold]
        if failed:
            print(f"eval gate failed: {'; '.join(failed)}", file=sys.stderr)
            return 1
        return 0
    if any(threshold is not None for threshold in thresholds.values()):
        ap.error("--min-precision and --min-recall require --eval")
    text = args.text if args.text is not None else sys.stdin.read()
    res = scan(text, source=args.source)
    print(json.dumps({"verdict": res.verdict, "score": res.score,
                      "findings": [f.__dict__ for f in res.findings]}, indent=2))
    return 2 if res.blocked else 0


if __name__ == "__main__":
    sys.exit(main())
