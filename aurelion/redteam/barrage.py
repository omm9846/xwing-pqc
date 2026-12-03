import argparse
import json
import sys

from .hammer import Campaign


def main(argv=None):
    parser = argparse.ArgumentParser(description="AURELION high-volume hostile barrage")
    parser.add_argument("--seeds", type=int, default=5)
    parser.add_argument("--attacks", type=int, default=220)
    arguments = parser.parse_args(argv)
    results = []
    for seed in range(arguments.seeds):
        campaign = Campaign(seed=seed)
        try:
            campaign.deep_barrage(total=arguments.attacks)
            campaign.adaptive_ml_fuzz(generations=3, population_size=24)
            campaign.random_fuzz(40)
            results.extend(campaign.results)
        finally:
            campaign.close()
    failures = [item for item in results if not item["passed"]]
    report = {
        "total_attacks": len(results),
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "failures": failures[:50],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
