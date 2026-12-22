"""Compare KEV mirror-time and declared-release-time reconstructions."""

import datetime as dt
from collections import defaultdict

from vexis.kev_history import build, known_at, known_at_release


TIER_A_START = dt.date(2025, 3, 17)
C_KEV = dt.date(2026, 12, 4)
DELAYS = (0, 1, 2)
UTC = dt.timezone.utc


def main():
    result = build()
    intervals = result["intervals"]
    snapshots = result["snapshots"]

    comparisons = []
    cves_by_cutoff = defaultdict(set)

    for delay in DELAYS:
        last_observation_day = C_KEV - dt.timedelta(days=delay + 1)
        day = TIER_A_START

        while day <= last_observation_day:
            cutoff_day = day + dt.timedelta(days=1 + delay)
            cutoff = dt.datetime.combine(cutoff_day, dt.time.min, tzinfo=UTC)

            mirror = known_at(intervals, cutoff)
            release = known_at_release(snapshots, cutoff)

            release_only = release - mirror
            mirror_only = mirror - release

            row = {
                "delay": delay,
                "observation_day": day,
                "cutoff": cutoff,
                "release_only": release_only,
                "mirror_only": mirror_only,
                "difference": len(release_only) + len(mirror_only),
            }
            comparisons.append(row)

            if release_only or mirror_only:
                cves_by_cutoff[cutoff].update(release_only | mirror_only)

            day += dt.timedelta(days=1)

    disagreements = [r for r in comparisons if r["difference"] > 0]

    print(f"Comparisons: {len(comparisons)}")
    print(f"Cutoffs with disagreement: {len(disagreements)}")
    print(
        "Distinct cutoff instants with disagreement:",
        len(cves_by_cutoff),
    )
    print(
        "Total release-only memberships:",
        sum(len(r["release_only"]) for r in comparisons),
    )
    print(
        "Total mirror-only memberships:",
        sum(len(r["mirror_only"]) for r in comparisons),
    )
    print(
        "Maximum symmetric difference:",
        max((r["difference"] for r in comparisons), default=0),
    )

    print("\nBy delay:")
    for delay in DELAYS:
        rows = [r for r in comparisons if r["delay"] == delay]
        different = [r for r in rows if r["difference"] > 0]

        print(
            f"delay={delay}: "
            f"cutoffs={len(rows)}, "
            f"disagreements={len(different)}, "
            f"release_only={sum(len(r['release_only']) for r in rows)}, "
            f"mirror_only={sum(len(r['mirror_only']) for r in rows)}, "
            f"max_difference={max((r['difference'] for r in rows), default=0)}"
        )

    print("\nDisagreement cutoffs and CVEs:")
    for cutoff in sorted(cves_by_cutoff):
        print(
            cutoff.isoformat(),
            ", ".join(sorted(cves_by_cutoff[cutoff])),
        )

    all_cves = set().union(*cves_by_cutoff.values()) if cves_by_cutoff else set()
    print(f"\nDistinct CVEs involved: {len(all_cves)}")
    for cve in sorted(all_cves):
        print(cve)


if __name__ == "__main__":
    main()
