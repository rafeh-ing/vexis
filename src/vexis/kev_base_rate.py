"""L0_02: KEV positives, eligible population and prevalence per year and horizon.

Label date of a CVE = its final dateAdded. Observation day d (EPSS file d, known at T = d+1 00:00 UTC):
  positives(d, H) = CVEs with dateAdded in [d+1, d+H]
  population(d)   = CVEs scored in EPSS file d minus KEV entries with dateAdded <= d
                    (assumes every KEV CVE is scored by EPSS)
Only days with d + H <= C are used (censoring rule of D-006).

Needs: data/interim/kev_intervals.parquet (python -m vexis.kev_history)
       data/interim/epss_inventory.parquet (vexis.epss_inventory.build)
Run:   python -m vexis.kev_base_rate
"""
import numpy as np
import pandas as pd

from vexis.config import INTERIM, ROOT

C = pd.Timestamp("2026-12-04")  # KEV cutoff: mirror HEAD 3e9ea62, catalogVersion 2026.12.04
HORIZONS = (30, 90)


def main():
    iv = pd.read_parquet(INTERIM / "kev_intervals.parquet")
    inv = pd.read_parquet(INTERIM / "epss_inventory.parquet")
    inv["file_date"] = pd.to_datetime(inv["file_date"])
    ev = (iv.sort_values("present_from").groupby("cve").date_added.last()
            .pipe(pd.to_datetime).sort_values().to_numpy())          # sorted label dates
    rows = []
    for H in HORIZONS:
        d = inv[inv.file_date + pd.Timedelta(days=H) <= C].copy()
        lo = np.searchsorted(ev, d.file_date.to_numpy(), side="right")                        # dateAdded <= d
        hi = np.searchsorted(ev, (d.file_date + pd.Timedelta(days=H)).to_numpy(), side="right")  # dateAdded <= d+H
        d["positives"] = hi - lo
        d["population"] = d.n_rows - lo
        d["prevalence"] = d.positives / d.population
        d["H"], d["year"] = H, d.file_date.dt.year
        rows.append(d[["H", "year", "positives", "population", "prevalence"]])
    out = (pd.concat(rows).groupby(["H", "year"])
             .agg(days=("positives", "size"), mean_pos=("positives", "mean"),
                  mean_pop=("population", "mean"), mean_prev=("prevalence", "mean")))
    out["mean_prev"] = out["mean_prev"].map(lambda x: float(f"{x:.3g}"))
    out[["mean_pos", "mean_pop"]] = out[["mean_pos", "mean_pop"]].round(1)
    print(out.to_string())
    (ROOT / "reports" / "tables").mkdir(parents=True, exist_ok=True)
    out.to_csv(ROOT / "reports" / "tables" / "L0_02_base_rate.csv")


if __name__ == "__main__":
    main()
