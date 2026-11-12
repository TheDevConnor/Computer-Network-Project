"""
analysis.py - Network analysis module.

* StatsCollector  - thread-safe in-memory store (list of dicts) that is
                    flushed to a CSV file in the background.  The server
                    creates and starts it at start-up; it records the
                    server's own measurements AND the measurements that
                    clients report back.  Each client also keeps its own
                    local CSV.
* text_summary()  - quick console summary (no third-party packages).
* build_report()  - offline analysis: summary tables + PNG charts for the
                    report.  Needs pandas and matplotlib.

Offline use:
    python analysis.py report network_stats.csv --out analysis_output

Metrics stored per operation:
    upload / download data rate (MB/s), transfer time (duration_s),
    system response time (response_time_s = time from command sent/received
    until the first reply), bytes, status, and the number of clients that
    were connected at that moment (active_clients, for load analysis).
"""

import argparse
import csv
import os
import sys
import threading
import time
from collections import defaultdict

from common import MB, file_category

FIELDS = ["timestamp", "side", "host", "user", "operation", "filename",
          "bytes", "duration_s", "rate_MBps", "response_time_s", "status",
          "active_clients", "extra"]


class StatsCollector:
    def __init__(self, csv_path="network_stats.csv", flush_interval=5.0):
        self.csv_path = csv_path
        self.flush_interval = flush_interval
        self.rows = []                      # the "data store" (list of dicts)
        self._written = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="stats-flusher")
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self.flush()

    def _loop(self):
        while not self._stop.wait(self.flush_interval):
            self.flush()

    def record(self, **fields):
        row = {k: fields.get(k, "") for k in FIELDS}
        if not row["timestamp"]:
            row["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            nbytes, dur = float(row["bytes"] or 0), float(row["duration_s"] or 0)
            if nbytes > 0 and dur > 0:
                row["rate_MBps"] = round(nbytes / MB / dur, 3)
        except (TypeError, ValueError):
            pass
        with self._lock:
            self.rows.append(row)
        return row

    def add_client_record(self, rec, user, host, active_clients=""):
        """Store a record that a client reported to the server."""
        if not isinstance(rec, dict):
            return
        clean = {k: rec.get(k, "") for k in FIELDS}
        clean.update(side="client", user=user, host=host,
                     active_clients=active_clients,
                     timestamp=time.strftime("%Y-%m-%d %H:%M:%S"))
        # keep only simple scalar values (never trust remote data blindly)
        for k, v in clean.items():
            if not isinstance(v, (str, int, float)):
                clean[k] = ""
        try:
            nb, du = float(clean["bytes"] or 0), float(clean["duration_s"] or 0)
            if nb > 0 and du > 0:
                clean["rate_MBps"] = round(nb / MB / du, 3)
        except (TypeError, ValueError):
            pass
        with self._lock:
            self.rows.append(clean)

    def flush(self):
        with self._lock:
            new = self.rows[self._written:]
            self._written = len(self.rows)
        if not new:
            return
        need_header = (not os.path.exists(self.csv_path)
                       or os.path.getsize(self.csv_path) == 0)
        with open(self.csv_path, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            if need_header:
                w.writeheader()
            w.writerows(new)


def text_summary(rows):
    """Plain-Python summary grouped by (side, operation)."""
    if not rows:
        return "No statistics recorded."
    groups = defaultdict(list)
    for r in rows:
        groups[(r["side"], r["operation"])].append(r)
    lines = [f"{'side':<7}{'operation':<11}{'count':>6}{'ok':>5}"
             f"{'total MB':>10}{'avg MB/s':>10}{'avg resp ms':>13}"]
    for (side, op), rs in sorted(groups.items()):
        ok = [r for r in rs if r["status"] == "ok"]
        mb = sum(float(r["bytes"] or 0) for r in ok) / MB
        rates = [float(r["rate_MBps"]) for r in ok if r["rate_MBps"] != ""]
        resp = [float(r["response_time_s"]) for r in ok
                if r["response_time_s"] != ""]
        avg_rate = f"{sum(rates) / len(rates):.2f}" if rates else "-"
        avg_resp = f"{1000 * sum(resp) / len(resp):.1f}" if resp else "-"
        lines.append(f"{side:<7}{op:<11}{len(rs):>6}{len(ok):>5}"
                     f"{mb:>10.1f}{avg_rate:>10}{avg_resp:>13}")
    return "\n".join(lines)

def build_report(csv_path, out_dir):
    try:
        import pandas as pd
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        sys.exit("The report needs:  pip install pandas matplotlib")

    df = pd.read_csv(csv_path)
    for col in ("bytes", "duration_s", "rate_MBps", "response_time_s",
                "active_clients"):
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["category"] = df["filename"].fillna("").astype(str).map(file_category)
    df["size_MB"] = df["bytes"] / MB
    os.makedirs(out_dir, exist_ok=True)

    ok = df[df["status"] == "ok"]
    xfer = ok[ok["operation"].isin(["upload", "download"]) & (ok["bytes"] > 0)]

    summary = ok.groupby(["side", "operation"]).agg(
        count=("operation", "size"),
        avg_response_s=("response_time_s", "mean"),
        avg_duration_s=("duration_s", "mean"),
        avg_rate_MBps=("rate_MBps", "mean"),
        total_MB=("size_MB", "sum")).round(3)
    summary.to_csv(os.path.join(out_dir, "summary_by_operation.csv"))
    print("\n=== Summary by side / operation ===")
    print(summary.to_string())

    if not xfer.empty:
        by_cat = xfer.groupby(["side", "operation", "category"]).agg(
            transfers=("bytes", "size"), avg_MB=("size_MB", "mean"),
            avg_time_s=("duration_s", "mean"),
            avg_rate_MBps=("rate_MBps", "mean"),
            max_rate_MBps=("rate_MBps", "max")).round(3)
        by_cat.to_csv(os.path.join(out_dir, "summary_by_file_type.csv"))
        print("\n=== Transfers by file type ===")
        print(by_cat.to_string())

    def save(fig, name):
        path = os.path.join(out_dir, name)
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        print("saved", path)

    if not xfer.empty:
        # 1. average rate by file type
        pv = xfer.pivot_table(index="category", columns=["side", "operation"],
                              values="rate_MBps", aggfunc="mean")
        ax = pv.plot(kind="bar", figsize=(8, 5))
        ax.set_ylabel("Average data rate (MB/s)")
        ax.set_xlabel("File type")
        ax.set_title("Data rate by file type, side and operation")
        save(ax.figure, "fig1_rate_by_file_type.png")

        # 2. transfer time vs size
        fig, ax = plt.subplots(figsize=(8, 5))
        cl = xfer[xfer["side"] == "client"]
        for op in ("upload", "download"):
            sub = cl[cl["operation"] == op]
            if not sub.empty:
                ax.scatter(sub["size_MB"], sub["duration_s"], label=op)
        ax.set_xlabel("File size (MB)")
        ax.set_ylabel("Transfer time (s)")
        ax.set_title("Transfer time vs file size (client measurements)")
        ax.legend()
        save(fig, "fig2_time_vs_size.png")

        # 4. data rate vs concurrent clients (load)
        srv = xfer[(xfer["side"] == "server") & xfer["active_clients"].notna()]
        if not srv.empty:
            pv = srv.pivot_table(index="active_clients", columns="operation",
                                 values="rate_MBps", aggfunc="mean")
            ax = pv.plot(marker="o", figsize=(8, 5))
            ax.set_xlabel("Connected clients")
            ax.set_ylabel("Average data rate per transfer (MB/s)")
            ax.set_title("Effect of load on per-transfer data rate")
            save(ax.figure, "fig4_rate_vs_clients.png")

    # 3. response time per operation
    if not ok.empty:
        rt = (ok.groupby(["operation", "side"])["response_time_s"].mean()
              .mul(1000).unstack())
        ax = rt.plot(kind="bar", figsize=(8, 5))
        ax.set_ylabel("Average response time (ms)")
        ax.set_title("System response time by operation")
        save(ax.figure, "fig3_response_time.png")


def main():
    ap = argparse.ArgumentParser(description="Offline network analysis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("report", help="build tables and charts from a CSV")
    rp.add_argument("csv")
    rp.add_argument("--out", default="analysis_output")
    sm = sub.add_parser("summary", help="quick text summary of a CSV")
    sm.add_argument("csv")
    args = ap.parse_args()
    if args.cmd == "report":
        build_report(args.csv, args.out)
    else:
        with open(args.csv, newline="", encoding="utf-8") as f:
            print(text_summary(list(csv.DictReader(f))))


if __name__ == "__main__":
    main()
