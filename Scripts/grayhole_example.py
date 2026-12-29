"""
grayhole_example.py  --  the worked example of the AODV Attack Framework.

It runs the grayhole attack on one scenario for a set of drop probabilities and
a set of seed pairs, removes the duplicate packets (spec D7, equation 3), writes
one row per flow per run to Results/results.csv, and draws one plot of packet
delivery against the drop probability (spec figure 3).

Delivery of a run = 100 * sum_f (Rf - Df) / sum_f Gf
  Gf = packets generated, Rf = packets received, Df = duplicate packets received
Each run sets NETSIM_ADVANCE_METRIC so Application_Metrics has the duplicate
column. Each point on the plot is the mean of the seed pairs, with its 95%
confidence interval; the small dots are the individual seeds.

A researcher changes only the three lists below.
"""

import os, re, csv, shutil, subprocess, tempfile
import xml.etree.ElementTree as ET
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ------------------------------------------------------------------ settings
HERE      = os.path.dirname(os.path.abspath(__file__))

# NetSim workspace that holds bin_x64 and the scenario folders. Change this to
# your workspace path. The script writes its output beside itself (../Results)
# and runs each case in a temporary folder, so it changes nothing in the
# workspace.
WORKSPACE = r"C:\Users\MIL\Documents\NetSim\Workspaces\Routing_Attacks_in_AODV_v15.1"

EXE       = os.path.join(WORKSPACE, "bin_x64", "NetSimCore.exe")

# License. Change this one value to your own NetSim license. It takes either:
#   * Floating / on-premise server : "5053@192.168.0.4"  (port@host)
#   * Node-locked / Cloud license  : the path to the NetSim bin folder,
#                                    e.g. r"C:\Program Files\NetSim\Standard_v15_1\bin"
LICENSE   = "5053@192.168.0.4"

# The base scenario (the N50 topology). The script rewrites its seed and its
# settings file for each run, so the folder itself is not changed.
BASE_SCENARIO = os.path.join(WORKSPACE, "Normal", "N50 - Normal")

ATTACKER   = 22
DROP_PROBS = [0.0, 0.25, 0.5, 0.75, 1.0]

# Seed pairs for the five runs of each point (the pairs of the spec).
SEEDS = [
    (12345678, 23456789),   # spec "Seed 1"
    (1, 2),
    (2, 3),
    (3, 4),
    (4, 5),
]

RESULTS_DIR = os.path.join(os.path.dirname(HERE), "Results")   # beside the script
WORK_DIR    = os.path.join(tempfile.gettempdir(), "grayhole_example_runs")  # not in the workspace
# ---------------------------------------------------------------------------


def set_seed(config_path, s1, s2):
    txt = open(config_path, encoding="utf-8", errors="ignore").read()
    txt = re.sub(r'<SEED\s+SEED1="\d+"\s+SEED2="\d+"\s*/>',
                 f'<SEED SEED1="{s1}" SEED2="{s2}" />', txt, count=1)
    open(config_path, "w", encoding="utf-8").write(txt)


def write_settings(work, p):
    cs = os.path.join(work, "ConfigSupport")
    os.makedirs(cs, exist_ok=True)
    with open(os.path.join(cs, "AF_Settings.txt"), "w") as f:
        f.write("ATTACK = GRAYHOLE\n")
        f.write(f"ATTACKER = {ATTACKER}\n")
        f.write(f"DROP_PROB = {p}\n")


def run_netsim(work):
    env = dict(os.environ)
    env["NETSIM_ADVANCE_METRIC"] = "1"          # adds the duplicate column
    env["NETSIM_AUTO"] = "1"                     # no keypress prompt at end of a run
    subprocess.run([EXE, "-apppath", os.path.dirname(EXE),
                    "-iopath", work, "-license", LICENSE],
                   capture_output=True, text=True, timeout=600, env=env)


def read_flows(work):
    """Return a list of (app_id, src, dst, G, R, D) for each flow of the run."""
    mx = os.path.join(work, "Metrics.xml")
    if not os.path.exists(mx):
        return None
    root = ET.parse(mx).getroot()
    for tab in root.iter("TABLE"):
        if (tab.get("name") or "").startswith("Application"):
            cols = [th.get("name") for th in tab.findall("TH")]
            ix = lambda name: cols.index(name)
            ci_app, ci_src, ci_dst = ix("Application ID"), ix("Source ID"), ix("Destination ID")
            ci_g,   ci_r,   ci_d   = ix("Packets Generated"), ix("Packets Received"), ix("Duplicate packets received")
            flows = []
            for row in tab.findall("TR"):
                c = [x.get("Value") for x in row.findall("TC")]
                flows.append((c[ci_app], c[ci_src], c[ci_dst],
                              float(c[ci_g]), float(c[ci_r]), float(c[ci_d])))
            return flows
    return None


def ci95_halfwidth(values):
    """95% confidence half-width using the t value for n-1 dof (n small)."""
    n = len(values)
    if n < 2:
        return 0.0
    s = np.std(values, ddof=1)
    t = {1: 12.71, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
         6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}.get(n - 1, 2.0)
    return t * s / np.sqrt(n)


def show_running(idx, total, p, s1, s2):
    """Temporary line while NetSim runs; overwritten by the result line."""
    print(f"\r  [{idx:2d}/{total}] p={p:<4} seed=({s1},{s2})  running NetSim ...        ",
          end="", flush=True)


def show_result(idx, total, p, s1, s2, text):
    """Permanent line: stays on screen so every result is visible."""
    pct = 100 * idx / total
    print(f"\r  [{idx:2d}/{total}] {pct:3.0f}%  p={p:<4} seed=({s1},{s2})  {text:<28}",
          flush=True)


def main():
    if not os.path.exists(EXE):
        raise SystemExit(f"NetSimCore.exe not found at {EXE}")
    os.makedirs(RESULTS_DIR, exist_ok=True)
    if os.path.exists(WORK_DIR):
        shutil.rmtree(WORK_DIR)
    os.makedirs(WORK_DIR)

    rows = []                       # one per flow per run, for results.csv
    delivery = {p: [] for p in DROP_PROBS}   # p -> list of run deliveries

    total = len(DROP_PROBS) * len(SEEDS)
    done = 0
    print(f"NetSim : {EXE}")
    print(f"License: {LICENSE}")
    print(f"Grayhole example: running NetSim {total} times "
          f"({len(DROP_PROBS)} drop probabilities x {len(SEEDS)} seeds).")
    print("NetSim runs in the background with no window; each run is ~100 s of")
    print("simulation and takes a few seconds of real time. Progress:\n")

    for p in DROP_PROBS:
        for (s1, s2) in SEEDS:
            done += 1
            show_running(done, total, p, s1, s2)
            work = os.path.join(WORK_DIR, f"p{p}_s{s1}_{s2}")
            shutil.copytree(BASE_SCENARIO, work)
            set_seed(os.path.join(work, "Configuration.netsim"), s1, s2)
            write_settings(work, p)
            mx = os.path.join(work, "Metrics.xml")
            if os.path.exists(mx):
                os.remove(mx)

            run_netsim(work)
            flows = read_flows(work)
            if not flows:
                show_result(done, total, p, s1, s2, "NO METRICS - check build")
                shutil.rmtree(work)
                continue

            sumG = sumRD = 0.0
            for (app, src, dst, G, R, D) in flows:
                pdr = (R - D) / G if G else 0.0
                rows.append([p, s1, s2, app, src, dst, int(G), int(R), int(D), round(100 * pdr, 2)])
                sumG += G
                sumRD += (R - D)
            run_delivery = 100 * sumRD / sumG if sumG else 0.0
            delivery[p].append(run_delivery)
            show_result(done, total, p, s1, s2, f"delivery = {run_delivery:4.1f}%")
            shutil.rmtree(work)

    print()
    shutil.rmtree(WORK_DIR, ignore_errors=True)

    # ---- results.csv (one row per flow per run) ----
    csv_path = os.path.join(RESULTS_DIR, "results.csv")
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["drop_prob", "seed1", "seed2", "app_id", "src", "dst",
                    "generated", "received", "duplicates", "pdr_percent"])
        w.writerows(rows)

    # ---- summary + plot ----
    xs, means, errs = [], [], []
    print("\n p      mean    95% CI     seeds")
    for p in DROP_PROBS:
        vals = delivery[p]
        if not vals:
            continue
        m = float(np.mean(vals)); e = ci95_halfwidth(vals)
        xs.append(p); means.append(m); errs.append(e)
        print(f" {p:<5} {m:6.1f}  +/-{e:5.1f}   " + " ".join(f"{v:.1f}" for v in vals))

    plt.figure(figsize=(6.2, 4.2))
    for p in DROP_PROBS:                       # individual seeds as small dots
        for v in delivery[p]:
            plt.plot(p, v, "o", color="#9bb8d3", markersize=4, zorder=2)
    plt.errorbar(xs, means, yerr=errs, fmt="-o", color="#1f4e79",
                 capsize=4, linewidth=2, markersize=6, zorder=3,
                 label=f"mean of {len(SEEDS)} seeds, 95% CI")
    plt.xlabel("Drop probability  p")
    plt.ylabel("Packet delivery (%), duplicates removed")
    plt.title("Grayhole: delivery vs drop probability")
    plt.ylim(0, 100)
    plt.xticks(DROP_PROBS)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    png = os.path.join(RESULTS_DIR, "grayhole_delivery_vs_p.png")
    plt.savefig(png, dpi=150)
    print(f"\nWrote {csv_path}")
    print(f"Wrote {png}")


if __name__ == "__main__":
    main()
