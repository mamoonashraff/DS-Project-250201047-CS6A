"""
PhishGuard — Empirical Benchmark Plot Generator
Reads benchmarks/results.csv and exports 4 publication-quality 300-DPI plots
into report/ for the technical report and presentation.
"""

import csv
import math
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


COLORS = {
    "SinglyLinkedList": "#e74c3c",   # Red (Slow baseline)
    "BinarySearchTree": "#f39c12",   # Amber (Intermediate)
    "ChainedHashTable": "#2ecc71",   # Green (Fast optimized)
}

LABELS = {
    "SinglyLinkedList": "Singly Linked List — O(N)",
    "BinarySearchTree": "Binary Search Tree — O(log N)",
    "ChainedHashTable": "Chained Hash Table — O(1)",
}


def load_results(csv_path: str):
    data = {ds: [] for ds in COLORS}
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ds = row["data_structure"]
            if ds in data:
                data[ds].append({
                    "N": int(row["dataset_size"]),
                    "build_ms": float(row["build_ms"]),
                    "exact_ms": float(row["exact_lookup_ms"]),
                    "sub_ms": float(row["subdomain_lookup_ms"]),
                    "ins_ms": float(row["dynamic_insert_ms"]),
                    "del_ms": float(row["delete_ms"]),
                    "total_ms": float(row["mixed_total_ms"]),
                    "ram_mb": float(row["peak_ram_mb"]),
                    "bst_height": int(row["bst_height"]),
                    "collisions": int(row["hash_collisions"]),
                    "max_chain": int(row["hash_max_chain"]),
                    "load_factor": float(row["hash_load_factor"]),
                })
    for ds in data:
        data[ds].sort(key=lambda r: r["N"])
    return data


def style_axes(ax, title, xlabel, ylabel):
    ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
    ax.set_xlabel(xlabel, fontsize=10)
    ax.set_ylabel(ylabel, fontsize=10)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def plot_1_total_latency(data, out_dir):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))

    # Left: All 3 structures (Log scale)
    for ds in ["SinglyLinkedList", "BinarySearchTree", "ChainedHashTable"]:
        ns = [r["N"] / 1000 for r in data[ds]]
        ys = [r["total_ms"] for r in data[ds]]
        ax1.plot(ns, ys, marker="o", linewidth=2.2, color=COLORS[ds], label=LABELS[ds])
        ax1.annotate(f"{ys[-1]:,.1f} ms", (ns[-1], ys[-1]),
                     textcoords="offset points", xytext=(-48, 8 if ds != "ChainedHashTable" else -14),
                     fontsize=8.5, fontweight="bold", color=COLORS[ds])

    ax1.set_yscale("log")
    ax1.set_ylim(2.0, 95000)
    style_axes(ax1, "Total Mixed Ops Latency (Log Scale)", "Dataset Size N (Thousands)", "Execution Time (ms, log scale)")
    ax1.legend(fontsize=8.5, frameon=True)

    # Right: BST vs Chained Hash Table (Linear zoom)
    for ds in ["BinarySearchTree", "ChainedHashTable"]:
        ns = [r["N"] / 1000 for r in data[ds]]
        ys = [r["total_ms"] for r in data[ds]]
        ax2.plot(ns, ys, marker="s", linewidth=2.2, color=COLORS[ds], label=LABELS[ds])
        for x, y in zip(ns, ys):
            ax2.annotate(f"{y:.1f}", (x, y), textcoords="offset points", xytext=(0, 7),
                         ha="center", fontsize=8.5, color=COLORS[ds])

    style_axes(ax2, "BST vs. Chained Hash Table (Zoomed Linear)", "Dataset Size N (Thousands)", "Execution Time (ms)")
    ax2.set_ylim(0, max(r["total_ms"] for r in data["BinarySearchTree"]) * 1.25)
    ax2.legend(fontsize=8.5, frameon=True)

    plt.tight_layout()
    out_path = os.path.join(out_dir, "plot_1_total_latency.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"  -> Saved {out_path}")


def plot_2_operation_breakdown(data, out_dir):
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    ops = ["Build (100k)", "Exact Lookup (8k)", "Subdomain (2k)", "Delete (1k)"]
    keys = ["build_ms", "exact_ms", "sub_ms", "del_ms"]

    x_positions = list(range(len(ops)))
    width = 0.26

    for idx, ds in enumerate(["SinglyLinkedList", "BinarySearchTree", "ChainedHashTable"]):
        row_100k = data[ds][-1]
        vals = [row_100k[k] for k in keys]
        offset = (idx - 1) * width
        bars = ax.bar([x + offset for x in x_positions], vals, width=width,
                      color=COLORS[ds], label=LABELS[ds], edgecolor="white", linewidth=0.5)
        for bar, v in zip(bars, vals):
            label = f"{v:,.0f}" if v >= 100 else f"{v:.1f}"
            ax.text(bar.get_x() + bar.get_width() / 2, v * 1.12, label,
                    ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    ax.set_yscale("log")
    ax.set_xticks(x_positions)
    ax.set_xticklabels(ops, fontsize=9.5)
    style_axes(ax, "Operation-Level Breakdown at N = 100,000 URLs (Log Scale)",
               "Operation Type", "Execution Time (ms, log scale)")
    ax.set_ylim(0.2, max(data["SinglyLinkedList"][-1]["exact_ms"] * 3.0, 1000))
    ax.legend(fontsize=8.5, loc="upper right")

    plt.tight_layout()
    out_path = os.path.join(out_dir, "plot_2_operation_breakdown.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"  -> Saved {out_path}")


def plot_3_memory_footprint(data, out_dir):
    fig, ax = plt.subplots(figsize=(8.5, 4.6))

    for ds in ["SinglyLinkedList", "BinarySearchTree", "ChainedHashTable"]:
        ns = [r["N"] / 1000 for r in data[ds]]
        ys = [r["ram_mb"] for r in data[ds]]
        ax.plot(ns, ys, marker="o", linewidth=2.2, color=COLORS[ds], label=LABELS[ds])
        ax.annotate(f"{ys[-1]:.2f} MB", (ns[-1], ys[-1]),
                    textcoords="offset points", xytext=(8, -3),
                    fontsize=8.8, fontweight="bold", color=COLORS[ds])

    ax.set_xlim(5, 114)
    style_axes(ax, "Peak Memory Footprint vs. Dataset Size (Time-Space Trade-Off)",
               "Dataset Size N (Thousands)", "Peak RAM Usage (MB)")
    ax.legend(fontsize=8.8, loc="upper left")

    plt.tight_layout()
    out_path = os.path.join(out_dir, "plot_3_memory_footprint.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"  -> Saved {out_path}")


def plot_4_structural_metrics(data, out_dir):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6))

    # Left: BST Height vs ideal log2(N)
    bst_rows = data["BinarySearchTree"]
    ns = [r["N"] / 1000 for r in bst_rows]
    heights = [r["bst_height"] for r in bst_rows]
    ideal_log = [math.log2(r["N"]) for r in bst_rows]

    ax1.plot(ns, heights, marker="o", linewidth=2.2, color="#f39c12", label="Measured BST Height")
    ax1.plot(ns, ideal_log, marker="^", linestyle="--", linewidth=1.8, color="#3498db", label="Ideal Balanced log2(N)")
    for x, y in zip(ns, heights):
        ax1.annotate(f"{y}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8.5)
    style_axes(ax1, "BST Height Scaling vs. Ideal log2(N)", "Dataset Size N (Thousands)", "Tree Height (Levels)")
    ax1.set_ylim(0, max(heights) * 1.25)
    ax1.legend(fontsize=8.5)

    # Right: Chained Hash Table Collisions & Max Chain
    ht_rows = data["ChainedHashTable"]
    ns_h = [r["N"] / 1000 for r in ht_rows]
    colls = [r["collisions"] for r in ht_rows]
    chains = [r["max_chain"] for r in ht_rows]

    bars = ax2.bar(ns_h, colls, width=8.5, color="#2ecc71", alpha=0.8, label="Total Collisions")
    for bar, c, ch in zip(bars, colls, chains):
        ax2.text(bar.get_x() + bar.get_width() / 2, c + max(colls) * 0.03,
                 f"{c:,}\n(max={ch})", ha="center", va="bottom", fontsize=8, fontweight="bold")
    style_axes(ax2, "Chained Hash Table Collisions & Max Chain Length",
               "Dataset Size N (Thousands)", "Total Collisions (entries)")
    ax2.set_ylim(0, max(colls) * 1.25)
    ax2.legend(fontsize=8.5, loc="upper left")

    plt.tight_layout()
    out_path = os.path.join(out_dir, "plot_4_structural_metrics.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"  -> Saved {out_path}")


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    root_dir = os.path.dirname(script_dir)
    csv_path = os.path.join(script_dir, "results.csv")
    report_dir = os.path.join(root_dir, "report")
    os.makedirs(report_dir, exist_ok=True)

    if not os.path.exists(csv_path):
        print(f"[Error] {csv_path} not found. Run phishguard.exe --benchmark first.")
        return

    print(f"[PhishGuard] Generating empirical plots from {csv_path}...")
    data = load_results(csv_path)
    plot_1_total_latency(data, report_dir)
    plot_2_operation_breakdown(data, report_dir)
    plot_3_memory_footprint(data, report_dir)
    plot_4_structural_metrics(data, report_dir)
    print("[PhishGuard] All 4 benchmark plots generated successfully!")


if __name__ == "__main__":
    main()
