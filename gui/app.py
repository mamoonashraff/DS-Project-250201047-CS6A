"""
PhishGuard — Modern Dark-Mode Desktop Dashboard (Smart Hybrid GUI)
Connects live to the compiled pure-C++ PhishGuard engine (phishguard.exe)
for real-time URL scanning, dynamic threat insert/delete, automated 10k-100k
stress benchmarking, and interactive Matplotlib comparison plots.
"""

import csv
import math
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure


ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class PhishGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PhishGuard — Malicious URL & Domain Detection Engine (C++ Core)")
        self.geometry("1180x760")
        self.minsize(1040, 680)

        self.root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.exe_path = os.path.join(self.root_dir, "phishguard.exe")
        self.csv_path = os.path.join(self.root_dir, "benchmarks", "results.csv")

        self.engine_proc = None
        self.engine_lock = threading.Lock()
        self.bench_running = False
        self.chart_canvas = None

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Auto-start C++ engine on launch with 100k dataset
        self.after(200, self.start_engine_async)

    # ------------------------------------------------------------------
    # UI LAYOUT
    # ------------------------------------------------------------------
    def _build_ui(self):
        # Top header bar
        header = ctk.CTkFrame(self, corner_radius=0, fg_color="#111827", height=64)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        title_lbl = ctk.CTkLabel(
            header,
            text="  PhishGuard  |  C++ DSA Detection & Benchmark Engine",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#f9fafb",
        )
        title_lbl.pack(side="left", padx=18)

        controls = ctk.CTkFrame(header, fg_color="transparent")
        controls.pack(side="right", padx=16)

        ctk.CTkLabel(controls, text="Dataset:", font=ctk.CTkFont(size=13)).pack(side="left", padx=(0, 6))
        self.dataset_var = ctk.StringVar(value="100k")
        self.dataset_menu = ctk.CTkOptionMenu(
            controls,
            values=["10k", "25k", "50k", "100k"],
            variable=self.dataset_var,
            width=90,
            command=lambda _: self.start_engine_async(),
        )
        self.dataset_menu.pack(side="left", padx=(0, 12))

        self.status_badge = ctk.CTkLabel(
            controls,
            text=" Starting C++ Engine... ",
            fg_color="#374151",
            corner_radius=8,
            font=ctk.CTkFont(size=12, weight="bold"),
            padx=10,
            pady=4,
        )
        self.status_badge.pack(side="left")

        # Main Tabs
        self.tabs = ctk.CTkTabview(self, corner_radius=10)
        self.tabs.pack(fill="both", expand=True, padx=16, pady=12)

        self.tab_scanner = self.tabs.add("Live URL Scanner")
        self.tab_bench = self.tabs.add("Stress Benchmarks")
        self.tab_charts = self.tabs.add("Empirical Plots")

        self._build_scanner_tab()
        self._build_benchmark_tab()
        self._build_charts_tab()

    # --- TAB 1: LIVE SCANNER ---
    def _build_scanner_tab(self):
        top_box = ctk.CTkFrame(self.tab_scanner, corner_radius=10)
        top_box.pack(fill="x", padx=12, pady=(10, 8))

        ctk.CTkLabel(
            top_box,
            text="Enter any URL or Domain to Scan Across All 3 C++ Data Structures:",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(12, 6))

        search_row = ctk.CTkFrame(top_box, fg_color="transparent")
        search_row.pack(fill="x", padx=14, pady=(0, 10))

        self.url_entry = ctk.CTkEntry(
            search_row,
            placeholder_text="e.g. otp.paypal-login-3330.info  or  https://google.com",
            height=40,
            font=ctk.CTkFont(size=14),
        )
        self.url_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.url_entry.bind("<Return>", lambda _: self.scan_url())

        self.scan_btn = ctk.CTkButton(
            search_row,
            text="Scan URL",
            height=40,
            width=130,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.scan_url,
        )
        self.scan_btn.pack(side="left")

        # Quick demo presets for Viva
        demo_row = ctk.CTkFrame(top_box, fg_color="transparent")
        demo_row.pack(fill="x", padx=14, pady=(0, 12))
        ctk.CTkLabel(demo_row, text="Quick Viva Demos:", text_color="#9ca3af", font=ctk.CTkFont(size=12)).pack(
            side="left", padx=(0, 8)
        )
        for label, sample_url in [
            ("Exact Phishing Hit", "paypal-login-3330.info"),
            ("Subdomain Attack", "otp.secure.paypal-login-3330.info"),
            ("Clean Safe URL", "https://ist.edu.pk/admissions"),
        ]:
            ctk.CTkButton(
                demo_row,
                text=label,
                height=28,
                fg_color="#1f2937",
                hover_color="#374151",
                font=ctk.CTkFont(size=12),
                command=lambda u=sample_url: self._run_demo_url(u),
            ).pack(side="left", padx=4)

        # Verdict Banner
        self.verdict_frame = ctk.CTkFrame(self.tab_scanner, corner_radius=10, fg_color="#1f2937", height=84)
        self.verdict_frame.pack(fill="x", padx=12, pady=6)
        self.verdict_frame.pack_propagate(False)

        self.verdict_title = ctk.CTkLabel(
            self.verdict_frame,
            text="Ready to scan — enter a URL above or click a Quick Viva Demo",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color="#e5e7eb",
        )
        self.verdict_title.pack(anchor="w", padx=16, pady=(14, 2))

        self.verdict_detail = ctk.CTkLabel(
            self.verdict_frame,
            text="All 3 from-scratch C++ structures (Linked List, BST, Chained Hash Table) are queried side-by-side.",
            font=ctk.CTkFont(size=13),
            text_color="#9ca3af",
        )
        self.verdict_detail.pack(anchor="w", padx=16)

        # 3 Side-by-Side Data Structure Cards
        cards_row = ctk.CTkFrame(self.tab_scanner, fg_color="transparent")
        cards_row.pack(fill="both", expand=True, padx=12, pady=8)
        cards_row.grid_columnconfigure((0, 1, 2), weight=1)
        cards_row.grid_rowconfigure(0, weight=1)

        self.card_ll = self._make_ds_card(cards_row, 0, "DS 1: Singly Linked List", "Baseline — O(N)", "#ef4444")
        self.card_bst = self._make_ds_card(cards_row, 1, "DS 2: Binary Search Tree", "Intermediate — O(log N)", "#f59e0b")
        self.card_ht = self._make_ds_card(cards_row, 2, "DS 3: Chained Hash Table", "Optimized — O(1) avg", "#10b981")

        # Dynamic Insert / Delete Bar (Live Viva Modification Test)
        dyn_box = ctk.CTkFrame(self.tab_scanner, corner_radius=10)
        dyn_box.pack(fill="x", padx=12, pady=(4, 8))

        ctk.CTkLabel(
            dyn_box,
            text="Live Blacklist Update (Insert / Delete across all 3 C++ Structures):",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(side="left", padx=14, pady=10)

        self.dyn_entry = ctk.CTkEntry(dyn_box, placeholder_text="e.g. evil-bank-test.xyz", width=260, height=34)
        self.dyn_entry.pack(side="left", padx=6, pady=10)

        ctk.CTkButton(
            dyn_box, text="+ Add Threat", width=115, height=34, fg_color="#059669", hover_color="#047857",
            command=self.insert_threat
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            dyn_box, text="- Delete Threat", width=120, height=34, fg_color="#dc2626", hover_color="#b91c1c",
            command=self.delete_threat
        ).pack(side="left", padx=5)

    def _make_ds_card(self, parent, col, title, subtitle, accent):
        card = ctk.CTkFrame(parent, corner_radius=12, border_width=2, border_color=accent)
        card.grid(row=0, column=col, sticky="nsew", padx=6, pady=4)

        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=16, weight="bold"), text_color=accent).pack(
            anchor="w", padx=16, pady=(14, 2)
        )
        ctk.CTkLabel(card, text=subtitle, font=ctk.CTkFont(size=12), text_color="#9ca3af").pack(
            anchor="w", padx=16, pady=(0, 12)
        )

        latency_lbl = ctk.CTkLabel(card, text="-- us", font=ctk.CTkFont(size=28, weight="bold"), text_color="#f9fafb")
        latency_lbl.pack(anchor="w", padx=16, pady=(6, 4))
        ctk.CTkLabel(card, text="Last Query Latency", font=ctk.CTkFont(size=11), text_color="#9ca3af").pack(
            anchor="w", padx=16, pady=(0, 14)
        )

        stats_lbl = ctk.CTkLabel(
            card,
            text="RAM: -- MB\nBuild: -- ms\nInfo: --",
            justify="left",
            font=ctk.CTkFont(size=13),
            text_color="#d1d5db",
        )
        stats_lbl.pack(anchor="w", padx=16, pady=4)

        return {"latency": latency_lbl, "stats": stats_lbl}

    # --- TAB 2: STRESS BENCHMARKS ---
    def _build_benchmark_tab(self):
        ctrl = ctk.CTkFrame(self.tab_bench, corner_radius=10)
        ctrl.pack(fill="x", padx=12, pady=(10, 8))

        self.run_bench_btn = ctk.CTkButton(
            ctrl,
            text="Run Full C++ Scaling Benchmark (10k -> 100k, 12k Mixed Ops)",
            height=40,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.run_benchmark_async,
        )
        self.run_bench_btn.pack(side="left", padx=14, pady=12)

        ctk.CTkButton(
            ctrl,
            text="Regenerate 300-DPI Report Plots",
            height=40,
            fg_color="#374151",
            hover_color="#4b5563",
            command=self.regenerate_report_plots,
        ).pack(side="left", padx=6, pady=12)

        self.bench_status = ctk.CTkLabel(ctrl, text="Loaded existing benchmarks/results.csv", text_color="#9ca3af")
        self.bench_status.pack(side="right", padx=16)

        self.bench_textbox = ctk.CTkTextbox(
            self.tab_bench,
            font=ctk.CTkFont(family="Consolas", size=12),
            corner_radius=10,
        )
        self.bench_textbox.pack(fill="both", expand=True, padx=12, pady=(4, 10))
        self._load_csv_into_table()

    # --- TAB 3: EMPIRICAL PLOTS ---
    def _build_charts_tab(self):
        bar = ctk.CTkFrame(self.tab_charts, corner_radius=10)
        bar.pack(fill="x", padx=12, pady=(10, 8))

        ctk.CTkLabel(bar, text="Select Chart:", font=ctk.CTkFont(size=13, weight="bold")).pack(
            side="left", padx=(14, 8), pady=10
        )
        self.chart_selector = ctk.CTkSegmentedButton(
            bar,
            values=[
                "Total Latency (Log)",
                "BST vs Hash (Zoom)",
                "100k Ops Breakdown",
                "Peak RAM (MB)",
                "BST Height & Collisions",
            ],
            command=lambda _: self.render_selected_chart(),
        )
        self.chart_selector.set("Total Latency (Log)")
        self.chart_selector.pack(side="left", padx=6, pady=10)

        self.chart_container = ctk.CTkFrame(self.tab_charts, corner_radius=10, fg_color="#0f172a")
        self.chart_container.pack(fill="both", expand=True, padx=12, pady=(4, 10))
        self.render_selected_chart()

    # ------------------------------------------------------------------
    # C++ ENGINE BRIDGE
    # ------------------------------------------------------------------
    def _stop_engine(self):
        with self.engine_lock:
            if self.engine_proc is not None and self.engine_proc.poll() is None:
                try:
                    self.engine_proc.stdin.write("QUIT\n")
                    self.engine_proc.stdin.flush()
                    self.engine_proc.wait(timeout=2)
                except Exception:
                    self.engine_proc.kill()
            self.engine_proc = None

    def start_engine_async(self):
        ds_size = self.dataset_var.get()
        self.status_badge.configure(text=f" Loading {ds_size} URLs... ", fg_color="#b45309")
        threading.Thread(target=self._start_engine_worker, args=(ds_size,), daemon=True).start()

    def _start_engine_worker(self, ds_size):
        self._stop_engine()
        if not os.path.exists(self.exe_path):
            self.after(0, lambda: self.status_badge.configure(text=" phishguard.exe missing! ", fg_color="#dc2626"))
            return

        ds_path = os.path.join(self.root_dir, "data_scripts", f"urls_{ds_size}.csv")
        try:
            proc = subprocess.Popen(
                [self.exe_path, "--gui-server", ds_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                cwd=self.root_dir,
            )
            ready_line = proc.stdout.readline().strip()
            if ready_line.startswith("READY|"):
                with self.engine_lock:
                    self.engine_proc = proc
                self.after(0, lambda: self._apply_engine_stats(ready_line))
            else:
                proc.kill()
                self.after(0, lambda: self.status_badge.configure(text=" Engine Load Failed ", fg_color="#dc2626"))
        except Exception as exc:
            self.after(0, lambda: self.status_badge.configure(text=f" Error: {exc} ", fg_color="#dc2626"))

    def _apply_engine_stats(self, ready_line):
        # READY|size|ll_mb|ll_build|bst_mb|bst_build|bst_h|ht_mb|ht_build|ht_coll|ht_chain|ht_lf
        parts = ready_line.split("|")
        if len(parts) < 12:
            return
        total = int(parts[1])
        self.status_badge.configure(text=f" C++ Engine Ready: {total:,} Domains ", fg_color="#047857")

        self.card_ll["stats"].configure(
            text=f"Peak RAM: {float(parts[2]):.2f} MB\nBuild Time: {float(parts[3]):.2f} ms\nWorst-Case Scan: {total:,} nodes"
        )
        self.card_bst["stats"].configure(
            text=f"Peak RAM: {float(parts[4]):.2f} MB\nBuild Time: {float(parts[5]):.2f} ms\nBST Height: {parts[6]} levels"
        )
        self.card_ht["stats"].configure(
            text=f"Peak RAM: {float(parts[7]):.2f} MB\nBuild Time: {float(parts[8]):.2f} ms\nCollisions: {int(parts[9]):,}  |  Max Chain: {parts[10]}  |  Load: {float(parts[11]):.2f}"
        )

    def _send_engine_cmd(self, cmd_line):
        with self.engine_lock:
            if self.engine_proc is None or self.engine_proc.poll() is not None:
                return None
            self.engine_proc.stdin.write(cmd_line + "\n")
            self.engine_proc.stdin.flush()
            return self.engine_proc.stdout.readline().strip()

    # ------------------------------------------------------------------
    # LIVE ACTIONS
    # ------------------------------------------------------------------
    def _run_demo_url(self, url):
        self.url_entry.delete(0, "end")
        self.url_entry.insert(0, url)
        self.scan_url()

    def scan_url(self):
        raw = self.url_entry.get().strip()
        if not raw:
            return
        resp = self._send_engine_cmd(f"CHECK {raw}")
        if not resp or not resp.startswith("RESULT|"):
            messagebox.showwarning("Engine Busy", "C++ engine is still loading or unavailable.")
            return

        # RESULT|domain|status|matchedParent|cat|score|usLL|usBST|usHT|allAgree
        parts = resp.split("|")
        _, domain, status, matched_parent, cat, score, us_ll, us_bst, us_ht = parts[:9]

        if status == "MALICIOUS_EXACT":
            self.verdict_frame.configure(fg_color="#7f1d1d")
            self.verdict_title.configure(text=f"MALICIOUS (EXACT MATCH):  {domain}", text_color="#fecaca")
            self.verdict_detail.configure(
                text=f"Category: {cat}   |   Threat Score: {score}/100   |   Detected across all 3 C++ structures",
                text_color="#fee2e2",
            )
        elif status == "MALICIOUS_SUBDOMAIN":
            self.verdict_frame.configure(fg_color="#7c2d12")
            self.verdict_title.configure(text=f"MALICIOUS (SUBDOMAIN MATCH):  {domain}", text_color="#fed7aa")
            self.verdict_detail.configure(
                text=f"Blacklisted Parent: {matched_parent}   |   Category: {cat}   |   Threat Score: {score}/100",
                text_color="#ffedd5",
            )
        else:
            self.verdict_frame.configure(fg_color="#064e3b")
            self.verdict_title.configure(text=f"SAFE — NOT IN BLACKLIST:  {domain}", text_color="#a7f3d0")
            self.verdict_detail.configure(
                text="Zero matches found across exact lookup and parent-domain checks.",
                text_color="#d1fae5",
            )

        self.card_ll["latency"].configure(text=f"{float(us_ll):,.1f} us")
        self.card_bst["latency"].configure(text=f"{float(us_bst):,.2f} us")
        self.card_ht["latency"].configure(text=f"{float(us_ht):,.2f} us")

    def insert_threat(self):
        raw = self.dyn_entry.get().strip()
        if not raw:
            return
        resp = self._send_engine_cmd(f"INSERT {raw} manual_threat 95")
        if resp and resp.startswith("INSERTED|"):
            _, domain, added, total = resp.split("|")
            if added == "1":
                self.status_badge.configure(text=f" C++ Engine Ready: {int(total):,} Domains ", fg_color="#047857")
                self._run_demo_url(domain)
            else:
                messagebox.showinfo("Duplicate", f"{domain} is already in the blacklist.")

    def delete_threat(self):
        raw = self.dyn_entry.get().strip()
        if not raw:
            return
        resp = self._send_engine_cmd(f"DELETE {raw}")
        if resp and resp.startswith("DELETED|"):
            _, domain, removed, total = resp.split("|")
            if removed == "1":
                self.status_badge.configure(text=f" C++ Engine Ready: {int(total):,} Domains ", fg_color="#047857")
                self._run_demo_url(domain)
            else:
                messagebox.showinfo("Not Found", f"{domain} was not found in the blacklist.")

    # ------------------------------------------------------------------
    # BENCHMARK TAB ACTIONS
    # ------------------------------------------------------------------
    def _load_csv_into_table(self):
        self.bench_textbox.configure(state="normal")
        self.bench_textbox.delete("1.0", "end")
        if not os.path.exists(self.csv_path):
            self.bench_textbox.insert("end", "No benchmark CSV found yet. Click 'Run Full C++ Scaling Benchmark' above.\n")
            self.bench_textbox.configure(state="disabled")
            return

        header = (
            f"{'N':<8} {'Data Structure':<19} {'Build(ms)':>10} {'Exact(ms)':>11} "
            f"{'Subd(ms)':>10} {'Del(ms)':>9} {'Total(ms)':>11} {'RAM(MB)':>9} {'Extra Info':>24}\n"
        )
        self.bench_textbox.insert("end", "=" * 114 + "\n")
        self.bench_textbox.insert("end", header)
        self.bench_textbox.insert("end", "-" * 114 + "\n")

        with open(self.csv_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            prev_n = None
            for r in reader:
                n = r["dataset_size"]
                if prev_n is not None and n != prev_n:
                    self.bench_textbox.insert("end", "-" * 114 + "\n")
                prev_n = n
                ds = r["data_structure"]
                if ds == "BinarySearchTree":
                    extra = f"Height={r['bst_height']}"
                elif ds == "ChainedHashTable":
                    extra = f"Coll={int(r['hash_collisions']):,}, MaxCh={r['hash_max_chain']}"
                else:
                    extra = "O(N) Baseline"

                line = (
                    f"{int(n):<8,} {ds:<19} {float(r['build_ms']):>10.2f} {float(r['exact_lookup_ms']):>11.2f} "
                    f"{float(r['subdomain_lookup_ms']):>10.2f} {float(r['delete_ms']):>9.2f} "
                    f"{float(r['mixed_total_ms']):>11.2f} {float(r['peak_ram_mb']):>9.2f} {extra:>24}\n"
                )
                self.bench_textbox.insert("end", line)

        self.bench_textbox.insert("end", "=" * 114 + "\n")
        self.bench_textbox.configure(state="disabled")

    def run_benchmark_async(self):
        if self.bench_running:
            return
        self.bench_running = True
        self.run_bench_btn.configure(state="disabled", text="Running C++ Benchmarks (Please wait ~45s)...")
        self.bench_status.configure(text="Running phishguard.exe --benchmark...", text_color="#f59e0b")
        threading.Thread(target=self._run_benchmark_worker, daemon=True).start()

    def _run_benchmark_worker(self):
        try:
            proc = subprocess.run(
                [self.exe_path, "--benchmark", self.root_dir],
                capture_output=True,
                text=True,
                cwd=self.root_dir,
            )
            ok = proc.returncode == 0
        except Exception:
            ok = False

        def done():
            self.bench_running = False
            self.run_bench_btn.configure(
                state="normal", text="Run Full C++ Scaling Benchmark (10k -> 100k, 12k Mixed Ops)"
            )
            if ok:
                self.bench_status.configure(text="Benchmark Complete! Saved benchmarks/results.csv", text_color="#10b981")
                self._load_csv_into_table()
                self.render_selected_chart()
            else:
                self.bench_status.configure(text="Benchmark failed — check phishguard.exe", text_color="#ef4444")

        self.after(0, done)

    def regenerate_report_plots(self):
        script = os.path.join(self.root_dir, "benchmarks", "plot_results.py")
        py_exe = os.path.join(self.root_dir, ".venv", "Scripts", "python.exe")
        if not os.path.exists(py_exe):
            py_exe = "python"
        res = subprocess.run([py_exe, script], capture_output=True, text=True, cwd=self.root_dir)
        if res.returncode == 0:
            messagebox.showinfo("Plots Saved", "4 high-resolution (300 DPI) plots saved inside report/ folder!")
        else:
            messagebox.showerror("Plot Error", res.stderr or "Failed to generate plots.")

    # ------------------------------------------------------------------
    # EMBEDDED MATPLOTLIB CHARTS
    # ------------------------------------------------------------------
    def _read_chart_data(self):
        if not os.path.exists(self.csv_path):
            return None
        data = {"SinglyLinkedList": [], "BinarySearchTree": [], "ChainedHashTable": []}
        with open(self.csv_path, "r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                ds = r["data_structure"]
                if ds in data:
                    data[ds].append({
                        "N": int(r["dataset_size"]),
                        "build_ms": float(r["build_ms"]),
                        "exact_ms": float(r["exact_lookup_ms"]),
                        "sub_ms": float(r["subdomain_lookup_ms"]),
                        "del_ms": float(r["delete_ms"]),
                        "total_ms": float(r["mixed_total_ms"]),
                        "ram_mb": float(r["peak_ram_mb"]),
                        "bst_height": int(r["bst_height"]),
                        "collisions": int(r["hash_collisions"]),
                        "max_chain": int(r["hash_max_chain"]),
                    })
        return data

    def render_selected_chart(self):
        if self.chart_canvas is not None:
            self.chart_canvas.get_tk_widget().destroy()
            self.chart_canvas = None

        data = self._read_chart_data()
        if not data or not data["ChainedHashTable"]:
            return

        choice = self.chart_selector.get()
        fig = Figure(figsize=(9.5, 4.8), dpi=100, facecolor="#0f172a")
        colors = {"SinglyLinkedList": "#ef4444", "BinarySearchTree": "#f59e0b", "ChainedHashTable": "#10b981"}

        def dark_ax(ax, title, xl, yl):
            ax.set_facecolor("#1e293b")
            ax.set_title(title, color="#f8fafc", fontsize=12, fontweight="bold", pad=10)
            ax.set_xlabel(xl, color="#cbd5e1", fontsize=10)
            ax.set_ylabel(yl, color="#cbd5e1", fontsize=10)
            ax.tick_params(colors="#cbd5e1")
            ax.grid(True, linestyle="--", alpha=0.25, color="#94a3b8")
            for spine in ax.spines.values():
                spine.set_color("#334155")

        if choice == "Total Latency (Log)":
            ax = fig.add_subplot(111)
            for ds, rows in data.items():
                ax.plot([r["N"] / 1000 for r in rows], [r["total_ms"] for r in rows],
                        marker="o", linewidth=2.4, color=colors[ds], label=ds)
            ax.set_yscale("log")
            dark_ax(ax, "Total 12,000 Mixed Ops Execution Time vs. N (Log Scale)",
                    "Dataset Size N (Thousands)", "Execution Time (ms, log scale)")
            ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc")

        elif choice == "BST vs Hash (Zoom)":
            ax = fig.add_subplot(111)
            for ds in ["BinarySearchTree", "ChainedHashTable"]:
                rows = data[ds]
                ax.plot([r["N"] / 1000 for r in rows], [r["total_ms"] for r in rows],
                        marker="s", linewidth=2.4, color=colors[ds], label=ds)
            dark_ax(ax, "BST vs. Chained Hash Table — Zoomed Linear Scale",
                    "Dataset Size N (Thousands)", "Execution Time (ms)")
            ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc")

        elif choice == "100k Ops Breakdown":
            ax = fig.add_subplot(111)
            ops = ["Build (100k)", "Exact (8k)", "Subdomain (2k)", "Delete (1k)"]
            keys = ["build_ms", "exact_ms", "sub_ms", "del_ms"]
            xs = list(range(len(ops)))
            w = 0.25
            for idx, ds in enumerate(["SinglyLinkedList", "BinarySearchTree", "ChainedHashTable"]):
                vals = [data[ds][-1][k] for k in keys]
                ax.bar([x + (idx - 1) * w for x in xs], vals, width=w, color=colors[ds], label=ds)
            ax.set_yscale("log")
            ax.set_xticks(xs)
            ax.set_xticklabels(ops)
            dark_ax(ax, "Operation-Level Timing Breakdown at N = 100,000 (Log Scale)",
                    "Operation", "Time (ms, log scale)")
            ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc")

        elif choice == "Peak RAM (MB)":
            ax = fig.add_subplot(111)
            for ds, rows in data.items():
                ax.plot([r["N"] / 1000 for r in rows], [r["ram_mb"] for r in rows],
                        marker="o", linewidth=2.4, color=colors[ds], label=ds)
            dark_ax(ax, "Peak Memory Footprint vs. Dataset Size (MB)",
                    "Dataset Size N (Thousands)", "Peak RAM (MB)")
            ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc")

        else:
            ax1 = fig.add_subplot(121)
            bst_rows = data["BinarySearchTree"]
            ns = [r["N"] / 1000 for r in bst_rows]
            ax1.plot(ns, [r["bst_height"] for r in bst_rows], marker="o", linewidth=2.2, color="#f59e0b", label="BST Height")
            ax1.plot(ns, [math.log2(r["N"]) for r in bst_rows], linestyle="--", color="#38bdf8", label="Ideal log2(N)")
            dark_ax(ax1, "BST Height Scaling", "Dataset Size N (k)", "Height (Levels)")
            ax1.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc", fontsize=8)

            ax2 = fig.add_subplot(122)
            ht_rows = data["ChainedHashTable"]
            ax2.bar([r["N"] / 1000 for r in ht_rows], [r["collisions"] for r in ht_rows],
                    width=8.5, color="#10b981", label="Hash Collisions")
            dark_ax(ax2, "Chained Hash Table Collisions", "Dataset Size N (k)", "Total Collisions")
            ax2.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#f8fafc", fontsize=8)

        fig.tight_layout()
        self.chart_canvas = FigureCanvasTkAgg(fig, master=self.chart_container)
        self.chart_canvas.draw()
        self.chart_canvas.get_tk_widget().pack(fill="both", expand=True, padx=8, pady=8)

    def _on_close(self):
        self._stop_engine()
        self.destroy()


if __name__ == "__main__":
    app = PhishGuardApp()
    app.mainloop()
