# PhishGuard: Large-Scale Malicious URL & Phishing Domain Detection Engine

> **Student:** Mamoon Ashraf (`250201047`) — Section `CS6A`  
> **Instructor:** Hashim Ayub

---

## 1. Problem Statement & Dataset Scale
**PhishGuard** is a malicious URL and phishing domain detection engine built to empirically benchmark three distinct, **from-scratch C++ data structures** under identical workloads across **100,000+ realistic phishing and benign URL/domain records** (`N = 10,000`, `25,000`, `50,000`, `100,000`).

Each data structure supports the exact same operational suite:
- **Bulk Ingestion & Dynamic Insert** — adding known phishing domains (`domain`, `category`, `threatScore`)
- **Exact URL / Domain Lookup** — checking whether a normalized domain exists in the blacklist
- **Subdomain Threat Match** — detecting unseen subdomains of blacklisted parent domains (e.g., `otp.secure.paypal-login-3330.info` matches blacklisted parent `paypal-login-3330.info` without false suffix matches like `fakepaypal-login-3330.info`)
- **Dynamic Delete** — removing remediated domains while maintaining structural integrity and memory safety

Every benchmark runs **12,000 mixed operations** (`4,000` malicious exact lookups, `4,000` clean benign lookups, `2,000` unseen subdomain lookups, `1,000` dynamic inserts, and `1,000` deletes) across all 4 scaling sizes.

---

## 2. Data Structures Compared (From Scratch in C++)
All core structures use raw pointers (`Node*`) and manual memory allocation (`new` / `delete`) with **zero STL containers** inside the data structure implementations:

| Tier | Data Structure | File | Insert | Search (Avg / Worst) | Delete (Avg / Worst) | Space |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **DS 1 (Baseline)** | Singly Linked List | `src/linked_list.h` | `O(1)` | `O(N)` / `O(N)` | `O(N)` / `O(N)` | `O(N)` |
| **DS 2 (Intermediate)** | Binary Search Tree (BST) | `src/bst.h` | `O(log N)` avg / `O(N)` worst | `O(log N)` / `O(N)` | `O(log N)` / `O(N)` | `O(N)` |
| **DS 3 (Optimized)** | Chained Hash Table (`djb2` + auto-rehash) | `src/hash_table.h` | `O(1)` amortized | `O(1)` / `O(N)` | `O(1)` / `O(N)` | `O(N + M)` |

---

## 3. Repository Structure
```text
DS-Project-250201047-CS6A/
├── src/
│   ├── linked_list.h       # DS 1: Singly Linked List (O(N) baseline)
│   ├── bst.h               # DS 2: Iterative BST with 3-case deletion & height
│   ├── hash_table.h        # DS 3: Separate Chaining Hash Table (djb2, auto-rehash)
│   └── main.cpp            # Unit tests, scaling benchmark runner, CLI & GUI bridge
├── data_scripts/
│   ├── generate_dataset.py # Deterministic 100,000+ URL & 12,000 mixed query generator
│   └── sample_urls.csv     # 100-record sample dataset (large CSVs excluded via .gitignore)
├── benchmarks/
│   ├── results.csv         # Exported timing, RAM, BST height, and hash collision logs
│   └── plot_results.py     # 300-DPI Matplotlib comparison chart generator
├── gui/
│   └── app.py              # Dark-mode CustomTkinter GUI wrapping compiled C++ engine
├── report/
│   ├── plot_1_total_latency.png
│   ├── plot_2_operation_breakdown.png
│   ├── plot_3_memory_footprint.png
│   └── plot_4_structural_metrics.png
├── requirements.txt
├── .gitignore
└── README.md
```

---

## 4. Build & Run Instructions

### Prerequisites
- **C++17 Compiler:** `g++` (MinGW-w64 / GCC 13+ tested on Windows 10 Pro)
- **Python 3.10+:** For dataset generation, plotting, and the desktop GUI

### Step 1 — Generate Scaling Datasets (`10k, 25k, 50k, 100k` + `12k` Queries)
```powershell
python data_scripts/generate_dataset.py
```

### Step 2 — Compile the Pure C++ Engine
```powershell
g++ -std=c++17 -Wall -Wextra -O2 src/main.cpp -o phishguard.exe
```

### Step 3 — Run Unit Tests, CLI Scanner, or Full Benchmarks
```powershell
# Verify all 3 data structures (edge cases, subdomain matching, deletion)
.\phishguard.exe --test

# Run automated 10k -> 100k scaling benchmarks & export benchmarks/results.csv
.\phishguard.exe --benchmark

# Launch interactive CLI menu (self-test, live URL scanner, benchmark)
.\phishguard.exe
```

### Step 4 — Set Up Python Virtual Environment, Generate Plots & Launch GUI
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# Regenerate 300-DPI plots in report/
.\.venv\Scripts\python.exe benchmarks/plot_results.py

# Launch Dark-Mode Desktop Dashboard (backed live by phishguard.exe)
.\.venv\Scripts\python.exe gui/app.py
```

---

## 5. Empirical Benchmark Summary
Tested on **Intel Core i7-6600U @ 2.60GHz, 12 GB RAM, Windows 10 Pro, `g++ 13.1.0 (-std=c++17 -O2)`**:

| `N` (URLs) | Data Structure | Build (ms) | Exact Lookup (ms) | Subdomain (ms) | Delete (ms) | **12k Total (ms)** | **Peak RAM (MB)** | Structural Stats |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **10,000** | SinglyLinkedList | 4.45 | 535.32 | 130.52 | 51.95 | **719.32** | 1.21 | Linear `O(N)` |
| **10,000** | BinarySearchTree | 5.75 | 4.00 | 5.70 | 1.29 | **11.87** | 1.28 | Height = `29` |
| **10,000** | ChainedHashTable | 4.59 | 2.13 | 2.84 | 0.65 | **6.10** | 1.33 | Coll = `2,570`, MaxCh = `5`, `α = 0.62` |
| **25,000** | SinglyLinkedList | 9.67 | 2,148.49 | 623.05 | 242.35 | **3,016.34** | 3.02 | Linear `O(N)` |
| **25,000** | BinarySearchTree | 28.53 | 5.50 | 5.29 | 1.97 | **13.89** | 3.21 | Height = `32` |
| **25,000** | ChainedHashTable | 18.43 | 2.56 | 2.83 | 0.64 | **6.55** | 3.51 | Coll = `4,225`, MaxCh = `4`, `α = 0.39` |
| **50,000** | SinglyLinkedList | 19.47 | 11,511.45 | 2,897.82 | 1,471.66 | **15,884.81** | 6.04 | Linear `O(N)` |
| **50,000** | BinarySearchTree | 93.83 | 6.84 | 8.51 | 4.38 | **21.45** | 6.42 | Height = `35` |
| **50,000** | ChainedHashTable | 69.21 | 7.98 | 2.80 | 0.67 | **12.07** | 7.02 | Coll = `8,480`, MaxCh = `5`, `α = 0.39` |
| **100,000** | SinglyLinkedList | **38.68** | 27,630.42 | 7,728.50 | 3,601.23 | **38,964.09** | **12.07** | Linear `O(N)` |
| **100,000** | BinarySearchTree | 164.10 | 5.69 | 7.17 | 1.58 | **15.51** | 12.84 | Height = `37` |
| **100,000** | ChainedHashTable | 95.28 | **2.24** | **2.47** | **0.53** | **5.67** | 14.05 | Coll = `17,064`, MaxCh = `7`, `α = 0.39` |

### Key Empirical Verdict
- **Best Overall (Queries & Updates):** **Chained Hash Table** completes 12,000 mixed operations at `N = 100,000` in **5.67 ms** — **6,872× faster** than Singly Linked List (`38,964 ms`) and **2.7× faster** than Binary Search Tree (`15.51 ms`), keeping max bucket chain length at just `7`.
- **Worst for Real-Time Detection:** **Singly Linked List** has the fastest bulk ingestion (`38.68 ms`) and lowest RAM (`12.07 MB`), but its `O(N)` linear scan and poor CPU cache locality cause lookup latency to collapse at scale.
- **Time-vs-Space Trade-Off:** Chained Hash Table uses only **1.98 MB more RAM** than Singly Linked List (`14.05 MB` vs `12.07 MB` for the 258,559-bucket pointer array) in exchange for a **6,872× query speedup**.

### Empirical Plots
![Total Latency Scaling](report/plot_1_total_latency.png)
![Operation Breakdown at 100k](report/plot_2_operation_breakdown.png)
![Memory Footprint](report/plot_3_memory_footprint.png)
![Structural Metrics](report/plot_4_structural_metrics.png)
