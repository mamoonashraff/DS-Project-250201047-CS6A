# PhishGuard: Large-Scale Malicious URL & Phishing Domain Detection Engine

> **Student:** Mamoon Ashraf (`250201047`) — Section `CS6A`  
> **Instructor:** Hashim Ayub

---

## 1. Problem Statement & Dataset Scale
**PhishGuard** is a malicious URL and phishing domain detection engine designed to empirically compare three distinct, from-scratch C++ data structures under identical workloads across **100,000+ malicious and benign URL/domain records** (`N = 10k, 25k, 50k, 100k`).

The engine evaluates:
- **Exact URL / Domain Lookup** (detecting known phishing domains)
- **Subdomain Match** (detecting subdomains of blacklisted parent domains such as `*.fake-bank.com`)
- **Insertion & Deletion Throughput**
- **Memory Footprint (Peak RAM in MB), Hash Collisions, and BST Height**

---

## 2. Data Structures Compared (From Scratch in C++)
| Tier | Data Structure | Target Role | Expected Lookup Complexity |
| :--- | :--- | :--- | :--- |
| **DS 1 (Baseline)** | Singly Linked List | Linear scan baseline | `O(N)` |
| **DS 2 (Intermediate)** | Binary Search Tree (BST) | Ordered tree indexing | `O(log N)` avg / `O(N)` worst |
| **DS 3 (Optimized)** | Chained Hash Table (Separate Chaining) | Constant-time bucket lookup | `O(1)` average |

---

## 3. Repository Structure
```text
DS-Project-250201047-CS6A/
├── src/            # From-scratch C++ data structures, engine & benchmark harness
├── data_scripts/   # Synthetic 100,000+ URL dataset generator & small sample dataset
├── benchmarks/     # Exported CSV timing/memory logs & comparison plot scripts
├── gui/            # Python CustomTkinter interactive dashboard (wrapping C++ engine)
├── report/         # Technical report (PDF) and empirical benchmark plots
├── .gitignore
└── README.md
```

---

## 4. Build & Run Instructions
*(Will be updated as the C++ engine, dataset generator, and GUI modules are implemented.)*

---

## 5. Summary Benchmark Table
*(To be populated after completing the `N = 10k, 25k, 50k, 100k` automated benchmark suite.)*
