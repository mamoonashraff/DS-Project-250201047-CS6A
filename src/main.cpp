#include <algorithm>
#include <cassert>
#include <cctype>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "bst.h"
#include "hash_table.h"
#include "linked_list.h"

using namespace std;
using Clock = chrono::high_resolution_clock;

// Auxiliary I/O structs (used only for reading CSV files before timing begins)
struct UrlRecord {
    string domain;
    string category;
    int threatScore;
};

struct QueryOp {
    string op;            // EXACT_LOOKUP, PREFIX_LOOKUP, INSERT, DELETE
    string domain;
    string expectedType;
};

struct BenchmarkRow {
    size_t datasetSize;
    string dsName;
    double buildMs;
    double exactLookupMs;
    double subdomainLookupMs;
    double dynamicInsertMs;
    double deleteMs;
    double mixedTotalMs;
    double ramMB;
    int bstHeight;
    size_t hashCollisions;
    size_t hashMaxChain;
    double hashLoadFactor;
};

// Normalize user input: strip http(s)://, path after '/', and lowercase
string normalizeDomain(const string& raw) {
    string s = raw;
    // Trim whitespace
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    s = s.substr(start, end - start + 1);

    // Lowercase
    for (char& c : s) {
        c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    }

    // Remove scheme if present
    size_t schemePos = s.find("://");
    if (schemePos != string::npos) {
        s = s.substr(schemePos + 3);
    }

    // Remove path / query string
    size_t slashPos = s.find('/');
    if (slashPos != string::npos) {
        s = s.substr(0, slashPos);
    }

    // Remove port if present
    size_t colonPos = s.find(':');
    if (colonPos != string::npos) {
        s = s.substr(0, colonPos);
    }

    return s;
}

bool loadBlacklistCSV(const string& filepath, vector<UrlRecord>& records) {
    ifstream file(filepath);
    if (!file.is_open()) {
        cerr << "[Error] Could not open dataset file: " << filepath << "\n";
        return false;
    }
    records.clear();
    string line;
    getline(file, line); // Skip CSV header

    while (getline(file, line)) {
        if (line.empty()) continue;
        stringstream ss(line);
        string idStr, domain, url, category, scoreStr;
        getline(ss, idStr, ',');
        getline(ss, domain, ',');
        getline(ss, url, ',');
        getline(ss, category, ',');
        getline(ss, scoreStr, ',');

        if (!domain.empty()) {
            int score = scoreStr.empty() ? 80 : stoi(scoreStr);
            records.push_back({domain, category, score});
        }
    }
    return true;
}

bool loadQueriesCSV(const string& filepath, vector<QueryOp>& queries) {
    ifstream file(filepath);
    if (!file.is_open()) {
        cerr << "[Error] Could not open query file: " << filepath << "\n";
        return false;
    }
    queries.clear();
    string line;
    getline(file, line); // Skip CSV header

    while (getline(file, line)) {
        if (line.empty()) continue;
        stringstream ss(line);
        string op, domain, url, expected;
        getline(ss, op, ',');
        getline(ss, domain, ',');
        getline(ss, url, ',');
        getline(ss, expected, ',');

        if (!op.empty() && !domain.empty()) {
            queries.push_back({op, domain, expected});
        }
    }
    return true;
}

double elapsedMs(Clock::time_point t0, Clock::time_point t1) {
    return chrono::duration<double, milli>(t1 - t0).count();
}

// ============================================================================
// 1. UNIT SELF-TEST MODE (--test)
// ============================================================================
bool runSelfTests() {
    cout << "Running unit tests on all 3 data structures...\n";

    SinglyLinkedList ll;
    BinarySearchTree bst;
    ChainedHashTable ht(7);

    vector<UrlRecord> sample = {
        {"paypal-login.info", "banking_phish", 92},
        {"hbl-otp.xyz", "banking_phish", 95},
        {"ubl-verify.top", "banking_phish", 88},
        {"apple-unlock.cc", "credential_harvest", 82},
        {"sadapay-alert.net", "banking_phish", 91},
        {"binance-bonus.pro", "crypto_scam", 89},
        {"dropbox-confirm.site", "credential_harvest", 84},
        {"nadra-kyc.online", "gov_impersonation", 96}
    };

    for (const auto& r : sample) {
        ll.insert(r.domain, r.category, r.threatScore);
        bst.insert(r.domain, r.category, r.threatScore);
        ht.insert(r.domain, r.category, r.threatScore);
    }

    assert(ll.size() == sample.size());
    assert(bst.size() == sample.size());
    assert(ht.size() == sample.size());

    // Exact lookup checks
    for (const auto& r : sample) {
        assert(ll.searchExact(r.domain));
        assert(bst.searchExact(r.domain));
        assert(ht.searchExact(r.domain));
    }
    assert(!ll.searchExact("google.com"));
    assert(!bst.searchExact("google.com"));
    assert(!ht.searchExact("google.com"));

    // Subdomain dot-boundary checks
    string m1, m2, m3;
    assert(ll.searchSubdomain("otp.secure.paypal-login.info", &m1) && m1 == "paypal-login.info");
    assert(bst.searchSubdomain("otp.secure.paypal-login.info", &m2) && m2 == "paypal-login.info");
    assert(ht.searchSubdomain("otp.secure.paypal-login.info", &m3) && m3 == "paypal-login.info");

    assert(!ll.searchSubdomain("fakepaypal-login.info"));
    assert(!bst.searchSubdomain("fakepaypal-login.info"));
    assert(!ht.searchSubdomain("fakepaypal-login.info"));

    // Delete checks
    assert(ll.remove("paypal-login.info") && !ll.searchExact("paypal-login.info"));
    assert(bst.remove("paypal-login.info") && !bst.searchExact("paypal-login.info"));
    assert(ht.remove("paypal-login.info") && !ht.searchExact("paypal-login.info"));

    assert(ll.remove("nadra-kyc.online") && !ll.searchExact("nadra-kyc.online"));
    assert(bst.remove("nadra-kyc.online") && !bst.searchExact("nadra-kyc.online"));
    assert(ht.remove("nadra-kyc.online") && !ht.searchExact("nadra-kyc.online"));

    assert(ll.size() == sample.size() - 2);
    assert(bst.size() == sample.size() - 2);
    assert(ht.size() == sample.size() - 2);

    cout << "  [PASS] SinglyLinkedList\n";
    cout << "  [PASS] BinarySearchTree (height = " << bst.height() << ")\n";
    cout << "  [PASS] ChainedHashTable (buckets = " << ht.bucketCount()
         << ", rehashes = " << ht.rehashCount() << ")\n";
    cout << "All unit self-tests passed successfully!\n";
    return true;
}

// ============================================================================
// 2. AUTOMATED SCALING BENCHMARK SUITE (--benchmark)
// ============================================================================
template <typename DS>
BenchmarkRow benchmarkOne(const string& dsName,
                          const vector<UrlRecord>& records,
                          const vector<QueryOp>& queries,
                          DS& ds,
                          int (*getHeight)(const DS&),
                          size_t (*getCollisions)(const DS&),
                          size_t (*getMaxChain)(const DS&),
                          double (*getLoadFactor)(const DS&)) {
    BenchmarkRow row{};
    row.datasetSize = records.size();
    row.dsName = dsName;

    // 1. Measure bulk build / ingestion
    auto t0 = Clock::now();
    for (const auto& r : records) {
        ds.insert(r.domain, r.category, r.threatScore);
    }
    auto t1 = Clock::now();
    row.buildMs = elapsedMs(t0, t1);

    // Record peak memory & structural metrics right after ingesting N records
    row.ramMB = ds.memoryMB();
    row.bstHeight = getHeight(ds);
    row.hashCollisions = getCollisions(ds);
    row.hashMaxChain = getMaxChain(ds);
    row.hashLoadFactor = getLoadFactor(ds);

    // 2. Measure 12,000 mixed workload operations broken down by operation type
    volatile size_t hits = 0; // Prevents compiler from optimizing away lookups
    double exactMs = 0.0;
    double subMs = 0.0;
    double insMs = 0.0;
    double delMs = 0.0;

    for (const auto& q : queries) {
        auto s0 = Clock::now();
        if (q.op == "EXACT_LOOKUP") {
            if (ds.searchExact(q.domain)) ++hits;
            exactMs += elapsedMs(s0, Clock::now());
        } else if (q.op == "PREFIX_LOOKUP") {
            if (ds.searchSubdomain(q.domain)) ++hits;
            subMs += elapsedMs(s0, Clock::now());
        } else if (q.op == "INSERT") {
            ds.insert(q.domain, "new_threat", 90);
            insMs += elapsedMs(s0, Clock::now());
        } else if (q.op == "DELETE") {
            if (ds.remove(q.domain)) ++hits;
            delMs += elapsedMs(s0, Clock::now());
        }
    }

    (void)hits;
    row.exactLookupMs = exactMs;
    row.subdomainLookupMs = subMs;
    row.dynamicInsertMs = insMs;
    row.deleteMs = delMs;
    row.mixedTotalMs = exactMs + subMs + insMs + delMs;
    return row;
}

bool runFullBenchmark(const string& baseDir = ".") {
    vector<QueryOp> queries;
    if (!loadQueriesCSV(baseDir + "/data_scripts/queries_10k.csv", queries)) {
        return false;
    }

    vector<pair<string, string>> datasets = {
        {"10k",  baseDir + "/data_scripts/urls_10k.csv"},
        {"25k",  baseDir + "/data_scripts/urls_25k.csv"},
        {"50k",  baseDir + "/data_scripts/urls_50k.csv"},
        {"100k", baseDir + "/data_scripts/urls_100k.csv"}
    };

    vector<BenchmarkRow> allRows;

    cout << "\n=========================================================================================\n";
    cout << " PhishGuard Scaling Benchmark Suite (12,000 Mixed Ops per Dataset Size)\n";
    cout << "=========================================================================================\n";
    cout << left << setw(8) << "N"
         << setw(19) << "Data Structure"
         << right << setw(10) << "Build(ms)"
         << setw(11) << "Exact(ms)"
         << setw(11) << "Subd(ms)"
         << setw(10) << "Del(ms)"
         << setw(11) << "Total(ms)"
         << setw(9) << "RAM(MB)" << "\n";
    cout << "-----------------------------------------------------------------------------------------\n";

    for (const auto& dsFile : datasets) {
        vector<UrlRecord> records;
        if (!loadBlacklistCSV(dsFile.second, records)) {
            return false;
        }

        // DS 1: Singly Linked List
        {
            SinglyLinkedList ll;
            auto row = benchmarkOne<SinglyLinkedList>(
                "SinglyLinkedList", records, queries, ll,
                [](const SinglyLinkedList&) { return 0; },
                [](const SinglyLinkedList&) -> size_t { return 0; },
                [](const SinglyLinkedList&) -> size_t { return 0; },
                [](const SinglyLinkedList&) { return 0.0; }
            );
            allRows.push_back(row);
        }

        // DS 2: Binary Search Tree
        {
            BinarySearchTree bst;
            auto row = benchmarkOne<BinarySearchTree>(
                "BinarySearchTree", records, queries, bst,
                [](const BinarySearchTree& t) { return t.height(); },
                [](const BinarySearchTree&) -> size_t { return 0; },
                [](const BinarySearchTree&) -> size_t { return 0; },
                [](const BinarySearchTree&) { return 0.0; }
            );
            allRows.push_back(row);
        }

        // DS 3: Chained Hash Table
        {
            ChainedHashTable ht;
            auto row = benchmarkOne<ChainedHashTable>(
                "ChainedHashTable", records, queries, ht,
                [](const ChainedHashTable&) { return 0; },
                [](const ChainedHashTable& h) { return h.collisionCount(); },
                [](const ChainedHashTable& h) { return h.maxChainLength(); },
                [](const ChainedHashTable& h) { return h.loadFactor(); }
            );
            allRows.push_back(row);
        }

        // Print latest 3 rows
        for (size_t i = allRows.size() - 3; i < allRows.size(); ++i) {
            const auto& r = allRows[i];
            cout << left << setw(8) << r.datasetSize
                 << setw(19) << r.dsName
                 << right << fixed << setprecision(2)
                 << setw(10) << r.buildMs
                 << setw(11) << r.exactLookupMs
                 << setw(11) << r.subdomainLookupMs
                 << setw(10) << r.deleteMs
                 << setw(11) << r.mixedTotalMs
                 << setw(9) << r.ramMB << "\n";
        }
        cout << "-----------------------------------------------------------------------------------------\n";
    }

    // Export results to benchmarks/results.csv
    string outPath = baseDir + "/benchmarks/results.csv";
    ofstream out(outPath);
    if (!out.is_open()) {
        cerr << "[Error] Could not write " << outPath << "\n";
        return false;
    }

    out << "dataset_size,data_structure,build_ms,exact_lookup_ms,subdomain_lookup_ms,"
        << "dynamic_insert_ms,delete_ms,mixed_total_ms,peak_ram_mb,"
        << "bst_height,hash_collisions,hash_max_chain,hash_load_factor\n";

    out << fixed << setprecision(4);
    for (const auto& r : allRows) {
        out << r.datasetSize << "," << r.dsName << ","
            << r.buildMs << "," << r.exactLookupMs << "," << r.subdomainLookupMs << ","
            << r.dynamicInsertMs << "," << r.deleteMs << "," << r.mixedTotalMs << ","
            << r.ramMB << "," << r.bstHeight << "," << r.hashCollisions << ","
            << r.hashMaxChain << "," << r.hashLoadFactor << "\n";
    }
    out.close();

    cout << "\n[Saved] Benchmark results exported to: " << outPath << "\n";
    return true;
}

// ============================================================================
// 3. INTERACTIVE LIVE SCANNER (CLI Mode)
// ============================================================================
void runInteractiveScanner(const string& datasetPath) {
    vector<UrlRecord> records;
    cout << "Loading dataset: " << datasetPath << " ...\n";
    if (!loadBlacklistCSV(datasetPath, records)) return;

    SinglyLinkedList ll;
    BinarySearchTree bst;
    ChainedHashTable ht;

    for (const auto& r : records) {
        ll.insert(r.domain, r.category, r.threatScore);
        bst.insert(r.domain, r.category, r.threatScore);
        ht.insert(r.domain, r.category, r.threatScore);
    }

    cout << fixed << setprecision(2);
    cout << "\nLoaded " << records.size() << " malicious domains into all 3 structures:\n";
    cout << "  - SinglyLinkedList : " << ll.memoryMB() << " MB\n";
    cout << "  - BinarySearchTree : " << bst.memoryMB() << " MB (Height = " << bst.height() << ")\n";
    cout << "  - ChainedHashTable : " << ht.memoryMB() << " MB (Collisions = " << ht.collisionCount()
         << ", Max Chain = " << ht.maxChainLength() << ")\n";
    cout << "\nEnter any URL or domain to scan (or type 'back' to return):\n";

    string input;
    while (true) {
        cout << "\nPhishGuard> ";
        if (!getline(cin, input)) break;
        string domain = normalizeDomain(input);
        if (domain.empty()) continue;
        if (domain == "back" || domain == "exit" || domain == "quit") break;

        string cat, matchedLL, matchedBST, matchedHT;
        int score = 0;

        auto t0 = Clock::now();
        bool exactLL = ll.searchExact(domain, &cat, &score);
        bool subLL = exactLL ? true : ll.searchSubdomain(domain, &matchedLL);
        double usLL = chrono::duration<double, micro>(Clock::now() - t0).count();

        t0 = Clock::now();
        bool exactBST = bst.searchExact(domain, &cat, &score);
        bool subBST = exactBST ? true : bst.searchSubdomain(domain, &matchedBST);
        double usBST = chrono::duration<double, micro>(Clock::now() - t0).count();

        t0 = Clock::now();
        bool exactHT = ht.searchExact(domain, &cat, &score);
        bool subHT = exactHT ? true : ht.searchSubdomain(domain, &matchedHT);
        double usHT = chrono::duration<double, micro>(Clock::now() - t0).count();

        cout << "Normalized Domain: " << domain << "\n";
        if (exactHT) {
            cout << "Verdict: [MALICIOUS - EXACT MATCH] Category: " << cat
                 << " | Threat Score: " << score << "/100\n";
        } else if (subHT) {
            cout << "Verdict: [MALICIOUS - SUBDOMAIN MATCH] Blacklisted Parent: " << matchedHT << "\n";
        } else {
            cout << "Verdict: [SAFE - NOT IN BLACKLIST]\n";
        }

        cout << fixed << setprecision(2);
        cout << "  SinglyLinkedList : " << (subLL ? "MATCH" : "SAFE ") << " (" << usLL << " us)\n";
        cout << "  BinarySearchTree : " << (subBST ? "MATCH" : "SAFE ") << " (" << usBST << " us)\n";
        cout << "  ChainedHashTable : " << (subHT ? "MATCH" : "SAFE ") << " (" << usHT << " us)\n";
    }
}

// ============================================================================
// 4. GUI ENGINE BRIDGE (--gui-server <dataset_path>)
//    Keeps all 3 C++ structures warm in RAM for instant Python GUI queries.
// ============================================================================
int runGuiServer(const string& datasetPath) {
    vector<UrlRecord> records;
    if (!loadBlacklistCSV(datasetPath, records)) {
        cout << "ERROR|Failed to open dataset: " << datasetPath << endl;
        return 1;
    }

    SinglyLinkedList ll;
    BinarySearchTree bst;
    ChainedHashTable ht;

    auto t0 = Clock::now();
    for (const auto& r : records) ll.insert(r.domain, r.category, r.threatScore);
    double buildLL = elapsedMs(t0, Clock::now());

    t0 = Clock::now();
    for (const auto& r : records) bst.insert(r.domain, r.category, r.threatScore);
    double buildBST = elapsedMs(t0, Clock::now());

    t0 = Clock::now();
    for (const auto& r : records) ht.insert(r.domain, r.category, r.threatScore);
    double buildHT = elapsedMs(t0, Clock::now());

    auto printStats = [&]() {
        cout << fixed << setprecision(3)
             << "READY|" << ht.size()
             << "|" << ll.memoryMB() << "|" << buildLL
             << "|" << bst.memoryMB() << "|" << buildBST << "|" << bst.height()
             << "|" << ht.memoryMB() << "|" << buildHT << "|" << ht.collisionCount()
             << "|" << ht.maxChainLength() << "|" << ht.loadFactor() << endl;
    };

    printStats();

    string line;
    while (getline(cin, line)) {
        stringstream ss(line);
        string cmd;
        ss >> cmd;

        if (cmd == "QUIT") {
            cout << "BYE" << endl;
            break;
        } else if (cmd == "CHECK") {
            string raw;
            getline(ss, raw);
            string domain = normalizeDomain(raw);
            if (domain.empty()) {
                cout << "ERROR|Empty domain" << endl;
                continue;
            }

            string cat = "none", matchedParent = "none";
            int score = 0;

            auto s0 = Clock::now();
            volatile bool exLL = ll.searchExact(domain);
            volatile bool subLL = exLL ? true : ll.searchSubdomain(domain);
            double usLL = chrono::duration<double, micro>(Clock::now() - s0).count();

            s0 = Clock::now();
            volatile bool exBST = bst.searchExact(domain);
            volatile bool subBST = exBST ? true : bst.searchSubdomain(domain);
            double usBST = chrono::duration<double, micro>(Clock::now() - s0).count();

            s0 = Clock::now();
            bool exHT = ht.searchExact(domain, &cat, &score);
            bool subHT = exHT ? true : ht.searchSubdomain(domain, &matchedParent);
            double usHT = chrono::duration<double, micro>(Clock::now() - s0).count();

            string status = "SAFE";
            if (exHT) {
                status = "MALICIOUS_EXACT";
                matchedParent = domain;
            } else if (subHT) {
                status = "MALICIOUS_SUBDOMAIN";
                ht.searchExact(matchedParent, &cat, &score);
            }

            // Include agreement flag so compiler executes all 3 lookups genuinely
            bool allAgree = (static_cast<bool>(subLL) == subHT) && (static_cast<bool>(subBST) == subHT);
            cout << fixed << setprecision(2)
                 << "RESULT|" << domain << "|" << status << "|" << matchedParent
                 << "|" << cat << "|" << score
                 << "|" << usLL << "|" << usBST << "|" << usHT
                 << "|" << (allAgree ? "1" : "0") << endl;
        } else if (cmd == "INSERT") {
            string raw, cat;
            int score = 85;
            ss >> raw >> cat >> score;
            string domain = normalizeDomain(raw);
            if (domain.empty()) {
                cout << "ERROR|Invalid domain" << endl;
                continue;
            }
            if (cat.empty()) cat = "manual_threat";
            bool added = ht.insert(domain, cat, score);
            if (added) {
                ll.insert(domain, cat, score);
                bst.insert(domain, cat, score);
            }
            cout << "INSERTED|" << domain << "|" << (added ? "1" : "0") << "|" << ht.size() << endl;
        } else if (cmd == "DELETE") {
            string raw;
            ss >> raw;
            string domain = normalizeDomain(raw);
            bool removed = ht.remove(domain);
            if (removed) {
                ll.remove(domain);
                bst.remove(domain);
            }
            cout << "DELETED|" << domain << "|" << (removed ? "1" : "0") << "|" << ht.size() << endl;
        } else if (cmd == "STATS") {
            printStats();
        }
    }
    return 0;
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================
int main(int argc, char* argv[]) {
    if (argc >= 2) {
        string mode = argv[1];
        if (mode == "--test") {
            return runSelfTests() ? 0 : 1;
        } else if (mode == "--benchmark") {
            string baseDir = (argc >= 3) ? argv[2] : ".";
            return runFullBenchmark(baseDir) ? 0 : 1;
        } else if (mode == "--gui-server") {
            string dsPath = (argc >= 3) ? argv[2] : "data_scripts/urls_100k.csv";
            return runGuiServer(dsPath);
        }
    }

    // Default interactive CLI menu (for running directly inside VS Code)
    while (true) {
        cout << "\n=============================================\n";
        cout << "   PhishGuard — Malicious URL Engine (C++)\n";
        cout << "=============================================\n";
        cout << " 1. Run Unit Self-Tests (All 3 Data Structures)\n";
        cout << " 2. Interactive Live URL Scanner (100k URLs)\n";
        cout << " 3. Run Full Scaling Benchmark (10k -> 100k + CSV)\n";
        cout << " 4. Exit\n";
        cout << "Select option (1-4): ";

        string choice;
        if (!getline(cin, choice)) break;

        if (choice == "1") {
            runSelfTests();
        } else if (choice == "2") {
            runInteractiveScanner("data_scripts/urls_100k.csv");
        } else if (choice == "3") {
            runFullBenchmark(".");
        } else if (choice == "4") {
            cout << "Exiting PhishGuard.\n";
            break;
        } else {
            cout << "Invalid choice. Please enter 1-4.\n";
        }
    }
    return 0;
}
