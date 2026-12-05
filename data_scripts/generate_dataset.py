"""
PhishGuard — Deterministic Large-Scale Malicious URL & Domain Dataset Generator
Generates realistic phishing blacklist datasets across multiple scaling sizes:
  - sample_urls.csv (100 records, tracked in Git)
  - urls_10k.csv    (10,000 records)
  - urls_25k.csv    (25,000 records)
  - urls_50k.csv    (50,000 records)
  - urls_100k.csv   (100,000 records)
  - queries_10k.csv (12,000 mixed benchmark operations: exact, subdomain prefix,
                     benign negative lookups, dynamic inserts & deletes)

Author: Mamoon Ashraf (250201047, CS6A)
Course: 209111 - Data Structures (IST, Fall 2026)
"""

import csv
import os
import random
import time

SEED = 2026

# Realistic target brands & keywords commonly abused in phishing domains
BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "meta",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "dhl", "fedex",
    "binance", "coinbase", "metamask", "hbl", "meezan", "ubl", "mcb",
    "jazzcash", "easypaisa", "nayapay", "sadapay", "daraz", "nadra", "fbr",
    "ptcl", "stripe", "github", "icloud", "outlook", "chase", "wellsfargo",
    "steam", "epicgames", "roblox", "telegram", "discord"
]

LURE_WORDS = [
    "login", "verify", "secure", "account", "update", "billing", "confirm",
    "support", "alert", "recovery", "wallet", "bonus", "claim", "auth",
    "portal", "signin", "security", "unlock", "helpdesk", "kyc", "otp",
    "refund", "parcel", "invoice", "suspended", "renew", "validate", "access"
]

SUBDOMAINS = [
    "auth", "secure", "login", "portal", "verify", "account", "mail", "cdn",
    "webmail", "id", "sso", "m", "app", "pay", "client", "service", "my",
    "update", "panel", "dashboard", "billing", "track", "vip", "cloud"
]

PHISH_TLDS = [
    "xyz", "top", "info", "net", "com", "org", "online", "site", "club",
    "click", "live", "cc", "co", "io", "biz", "vip", "shop", "pro", "support"
]

PATHS = [
    "login/verify", "account/confirm", "auth/otp", "billing/update",
    "secure/signin", "wallet/connect", "kyc/submit", "parcel/track",
    "support/ticket", "invoice/download", "reset/password", "session/check"
]

CATEGORIES = [
    "credential_harvest",
    "banking_phish",
    "crypto_scam",
    "malware_drop",
    "fake_invoice",
    "gov_impersonation"
]

# Legitimate benign domains (used for clean negative lookups & false-positive tests)
BENIGN_ROOTS = [
    "ist.edu.pk", "google.com", "github.com", "wikipedia.org", "stackoverflow.com",
    "python.org", "cppreference.com", "microsoft.com", "apple.com", "mozilla.org",
    "cloudflare.com", "aws.amazon.com", "nytimes.com", "bbc.co.uk", "arxiv.org",
    "kaggle.com", "coursera.org", "mit.edu", "stanford.edu", "hec.gov.pk",
    "nature.com", "ieee.org", "acm.org", "ubuntu.com", "debian.org"
]

BENIGN_SUBS = [
    "docs", "api", "blog", "news", "research", "portal", "library", "courses",
    "download", "status", "community", "forum", "dev", "learn", "help", "cdn"
]


def generate_malicious_records(total_count: int, rng: random.Random):
    """Generate `total_count` unique realistic malicious domain/URL records."""
    records = []
    seen_domains = set()

    # First 20% are root phishing domains (so unseen subdomains can test Trie prefix matching)
    root_quota = total_count // 5

    idx = 1
    while len(records) < total_count:
        brand = rng.choice(BRANDS)
        lure = rng.choice(LURE_WORDS)
        tld = rng.choice(PHISH_TLDS)
        num = rng.randint(10, 99999)
        path = rng.choice(PATHS)
        category = rng.choice(CATEGORIES)
        threat_score = rng.randint(65, 100)

        if len(records) < root_quota:
            # Root domain rule (e.g., paypal-verify-4821.xyz)
            domain = f"{brand}-{lure}-{num}.{tld}"
        else:
            # Subdomain phishing host (e.g., auth.hbl-secure-9012.top)
            sub = rng.choice(SUBDOMAINS)
            pattern = rng.randint(0, 2)
            if pattern == 0:
                domain = f"{sub}.{brand}-{lure}-{num}.{tld}"
            elif pattern == 1:
                domain = f"{sub}-{rng.randint(1, 99)}.{lure}-{brand}-{num}.{tld}"
            else:
                sub2 = rng.choice(SUBDOMAINS)
                domain = f"{sub2}.{sub}.{brand}-{lure}-{num}.{tld}"

        if domain in seen_domains:
            continue

        seen_domains.add(domain)
        url = f"{domain}/{path}"
        records.append((idx, domain, url, category, threat_score))
        idx += 1

    return records, seen_domains


def write_blacklist_csv(filepath: str, records):
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "domain", "url", "category", "threat_score"])
        writer.writerows(records)


def generate_mixed_queries(records_10k, all_malicious_domains: set, rng: random.Random):
    """
    Generate 12,000 mixed benchmark operations compatible with ALL dataset sizes
    (10k, 25k, 50k, 100k) because existing hits are sampled from the first 10k rows:
      - 4,000 EXACT_LOOKUP (known malicious hits)
      - 4,000 EXACT_LOOKUP (clean benign URLs -> measures Bloom Filter false positives)
      - 2,000 PREFIX_LOOKUP (unseen subdomains of blacklisted root domains -> Trie advantage)
      - 1,000 INSERT (brand-new unseen threats)
      - 1,000 DELETE (existing records from 10k set)
    """
    queries = []

    # Collect root domains from first 10k (first 20% of total are roots, so all of records_10k are roots!)
    # To have both roots and subdomains inside 10k, we shuffle records before slicing in main().
    root_domains_10k = [r[1] for r in records_10k if r[1].count(".") == 1]
    if not root_domains_10k:
        root_domains_10k = [r[1] for r in records_10k[:2000]]

    # 1. 4,000 Malicious Exact Lookups
    for _ in range(4000):
        rec = rng.choice(records_10k)
        queries.append(("EXACT_LOOKUP", rec[1], rec[2], "MALICIOUS_EXACT"))

    # 2. 4,000 Benign Negative Lookups (guaranteed not in malicious set)
    benign_created = 0
    while benign_created < 4000:
        sub = rng.choice(BENIGN_SUBS)
        root = rng.choice(BENIGN_ROOTS)
        num = rng.randint(1, 50000)
        dom = f"{sub}-{num}.{root}"
        if dom in all_malicious_domains:
            continue
        url = f"{dom}/page/{rng.randint(1, 999)}"
        queries.append(("EXACT_LOOKUP", dom, url, "BENIGN"))
        benign_created += 1

    # 3. 2,000 Unseen Subdomain Prefix Lookups (tests Reversed-Domain Trie!)
    for _ in range(2000):
        parent = rng.choice(root_domains_10k)
        sub1 = rng.choice(SUBDOMAINS)
        sub2 = f"node{rng.randint(100, 9999)}"
        dom = f"{sub2}.{sub1}.{parent}"
        url = f"{dom}/verify/session"
        queries.append(("PREFIX_LOOKUP", dom, url, "MALICIOUS_SUBDOMAIN"))

    # 4. 1,000 Dynamic Inserts (guaranteed unseen)
    inserted = 0
    while inserted < 1000:
        brand = rng.choice(BRANDS)
        lure = rng.choice(LURE_WORDS)
        tld = rng.choice(PHISH_TLDS)
        dom = f"new-threat-{inserted}-{brand}-{lure}.{tld}"
        if dom in all_malicious_domains:
            continue
        all_malicious_domains.add(dom)
        url = f"{dom}/auth/login"
        queries.append(("INSERT", dom, url, "NEW_THREAT"))
        inserted += 1

    # 5. 1,000 Dynamic Deletes (sampled uniquely from first 10k)
    delete_samples = rng.sample(records_10k, 1000)
    for rec in delete_samples:
        queries.append(("DELETE", rec[1], rec[2], "REMOVE_EXISTING"))

    rng.shuffle(queries)
    return queries


def main():
    start = time.perf_counter()
    rng = random.Random(SEED)

    out_dir = os.path.dirname(os.path.abspath(__file__))
    print("[PhishGuard] Generating 100,000 unique malicious URL/domain records...")

    records, seen_domains = generate_malicious_records(100_000, rng)

    # Shuffle so every prefix slice (10k, 25k, 50k, 100k) has a balanced mix of roots & subdomains
    rng.shuffle(records)
    # Re-assign sequential IDs 1..100000 after shuffle
    records = [(i + 1, r[1], r[2], r[3], r[4]) for i, r in enumerate(records)]

    slices = [
        ("sample_urls.csv", 100),
        ("urls_10k.csv", 10_000),
        ("urls_25k.csv", 25_000),
        ("urls_50k.csv", 50_000),
        ("urls_100k.csv", 100_000),
    ]

    for filename, count in slices:
        path = os.path.join(out_dir, filename)
        write_blacklist_csv(path, records[:count])
        size_kb = os.path.getsize(path) / 1024.0
        print(f"  -> Wrote {filename:<16} ({count:>7,} rows, {size_kb:>8.1f} KB)")

    print("[PhishGuard] Generating 12,000 mixed benchmark queries (queries_10k.csv)...")
    queries = generate_mixed_queries(records[:10_000], seen_domains, rng)
    q_path = os.path.join(out_dir, "queries_10k.csv")
    with open(q_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["op", "domain", "url", "expected_type"])
        writer.writerows(queries)
    q_size_kb = os.path.getsize(q_path) / 1024.0
    print(f"  -> Wrote queries_10k.csv  ({len(queries):>7,} rows, {q_size_kb:>8.1f} KB)")

    elapsed = time.perf_counter() - start
    print(f"[PhishGuard] Done in {elapsed:.2f}s (seed={SEED}).")


if __name__ == "__main__":
    main()
