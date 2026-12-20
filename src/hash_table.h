#pragma once

#include <string>
using namespace std;

// DS 3 (Optimized): Chained Hash Table (Separate Chaining)
// Complexity:
//   - insert()          : O(1) amortized (auto-rehashes when load factor > 0.75)
//   - searchExact()     : O(1) avg | O(N) worst (if all keys collide)
//   - searchSubdomain() : O(d) avg (d = number of domain labels)
//   - remove()          : O(1) avg | O(N) worst
//   - Space             : O(N + M) where M = bucket array capacity

struct HashNode {
    string domain;      // Malicious domain (hash key)
    string category;    // Threat category
    int threatScore;    // Risk score (65 - 100)
    HashNode* next;     // Next node in the same bucket chain

    HashNode(string d, string cat, int score) {
        domain = d;
        category = cat;
        threatScore = score;
        next = nullptr;
    }
};

class ChainedHashTable {
private:
    HashNode** buckets;     // Dynamic array of bucket head pointers
    size_t capacity;        // Total number of buckets (M)
    size_t count;           // Total number of stored domains (N)
    size_t collisions;      // Entries placed into an already-occupied bucket
    size_t rehashes;        // How many times the table dynamically resized
    size_t nodeBytesUsed;   // Running heap memory used by HashNode objects
    double maxLoadFactor;   // Rehash threshold (0.75)

    size_t nodeMemory(const HashNode* node) const {
        return sizeof(HashNode) + node->domain.capacity() + node->category.capacity();
    }

    // Custom djb2 string hash function (h = h * 33 + char)
    size_t hashForCapacity(const string& domain, size_t cap) const {
        unsigned long long h = 5381;
        for (size_t i = 0; i < domain.size(); i++) {
            h = (h * 33ULL) + (unsigned char)domain[i];
        }
        return (size_t)(h % cap);
    }

    size_t hashDomain(const string& domain) const {
        return hashForCapacity(domain, capacity);
    }

    // Dynamically grow bucket array and move existing nodes to new buckets
    void rehash(size_t newCapacity) {
        HashNode** newBuckets = new HashNode*[newCapacity](); // All nullptr
        size_t newCollisions = 0;

        for (size_t i = 0; i < capacity; i++) {
            HashNode* curr = buckets[i];
            while (curr != nullptr) {
                HashNode* nextNode = curr->next;
                size_t newIdx = hashForCapacity(curr->domain, newCapacity);

                if (newBuckets[newIdx] != nullptr) {
                    newCollisions++;
                }
                curr->next = newBuckets[newIdx];
                newBuckets[newIdx] = curr;

                curr = nextNode;
            }
        }

        delete[] buckets;
        buckets = newBuckets;
        capacity = newCapacity;
        collisions = newCollisions;
        rehashes++;
    }

public:
    ChainedHashTable(size_t initialCapacity = 1009) {
        capacity = (initialCapacity > 0) ? initialCapacity : 1009;
        buckets = new HashNode*[capacity]();
        count = 0;
        collisions = 0;
        rehashes = 0;
        nodeBytesUsed = 0;
        maxLoadFactor = 0.75;
    }

    ~ChainedHashTable() {
        clear();
        delete[] buckets;
        buckets = nullptr;
    }

    // 1. INSERT domain — O(1) amortized
    bool insert(const string& domain, const string& category = "phishing", int threatScore = 80) {
        size_t idx = hashDomain(domain);

        // Reject duplicate if already present in this bucket's chain
        HashNode* curr = buckets[idx];
        while (curr != nullptr) {
            if (curr->domain == domain) {
                return false;
            }
            curr = curr->next;
        }

        if (buckets[idx] != nullptr) {
            collisions++; // Bucket already occupied -> collision!
        }

        HashNode* newNode = new HashNode(domain, category, threatScore);
        newNode->next = buckets[idx];
        buckets[idx] = newNode;

        count++;
        nodeBytesUsed += nodeMemory(newNode);

        if (loadFactor() > maxLoadFactor) {
            rehash(capacity * 2 + 1); // Double size (keep odd)
        }
        return true;
    }

    // 2. SEARCH EXACT domain — O(1) average
    bool searchExact(const string& target, string* outCategory = nullptr, int* outScore = nullptr) const {
        size_t idx = hashDomain(target);
        HashNode* curr = buckets[idx];
        while (curr != nullptr) {
            if (curr->domain == target) {
                if (outCategory != nullptr) *outCategory = curr->category;
                if (outScore != nullptr) *outScore = curr->threatScore;
                return true;
            }
            curr = curr->next;
        }
        return false;
    }

    // 3. SEARCH SUBDOMAIN (Dot-Splitting Parent Check) — O(d) average
    bool searchSubdomain(const string& query, string* outMatchedDomain = nullptr) const {
        size_t start = 0;
        while (true) {
            string candidate = query.substr(start);
            if (searchExact(candidate)) {
                if (outMatchedDomain != nullptr) *outMatchedDomain = candidate;
                return true;
            }
            size_t dotPos = query.find('.', start);
            if (dotPos == string::npos || dotPos + 1 >= query.size()) {
                break;
            }
            start = dotPos + 1;
        }
        return false;
    }

    // 4. REMOVE domain — O(1) average (same prev/curr deletion as Linked List)
    bool remove(const string& target) {
        size_t idx = hashDomain(target);
        HashNode* prev = nullptr;
        HashNode* curr = buckets[idx];

        while (curr != nullptr) {
            if (curr->domain == target) {
                if (prev == nullptr) {
                    buckets[idx] = curr->next;
                } else {
                    prev->next = curr->next;
                }
                nodeBytesUsed -= nodeMemory(curr);
                delete curr;
                count--;
                return true;
            }
            prev = curr;
            curr = curr->next;
        }
        return false;
    }

    // 5. CLEAR all nodes safely
    void clear() {
        for (size_t i = 0; i < capacity; i++) {
            HashNode* curr = buckets[i];
            while (curr != nullptr) {
                HashNode* nextNode = curr->next;
                delete curr;
                curr = nextNode;
            }
            buckets[i] = nullptr;
        }
        count = 0;
        collisions = 0;
        nodeBytesUsed = 0;
    }

    // Utility & benchmark metrics
    size_t size() const { return count; }
    size_t bucketCount() const { return capacity; }
    size_t collisionCount() const { return collisions; }
    size_t rehashCount() const { return rehashes; }
    double loadFactor() const { return (double)count / (double)capacity; }

    size_t maxChainLength() const {
        size_t maxLen = 0;
        for (size_t i = 0; i < capacity; i++) {
            size_t len = 0;
            HashNode* curr = buckets[i];
            while (curr != nullptr) {
                len++;
                curr = curr->next;
            }
            if (len > maxLen) maxLen = len;
        }
        return maxLen;
    }

    size_t memoryBytes() const {
        return sizeof(ChainedHashTable) + (capacity * sizeof(HashNode*)) + nodeBytesUsed;
    }

    double memoryMB() const {
        return (double)memoryBytes() / (1024.0 * 1024.0);
    }
};
