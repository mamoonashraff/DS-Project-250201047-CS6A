#pragma once

#include <cstddef>
#include <string>

// ============================================================================
// DS 1 (Baseline): Singly Linked List — From-Scratch Implementation
// Project: PhishGuard (209111 - Data Structures, Fall 2026)
// Complexity:
//   - insert()          : O(1)      (Head insertion)
//   - searchExact()     : O(N)      (Linear scan)
//   - searchSubdomain() : O(N * L)  (Linear suffix scan with dot-boundary check)
//   - remove()          : O(N)      (Linear search + O(1) pointer relink)
//   - Space             : O(N)
// ============================================================================

struct ListNode {
    std::string domain;     // Malicious domain, e.g., "paypal-login-3330.info"
    std::string category;   // Threat category, e.g., "banking_phish"
    int threatScore;        // Risk score (65 - 100)
    ListNode* next;         // Pointer to the next node in the chain

    ListNode(const std::string& d, const std::string& cat, int score)
        : domain(d), category(cat), threatScore(score), next(nullptr) {}
};

class SinglyLinkedList {
private:
    ListNode* head;       // Start of the linked list (nullptr when empty)
    std::size_t count;    // Total number of stored malicious domains
    std::size_t bytesUsed;// Running estimate of heap memory used (bytes)

    // Helper: calculate memory footprint of a single node in bytes
    static std::size_t nodeMemory(const ListNode* node) {
        return sizeof(ListNode) + node->domain.capacity() + node->category.capacity();
    }

public:
    SinglyLinkedList() : head(nullptr), count(0), bytesUsed(0) {}

    // Destructor: free every node to prevent memory leaks
    ~SinglyLinkedList() {
        clear();
    }

    // Disable copy constructor & copy assignment (prevents accidental double-free)
    SinglyLinkedList(const SinglyLinkedList&) = delete;
    SinglyLinkedList& operator=(const SinglyLinkedList&) = delete;

    // ------------------------------------------------------------------------
    // 1. INSERT at head — O(1)
    // ------------------------------------------------------------------------
    void insert(const std::string& domain, const std::string& category = "phishing", int threatScore = 80) {
        ListNode* newNode = new ListNode(domain, category, threatScore);
        newNode->next = head;   // Step 1: link new node to old head
        head = newNode;         // Step 2: move head to new node

        ++count;
        bytesUsed += nodeMemory(newNode);
    }

    // ------------------------------------------------------------------------
    // 2. SEARCH EXACT domain — O(N)
    // ------------------------------------------------------------------------
    bool searchExact(const std::string& target, std::string* outCategory = nullptr, int* outScore = nullptr) const {
        ListNode* curr = head;  // Use temporary pointer so 'head' never moves
        while (curr != nullptr) {
            if (curr->domain == target) {
                if (outCategory) *outCategory = curr->category;
                if (outScore) *outScore = curr->threatScore;
                return true;
            }
            curr = curr->next;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // 3. SEARCH SUBDOMAIN (Dot-Boundary Suffix Check) — O(N * L)
    //    Matches if query == d OR query ends with ("." + d).
    //    Example: "otp.paypal.info" matches "paypal.info",
    //             but "fakepaypal.info" does NOT match "paypal.info".
    // ------------------------------------------------------------------------
    bool searchSubdomain(const std::string& query, std::string* outMatchedDomain = nullptr) const {
        ListNode* curr = head;
        while (curr != nullptr) {
            const std::string& d = curr->domain;
            if (query == d) {
                if (outMatchedDomain) *outMatchedDomain = d;
                return true;
            }
            if (query.size() > d.size()) {
                std::size_t pos = query.size() - d.size();
                if (query[pos - 1] == '.' && query.compare(pos, d.size(), d) == 0) {
                    if (outMatchedDomain) *outMatchedDomain = d;
                    return true;
                }
            }
            curr = curr->next;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // 4. REMOVE domain — O(N)
    //    Handles all 3 cases: empty list, head node, and middle/tail node.
    // ------------------------------------------------------------------------
    bool remove(const std::string& target) {
        // Case 1: Empty list
        if (head == nullptr) {
            return false;
        }

        // Case 2: Target is at the head
        if (head->domain == target) {
            ListNode* temp = head;
            head = head->next;
            bytesUsed -= nodeMemory(temp);
            delete temp;
            --count;
            return true;
        }

        // Case 3: Target is in the middle or at the tail
        ListNode* prev = head;
        ListNode* curr = head->next;
        while (curr != nullptr) {
            if (curr->domain == target) {
                prev->next = curr->next;  // Bypass curr to keep chain intact
                bytesUsed -= nodeMemory(curr);
                delete curr;
                --count;
                return true;
            }
            prev = curr;
            curr = curr->next;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // 5. CLEAR all nodes safely — O(N)
    // ------------------------------------------------------------------------
    void clear() {
        ListNode* curr = head;
        while (curr != nullptr) {
            ListNode* nextNode = curr->next;  // Save next address BEFORE deleting
            delete curr;
            curr = nextNode;
        }
        head = nullptr;
        count = 0;
        bytesUsed = 0;
    }

    // Utility metrics
    std::size_t size() const { return count; }
    std::size_t memoryBytes() const { return sizeof(SinglyLinkedList) + bytesUsed; }
    double memoryMB() const { return static_cast<double>(memoryBytes()) / (1024.0 * 1024.0); }
};
