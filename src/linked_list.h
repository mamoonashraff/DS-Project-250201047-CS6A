#pragma once

#include <string>
using namespace std;

// DS 1 (Baseline): Singly Linked List
// Complexity:
//   - insert()          : O(1)      (Head insertion)
//   - searchExact()     : O(N)      (Linear scan)
//   - searchSubdomain() : O(N * L)  (Linear suffix scan with dot-boundary check)
//   - remove()          : O(N)      (Linear search + O(1) pointer relink)
//   - Space             : O(N)

struct ListNode {
    string domain;      // Malicious domain, e.g., "paypal-login-3330.info"
    string category;    // Threat category, e.g., "banking_phish"
    int threatScore;    // Risk score (65 - 100)
    ListNode* next;     // Pointer to the next node in the chain

    ListNode(string d, string cat, int score) {
        domain = d;
        category = cat;
        threatScore = score;
        next = nullptr;
    }
};

class SinglyLinkedList {
private:
    ListNode* head;     // Start of the linked list (nullptr when empty)
    size_t count;       // Total number of stored malicious domains
    size_t bytesUsed;   // Running estimate of heap memory used (bytes)

    size_t nodeMemory(const ListNode* node) const {
        return sizeof(ListNode) + node->domain.capacity() + node->category.capacity();
    }

public:
    SinglyLinkedList() {
        head = nullptr;
        count = 0;
        bytesUsed = 0;
    }

    ~SinglyLinkedList() {
        clear();
    }

    // 1. INSERT at head — O(1)
    void insert(const string& domain, const string& category = "phishing", int threatScore = 80) {
        ListNode* newNode = new ListNode(domain, category, threatScore);
        newNode->next = head;   // Step 1: link new node to old head
        head = newNode;         // Step 2: move head to new node

        count++;
        bytesUsed += nodeMemory(newNode);
    }

    // 2. SEARCH EXACT domain — O(N)
    bool searchExact(const string& target, string* outCategory = nullptr, int* outScore = nullptr) const {
        ListNode* curr = head;  // Temporary pointer so 'head' never moves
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

    // 3. SEARCH SUBDOMAIN (Dot-Boundary Suffix Check) — O(N * L)
    //    Matches if query == d OR query ends with ("." + d).
    bool searchSubdomain(const string& query, string* outMatchedDomain = nullptr) const {
        ListNode* curr = head;
        while (curr != nullptr) {
            const string& d = curr->domain;
            if (query == d) {
                if (outMatchedDomain != nullptr) *outMatchedDomain = d;
                return true;
            }
            if (query.size() > d.size()) {
                size_t pos = query.size() - d.size();
                if (query[pos - 1] == '.' && query.compare(pos, d.size(), d) == 0) {
                    if (outMatchedDomain != nullptr) *outMatchedDomain = d;
                    return true;
                }
            }
            curr = curr->next;
        }
        return false;
    }

    // 4. REMOVE domain — O(N)
    //    Handles all 3 cases: empty list, head node, and middle/tail node.
    bool remove(const string& target) {
        if (head == nullptr) {
            return false; // Case 1: Empty list
        }

        // Case 2: Target is at the head
        if (head->domain == target) {
            ListNode* temp = head;
            head = head->next;
            bytesUsed -= nodeMemory(temp);
            delete temp;
            count--;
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
                count--;
                return true;
            }
            prev = curr;
            curr = curr->next;
        }
        return false;
    }

    // 5. CLEAR all nodes safely — O(N)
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

    size_t size() const { return count; }
    size_t memoryBytes() const { return sizeof(SinglyLinkedList) + bytesUsed; }
    double memoryMB() const { return (double)memoryBytes() / (1024.0 * 1024.0); }
};
