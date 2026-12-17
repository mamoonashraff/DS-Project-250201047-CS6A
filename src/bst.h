#pragma once

#include <cstddef>
#include <string>

// ============================================================================
// DS 2 (Intermediate): Binary Search Tree (BST) — From-Scratch Implementation
// Project: PhishGuard (209111 - Data Structures, Fall 2026)
// Complexity:
//   - insert()          : O(log N) avg | O(N) worst (skewed sorted input)
//   - searchExact()     : O(log N) avg | O(N) worst
//   - searchSubdomain() : O(d * log N) avg (d = number of domain labels)
//   - remove()          : O(log N) avg | O(N) worst (3-case deletion)
//   - Space             : O(N)
// ============================================================================

struct BSTNode {
    std::string domain;     // Malicious domain (key for BST ordering)
    std::string category;   // Threat category
    int threatScore;        // Risk score (65 - 100)
    BSTNode* left;          // Alphabetically smaller domains (< domain)
    BSTNode* right;         // Alphabetically larger domains  (> domain)

    BSTNode(const std::string& d, const std::string& cat, int score)
        : domain(d), category(cat), threatScore(score), left(nullptr), right(nullptr) {}
};

class BinarySearchTree {
private:
    BSTNode* root;          // Root of the BST (nullptr when empty)
    std::size_t count;      // Total number of stored malicious domains
    std::size_t bytesUsed;  // Running estimate of heap memory used (bytes)

    static std::size_t nodeMemory(const BSTNode* node) {
        return sizeof(BSTNode) + node->domain.capacity() + node->category.capacity();
    }

    // Post-order recursive helper for safe memory cleanup (Left -> Right -> Node)
    static void clearNode(BSTNode* node) {
        if (node == nullptr) return;
        clearNode(node->left);
        clearNode(node->right);
        delete node;
    }

    // Recursive helper to compute maximum tree height (empty = 0, single node = 1)
    static int heightNode(const BSTNode* node) {
        if (node == nullptr) return 0;
        int leftH = heightNode(node->left);
        int rightH = heightNode(node->right);
        return 1 + (leftH > rightH ? leftH : rightH);
    }

public:
    BinarySearchTree() : root(nullptr), count(0), bytesUsed(0) {}

    ~BinarySearchTree() {
        clear();
    }

    // Disable copy constructor & copy assignment (prevents accidental double-free)
    BinarySearchTree(const BinarySearchTree&) = delete;
    BinarySearchTree& operator=(const BinarySearchTree&) = delete;

    // ------------------------------------------------------------------------
    // 1. INSERT domain (Iterative — prevents stack overflow on large datasets)
    //    Average: O(log N) | Worst: O(N)
    // ------------------------------------------------------------------------
    bool insert(const std::string& domain, const std::string& category = "phishing", int threatScore = 80) {
        if (root == nullptr) {
            root = new BSTNode(domain, category, threatScore);
            ++count;
            bytesUsed += nodeMemory(root);
            return true;
        }

        BSTNode* curr = root;
        while (true) {
            if (domain < curr->domain) {
                if (curr->left == nullptr) {
                    curr->left = new BSTNode(domain, category, threatScore);
                    ++count;
                    bytesUsed += nodeMemory(curr->left);
                    return true;
                }
                curr = curr->left;
            } else if (domain > curr->domain) {
                if (curr->right == nullptr) {
                    curr->right = new BSTNode(domain, category, threatScore);
                    ++count;
                    bytesUsed += nodeMemory(curr->right);
                    return true;
                }
                curr = curr->right;
            } else {
                // Duplicate domain already exists
                return false;
            }
        }
    }

    // ------------------------------------------------------------------------
    // 2. SEARCH EXACT domain (Iterative)
    //    Average: O(log N) | Worst: O(N)
    // ------------------------------------------------------------------------
    bool searchExact(const std::string& target, std::string* outCategory = nullptr, int* outScore = nullptr) const {
        BSTNode* curr = root;
        while (curr != nullptr) {
            if (target == curr->domain) {
                if (outCategory) *outCategory = curr->category;
                if (outScore) *outScore = curr->threatScore;
                return true;
            } else if (target < curr->domain) {
                curr = curr->left;
            } else {
                curr = curr->right;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // 3. SEARCH SUBDOMAIN (Dot-Splitting Parent Check) — O(d * log N)
    //    Checks query, then strips leftmost label after each '.'
    //    Example: "otp.secure.paypal.info" -> "secure.paypal.info" -> "paypal.info"
    // ------------------------------------------------------------------------
    bool searchSubdomain(const std::string& query, std::string* outMatchedDomain = nullptr) const {
        std::size_t start = 0;
        while (true) {
            std::string candidate = query.substr(start);
            if (searchExact(candidate)) {
                if (outMatchedDomain) *outMatchedDomain = candidate;
                return true;
            }
            std::size_t dotPos = query.find('.', start);
            if (dotPos == std::string::npos || dotPos + 1 >= query.size()) {
                break;
            }
            start = dotPos + 1;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // 4. REMOVE domain (Standard 3-Case BST Deletion)
    //    Case 1: 0 children (leaf)       -> unlink & delete
    //    Case 2: 1 child                 -> promote single child & delete
    //    Case 3: 2 children              -> replace with Inorder Successor
    //                                       (smallest node in right subtree)
    // ------------------------------------------------------------------------
    bool remove(const std::string& target) {
        BSTNode* parent = nullptr;
        BSTNode* curr = root;

        // Step 1: Locate target node and its parent
        while (curr != nullptr && curr->domain != target) {
            parent = curr;
            if (target < curr->domain) {
                curr = curr->left;
            } else {
                curr = curr->right;
            }
        }

        if (curr == nullptr) {
            return false; // Target not found
        }

        // Case 3: Node has TWO children -> find Inorder Successor
        if (curr->left != nullptr && curr->right != nullptr) {
            BSTNode* succParent = curr;
            BSTNode* succ = curr->right;
            while (succ->left != nullptr) {
                succParent = succ;
                succ = succ->left;
            }

            // Copy successor data into curr (update byte count accurately)
            bytesUsed -= nodeMemory(curr);
            curr->domain = succ->domain;
            curr->category = succ->category;
            curr->threatScore = succ->threatScore;
            bytesUsed += nodeMemory(curr);

            // Now delete the successor node (guaranteed to have 0 or 1 child)
            parent = succParent;
            curr = succ;
        }

        // Case 1 & Case 2: Node has at most ONE child
        BSTNode* child = (curr->left != nullptr) ? curr->left : curr->right;

        if (parent == nullptr) {
            root = child;              // Deleting root node
        } else if (parent->left == curr) {
            parent->left = child;
        } else {
            parent->right = child;
        }

        bytesUsed -= nodeMemory(curr);
        delete curr;
        --count;
        return true;
    }

    // ------------------------------------------------------------------------
    // 5. CLEAR all nodes safely (Post-Order) — O(N)
    // ------------------------------------------------------------------------
    void clear() {
        clearNode(root);
        root = nullptr;
        count = 0;
        bytesUsed = 0;
    }

    // Utility metrics (includes BST Height for Column J evaluation)
    int height() const { return heightNode(root); }
    std::size_t size() const { return count; }
    std::size_t memoryBytes() const { return sizeof(BinarySearchTree) + bytesUsed; }
    double memoryMB() const { return static_cast<double>(memoryBytes()) / (1024.0 * 1024.0); }
};
