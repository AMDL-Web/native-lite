#pragma once
// Bounded key-lane cache policy shared by the native backends.
//
// The Apple Music runtime keeps FairPlay decrypt contexts in
// SVFootHillSessionCtrl.  There are two ways a cached kd pointer can go stale:
//
//   1. Somebody calls SVFootHillSessionCtrl::resetAllContexts().  That empties
//      the controller's context map, i.e. the second reference every
//      decryptContext() result is held by, so every cached kd pointer becomes
//      a pointer into freed memory.
//   2. The prefetch lane (adamId 0) is special: its PContext is owned by a
//      process-global prefetch owner rather than by the lane cache.  A cache
//      that stores the prefetch lane anyway keeps handing out the old kd after
//      the global owner was rebuilt, which decrypts with a dead context.
//      Windows observed exactly that in its soak: correct prefetch plaintext
//      until the first prefetch /key capture, a constant wrong answer after.
//
// The policy enforced here is therefore:
//
//   - the prefetch lane is never stored; openers must keep their own owner for
//     it (see native-lite/macos key_context.cpp and windows drm_lib.c);
//   - every reset bumps a generation, and entries created under an older
//     generation are dropped instead of being reused.
//
// It is header-only and has no platform or guest dependencies so the policy
// can be regression-tested on any host (common/key_lane_cache_tests.cpp).

#include <cstddef>
#include <list>
#include <string>
#include <unordered_map>

namespace native_lite {

inline constexpr const char* kPrefetchAdam = "0";
inline constexpr const char* kPrefetchUri =
    "skd://itunes.apple.com/P000000000/s1/e1";

// adamId 0 is the shared prefetch key that every track uses; Apple holds its
// context in the global prefetch owner, so it must not be cached per lane.
inline bool isPrefetchLane(const char* adam) {
    return adam != nullptr && std::string(adam) == kPrefetchAdam;
}

inline std::string laneCacheKey(const std::string& adam, const std::string& uri) {
    std::string key = adam;
    key.push_back('\n');
    key += uri;
    return key;
}

template <class Entry>
class LaneCache {
public:
    using Entries = std::list<Entry>;

    explicit LaneCache(size_t limit) : limit_(limit ? limit : 1) {}

    size_t limit() const { return limit_; }
    size_t size() const { return entries_.size(); }
    bool empty() const { return entries_.empty(); }
    Entries& entries() { return entries_; }
    const Entries& entries() const { return entries_; }
    unsigned long long generation() const { return generation_; }

    // Returns the cached entry for a lane and refreshes its LRU position, or
    // nullptr when the caller must acquire a fresh one.  The prefetch lane is
    // never a hit: its owner lives outside this cache.
    Entry* find(const std::string& adam, const std::string& uri) {
        if (isPrefetchLane(adam.c_str())) return nullptr;
        auto found = index_.find(laneCacheKey(adam, uri));
        if (found == index_.end()) return nullptr;
        entries_.splice(entries_.begin(), entries_, found->second);
        return &*found->second;
    }

    // Stores a freshly acquired entry.  Returns false (and stores nothing) for
    // the prefetch lane, which must stay owned by its dedicated owner.
    bool insert(const std::string& adam, const std::string& uri, Entry&& entry) {
        if (isPrefetchLane(adam.c_str())) return false;
        const std::string key = laneCacheKey(adam, uri);
        auto found = index_.find(key);
        if (found != index_.end()) {
            entries_.erase(found->second);
            index_.erase(found);
        }
        entries_.push_front(std::move(entry));
        index_[key] = entries_.begin();
        return true;
    }

    // resetAllContexts() invalidates every kd pointer at once, so eviction is
    // whole-cache: tell the caller to drop the entries before paying for the
    // next license acquisition.
    bool needsEviction() const { return entries_.size() >= limit_; }

    // Drops the entry list without touching guest state; the caller releases
    // owners/keys in its own required order.
    void clear() {
        entries_.clear();
        index_.clear();
    }

    // A reset that this cache did not perform (another part of the process
    // reset the FairPlay contexts) is only visible as a generation move.
    bool observeGeneration(unsigned long long generation) {
        if (generation == generation_) return false;
        clear();
        generation_ = generation;
        return true;
    }

    unsigned long long bumpGeneration() { return ++generation_; }

private:
    size_t limit_;
    unsigned long long generation_ = 0;
    Entries entries_;
    std::unordered_map<std::string, typename Entries::iterator> index_;
};

} // namespace native_lite
