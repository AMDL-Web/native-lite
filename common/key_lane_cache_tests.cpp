// Regression tests for common/key_lane_cache.hpp.
//
// The macOS and Windows backends both hit the same failure class: a cached
// prefetch-lane kd pointer kept being reused after the process-global prefetch
// owner was rebuilt, and decrypt then read through a context nobody owned.
// This file reproduces that failure with a "legacy" cache shape and proves the
// shared policy refuses to cache the prefetch lane (and drops lanes whose
// generation moved).
//
// Build: cmake --build <macos build> --target key-lane-cache-tests
// Run:   <build>/key-lane-cache-tests ; exit 0 = pass

#include "key_lane_cache.hpp"

#include <cstdio>
#include <list>
#include <map>
#include <string>
#include <unordered_map>

namespace {

int failures = 0;

void check(const char* name, bool ok) {
    std::printf("{\"check\":\"%s\",\"ok\":%s}\n", name, ok ? "true" : "false");
    if (!ok) ++failures;
}

// A stand-in for a guest decrypt context: the pointer is only valid while the
// process-global context owner says so.
struct FakeContexts {
    int next = 1;
    std::map<int*, bool> alive;
    int prefetchOwner = 0;

    int* make() {
        int* kd = new int(next++);
        alive[kd] = true;
        return kd;
    }
    // SVFootHillSessionCtrl::resetAllContexts(): frees every context.
    void resetAll() {
        for (auto& item : alive) item.second = false;
        prefetchOwner = 0;
    }
    bool valid(const int* kd) const {
        auto found = alive.find(const_cast<int*>(kd));
        return found != alive.end() && found->second;
    }
};

struct LaneEntry {
    std::string adam;
    std::string uri;
    int* kd = nullptr;
};

// The cache shape both backends had before the fix: one LRU keyed by
// (adamId, uri) that also stored adamId 0, with no generation tracking.
class LegacyLaneCache {
public:
    LaneEntry* find(const std::string& adam, const std::string& uri) {
        auto found = index_.find(adam + "\n" + uri);
        if (found == index_.end()) return nullptr;
        entries_.splice(entries_.begin(), entries_, found->second);
        return &*found->second;
    }
    void insert(const std::string& adam, const std::string& uri, int* kd) {
        entries_.push_front(LaneEntry{adam, uri, kd});
        index_[adam + "\n" + uri] = entries_.begin();
    }
    void dropEverything() {
        entries_.clear();
        index_.clear();
    }

private:
    std::list<LaneEntry> entries_;
    std::unordered_map<std::string, std::list<LaneEntry>::iterator> index_;
};

} // namespace

int main() {
    const std::string prefetchAdam = native_lite::kPrefetchAdam;
    const std::string prefetchUri = native_lite::kPrefetchUri;
    const std::string trackAdam = "1720704575";
    const std::string trackUri = "skd://itunes.apple.com/p1494587610/c6";

    // 1. The bug: a legacy cache that stores the prefetch lane keeps serving a
    //    dead kd after resetAllContexts() rebuilt the global prefetch owner.
    {
        FakeContexts contexts;
        LegacyLaneCache legacy;
        contexts.prefetchOwner = 1;
        int* first = contexts.make();
        legacy.insert(prefetchAdam, prefetchUri, first);

        // Another part of the process resets contexts and rebuilds prefetch.
        contexts.resetAll();
        contexts.prefetchOwner = 2;
        int* rebuilt = contexts.make();

        LaneEntry* stale = legacy.find(prefetchAdam, prefetchUri);
        bool staleReturned = stale != nullptr && stale->kd != rebuilt &&
                             !contexts.valid(stale->kd);
        check("legacyPrefetchCacheReturnsDeadPointer", staleReturned);
        check("legacyCacheHidTheRebuild", contexts.prefetchOwner == 2 && rebuilt != nullptr);
    }

    // 2. The shared policy never stores the prefetch lane, so the same reset
    //    produces a miss and the caller rebuilds instead of reusing.
    {
        FakeContexts contexts;
        native_lite::LaneCache<LaneEntry> cache(16);
        contexts.prefetchOwner = 1;
        int* first = contexts.make();
        LaneEntry entry{prefetchAdam, prefetchUri, first};
        check("prefetchInsertRefused", !cache.insert(prefetchAdam, prefetchUri, std::move(entry)));
        check("prefetchCacheStaysEmpty", cache.empty());

        contexts.resetAll();
        contexts.prefetchOwner = 2;
        check("prefetchLookupIsAlwaysAMiss",
              cache.find(prefetchAdam, prefetchUri) == nullptr);
    }

    // 3. Ordinary lanes still get an LRU: hit, refresh, and whole-cache
    //    eviction once the bound is reached.
    {
        native_lite::LaneCache<LaneEntry> cache(2);
        check("ordinaryInsertAccepted",
              cache.insert(trackAdam, trackUri, LaneEntry{trackAdam, trackUri, nullptr}));
        LaneEntry* hit = cache.find(trackAdam, trackUri);
        check("ordinaryHit", hit != nullptr && hit->adam == trackAdam);
        check("limitBound", cache.needsEviction() == false);
        check("insertSecond",
              cache.insert("535824738", "skd://itunes.apple.com/p1410342791/c6",
                           LaneEntry{"535824738", "skd://itunes.apple.com/p1410342791/c6", nullptr}));
        check("evictionRequestedAtLimit", cache.needsEviction());
        check("sizeMatchesLimit", cache.size() == 2);
    }

    // 4. A reset performed outside the cache is visible as a generation move;
    //    entries from the old generation are dropped, not reused.
    {
        native_lite::LaneCache<LaneEntry> cache(16);
        cache.insert(trackAdam, trackUri, LaneEntry{trackAdam, trackUri, nullptr});
        unsigned long long externalGeneration = 0; // bumped by the other owner
        check("sameGenerationKeepsEntries", cache.observeGeneration(externalGeneration) == false);
        check("cacheStillHoldsLane", cache.find(trackAdam, trackUri) != nullptr);
        externalGeneration++; // e.g. a recovery worker reset the contexts
        check("externalResetObserved", cache.observeGeneration(externalGeneration));
        check("oldGenerationDropped", cache.empty());
        check("noStaleHitAfterGenerationMove", cache.find(trackAdam, trackUri) == nullptr);
        const unsigned long long own = cache.bumpGeneration();
        check("ownResetAdvancesGeneration", own > externalGeneration);
    }

    // 5. clear() empties the entry list so the caller can release owners first.
    {
        native_lite::LaneCache<LaneEntry> cache(4);
        cache.insert(trackAdam, trackUri, LaneEntry{trackAdam, trackUri, nullptr});
        cache.entries().front().kd = nullptr; // caller would release here
        cache.clear();
        check("clearEmptiesCache", cache.empty() && cache.find(trackAdam, trackUri) == nullptr);
    }

    std::printf("{\"prefetchLaneRegression\":%s,\"failures\":%d}\n",
                failures == 0 ? "pass" : "fail", failures);
    return failures == 0 ? 0 : 1;
}
