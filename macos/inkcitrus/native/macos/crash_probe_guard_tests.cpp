// Deterministic unit test for crash_probe_call_guarded SIGABRT recovery.
//
// Proves:
// 1. Normal guarded calls execute and return true.
// 2. Repeated abort() calls are all intercepted (no SA_RESETHAND decay), even
//    when install_crash_probe() was never called beforehand.
// 3. Nested guarded calls preserve and restore the outer sigjmp_buf state both
//    when the outer call continues normally and when the outer call also aborts.
// 4. Guarded recovery is thread-local and works on secondary threads.

#include "crash_probe.h"

#include <cstdio>
#include <cstdlib>
#include <thread>

namespace {

struct CounterCtx {
    int value = 0;
};

struct NestedCtx {
    bool innerReturned = true;
    bool outerReachedAfterInner = false;
    bool abortOuterAfterInner = false;
};

void normalFn(void* raw) {
    auto* ctx = static_cast<CounterCtx*>(raw);
    ctx->value += 41;
}

void abortFn(void* raw) {
    if (raw) {
        auto* ctx = static_cast<CounterCtx*>(raw);
        ctx->value += 1;
    }
    std::abort();
}

void nestedOuterFn(void* raw) {
    auto* ctx = static_cast<NestedCtx*>(raw);
    ctx->innerReturned = crash_probe_call_guarded(abortFn, nullptr);
    ctx->outerReachedAfterInner = true;
    if (ctx->abortOuterAfterInner) {
        std::abort();
    }
}

} // namespace

int main() {
    // 1. Normal execution before any abort.
    CounterCtx normalCtx{1};
    bool okNormal = crash_probe_call_guarded(normalFn, &normalCtx) && normalCtx.value == 42;

    // 2. Repeated aborts (5x) without calling install_crash_probe() first.
    int interceptedCount = 0;
    CounterCtx abortCtx{0};
    for (int i = 0; i < 5; ++i) {
        if (!crash_probe_call_guarded(abortFn, &abortCtx)) {
            ++interceptedCount;
        }
    }
    bool okRepeated = (interceptedCount == 5 && abortCtx.value == 5);

    // 3a. Nested: inner aborts, outer survives and returns true.
    NestedCtx nestedSurvive{};
    bool outerOk = crash_probe_call_guarded(nestedOuterFn, &nestedSurvive);
    bool okNestedSurvive = outerOk && !nestedSurvive.innerReturned && nestedSurvive.outerReachedAfterInner;

    // 3b. Nested: inner aborts, then outer also aborts and is intercepted.
    NestedCtx nestedBoth{};
    nestedBoth.abortOuterAfterInner = true;
    bool outerAbortedOk = !crash_probe_call_guarded(nestedOuterFn, &nestedBoth);
    bool okNestedBoth = outerAbortedOk && !nestedBoth.innerReturned && nestedBoth.outerReachedAfterInner;

    // 4. Normal execution after repeated + nested aborts.
    CounterCtx afterCtx{10};
    bool okAfter = crash_probe_call_guarded(normalFn, &afterCtx) && afterCtx.value == 51;

    // 5. Secondary thread guarded abort does not kill process.
    bool threadAbortIntercepted = false;
    bool threadNormalAfter = false;
    std::thread worker([&]() {
        threadAbortIntercepted = !crash_probe_call_guarded(abortFn, nullptr);
        CounterCtx c{0};
        threadNormalAfter = crash_probe_call_guarded(normalFn, &c) && c.value == 41;
    });
    worker.join();
    bool okThread = threadAbortIntercepted && threadNormalAfter;

    bool pass = okNormal && okRepeated && okNestedSurvive && okNestedBoth && okAfter && okThread;
    std::printf("{\"check\":\"crashProbeGuard\",\"normal\":%s,\"repeatedAborts\":%d,"
                "\"nestedSurvive\":%s,\"nestedBoth\":%s,\"afterAborts\":%s,"
                "\"workerThread\":%s,\"pass\":%s}\n",
                okNormal ? "true" : "false",
                interceptedCount,
                okNestedSurvive ? "true" : "false",
                okNestedBoth ? "true" : "false",
                okAfter ? "true" : "false",
                okThread ? "true" : "false",
                pass ? "true" : "false");
    return pass ? 0 : 1;
}
