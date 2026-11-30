#include "arm64_capture.h"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstring>
#include <atomic>

namespace {
constexpr uint32_t captureBRK = 0xd4200000 | (0x42u << 5);
constexpr uint32_t expectedInsn = 0x386969a9; // ldrb w9, [x13, x9]
constexpr size_t ctxSize = 0x8000;
constexpr size_t stackSize = 0x20000;
constexpr size_t maxHits = 8;
struct Hit {
    uint64_t x[31]{};
    uint64_t fp = 0, lr = 0, sp = 0, pc = 0;
    uint64_t ctxBase = 0;
    uint64_t ctxBytes = 0;
    uint64_t stackBytes = 0;
    unsigned char ctx[ctxSize]{};
    unsigned char stack[stackSize]{};
};
Hit hits[maxHits];
std::atomic<unsigned> hitCount{0};
std::atomic<int> state{0};
uintptr_t captureAddress = 0;
uint32_t originalInstruction = 0;

bool readMemory(uintptr_t address, void* out, mach_vm_size_t size) {
    mach_vm_size_t copied = 0;
    return mach_vm_read_overwrite(mach_task_self(), address, size, reinterpret_cast<mach_vm_address_t>(out), &copied) == KERN_SUCCESS && copied == size;
}

void writeInstruction(uintptr_t address, uint32_t instruction) {
    pthread_jit_write_protect_np(0);
    *reinterpret_cast<uint32_t*>(address) = instruction;
    sys_icache_invalidate(reinterpret_cast<void*>(address), sizeof(instruction));
    pthread_jit_write_protect_np(1);
}
}

bool arm64_capture_install(uintptr_t address) {
    if (!address || !readMemory(address, &originalInstruction, sizeof(originalInstruction))) return false;
    if (originalInstruction != expectedInsn) return false;
    for (auto& hit : hits) hit = Hit{};
    hitCount.store(0, std::memory_order_release);
    captureAddress = address;
    writeInstruction(address, captureBRK);
    state.store(1, std::memory_order_release);
    return true;
}

bool arm64_capture_handle(ucontext_t* context) {
    if (state.load(std::memory_order_acquire) != 1) return false;
    auto& s = context->uc_mcontext->__ss;
    if (s.__pc != captureAddress) return false;
    unsigned n = hitCount.load(std::memory_order_relaxed);
    if (n < maxHits) {
        Hit& hit = hits[n];
        for (int i = 0; i < 29; i++) hit.x[i] = s.__x[i];
        hit.fp = s.__fp; hit.lr = s.__lr; hit.x[29] = s.__fp; hit.x[30] = s.__lr;
        hit.sp = s.__sp; hit.pc = s.__pc;
        uintptr_t table = s.__x[13];
        if (table >= 0x2ee0) {
            hit.ctxBase = table - 0x2ee0;
            hit.ctxBytes = readMemory(hit.ctxBase, hit.ctx, ctxSize) ? ctxSize : 0;
        }
        hit.stackBytes = readMemory(hit.sp, hit.stack, stackSize) ? stackSize : 0;
        hitCount.store(n + 1, std::memory_order_release);
    }
    // The patched instruction is always ldrb w9, [x13, x9]. Emulating it keeps
    // the breakpoint installed so every round that reaches this site is captured.
    mach_vm_size_t copied = 0;
    unsigned char byte = 0;
    if (mach_vm_read_overwrite(mach_task_self(), s.__x[13] + s.__x[9], 1, reinterpret_cast<mach_vm_address_t>(&byte), &copied) != KERN_SUCCESS || copied != 1) return false;
    s.__x[9] = byte;
    s.__pc += 4;
    return true;
}

bool arm64_capture_done() { return hitCount.load(std::memory_order_acquire) != 0; }

size_t arm64_capture_write(const char* path) {
    unsigned count = hitCount.load(std::memory_order_acquire);
    if (!count) return 0;
    if (captureAddress) writeInstruction(captureAddress, originalInstruction);
    state.store(3, std::memory_order_release);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    const char magic[8] = {'A','6','4','C','A','P','0','2'};
    uint64_t n64 = count;
    size_t total = 0;
    auto put = [&](const void* data, size_t n) {
        const unsigned char* p = static_cast<const unsigned char*>(data);
        while (n) {
            ssize_t w = write(fd, p, n);
            if (w <= 0) return false;
            p += w; n -= size_t(w); total += size_t(w);
        }
        return true;
    };
    bool ok = put(magic, sizeof(magic)) && put(&n64, sizeof(n64));
    for (unsigned i = 0; ok && i < count; i++) {
        Hit& hit = hits[i];
        ok = put(&hit.x, sizeof(hit.x)) && put(&hit.fp, sizeof(hit.fp)) && put(&hit.lr, sizeof(hit.lr)) &&
            put(&hit.sp, sizeof(hit.sp)) && put(&hit.pc, sizeof(hit.pc)) && put(&hit.ctxBase, sizeof(hit.ctxBase)) &&
            put(&hit.ctxBytes, sizeof(hit.ctxBytes)) && put(&hit.stackBytes, sizeof(hit.stackBytes)) &&
            put(hit.ctx, hit.ctxBytes) && put(hit.stack, hit.stackBytes);
    }
    close(fd);
    chmod(path, 0600);
    return ok ? total : 0;
}
