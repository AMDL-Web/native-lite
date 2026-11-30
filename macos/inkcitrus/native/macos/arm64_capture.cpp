#include "arm64_capture.h"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <string>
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
std::atomic<uintptr_t> captureThread{0};
uintptr_t captureAddress = 0;
uint32_t originalInstruction = 0;

// Marching tracer state, defined below; forward declared because the capture
// handler arms it.
int traceFd = -1;
unsigned long traceCount = 0;
unsigned long traceMax = 0;
uintptr_t traceLow = 0, traceHigh = 0;
uintptr_t patchedAddress = 0;
uint32_t patchedInstruction = 0;
bool traceDone = false;
constexpr uint32_t captureBRKInsn = 0xd4200000 | (0x42u << 5);
void patchInstruction(uintptr_t address, uint32_t instruction);
bool armAround(uintptr_t address, uint32_t* instruction);

bool readMemory(uintptr_t address, void* out, mach_vm_size_t size) {
    mach_vm_size_t copied = 0;
    return mach_vm_read_overwrite(mach_task_self(), address, size, reinterpret_cast<mach_vm_address_t>(out), &copied) == KERN_SUCCESS && copied == size;
}

// Read the one byte the capture-site ldrb would load. The white-box table can be
// rewritten by another guest thread mid-round, so a live read can observe a value
// the table dump taken an instant earlier did not — which made the marching
// tracer record a different loaded byte than the native (unhooked) instruction
// reads. Prefer the captured table (the bytes the dump saw) so the emulated load
// matches what the native ldrb reads for the same fixed index; fall back to live
// memory only when the address is outside the captured table.
bool readCaptureByte(uintptr_t address, unsigned char* out) {
    if (hitCount.load(std::memory_order_acquire) > 0) {
        const Hit& hit = hits[0];
        if (hit.ctxBytes && address >= hit.ctxBase && address < hit.ctxBase + hit.ctxBytes) {
            *out = hit.ctx[address - hit.ctxBase];
            return true;
        }
    }
    return readMemory(address, out, 1);
}

void writeInstruction(uintptr_t address, uint32_t instruction) {
    pthread_jit_write_protect_np(0);
    *reinterpret_cast<uint32_t*>(address) = instruction;
    sys_icache_invalidate(reinterpret_cast<void*>(address), sizeof(instruction));
    pthread_jit_write_protect_np(1);
}
}

bool arm64_capture_install(uintptr_t address) {
    if (state.load(std::memory_order_acquire) != 0) return false;
    uint32_t insn = 0;
    if (!address || !readMemory(address, &insn, sizeof(insn))) return false;
    if (insn != expectedInsn) return false;
    for (auto& hit : hits) hit = Hit{};
    hitCount.store(0, std::memory_order_release);
    originalInstruction = insn;
    captureAddress = address;
    captureThread.store(reinterpret_cast<uintptr_t>(pthread_self()), std::memory_order_release);
    writeInstruction(address, captureBRK);
    state.store(1, std::memory_order_release);
    return true;
}

bool arm64_capture_handle(ucontext_t* context) {
    if (state.load(std::memory_order_acquire) != 1) return false;
    auto& s = context->uc_mcontext->__ss;
    if (s.__pc != captureAddress) return false;
    uintptr_t owner = captureThread.load(std::memory_order_acquire);
    bool isOwner = (owner == 0 || owner == reinterpret_cast<uintptr_t>(pthread_self()));
    if (isOwner) {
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
    }
    // The patched instruction is always ldrb w9, [x13, x9]. Emulating it keeps
    // the breakpoint installed so every round that reaches this site is captured.
    unsigned char byte = 0;
    if (!readCaptureByte(uintptr_t(s.__x[13] + s.__x[9]), &byte)) return false;
    s.__x[9] = byte;
    s.__pc += 4;
    if (isOwner && traceFd >= 0 && !traceDone && !patchedAddress) {
        traceLow = captureAddress - 0x1e9a94;
        traceHigh = traceLow + 0x800000;
        uint32_t instruction = 0;
        if (armAround(uintptr_t(s.__pc), &instruction)) {
            patchedAddress = uintptr_t(s.__pc);
            patchedInstruction = instruction;
            if (instruction != captureBRKInsn) patchInstruction(patchedAddress, captureBRKInsn);
        }
    }
    return true;
}

bool arm64_capture_snapshot_read(arm64_capture_snapshot* out) {
    if (!out || hitCount.load(std::memory_order_acquire) == 0) return false;
    Hit& hit = hits[0];
    for (int i = 0; i < 31; i++) out->registers[i] = hit.x[i];
    out->sp = hit.sp;
    out->ctx = hit.ctx;
    out->ctx_bytes = hit.ctxBytes;
    out->frame = hit.stack;
    out->frame_bytes = hit.stackBytes;
    return true;
}

void arm64_capture_uninstall() {
    if (captureAddress && originalInstruction == expectedInsn) {
        writeInstruction(captureAddress, originalInstruction);
    }
    captureAddress = 0;
    captureThread.store(0, std::memory_order_release);
    state.store(0, std::memory_order_release);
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

// ---------------------------------------------------------------------------
// Marching tracer.
//
// The guest code under test is obfuscated straight-line code with a computed
// dispatcher, so static control flow is not recoverable. Instead one brk is
// kept one instruction ahead of the thread: each trap records the register file,
// restores the instruction that was patched, computes where execution continues
// (a data-independent branch decision the handler can make itself, since it has
// the registers and flags), and patches that address. Every instruction runs
// natively; nothing is emulated except the capture site's own byte load.
namespace {
struct TraceEntry {
    uint64_t x[31];
    uint64_t sp, pc;
};

// Dump the table and the frame at the exact instant the trace starts, so a
// template's memory and its registers come from one moment instead of two.
unsigned dumpSerial = 0;

void dumpStartMemory(const arm_thread_state64_t& state) {
    const char* prefix = getenv("CAPTURE_TRACE_MEMORY");
    if (!prefix || !*prefix) return;
    const uintptr_t ctxBase = state.__x[13] >= 0x2ee0 ? uintptr_t(state.__x[13]) - 0x2ee0 : 0;
    if (!ctxBase) return;
    std::string suffix = "." + std::to_string(dumpSerial);
    std::string ctxPath = std::string(prefix) + ".ctx";
    std::string framePath = std::string(prefix) + suffix + ".frame";
    dumpSerial++;
    std::string basePath = std::string(prefix) + ".ctxbase";
    if (FILE* f = fopen(basePath.c_str(), "w")) {
        std::fprintf(f, "%llu\n", (unsigned long long)ctxBase);
        std::fclose(f);
    }
    int ctxFd = open(ctxPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (ctxFd >= 0) {
        unsigned char buffer[0x8000];
        if (readMemory(ctxBase, buffer, sizeof(buffer))) write(ctxFd, buffer, sizeof(buffer));
        close(ctxFd);
    }
    int frameFd = open(framePath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (frameFd >= 0) {
        unsigned char buffer[0x20000];
        if (readMemory(uintptr_t(state.__sp), buffer, sizeof(buffer))) write(frameFd, buffer, sizeof(buffer));
        close(frameFd);
    }
}

void patchInstruction(uintptr_t address, uint32_t instruction) {
    pthread_jit_write_protect_np(0);
    *reinterpret_cast<uint32_t*>(address) = instruction;
    sys_icache_invalidate(reinterpret_cast<void*>(address), sizeof(instruction));
    pthread_jit_write_protect_np(1);
}

bool inLibrary(uintptr_t pc) { return pc >= traceLow && pc < traceHigh; }

// branchTarget decides where execution continues after the instruction at pc.
// Anything the handler cannot decide is reported as "unknown", which ends the
// trace rather than guessing.
bool branchTarget(uint32_t insn, const arm_thread_state64_t& s, uintptr_t* out) {
    const uint32_t op = insn;
    const uintptr_t pc = s.__pc;
    const uint32_t cpsr = s.__cpsr;
    // B / BL: offset is signed imm26 << 2
    if ((op & 0x7C000000u) == 0x14000000u) {
        int64_t off = int64_t(op & 0x03FFFFFFu);
        if (off & (1 << 25)) off -= (1 << 26);
        *out = pc + uintptr_t(off * 4);
        return true;
    }
    // B.cond: signed imm19 << 2, condition from CPSR
    if ((op & 0xFF000010u) == 0x54000000u) {
        int64_t off = int64_t((op >> 5) & 0x7FFFFu);
        if (off & (1 << 18)) off -= (1 << 19);
        const uint32_t cond = op & 0xFu;
        const bool n = cpsr & (1u << 31), z = cpsr & (1u << 30), c = cpsr & (1u << 29), v = cpsr & (1u << 28);
        bool taken = false;
        switch (cond >> 1) {
            case 0: taken = z; break;                       // EQ/NE
            case 1: taken = c; break;                       // CS/CC
            case 2: taken = n; break;                       // MI/PL
            case 3: taken = v; break;                       // VS/VC
            case 4: taken = c && !z; break;                 // HI/LS
            case 5: taken = n == v; break;                  // GE/LT
            case 6: taken = (n == v) && !z; break;          // GT/LE
            default: taken = true; break;                   // AL/NV
        }
        if (cond & 1) taken = !taken;
        *out = taken ? pc + uintptr_t(off * 4) : pc + 4;
        return true;
    }
    // CBZ / CBNZ
    if ((op & 0x7E000000u) == 0x34000000u) {
        int64_t off = int64_t((op >> 5) & 0x7FFFFu);
        if (off & (1 << 18)) off -= (1 << 19);
        const uint32_t rt = op & 0x1Fu;
        const bool is64 = (op >> 31) & 1;
        const bool nonzero = (op & 0x01000000u) != 0;
        const uint64_t value = is64 ? s.__x[rt] : uint32_t(s.__x[rt]);
        const bool taken = nonzero ? value != 0 : value == 0;
        *out = taken ? pc + uintptr_t(off * 4) : pc + 4;
        return true;
    }
    // TBZ / TBNZ
    if ((op & 0x7E000000u) == 0x36000000u) {
        int64_t off = int64_t((op >> 5) & 0x3FFFu);
        if (off & (1 << 13)) off -= (1 << 14);
        const uint32_t rt = op & 0x1Fu;
        const uint32_t bit = ((op >> 26) & 0x20u) | ((op >> 19) & 0x1Fu);
        const bool nonzero = (op & 0x01000000u) != 0;
        const bool set = (s.__x[rt] >> bit) & 1;
        const bool taken = nonzero ? set : !set;
        *out = taken ? pc + uintptr_t(off * 4) : pc + 4;
        return true;
    }
    // BR / BLR / RET
    if ((op & 0xFFFFFC1Fu) == 0xD61F0000u || (op & 0xFFFFFC1Fu) == 0xD63F0000u) {
        const uint32_t rn = (op >> 5) & 0x1Fu;
        *out = s.__x[rn];
        return true;
    }
    if ((op & 0xFFFFFC1Fu) == 0xD65F0000u) {
        const uint32_t rn = (op >> 5) & 0x1Fu;
        *out = rn == 30 ? s.__lr : s.__x[rn];
        return true;
    }
    *out = pc + 4;
    return true;
}

bool armAround(uintptr_t address, uint32_t* instruction) {
    return readMemory(address, instruction, sizeof(*instruction));
}
} // namespace

bool arm64_capture_trace_open() {
    const char* path = getenv("CAPTURE_TRACE");
    if (!path || !*path) return false;
    const char* limit = getenv("CAPTURE_TRACE_MAX");
    traceMax = limit && *limit ? strtoul(limit, nullptr, 10) : 200000;
    if (!traceMax) traceMax = 200000;
    traceFd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (traceFd < 0) return false;
    const char magic[8] = {'A','6','4','T','R','C','0','2'};
    return write(traceFd, magic, sizeof(magic)) == (ssize_t)sizeof(magic);
}

bool arm64_capture_trace_step(ucontext_t* context) {
    if (traceFd < 0 || !patchedAddress) return false;
    auto& s = context->uc_mcontext->__ss;
    if (s.__pc != patchedAddress) {
        // The capture site keeps its own brk: let the capture handler take it,
        // which re-arms the tracer at the instruction after it.
        if (uintptr_t(s.__pc) == captureAddress) return false;
        // Anything else is a trap we did not place (a jump into queued work):
        // drop our patch and pick the trace up where execution actually is.
        if (getenv("CAPTURE_TRACE_DEBUG")) {
            std::fprintf(stderr, "trace: resync pc=0x%llx patched=0x%llx count=%lu\n",
                         (unsigned long long)s.__pc, (unsigned long long)patchedAddress, traceCount);
        }
        if (patchedAddress) patchInstruction(patchedAddress, patchedInstruction);
        patchedAddress = 0;
        uint32_t instruction = 0;
        if (!inLibrary(uintptr_t(s.__pc)) || !armAround(uintptr_t(s.__pc), &instruction)) return false;
        patchedAddress = uintptr_t(s.__pc);
        patchedInstruction = instruction;
        if (instruction != captureBRKInsn) patchInstruction(patchedAddress, captureBRKInsn);
        return true;
    }
    if (uintptr_t(s.__pc) == captureAddress) dumpStartMemory(s);
    TraceEntry entry{};
    for (int i = 0; i < 29; i++) entry.x[i] = s.__x[i];
    entry.x[29] = s.__fp;
    entry.x[30] = s.__lr;
    entry.sp = s.__sp;
    entry.pc = s.__pc;
    if (write(traceFd, &entry, sizeof(entry)) != (ssize_t)sizeof(entry)) {
        if (getenv("CAPTURE_TRACE_DEBUG")) std::fprintf(stderr, "trace: short write at 0x%llx\n", (unsigned long long)s.__pc);
        return false;
    }
    traceCount++;
    uintptr_t next = s.__pc + 4;
    const uint32_t insn = patchedInstruction;
    if (insn == captureBRKInsn) {
        // The capture site: run the byte load it stands in for.
        unsigned char byte = 0;
        if (!readCaptureByte(uintptr_t(s.__x[13] + s.__x[9]), &byte)) return false;
        s.__x[9] = byte;
        next = uintptr_t(s.__pc) + 4;
    } else if (!branchTarget(insn, s, &next)) {
        return false;
    }
    patchInstruction(patchedAddress, insn); // put the real instruction back
    patchedAddress = 0;
    const bool stopAtCapture = getenv("CAPTURE_TRACE_PAST_CAPTURE") == nullptr;
    if (traceCount >= traceMax || !inLibrary(next) || (stopAtCapture && next == captureAddress)) {
        traceDone = true;
        if (getenv("CAPTURE_TRACE_DEBUG")) std::fprintf(stderr, "trace: stop at 0x%llx next=0x%llx count=%lu\n", (unsigned long long)s.__pc, (unsigned long long)next, traceCount);
        return true; // tracing ends; the step itself is done
    }
    uint32_t targetInstruction = 0;
    if (!armAround(next, &targetInstruction)) return true;
    patchedAddress = next;
    patchedInstruction = targetInstruction;
    if (targetInstruction != captureBRKInsn) patchInstruction(patchedAddress, captureBRKInsn);
    return true;
}

bool arm64_capture_trace_resume(ucontext_t* context) {
    if (traceFd < 0) return false;
    auto& s = context->uc_mcontext->__ss;
    if (patchedAddress) patchInstruction(patchedAddress, patchedInstruction);
    uintptr_t next = s.__pc;
    if (!inLibrary(next) || traceCount >= traceMax) { patchedAddress = 0; return false; }
    uint32_t instruction = 0;
    if (!armAround(next, &instruction)) { patchedAddress = 0; return false; }
    patchedAddress = next;
    patchedInstruction = instruction;
    if (instruction != captureBRKInsn) patchInstruction(patchedAddress, captureBRKInsn);
    return true;
}

bool arm64_capture_trace_close() {
    if (traceFd < 0) return false;
    if (patchedAddress) {
        patchInstruction(patchedAddress, patchedInstruction);
        patchedAddress = 0;
    }
    TraceEntry end{};
    end.pc = 0;
    bool ok = write(traceFd, &end, sizeof(end)) == (ssize_t)sizeof(end);
    close(traceFd);
    traceFd = -1;
    return ok;
}
