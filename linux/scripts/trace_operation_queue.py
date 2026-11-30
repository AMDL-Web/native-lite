#!/usr/bin/env python3
"""trace_operation_queue.py — gdb script: timeline and end state of
mediaplatform's operation scheduler during drm_lib_init().

Why this exists (native-lite Linux phase 5): the playback lease is requested,
`SVPlaybackLeaseManager::requestLease` then waits on a `mediaplatform::Semaphore`
forever, every thread is parked in a futex wait and no socket ever opens.  The
open question is whether the lease `Operation` is enqueued at all, whether a
worker ever executes it, and whether the queue believes its concurrency budget is
exhausted.  Instrumenting with ptrace breakpoints (gdb) rather than patching the
guest code keeps the guest's own logic untouched.

Usage (gdb must be the parent of the traced process; no ptrace_scope change):

    gdb -batch -q -x linux/scripts/trace_operation_queue.py \
        --args runtime/native-lite-server runtime session --port 12979

Environment: TRACE_SECONDS (default 45), TRACE_MAX_EVENTS (default 400).
Output: one line per scheduler event, then a state table.
"""

import os
import re
import sys
import threading
import time

import gdb

LIB_MP = "libmediaplatform.so"
LIB_SSC = "libstoreservicescore.so"

TRACE_SECONDS = float(os.environ.get("TRACE_SECONDS", "45"))
MAX_EVENTS = int(os.environ.get("TRACE_MAX_EVENTS", "400"))

# Guest offsets (verified with nm/objdump on the shipped x86_64 libraries).
OFF = {
    "addOperation": (LIB_MP, 0x122A40),
    "_beginExecutingOperations": (LIB_MP, 0x122B00),
    "_executeOperation": (LIB_MP, 0x123F30),
    "_operationDidFinish": (LIB_MP, 0x124200),
    "Operation::start": (LIB_MP, 0x1272B0),
    "Operation::main": (LIB_MP, 0x1271F0),
    "Semaphore::signal": (LIB_MP, 0x127F10),
    "Semaphore::wait": (LIB_MP, 0x127F70),
    "PlaybackLeaseSession::beginLease": (LIB_SSC, 0x15CA70),
    "PlaybackLeaseSession::_addOperation": (LIB_SSC, 0x15E0A0),
    "PlaybackLeaseSession::_finishRequest": (LIB_SSC, 0x15E880),
    "URLRequest::run": (LIB_SSC, 0x147B00),
    "URLRequest::runWithTimeout": (LIB_SSC, 0x14D860),
    "URLRequest::_performActionsForResponse": (LIB_SSC, 0x14B820),
    "URLBagRequest::run": (LIB_SSC, 0x19A8D0),
    "URLBagRequest::runWithTimeout": (LIB_SSC, 0x19B460),
    "URLBagRequest::runAsyncWithTimeout": (LIB_SSC, 0x19A910),
    "RequestContext::bagCache": (LIB_SSC, 0x179EB0),
    "PingURLProtocolAction::performWithContext": (LIB_SSC, 0x111FC0),
    "AnisetteProtocolAction::performWithContext": (LIB_SSC, 0x1AD490),
    "AnisetteProtocolAction::performWithContext2": (LIB_SSC, 0x1AD980),
    "AnisetteProtocolAction::_provisionWithContext": (LIB_SSC, 0x1AD660),
    "AnisetteProtocolAction::_syncMachineWithContext": (LIB_SSC, 0x1AD7D0),
    "bag.enqueue_call": (LIB_SSC, 0x19B4D4),      # call *0x40(%rax), rax = queue vptr
}

# OperationQueue object layout (from the disassembly of addOperation /
# _beginExecutingOperations / suspend / resume).
Q_ENQ_BEGIN = 0xC0
Q_ENQ_END = 0xC8
Q_EXE_BEGIN = 0xD8
Q_EXE_END = 0xE0
Q_SUSPENDED = 0x140
Q_MAX_CONCURRENT = 0x148
OP_STATUS = 0xB0

t0 = time.monotonic()
counts = {}
seen_ops = {}          # op ptr -> dict
queues = {}            # queue ptr -> True
events = 0


def ms():
    return int((time.monotonic() - t0) * 1000)


def inferior():
    return gdb.selected_inferior()


def read_u64(addr):
    try:
        return int.from_bytes(inferior().read_memory(addr, 8), "little")
    except gdb.MemoryError:
        return None


def read_u32(addr):
    try:
        return int.from_bytes(inferior().read_memory(addr, 4), "little")
    except gdb.MemoryError:
        return None


def read_u8(addr):
    try:
        return inferior().read_memory(addr, 1)[0]
    except gdb.MemoryError:
        return None


def read_cstr(addr, limit=160):
    try:
        data = inferior().read_memory(addr, limit).tobytes()
    except gdb.MemoryError:
        return "?"
    end = data.find(b"\x00")
    if end >= 0:
        data = data[:end]
    try:
        return data.decode("ascii", "replace")
    except Exception:
        return "?"


def op_type(obj):
    """Itanium C++ ABI: vptr[-1] is the typeinfo, typeinfo+8 the mangled name."""
    if not obj:
        return "?"
    vptr = read_u64(obj)
    if not vptr:
        return "?"
    ti = read_u64(vptr - 8)
    if not ti:
        return "?"
    name = read_u64(ti + 8)
    if not name:
        return "?"
    return read_cstr(name, 120)


def proc_maps():
    pid = gdb.selected_inferior().pid
    try:
        with open("/proc/%d/maps" % pid, "r") as f:
            return f.read().splitlines()
    except OSError:
        return []


def base_of(libname):
    best = None
    for line in proc_maps():
        if not line.rstrip().endswith("/" + libname):
            continue
        start = int(line.split("-")[0], 16)
        if best is None or start < best:
            best = start
    return best


def cur_tid():
    th = gdb.selected_thread()
    return th.ptid[1] if th else 0


def note(kind, **kw):
    global events
    counts[kind] = counts.get(kind, 0) + 1
    events += 1
    if counts[kind] > MAX_EVENTS:
        if counts[kind] == MAX_EVENTS + 1:
            gdb.write("%8d %6d %-34s (further events suppressed)\n" % (ms(), cur_tid(), kind))
        return
    parts = ["%s=%s" % (k, ("0x%x" % v) if isinstance(v, int) else v) for k, v in kw.items()]
    gdb.write("%8d %6d %-34s %s\n" % (ms(), cur_tid(), kind, " ".join(parts)))


def remember_op(op, kind):
    if not op:
        return
    rec = seen_ops.get(op)
    if rec is None:
        rec = {"type": op_type(op), "added": None, "started": 0, "finished": 0}
        seen_ops[op] = rec
    if kind == "queue.add" and rec["added"] is None:
        rec["added"] = ms()
    if kind == "op.start":
        rec["started"] += 1
    if kind == "queue.finish":
        rec["finished"] += 1


class Trace(gdb.Breakpoint):
    def __init__(self, name, addr):
        super(Trace, self).__init__("*0x%x" % addr, internal=False)
        self.trace_name = name
        self.silent = True

    def stop(self):
        try:
            self.on_hit()
        except gdb.error as exc:
            gdb.write("  [trace error in %s: %s]\n" % (self.trace_name, exc))
        return False

    def reg(self, name):
        return int(gdb.parse_and_eval("$" + name)) & 0xFFFFFFFFFFFFFFFF

    def on_hit(self):
        n = self.trace_name
        if n == "addOperation":
            queue = self.reg("rdi")
            sp = self.reg("rsi")
            op = read_u64(sp)
            queues[queue] = True
            note("queue.add", queue=queue, op=op, type=op_type(op))
            remember_op(op, "queue.add")
        elif n == "_beginExecutingOperations":
            queues[self.reg("rdi")] = True
            note("queue.begin", queue=self.reg("rdi"))
        elif n == "_executeOperation":
            queue = self.reg("rdi")
            op = read_u64(self.reg("rsi"))
            note("queue.execute", queue=queue, op=op, type=op_type(op))
        elif n == "_operationDidFinish":
            op = read_u64(self.reg("rsi"))
            note("queue.finish", op=op, type=op_type(op))
            remember_op(op, "queue.finish")
        elif n == "Operation::start":
            op = self.reg("rdi")
            note("op.start", op=op, type=op_type(op))
            remember_op(op, "op.start")
        elif n == "Operation::main":
            note("op.main", op=self.reg("rdi"), type=op_type(self.reg("rdi")))
        elif n == "Semaphore::signal":
            note("sem.signal", sem=self.reg("rdi"))
        elif n == "Semaphore::wait":
            note("sem.wait", sem=self.reg("rdi"))
        elif n == "PlaybackLeaseSession::beginLease":
            note("lease.begin", session=self.reg("rdi"))
        elif n == "PlaybackLeaseSession::_addOperation":
            req = read_u64(self.reg("rsi"))
            note("lease.addop", session=self.reg("rdi"), req=req, type=op_type(req))
        elif n == "PlaybackLeaseSession::_finishRequest":
            req = read_u64(self.reg("rsi"))
            note("lease.finishRequest", session=self.reg("rdi"), req=req, type=op_type(req))
        elif n == "bag.enqueue_call":
            queue = self.reg("rdi")
            vptr = self.reg("rax")
            fn = read_u64(vptr + 0x40)
            note("bag.enqueue_call", queue=queue, vptr=vptr, enqueue=fn)
            if fn and not globals().get("_enqueue_hooked"):
                globals()["_enqueue_hooked"] = True
                Trace("wq.enqueue", fn)
                gdb.write("  hooked queue enqueue at 0x%x\n" % fn)
                for i in range(0, 20):
                    gdb.write("  queue+0x%03x = 0x%x\n" % (8 * i, read_u64(queue + 8 * i) or 0))
        elif n == "wq.enqueue":
            note("wq.enqueue", queue=self.reg("rdi"), arg1=self.reg("rsi"), arg2=self.reg("rdx"))
        elif n.startswith("wq.slot"):
            args = [self.reg(r) for r in ("rdi", "rsi", "rdx")]
            note(n, obj=args[0], a1=args[1], a2=args[2])
        elif n == "URLRequest::run":
            note("urlrequest.run", req=self.reg("rdi"))
        elif n == "URLRequest::runWithTimeout":
            note("urlrequest.runWithTimeout", req=self.reg("rdi"))
        elif n == "URLRequest::_performActionsForResponse":
            note("urlrequest.actions", req=self.reg("rdi"))
        elif n == "URLBagRequest::run":
            note("bag.run", req=self.reg("rdi"))
        elif n == "URLBagRequest::runWithTimeout":
            note("bag.runWithTimeout", req=self.reg("rdi"))
        elif n == "URLBagRequest::runAsyncWithTimeout":
            note("bag.runAsync", req=self.reg("rdi"))
        elif n == "RequestContext::bagCache":
            note("ctx.bagCache", ctx=self.reg("rdi"))
        elif n == "PingURLProtocolAction::performWithContext":
            note("ping.perform", action=self.reg("rdi"), type=op_type(self.reg("rdi")))
        elif n.startswith("AnisetteProtocolAction::performWithContext"):
            note("anisette.perform", action=self.reg("rdi"), type=op_type(self.reg("rdi")))
        elif n == "AnisetteProtocolAction::_provisionWithContext":
            note("anisette.provision", action=self.reg("rdi"))
        elif n == "AnisetteProtocolAction::_syncMachineWithContext":
            note("anisette.syncMachine", action=self.reg("rdi"))


class Installer(gdb.Breakpoint):
    """First drm_lib_phase() runs after every guest library is mapped."""

    def __init__(self):
        super(Installer, self).__init__("drm_lib_phase", internal=False)
        self.done = False
        self.wq_hooked = False
        self.silent = True

    def stop(self):
        if self.done:
            return False
        try:
            phase = read_cstr(int(gdb.parse_and_eval("$rdi")) & 0xFFFFFFFFFFFFFFFF, 64)
        except gdb.error:
            phase = "?"
        base_mp = base_of(LIB_MP)
        base_ssc = base_of(LIB_SSC)
        gdb.write("installer: phase=%s base_mp=%s base_ssc=%s\n"
                  % (phase, hex(base_mp) if base_mp else None, hex(base_ssc) if base_ssc else None))
        if not base_mp or not base_ssc:
            return False
        if not self.done:
            for name, (lib, off) in OFF.items():
                base = base_mp if lib == LIB_MP else base_ssc
                Trace(name, base + off)
            self.done = True
            gdb.write("installer: %d static tracepoints installed\n" % len(OFF))
        return False

    def unused_hook_workqueue(self, base_mp, base_ssc):
        """URLBagRequest::_queue is the static WorkQueue the stuck bag fetch is
        queued on.  Its vtable is not exported, so discover it from the live
        object and trace every virtual slot (the enqueue is called through it)."""
        obj = read_u64(base_ssc + SSC_BAG_QUEUE)
        if not obj:
            return
        vptr = read_u64(obj)
        if not vptr:
            return
        hooked = 0
        for slot in range(0x08, 0xC0, 0x08):
            fn = read_u64(vptr + slot)
            if not fn:
                continue
            Trace("wq.slot%02x" % slot, fn)
            hooked += 1
        self.wq_hooked = True
        gdb.write("installer: bag WorkQueue obj=0x%x vptr=0x%x, %d slots traced\n"
                  % (obj, vptr, hooked))


def interrupt():
    try:
        gdb.execute("interrupt", to_string=True)
    except gdb.error:
        pass


def dump_state():
    gdb.write("\n==== scheduler state at stop (%d ms) ====\n" % ms())
    gdb.write("event counts: %s\n" % sorted(counts.items()))
    for q in sorted(queues):
        enq_b = read_u64(q + Q_ENQ_BEGIN)
        enq_e = read_u64(q + Q_ENQ_END)
        exe_b = read_u64(q + Q_EXE_BEGIN)
        exe_e = read_u64(q + Q_EXE_END)
        susp = read_u8(q + Q_SUSPENDED)
        maxc = read_u64(q + Q_MAX_CONCURRENT)
        n_enq = ((enq_e - enq_b) // 16) if (enq_b and enq_e and enq_e >= enq_b) else None
        n_exe = ((exe_e - exe_b) // 16) if (exe_b and exe_e and exe_e >= exe_b) else None
        gdb.write("queue 0x%x suspended=%s maxConcurrent=%s enqueued=%s executing=%s\n"
                  % (q, susp, maxc, n_enq, n_exe))
        for label, begin, count in (("  pending", enq_b, n_enq), ("  running", exe_b, n_exe)):
            if not begin or not count:
                continue
            for i in range(min(count, 8)):
                sp = read_u64(begin + 16 * i)
                op = read_u64(sp) if sp else None
                rec = seen_ops.get(op, {})
                gdb.write("%s[%d] op=0x%x type=%s status=%s added=%s started=%s finished=%s\n"
                          % (label, i, op or 0, op_type(op), read_u32(op + OP_STATUS) if op else None,
                             rec.get("added"), rec.get("started"), rec.get("finished")))
    gdb.write("\n---- operations seen (%d) ----\n" % len(seen_ops))
    for op, rec in sorted(seen_ops.items(), key=lambda kv: (kv[1]["added"] is None, kv[1]["added"])):
        gdb.write("op=0x%x added=%s started=%s finished=%s status=%s type=%s\n"
                  % (op, rec["added"], rec["started"], rec["finished"],
                     read_u32(op + OP_STATUS), rec["type"]))
    gdb.write("==== end ====\n")


def dump_stacks(maps_out, stacks_out):
    """Raw stack words per thread, in the format symbolize_native_stack.py reads.

    The host unwinder cannot see guest frames (libhybris maps the Android
    libraries itself), so the words are resolved offline."""
    pid = gdb.selected_inferior().pid
    try:
        with open("/proc/%d/maps" % pid, "r") as src, open(maps_out, "w") as dst:
            dst.write(src.read())
    except OSError as exc:
        gdb.write("maps dump failed: %s\n" % exc)
    inf = gdb.selected_inferior()
    with open(stacks_out, "w") as out:
        for th in inf.threads():
            try:
                th.switch()
                rsp = int(gdb.parse_and_eval("$rsp"))
                words = inf.read_memory(rsp, 8 * 400).tobytes()
            except (gdb.error, gdb.MemoryError):
                continue
            out.write("THREAD %s rsp=0x%x\n" % (th.num, rsp))
            for i in range(0, len(words), 8):
                out.write("0x%016x\n" % int.from_bytes(words[i:i + 8], "little"))
    gdb.write("stacks written to %s (maps %s)\n" % (stacks_out, maps_out))


SSC_BAG_QUEUE = 0x255360          # storeservicescore::URLBagRequest::_queue (shared_ptr)


def dump_vtables(base_mp, base_ssc):
    """The WorkQueue vtable is not exported, so read it from the live object.

    URLBagRequest::_queue is a static std::shared_ptr<WorkQueue>; its object
    starts with the vtable pointer, and URLBagRequest::runWithTimeout dispatches
    the enqueue through slot 0x40."""
    sp = base_ssc + SSC_BAG_QUEUE
    obj = read_u64(sp)
    ctrl = read_u64(sp + 8)
    gdb.write("bag_queue shared_ptr obj=0x%x ctrl=0x%x\n" % (obj or 0, ctrl or 0))
    if not obj:
        return
    vptr = read_u64(obj)
    gdb.write("bag_queue object 0x%x vptr=0x%x (mp+0x%x)\n"
              % (obj, vptr or 0, (vptr - base_mp) if vptr else 0))
    for i in range(0, 24):
        fn = read_u64(vptr + 8 * i)
        if not fn:
            continue
        gdb.write("  vtable[0x%02x] -> mp+0x%x\n" % (8 * i, fn - base_mp))
    gdb.write("bag_queue fields:\n")
    for i in range(0, 32):
        gdb.write("  +0x%03x = 0x%x\n" % (8 * i, read_u64(obj + 8 * i) or 0))


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set breakpoint pending on")
    gdb.execute("set width 0")
    for sig in ("SIGPIPE", "SIGUSR1", "SIGUSR2", "SIGCHLD", "SIGALRM"):
        try:
            gdb.execute("handle %s nostop noprint pass" % sig)
        except gdb.error:
            pass
    Installer()
    timer = threading.Timer(TRACE_SECONDS, lambda: gdb.post_event(interrupt))
    timer.daemon = True
    timer.start()
    gdb.write("running for %.0f s ...\n" % TRACE_SECONDS)
    try:
        gdb.execute("run")
    except gdb.error as exc:
        gdb.write("run failed: %s\n" % exc)
    timer.cancel()
    try:
        dump_state()
    except gdb.error as exc:
        gdb.write("dump failed: %s\n" % exc)
    try:
        bmp, bssc = base_of(LIB_MP), base_of(LIB_SSC)
        if bmp and bssc:
            dump_vtables(bmp, bssc)
    except gdb.error as exc:
        gdb.write("vtable dump failed: %s\n" % exc)
    try:
        dump_stacks(os.environ.get("TRACE_MAPS_OUT", "/tmp/trace_maps.txt"),
                    os.environ.get("TRACE_STACKS_OUT", "/tmp/trace_stacks.txt"))
    except Exception as exc:                      # never lose the state dump
        gdb.write("stack dump failed: %s\n" % exc)
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass


main()
