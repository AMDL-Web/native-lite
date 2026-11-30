# dump_guest_stacks.py -- gdb helper: dump every thread's stack words.
# Guest Android libraries are invisible to the host unwinder, so this records
# raw stack memory that symbolize_native_stack.py resolves offline.
import gdb
import struct

WORDS = 400

inferior = gdb.selected_inferior()
for thread in inferior.threads():
    thread.switch()
    try:
        rsp = int(gdb.parse_and_eval("$rsp"))
    except gdb.error:
        continue
    try:
        mem = inferior.read_memory(rsp, 8 * WORDS)
    except gdb.error:
        continue
    print("THREAD %s rsp=0x%x" % (thread.num, rsp))
    for i in range(WORDS):
        (word,) = struct.unpack("<Q", mem[i * 8:(i + 1) * 8])
        print("0x%016x" % word)
print("STACKS_DONE")
