# macos/lift — arm64 `/key` without a VM, by lifting the executed path

The macOS arm64 backend could not serve `/key`: the template wrapper-lite captures
is an x86-64 stack image, and no byte permutation of the arm64 frame maps onto it.

This directory takes a different route. The arm64 white-box routine is obfuscated
straight-line code (a jump table dispatches between a few variants), so instead of
guessing its control flow we record it:

1. `arm64_capture.cpp` keeps one `brk` one instruction ahead of the guest thread,
   records the register file at every step, restores the real instruction, decodes
   where execution continues (the handler has the registers and flags, so it can
   decide branches itself) and patches that address. Every instruction runs
   natively; nothing is emulated. `CAPTURE_TRACE` names the trace file, and
   `CAPTURE_TRACE_PAST_CAPTURE=1` keeps marching through block boundaries.
2. `gen.py` parses one block of that trace, decodes each instruction with Capstone
   and emits Go: registers become local variables, stack slots become one frame
   slice, `ctx` becomes one table slice, and the 16-byte in/out block is a caller
   provided buffer. Control flow is dropped — the trace order is the execution
   order, which is sound because consecutive blocks and different samples execute
   the identical instruction sequence (verified below).
3. The generated Go decrypts a 16-byte block per call, carrying the frame and
   registers forward, which is exactly how the runtime loops over a sample.

A template is therefore `ctx` (0x8000) + the frame image (0x20000) + the register
file at the capture site, and decryption is plain Go — no VM, no Rosetta, no
per-sample RPC.

## Reproduce

```sh
# 1. one capture with a marching trace over several blocks
cd ../inkcitrus/build
CAPTURE_ADAM=<id> CAPTURE_URI=skd://… CAPTURE_OUT=/tmp/cap.bin \
CAPTURE_SAMPLE=/tmp/sample.bin CAPTURE_PLAINTEXT_OUT=/tmp/plain.bin \
CAPTURE_TRACE=/tmp/trace.bin CAPTURE_TRACE_PAST_CAPTURE=1 \
./core-loader ../native/macos/android-arm64 wrapper-main --capture-template <session-dir>

# 2. lift the first block body
python3 ../lift/gen.py /tmp/trace.bin /tmp/cap.bin /tmp/run/lifted.go
#    (needs pyelftools + capstone; writes ctx/frame/spec next to lifted.go)

# 3. verify byte-exactly against the plaintext the same runtime produced
cp ../lift/harness.go.txt /tmp/run/main.go   # expect /tmp/run/data/*
cd /tmp/run && go mod init lift && go build -o liftprog . && \
  ./liftprog /tmp/sample.bin /tmp/plain.bin    # prints PASS
```

`LIFT_SNAP=1` makes the generator emit per-instruction register checkpoints; the
harness then reports the first instruction whose lifted state diverges from the
trace, which is how the lifter was debugged (`LIFT_DEBUG=1`).

## Evidence

* The instruction sequence of one block is identical for a zero sample and for a
  random one, and identical across the four blocks of a 64-byte sample
  (`multi.bin`: block bodies 4417 instructions each, byte-identical), so lifting
  one body covers every block and every sample.
* Lifting 4417 instructions and looping over four blocks reproduces the runtime's
  plaintext for a random 64-byte input byte for byte (`PASS`, 0 mismatches).
* 815 memory accesses per block: 782 land in the captured frame, 16 are the block
  buffer, 1 is a jump table in the library image (folded), and nothing else — the
  template needs no heap beyond the frame image and the ctx table.

## Where the loop stands

A template's frame and registers are captured at one block's entry, and the lifted
body runs one block. Verified: taking each captured block's *own* state and ciphertext
decrypts that block correctly — eight captured blocks in a row, byte for byte — so
the lift itself is right. What is not right is the step from one block to the next:
after the first body the frame matches the capture's next-block frame word for word
and the registers match the trace entry for entry, yet the second block's plaintext
differs. Starting the body *at* the capture site instead (so a block re-enters by
running its byte load) fixes the first block and leaves the same second-block
divergence, so the missing piece is neither the window nor the state snapshot.

Instrumentation used, all in this directory or the build tree:

* `macos/blk/*`-style per-block templates: one template per capture hit, so a single
  block can be verified in isolation.
* the harness's `LIFT_SNAP`/`LIFT_DEBUG` checkpoints for a statement-level trace.
* a comparison of the loop's post-block state against the capture of the next block.

### What the trace-time dumps settled

The capture and the trace are not the same instant: the marching tracer intercepts a
trap before the capture handler records it, so comparing against the capture's frames
compares two different moments. `CAPTURE_TRACE_MEMORY=<prefix>` now dumps the table
and the frame *inside* the tracer, once per block (`<prefix>.ctx`, `<prefix>.<k>.frame`),
and `LIFT_MEMORY=<prefix>` builds the template from those.

With that, two things are proven and one is left:

* the lifted block reproduces **every register at every one of its 4417 instructions**
  (`LIFT_SNAP=1` plus a harness that compares each checkpoint against the trace) —
  with every optimization switched off as well as on;
* the frame after a block matches the runtime's own dump in all but **28 words**
  with every mask kept and every optimization off, so the discrepancy is in the base
  lift, not in the optimizations. (An earlier count of four came from comparing
  against a template whose registers were one instruction out of step with its frame:
  the generator used to drop masks at emission time, which is unsound — it changes a
  register's high bits without knowing where the value flows — so masks are now
  emitted unconditionally and only the fixpoint pass removes them.)

So the remaining error is not arithmetic and not the loop: it is those four stores.
The next step is a mechanical diff of the store sequence — address, width and value
per store — between the trace and the generated code.

## Resolution (2026-12-01)

The "28 words" and the four stores were a red herring from comparing against the
wrong starting frame. Two real bugs were behind the block-1 divergence:

1. **Wrong starting frame.** `CAPTURE_TRACE_MEMORY` dumps `<prefix>.<k>.frame` at
the tracer's *k-th revisit* of the capture site, so `<prefix>.0.frame` is block 1's
frame, not block 0's. `gen.py` fed that as the template frame. The capture's own
frame (`hit0.stack`) is block 0's frame at the capture site — the capture-site
`ldrb` between it and the trace's first entry does not write the frame — so it is
the correct starting frame. With it, block 0 decrypts byte-exactly and matches the
runtime's per-block frame dumps word for word.

2. **Capture-site ldrb race.** The capture site `ldrb w9,[x13,x9]` reads
`ctx[0x2fb1]` (x9 = frame[0x2030] = 0xd1, x13 = ctxBase+0x2ee0). The captured table
has 0x1f there, and every one of the 5663 *native* ldrb reads across all blocks
agrees with the captured table, yet the tracer's *emulated* read recorded 0x9b —
because a concurrent guest thread rewrote that byte in the window between the
table dump and the emulation. `readCaptureByte` now reads from the captured table,
so the emulated load matches what the native (unhooked) instruction reads.

With both fixed, the lifted chain is byte-exact for block 0 and follows the stable
table value for every later block (the trace's 0x9b was the transient race).

## Not done yet

* A long-sample `/key` + `amcore-go/fairplay` ground-truth run on a live account
  (the former `/decrypt-sample` HTTP route was retired in PR #4).
* Trimming the template to the frame slots the lifted code actually reads.
* (done) Performance: ~84 MB/s single-core after dropping the load/store bounds
  checks (was ~15 MB/s); x86 Temari is ~115 MB/s.
