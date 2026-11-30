"""Parse a marching trace plus its capture into a flat instruction list."""
import struct

def load_trace(path):
    b = open(path,'rb').read()
    assert b[:8] == b'A64TRC02', b[:8]
    n = (len(b)-8)//264
    out = []
    for i in range(n):
        off = 8 + i*264
        xs = struct.unpack_from('<31Q', b, off)
        sp = struct.unpack_from('<Q', b, off+248)[0]
        pc = struct.unpack_from('<Q', b, off+256)[0]
        if pc == 0:
            break
        out.append({'x': xs, 'sp': sp, 'pc': pc})
    return out

def load_capture(path):
    b = open(path,'rb').read()
    assert b[:8] == b'A64CAP02'
    count = struct.unpack_from('<Q', b, 8)[0]
    pos = 16
    hits = []
    for _ in range(count):
        xs = struct.unpack_from('<31Q', b, pos); pos += 248
        fp, lr, sp, pc, ctxBase, ctxBytes, stackBytes = struct.unpack_from('<7Q', b, pos); pos += 56
        ctx = b[pos:pos+ctxBytes]; pos += ctxBytes
        stack = b[pos:pos+stackBytes]; pos += stackBytes
        hits.append({'x': xs, 'fp': fp, 'lr': lr, 'sp': sp, 'pc': pc,
                     'ctxBase': ctxBase, 'ctx': ctx, 'stack': stack})
    return hits
