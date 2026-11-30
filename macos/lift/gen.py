"""Lift an arm64 marching trace into Go source."""
import os, sys, re, struct
def uint32(v): return v & 0xffffffff
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm import A, MDA  # arm64 ELF + capstone handle
from parse import load_trace, load_capture

if len(sys.argv) < 4:
    raise SystemExit('usage: gen.py TRACE CAPTURE OUTPUT_GO   (see README.md)')
TRACE, CAP, OUT = sys.argv[1], sys.argv[2], sys.argv[3]

full = load_trace(TRACE)
cap = load_capture(CAP)[0]
base = full[0]['pc'] - 0x1e9a98
# One block body runs from just after the capture site back to it: everything up
# to and including the next visit is the loop body.
# One block body runs from just after the capture site back to it. (Starting the
# body *at* the capture site was tried too: it decrypts block 0 correctly and then
# diverges from block 1 on, so the window is not the whole story — see README.)
cut = next((i for i, st in enumerate(full) if st['pc'] - base == 0x1e9a94), None)
trace = full if cut is None else full[:cut + 1]
entry = trace[0]
print('trace body:', len(trace), 'instructions of', len(full), 'starting at', hex(entry['pc'] - base))
spBase = cap['sp']; ctxBase = cap['ctxBase']
# The template frame is the capture's own frame image (block 0's frame at the
# capture site). The capture-site ldrb between the capture and the trace's first
# entry does not write the frame, so hit0.stack is exactly the frame the trace's
# entry registers belong to.
#
# CAPTURE_TRACE_MEMORY=<prefix> dumps <prefix>.ctx and <prefix>.<k>.frame from
# *inside* the tracer: <prefix>.0.frame is the frame at the FIRST tracer revisit
# of the capture site (block 1), not block 0. Those per-block frames are the
# ground truth to compare the lifted loop against after each block, never the
# starting frame. The table, however, is shared and read-only across blocks, so
# the trace-time <prefix>.ctx is identical to the capture's ctx; keep the capture's.
mem_prefix = os.environ.get('LIFT_MEMORY')
if mem_prefix:
    cap['ctx'] = open(mem_prefix + '.ctx', 'rb').read()
    print('using trace-time table dump', mem_prefix)
FRAME = 0x20000

def reg_num(name):
    if name in ('sp', 'wsp'): return 31
    if name in ('xzr', 'wzr'): return 32
    m = re.fullmatch(r'([wx])(\d+)', name)
    if not m: raise SystemExit('unhandled reg ' + name)
    return int(m.group(2))

def is32(name): return name.startswith('w')

def rv(name, xs, sp):
    r = reg_num(name)
    if r == 31: return sp
    if r == 32: return 0
    v = xs[r]
    return v & 0xffffffff if is32(name) else v

def split_ops(text):
    parts, depth, cur = [], 0, ''
    for ch in text:
        if ch == '[': depth += 1
        if ch == ']': depth -= 1
        if ch == ',' and depth == 0:
            parts.append(cur.strip()); cur = ''
        else:
            cur += ch
    if cur.strip(): parts.append(cur.strip())
    return parts

CONDS = {
    'eq': 'flZ', 'ne': '!flZ', 'cs': 'flC', 'hs': 'flC', 'cc': '!flC', 'lo': '!flC',
    'mi': 'flN', 'pl': '!flN', 'vs': 'flV', 'vc': '!flV',
    'hi': 'flC && !flZ', 'ls': '!flC || flZ', 'ge': 'flN == flV', 'lt': 'flN != flV',
    'gt': '!flZ && flN == flV', 'le': 'flZ || flN != flV', 'al': 'true', 'nv': 'true',
}

def cond_expr(name):
    if name not in CONDS: raise SystemExit('unknown condition ' + name)
    return CONDS[name]

def imm(text):
    t = text.strip().lstrip('#')
    neg = t.startswith('-')
    if neg: t = t[1:]
    v = int(t, 16) if t.startswith('0x') else int(t)
    return -v if neg else v

class Region:
    def __init__(self, name, base):
        self.name, self.base = name, base

def lib_range():
    lo, hi = None, None
    for seg in A.segs:
        a, b, _ = seg
        lo = a if lo is None else min(lo, a)
        hi = b if hi is None else max(hi, b)
    return lo, hi

LIB_LO, LIB_HI = lib_range()

def classify(ea):
    if spBase <= ea < spBase + FRAME: return 'frame', spBase
    if ctxBase <= ea < ctxBase + 0x8000: return 'ctx', ctxBase
    if LIB_LO <= ea - base < LIB_HI: return 'rodata', LIB_LO
    return 'blk', None   # the 16-byte block being encrypted/decrypted

lines = []
keyAddrs = {}
blkBases = []
# What is known about each register at this point: whether its value fits in 32
# bits (so the 32-bit mask is redundant) and, when it holds a constant, its value.
known32 = [False] * 32
knownConst = [None] * 32
MASK32 = 0xffffffff
SNAP_EVERY = int(os.environ.get('LIFT_SNAP', '0'))  # >0 emits register checkpoints for verification

NATURALLY_32 = {  # w-form operations whose result cannot exceed 32 bits
    'mov', 'movz', 'movk', 'eor', 'and', 'orr', 'bic', 'bics', 'ands', 'ubfx', 'ubfiz',
    'bfi', 'bfxil', 'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'cset', 'b2i', 'sel', 'lsr', 'asr', 'extr',
}

def evalConst(rhs):
    """Fold an emitted right-hand side that is built only from constants."""
    text = rhs.replace('&^', '& ~')
    # Only arithmetic over literals is allowed: eval with no builtins, so any
    # surviving identifier (a register like x5) raises NameError and returns
    # None. Do not reject hex digits a-f as identifiers.
    if re.search(r'\b(?!0x)[a-zA-Z_][a-zA-Z0-9_]*\b', text):
        return None
    try:
        value = eval(text, {'__builtins__': {}}, {})
    except Exception:
        return None
    if isinstance(value, bool):
        return None
    return int(value) & 0xffffffffffffffff

def noteAssignment(s):
    # The trailing // mnemonic comment can hold several words (movk w9, #0x9e, lsl #16),
    # so split it off before parsing instead of trying to match it as one word.
    body = s.split(' //', 1)[0].strip()
    m = re.match(r'(x\d+) = (.*)$', body)
    if not m:
        return
    dst, rhs = m.group(1), m.group(2)
    r = int(dst[1:])
    if r >= 31:
        return
    value = evalConst(rhs)
    if value is not None:
        knownConst[r] = value
        known32[r] = value <= 0xffffffff
        return
    knownConst[r] = None
    # Whether the register is now clean above bit 31 decides whether a later 32-bit
    # operation needs its own mask, so it is derived from the expression that was
    # actually emitted — never from the mnemonic alone, which would mark a move of a
    # dirty value as clean.
    if rhs.strip().endswith('& 0xffffffff'):
        known32[r] = True
    else:
        known32[r] = exprIs32(rhs, True)

def exprIs32(text, w32=False):
    """Whether an emitted right-hand side provably fits in 32 bits."""
    m = re.search(r'\((.*)\) & 0xffffffff$', text)
    if m:
        text = m.group(1)
    tokens = [t for t in re.findall(r'x\d+|0x[0-9a-f]+|\d+|<<|>>|&\^|[-+*&^|()]', text)]
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def atom():
        tok = take()
        if tok == '(':
            value = expr(0)
            take()
            return value
        if tok.startswith('0x') or tok.isdigit():
            value = int(tok, 16) if tok.startswith('0x') else int(tok)
            if w32 and value <= 0xffffffffffffffff:
                # a w-form operation truncates its immediate operands
                return 'const32'
            return 'const32' if value <= 0xffffffff else 'wide'
        if re.fullmatch(r'x\d+', tok):
            r = int(tok[1:])
            return 'const32' if (r < 31 and known32[r]) else 'wide'
        return 'wide'

    precedence = {'<<': 5, '>>': 5, '*': 2, '&': 3, '&^': 3, '^': 3, '|': 4, '+': 1, '-': 1}

    def expr(minprec):
        left = atom()
        while True:
            tok = peek()
            if tok not in precedence or precedence[tok] < minprec:
                return left
            op = take()
            right = expr(precedence[op] + 1)
            if op in ('&', '&^'):
                left = 'const32' if (left != 'wide' or right == 'const32') else left
            elif op in ('|', '^', '>>'):
                left = 'const32' if (left != 'wide' and right != 'wide') else 'wide'
            else:
                left = 'wide'

    try:
        return expr(0) != 'wide'
    except Exception:
        return False

def foldConstants(s):
    """Replace registers already holding a constant, so constant chains collapse."""
    comment = ''
    body = s
    if ' //' in body:
        body, comment = body.split(' //', 1)
        comment = ' //' + comment
    if ' = ' not in body:
        return s
    head, tail = body.split(' = ', 1)
    replaced = re.sub(r'x(\d+)\b', lambda m: ('0x%x' % knownConst[int(m.group(1))])
                      if int(m.group(1)) < 31 and knownConst[int(m.group(1))] is not None else m.group(0), tail)
    if replaced == tail:
        return s
    value = evalConst(replaced.strip())
    if value is None:
        return s
    return head + ' = 0x%x' % value + comment

def deadCode(statements):
    """Drop assignments whose register is overwritten before anything reads it."""
    keep = [True] * len(statements)
    for i, st in enumerate(statements):
        text = st.split(' //')[0]
        lhs, _, rhs = text.partition(' = ')
        m = re.fullmatch(r'x(\d+)', lhs.strip())
        if not m:
            continue
        reg = m.group(1)
        lives = False
        for j in range(i + 1, len(statements)):
            other = statements[j].split(' //')[0]
            if ' = ' in other:
                lhs2, rhs2 = other.split(' = ', 1)
            else:
                lhs2, rhs2 = '', other   # a store: its operands are all reads
            if re.search(r'x' + reg + r'\b', rhs2):
                lives = True
                break
            if re.fullmatch(r'x' + reg, lhs2.strip()):
                break
        else:
            lives = True  # the block's final register state is observed
        keep[i] = lives
    return [st for st, k in zip(statements, keep) if k]

def emit(s):
    """Append one statement, folding constants through known-constant registers.

    Masks are always emitted here: dropping one changes a register's high bits, and
    only prune_masks knows enough about the uses to do that safely.
    """
    if not os.environ.get('LIFT_NO_FOLD'):
        s = foldConstants(s)
    lines.append('    ' + s)
    noteAssignment(s)

for idx, step in enumerate(trace):
    if SNAP_EVERY and idx % SNAP_EVERY == 0:
        lines.append('    if dbg != nil { snap(%d, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30) }' % idx)
    pc, xs, sp = step['pc'], step['x'], step['sp']
    insn = list(MDA.disasm(A.read(pc - base, 4), pc - base))[0]
    mn, ops = insn.mnemonic, insn.op_str
    parts = split_ops(ops)
    def dest(name):
        r = reg_num(name)
        return ('x%d' % r) if r < 31 else None
    def widen(expr, name):
        # Always mask a w-form result here: prune_masks removes the ones no use can
        # observe, and doing it anywhere else loses the information that decides it.
        if not is32(name):
            return expr
        return '(%s) & 0xffffffff' % expr

    def setWidth(name, is32bit):
        r = reg_num(name)
        if r < 31:
            known32[r] = is32bit
            knownConst[r] = None

    def setConst(name, value):
        r = reg_num(name)
        if r < 31:
            knownConst[r] = value & (MASK32 if is32(name) else 0xffffffffffffffff)
            known32[r] = knownConst[r] <= MASK32
    src = ' // %s %s' % (mn, ops)
    if mn in ('mov', 'movz', 'movn'):
        d = parts[0]
        if parts[1].startswith('#'):
            v = imm(parts[1])
            if mn == 'movn': v = ~v & (0xffffffff if is32(d) else 0xffffffffffffffff)
            emit('%s = %s%s' % (dest(d), widen('0x%x' % (v & 0xffffffffffffffff), d), src))
        else:
            emit('%s = %s%s' % (dest(d), widen('x%d' % reg_num(parts[1]), d), src))
    elif mn == 'movk':
        d = parts[0]; v = imm(parts[1]); shift = 0
        for extra in parts[2:]:
            m2 = re.fullmatch(r'lsl #?(\S+)', extra)
            if m2: shift = imm('#' + m2.group(1))
        mask = (0xffff << shift) & (0xffffffff if is32(d) else 0xffffffffffffffff)
        emit('%s = (%s & 0x%x) | 0x%x%s' % (dest(d), dest(d), ~mask & (0xffffffff if is32(d) else 0xffffffffffffffff), (v & 0xffff) << shift, src))
    elif mn in ('eor', 'orr', 'and', 'bic', 'ands', 'bics', 'add', 'sub', 'adds', 'subs', 'lsl', 'lsr', 'asr', 'ror'):
        d = parts[0]
        dname = dest(d) or 'wzr'
        def operand(p, size32):
            p = p.strip()
            if p.startswith('#'): return '0x%x' % (imm(p) & 0xffffffffffffffff)
            return 'x%d' % reg_num(p)
        # forms: Rd, Rn, Rm [, shift #n] | Rd, Rn, #imm [, lsl #n]
        a = operand(parts[1], is32(d)); b = operand(parts[2], is32(d))
        shifted = False
        if len(parts) > 3:
            m = re.fullmatch(r'(lsl|lsr|asr|ror) #?(\S+)', parts[3])
            if m:
                b = '((%s) %s %s)' % (b, {'lsl':'<<','lsr':'>>','asr':'>>','ror':'rot'}[m.group(1)], m.group(2))
                shifted = True
        if mn in ('lsl','lsr','asr','ror'):
            if mn == 'ror': raise SystemExit('ror unsupported')
            sh = parts[2].strip()
            sh = str(imm(sh)) if sh.startswith('#') else 'x%d' % reg_num(sh)
            expr = '(%s %s %s)' % (a, {'lsl':'<<','lsr':'>>','asr':'>>'}[mn], sh)
        else:
            op = {'eor':'^','orr':'|','and':'&','bic':'&^','ands':'&','bics':'&^','add':'+','sub':'-','adds':'+','subs':'-'}[mn]
            expr = '(%s %s %s)' % (a, op, b)
        if dname == 'wzr' or reg_num(d) == 32:
            pass
        else:
            emit('%s = %s%s' % (dname, widen(expr, d), src))
        if mn in ('adds', 'subs', 'ands', 'bics'):
            w32 = '1' if is32(d) else '0'
            if mn == 'adds':
                emit('flN, flZ, flC, flV = setFlagsAdd(%s, %s, %s)' % (a, b, w32))
            elif mn == 'subs':
                emit('flN, flZ, flC, flV = setFlagsSub(%s, %s, %s)' % (a, b, w32))
            elif mn == 'ands':
                emit('flN, flZ, flC, flV = setFlagsAnd(%s, %s, false, %s)' % (a, b, w32))
            else:
                emit('flN, flZ, flC, flV = setFlagsAnd(%s, %s, true, %s)' % (a, b, w32))
    elif mn in ('neg', 'negs', 'mvn'):
        d = parts[0]
        src_reg = 'x%d' % reg_num(parts[1])
        expr = '(0 - %s)' % src_reg if mn != 'mvn' else '(0xffffffffffffffff ^ %s)' % src_reg
        emit('%s = %s%s' % (dest(d), widen(expr, d), src))
    elif mn == 'cmp':
        a = 'x%d' % reg_num(parts[0]); b = 'x%d' % reg_num(parts[1]) if not parts[1].startswith('#') else '0x%x' % (imm(parts[1]) & 0xffffffffffffffff)
        emit('flN, flZ, flC, flV = setFlagsSub(%s, %s, %d)%s' % (a, b, 1 if parts[0].startswith('w') else 0, src))
    elif mn == 'ubfx':
        d, n, lsb, width = parts[0], parts[1], imm(parts[2]), imm(parts[3])
        emit('%s = (%s >> %d) & 0x%x%s' % (dest(d), 'x%d' % reg_num(n), lsb, (1 << width) - 1, src))
    elif mn == 'ubfiz':
        d, n, lsb, width = parts[0], parts[1], imm(parts[2]), imm(parts[3])
        emit('%s = (%s & 0x%x) << %d%s' % (dest(d), 'x%d' % reg_num(n), (1 << width) - 1, lsb, src))
    elif mn == 'bfi':
        d, n, lsb, width = parts[0], parts[1], imm(parts[2]), imm(parts[3])
        keep = ((1 << width) - 1) << lsb
        emit('%s = (%s & 0x%x) | ((%s << %d) & 0x%x)%s' % (dest(d), dest(d), ~keep & (0xffffffff if is32(d) else 0xffffffffffffffff), 'x%d' % reg_num(n), lsb, keep, src))
    elif mn == 'bfxil':
        d, n, lsb, width = parts[0], parts[1], imm(parts[2]), imm(parts[3])
        bits = 32 if is32(d) else 64
        field = ((1 << width) - 1) << lsb
        emit('%s = ((%s & 0x%x) | (((x%d >> %d) << %d) & 0x%x)) & 0x%x%s' % (dest(d), dest(d), ~field & ((1 << bits) - 1), reg_num(n), lsb, lsb, field, (1 << bits) - 1, src))
    elif mn == 'extr':
        d, hi, lo, n = parts[0], parts[1], parts[2], imm(parts[3])
        bits = 32 if is32(d) else 64
        expr = '((x%d >> %d) | (x%d << (%d - %d)))' % (reg_num(lo), n, reg_num(hi), bits, n)
        emit('%s = %s%s' % (dest(d), widen(expr, d), src))
    elif mn in ('madd', 'msub', 'mul', 'mneg'):
        d = parts[0]
        if mn == 'madd':
            emit('%s = %s%s' % (dest(d), widen('(x%d + x%d * x%d)' % (reg_num(parts[3]), reg_num(parts[1]), reg_num(parts[2])), d), src))
        elif mn == 'msub':
            emit('%s = %s%s' % (dest(d), widen('(x%d - x%d * x%d)' % (reg_num(parts[3]), reg_num(parts[1]), reg_num(parts[2])), d), src))
        elif mn == 'mul':
            emit('%s = %s%s' % (dest(d), widen('(x%d * x%d)' % (reg_num(parts[1]), reg_num(parts[2])), d), src))
        else:
            emit('%s = %s%s' % (dest(d), widen('(0 - x%d * x%d)' % (reg_num(parts[1]), reg_num(parts[2])), d), src))
    elif mn in ('csel', 'cset', 'cinc', 'csinc', 'cinv', 'cneg'):
        d = parts[0]
        if mn == 'csel':
            cond = parts[3]
            emit('%s = %s%s' % (dest(d), widen('sel(%s, %s, %s)' % ('x%d' % reg_num(parts[1]), 'x%d' % reg_num(parts[2]), cond_expr(cond)), d), src))
        elif mn == 'cset':
            emit('%s = %s%s' % (dest(d), widen('b2i(%s)' % cond_expr(parts[1]), d), src))
        elif mn == 'cinc':
            emit('%s = %s%s' % (dest(d), widen('(x%d + b2i(%s))' % (reg_num(parts[1]), cond_expr(parts[2])), d), src))
        else:
            raise SystemExit('condition op ' + mn)
    elif mn in ('ldr', 'str', 'ldrb', 'strb', 'ldrh', 'strh', 'ldrsb', 'ldrsh', 'ldrsw', 'ldur', 'stur'):
        fields = [f.strip() for f in parts[1][1:-1].split(',')]
        basereg = fields[0]
        rest = fields[1:]
        disp = 0
        index = None
        shiftkind = None
        shiftamt = None
        for f in rest:
            if f.startswith('#'):
                disp = imm(f)
            elif re.fullmatch(r'(lsl|uxtw|sxtw|sxtx|uxtx)( #?\S+)?', f):
                shiftkind = f.split()[0]
                shiftamt = f.split()[1].lstrip('#') if len(f.split()) > 1 else '0'
            else:
                index = f
        bval = rv(basereg, xs, sp)
        if index is None:
            ea_obs = bval + disp
            idxexpr = None
        else:
            iv = rv(index, xs, sp)
            if shiftkind:
                sh = int(shiftamt, 16 if shiftamt.startswith('0x') else 10)
                iv = (iv << sh) & 0xffffffffffffffff
                idxexpr = '(x%d << %d)' % (reg_num(index), sh)
            else:
                idxexpr = 'x%d' % reg_num(index)
            ea_obs = bval + iv
        region, rbase = classify(ea_obs)
        if region == 'rodata' and idxexpr is None:
            widthmap0 = {'ldrb': 1, 'ldrh': 2, 'ldrsw': 4}
            width0 = widthmap0.get(mn, 4 if is32(parts[0]) else 8)
            raw = A.read(ea_obs - base, width0)
            value = int.from_bytes(raw, 'little')
            emit('%s = 0x%x%s' % (dest(parts[0]), value, src))
            continue
        if region == 'rodata':
            # A jump-table read: its value only selects the next block, and the
            # trace already followed that path, so fold the observed value.
            nxt = trace[idx+1] if idx+1 < len(trace) else None
            r = reg_num(parts[0])
            value = (nxt['x'][r] if nxt else 0) & 0xffffffffffffffff
            if mn == 'ldrsw':
                value = uint32(value)
                if value & 0x80000000: value -= 1 << 32
                value &= 0xffffffffffffffff
            emit('%s = 0x%x%s' % (dest(parts[0]), value, src))
            continue
        if idxexpr is None:
            if region == 'blk':
                index_src = 'uint64(x%d + %d - m.blkBase)' % (reg_num(basereg), disp)
            elif basereg == 'sp':
                # sp never moves in a block, so its slot is a constant offset
                index_src = '0x%x' % ((bval + disp) - rbase)
            else:
                # any other base is a value the block computes (a table-slice
                # pointer): keep the subtraction against the template base, or the
                # offset baked from one capture would be wrong for every other one
                # (ctxBase-spBase is not fixed across licenses).
                index_src = 'uint64(x%d + %d - m.%sBase)' % (reg_num(basereg), disp, region)
        else:
            if region == 'blk':
                index_src = 'uint64(x%d + %d + %s - m.blkBase)' % (reg_num(basereg), disp, idxexpr)
            else:
                index_src = 'uint64(x%d - m.%sBase + %d + %s)' % (reg_num(basereg), region, disp, idxexpr)
        dname = parts[0]
        widthmap = {'ldrb': 1, 'strb': 1, 'ldrh': 2, 'strh': 2, 'ldrsb': 1, 'ldrsh': 2, 'ldrsw': 4}
        width = widthmap.get(mn, 4 if is32(dname) else 8)
        if region == 'blk':
            buf, helper = 'blkPtr, blkMax', 'b'
        else:
            buf, helper = region + 'Ptr', ''
            index_src = (index_src.replace('m.frameBase', 'frameBase')
                                  .replace('m.ctxBase', 'ctxBase'))
            if index_src.startswith('uint64('):
                index_src = index_src[len('uint64('):-1]
        if mn.startswith('ldr') or mn == 'ldur':
            if mn == 'ldrsw':
                expr = 'uint64(int64(int32(%sld4(%s, %s))))' % (helper, buf, index_src)
            elif mn in ('ldrsb', 'ldrsh'):
                expr = 'uint64(int64(int%d(%sld%d(%s, %s)) << %d) >> %d)' % ('8' if width == 1 else '16', helper, width, buf, index_src, 64 - 8*width, 64 - 8*width)
            else:
                expr = '%sld%d(%s, %s)' % (helper, width, buf, index_src)
            emit('%s = %s%s' % (dest(dname), widen(expr, dname), src))
        else:
            emit('%sst%d(%s, %s, x%d)%s' % (helper, width, buf, index_src, reg_num(dname), src))
        if region == 'blk':
            # The buffer base is the access address minus its index, so a body that
            # starts at a later block still lands on the sample's start.
            keyAddrs[ea_obs] = (ea_obs, width)
            blkBases.append(ea_obs - (0 if idxexpr is None else (iv if index is not None else 0)))
    elif mn == 'adrp':
        # A page address inside the library: only used to reach a jump table
        # whose value is folded, so take the observed address.
        nxt = trace[idx+1] if idx+1 < len(trace) else None
        r = reg_num(parts[0])
        value = (nxt['x'][r] if nxt else 0) & 0xffffffffffffffff
        emit('%s = 0x%x%s' % (dest(parts[0]), value, src))
    elif mn in ('br', 'bl', 'blr', 'b', 'ret', 'nop'):
        emit('// control flow: %s %s (trace order is the execution order)' % (mn, ops))
    else:
        raise SystemExit('unsupported instruction: %s %s' % (mn, ops))

blkBase = min(blkBases) if blkBases else 0
# NOTE: key region base is the observed pointer; record it for the template.
print('instructions lifted:', len(trace), 'block accesses:', len(keyAddrs), 'blkBase', hex(blkBase))
print('initial regs captured at pc', hex(trace[0]['pc']), 'sp', hex(trace[0]['sp']))

header = '''// Code generated by macos/lift/gen.py from an arm64 marching trace; DO NOT EDIT.
//
// It is the arm64 white-box round chain, lifted instruction by instruction from
// the path a real decrypt executes, so it carries the same semantics without the
// obfuscated control flow. arm64.go holds the template that feeds it.
package fairplay

import "unsafe"

// frame and ctx are addressed through a base pointer taken once per block, so the
// compiler keeps it in a register; the per-access bounds check it replaces was
// 80% of the runtime. The widths match the original ldrb/ldrh/ldr/strb/strh/str
// encodings, so the word accesses are aligned exactly as the machine
// instructions were.
func ld1(p unsafe.Pointer, i uint64) uint64 { return uint64(*(*byte)(unsafe.Add(p, i))) }
func ld2(p unsafe.Pointer, i uint64) uint64 {
	q := unsafe.Add(p, i)
	return uint64(*(*byte)(q)) | uint64(*(*byte)(unsafe.Add(q, 1)))<<8
}
func ld4(p unsafe.Pointer, i uint64) uint64 { return uint64(*(*uint32)(unsafe.Add(p, i))) }
func ld8(p unsafe.Pointer, i uint64) uint64 { return *(*uint64)(unsafe.Add(p, i)) }
func st1(p unsafe.Pointer, i, v uint64)     { *(*byte)(unsafe.Add(p, i)) = byte(v) }
func st2(p unsafe.Pointer, i, v uint64) {
	q := unsafe.Add(p, i)
	*(*byte)(q) = byte(v)
	*(*byte)(unsafe.Add(q, 1)) = byte(v >> 8)
}
func st4(p unsafe.Pointer, i, v uint64) { *(*uint32)(unsafe.Add(p, i)) = uint32(v) }
func st8(p unsafe.Pointer, i, v uint64) { *(*uint64)(unsafe.Add(p, i)) = v }

// The 16-byte block buffer is the caller's sample, whose length is not a power of
// two, so its accesses keep one bounds comparison against the hoisted length: an
// index the lifted code computed from a malformed template reads or writes
// nothing instead of escaping the slice.
func bld1(p unsafe.Pointer, n, i uint64) uint64 {
	if i+1 > n {
		return 0
	}
	return uint64(*(*byte)(unsafe.Add(p, i)))
}
func bld2(p unsafe.Pointer, n, i uint64) uint64 {
	if i+2 > n {
		return 0
	}
	q := unsafe.Add(p, i)
	return uint64(*(*byte)(q)) | uint64(*(*byte)(unsafe.Add(q, 1)))<<8
}
func bld4(p unsafe.Pointer, n, i uint64) uint64 {
	if i+4 > n {
		return 0
	}
	return uint64(*(*uint32)(unsafe.Add(p, i)))
}
func bld8(p unsafe.Pointer, n, i uint64) uint64 {
	if i+8 > n {
		return 0
	}
	return *(*uint64)(unsafe.Add(p, i))
}
func bst1(p unsafe.Pointer, n, i, v uint64) {
	if i+1 > n {
		return
	}
	*(*byte)(unsafe.Add(p, i)) = byte(v)
}
func bst2(p unsafe.Pointer, n, i, v uint64) {
	if i+2 > n {
		return
	}
	q := unsafe.Add(p, i)
	*(*byte)(q) = byte(v)
	*(*byte)(unsafe.Add(q, 1)) = byte(v >> 8)
}
func bst4(p unsafe.Pointer, n, i, v uint64) {
	if i+4 > n {
		return
	}
	*(*uint32)(unsafe.Add(p, i)) = uint32(v)
}
func bst8(p unsafe.Pointer, n, i, v uint64) {
	if i+8 > n {
		return
	}
	*(*uint64)(unsafe.Add(p, i)) = v
}

func b2i(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}

func sel(t, f uint64, cond bool) uint64 {
	if cond {
		return t
	}
	return f
}

func setFlagsAdd(a, b uint64, w32 int) (n, z, c, v bool) {
	var res, bits uint64
	if w32 == 1 {
		bits = 32
		a &= 0xffffffff
		b &= 0xffffffff
		res = (a + b) & 0xffffffff
	} else {
		bits = 64
		res = a + b
	}
	return (res>>(bits-1))&1 != 0, res == 0, res < a, ((a^res)&(b^res)&(1<<(bits-1))) != 0
}

func setFlagsSub(a, b uint64, w32 int) (n, z, c, v bool) {
	var res, bits uint64
	if w32 == 1 {
		bits = 32
		a &= 0xffffffff
		b &= 0xffffffff
		res = (a - b) & 0xffffffff
	} else {
		bits = 64
		res = a - b
	}
	return (res>>(bits-1))&1 != 0, res == 0, a >= b, ((a^b)&(a^res)&(1<<(bits-1))) != 0
}

func setFlagsAnd(a, b uint64, invert bool, w32 int) (n, z, c, v bool) {
	bits := uint64(64)
	if w32 == 1 {
		bits = 32
		a &= 0xffffffff
		b &= 0xffffffff
	}
	var res uint64
	if invert {
		res = a &^ b
	} else {
		res = a & b
	}
	if w32 == 1 {
		res &= 0xffffffff
	}
	return (res>>(bits-1))&1 != 0, res == 0, false, false
}
'''

def prune_masks(statements):
    """Drop 32-bit masks whose value is never observed as a 64-bit one.

    Hardware truncates every w-form result, so a mask only matters where the high
    bits can reach the answer: an address, a right shift, a wider store, or the
    register state handed to the next block. A mask may go when every use of the
    register either masks again, stores nothing wider than 4 bytes, or reads a
    value whose own mask is being kept — so the decision is a fixpoint.
    """
    code = []
    reads = []
    writes = []
    masked = []
    for st in statements:
        text = st.split(' //')[0]
        code.append(text)
        if ' = ' in text:
            lhs, _, rhs = text.partition(' = ')
            lhs = lhs.strip()
            reads.append(set(re.findall(r'x(\d+)\b', rhs)))
            w = set()
            m = re.fullmatch(r'x(\d+)', lhs)
            if m:
                w.add(m.group(1))
            writes.append(w)
            masked.append(rhs.rstrip().endswith('& 0xffffffff'))
        else:
            # a bare store has no lhs: every register in it is a read
            reads.append(set(re.findall(r'x(\d+)\b', text)))
            writes.append(set())
            masked.append(False)

    def uses(reg, start):
        out = []
        for j in range(start + 1, len(statements)):
            text = code[j]
            if reg not in reads[j] and reg not in writes[j]:
                continue
            # a use as a memory index (ld/st of the frame/ctx/block buffers) or as
            # a shifted value (<< or >>) is not truncated, so its mask must stay.
            # The generated code calls ld[1248](m.…) / st[1248](m.…), not the
            # m.frame[…] subscript the old check looked for.
            in_address = re.search(r'(?:b?ld|b?st)[1248]\((?:m\.(?:frame|ctx|blk)|(?:frame|ctx)Ptr),', text) is not None
            shifted = re.search(r'x' + reg + r'\s*[<>]{2}', text) is not None
            out.append((j, reg in reads[j], in_address, shifted))
            if reg in writes[j]:
                break
        return out

    keep = list(masked)
    pinned = [False] * len(statements)
    # The block hands every register to the next block: a register's last write is
    # a 64-bit observation.
    last = {}
    for i, w in enumerate(writes):
        for reg in w:
            last[reg] = i
    for reg, i in last.items():
        if masked[i]:
            keep[i] = True
            pinned[i] = True

    changed = True
    while changed:
        changed = False
        for i, is_masked in enumerate(masked):
            if not is_masked or pinned[i] or not keep[i] or not writes[i]:
                continue
            reg = next(iter(writes[i]))
            droppable = True
            for j, reads_reg, in_address, shifted in uses(reg, i):
                if reads_reg and (in_address or shifted):
                    droppable = False
                    break
                if reads_reg and not (masked[j] and keep[j]) and 'st1(' not in code[j] and 'st2(' not in code[j]:
                    droppable = False
                    break
            limit = int(os.environ.get('LIFT_PRUNE_LIMIT', '999999'))
            if droppable and i < limit:
                keep[i] = False
                changed = True

    out = []
    for i, st in enumerate(statements):
        if masked[i] and not keep[i]:
            comment = ''
            body = st
            if ' //' in body:
                body, comment = body.split(' //', 1)
                comment = ' //' + comment
            head, tail = body.split(' = ', 1)
            tail = tail.strip()
            out.append(head + ' = ' + tail[:tail.rfind('& 0xffffffff')].strip() + comment)
        else:
            out.append(st)
    return out

body = []
body.append('// arm64Block runs one 16-byte block through the lifted round chain. m holds the')
body.append('// template (frame, ctx, base addresses), the block buffer and the registers,')
body.append('// which carry state from block to block exactly as the runtime\'s own loop does.')
body.append('func arm64Block(m *arm64Mem) {')
body.append('    framePtr := unsafe.Pointer(&m.frame[0])')
body.append('    ctxPtr := unsafe.Pointer(&m.ctx[0])')
body.append('    blkPtr, blkMax := unsafe.Pointer(&m.blk[0]), uint64(len(m.blk))')
body.append('    frameBase, ctxBase := m.frameBase, m.ctxBase')
body.append('    _, _ = ctxPtr, ctxBase')
body.append('    x0, x1, x2, x3, x4, x5, x6, x7 := m.x[0], m.x[1], m.x[2], m.x[3], m.x[4], m.x[5], m.x[6], m.x[7]')
body.append('    x8, x9, x10, x11, x12, x13, x14, x15 := m.x[8], m.x[9], m.x[10], m.x[11], m.x[12], m.x[13], m.x[14], m.x[15]')
body.append('    x16, x17, x18, x19, x20, x21, x22, x23 := m.x[16], m.x[17], m.x[18], m.x[19], m.x[20], m.x[21], m.x[22], m.x[23]')
body.append('    x24, x25, x26, x27, x28, x29, x30 := m.x[24], m.x[25], m.x[26], m.x[27], m.x[28], m.x[29], m.x[30]')
body.append('    x31 := uint64(0) // sp placeholder')
body.append('    flN, flZ, flC, flV := false, false, false, false')
body.append('    _, _, _, _, _, _ = x0, x31, flN, flZ, flC, flV')
pruned = lines if os.environ.get('LIFT_NO_PRUNE') else prune_masks(lines)
body.extend(pruned if os.environ.get('LIFT_NO_DCE') else deadCode(pruned))
body.append('    m.x[0], m.x[1], m.x[2], m.x[3], m.x[4], m.x[5], m.x[6], m.x[7] = x0, x1, x2, x3, x4, x5, x6, x7')
body.append('    m.x[8], m.x[9], m.x[10], m.x[11], m.x[12], m.x[13], m.x[14], m.x[15] = x8, x9, x10, x11, x12, x13, x14, x15')
body.append('    m.x[16], m.x[17], m.x[18], m.x[19], m.x[20], m.x[21], m.x[22], m.x[23] = x16, x17, x18, x19, x20, x21, x22, x23')
body.append('    m.x[24], m.x[25], m.x[26], m.x[27], m.x[28], m.x[29], m.x[30] = x24, x25, x26, x27, x28, x29, x30')
body.append('}')


# Which frame slots the block writes. Every store into the frame is at a constant
# offset, so a caller can restore just those instead of copying the whole image
# between samples.
written = sorted({int(m2, 16) for m2 in re.findall(r'st[48]\((?:m\.frame|framePtr), 0x([0-9a-f]+)', '\n'.join(lines))})
slots = ', '.join('0x%x' % off for off in written)
footer = ('\n// arm64FrameWritten lists the frame offsets the block writes, so a caller can\n'
          '// restore them between samples instead of copying the whole frame image.\n'
          'var arm64FrameWritten = [...]uint32{%s}\n' % slots)
open(OUT, 'w').write(header + '\n' + '\n'.join(body) + '\n' + footer)
print('frame slots written:', len(written))
print('wrote', OUT, 'lines', len(body))

# Emit the harness: template data from the capture plus the sample pair.
import base64, json, os
spec = {
    'snapEvery': SNAP_EVERY,
    'traceSnaps': [{'idx': idx, 'regs': [int(v) for v in trace[idx]['x']]} for idx in range(0, len(trace), SNAP_EVERY)] if SNAP_EVERY else [],
    'spBase': spBase, 'ctxBase': ctxBase, 'blkBase': blkBase,
    'entryRegs': [int(v) for v in entry['x']],
    'entryPC': entry['pc'],
    'capturePC': cap['pc'],
    'ctxLen': len(cap['ctx']), 'frameLen': len(cap['stack']),
}
dataDir = os.path.join(os.path.dirname(os.path.abspath(OUT)), 'data')
os.makedirs(dataDir, exist_ok=True)
open(os.path.join(dataDir, 'spec.json'),'w').write(json.dumps(spec))
open(os.path.join(dataDir, 'ctx.bin'),'wb').write(cap['ctx'])
# The wire format the macOS backend will serve from GET /key.
tmpl = {
    'arch': 'arm64',
    'ctx': base64.b64encode(cap['ctx']).decode().rstrip('='),
    'frame': base64.b64encode(cap['stack']).decode().rstrip('='),
    # the template is the state at the capture site, which is where the body starts
    'x': ['0x%x' % (int(v) & 0xffffffffffffffff) for v in entry['x']],
    'spBase': '0x%x' % spBase,
    'ctxBase': '0x%x' % ctxBase,
    'blkBase': '0x%x' % blkBase,
}
open(os.path.join(dataDir, 'template.json'),'w').write(json.dumps(tmpl))
open(os.path.join(dataDir, 'frame.bin'),'wb').write(cap['stack'])
print('wrote harness data')
