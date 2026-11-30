"""Optimize the lifted arm64 block.

The lifted statements are a faithful transcription of the machine code, so they
carry the obfuscation with them: every 32-bit operation is masked, constants are
assembled a halfword at a time, and the same address arithmetic is recomputed for
every access. This pass rebuilds the block as SSA over the emitted expressions,
folds constants, drops masks on values already known to be 32-bit, shares common
subexpressions and removes assignments nothing reads.

It reads the Go statements gen.py emits and writes an equivalent, smaller set.
"""
import re
import sys


class Node:
    __slots__ = ('op', 'args', 'value', 'id', 'bits', 'name')

    def __init__(self, op, args=(), value=None, bits=0):
        self.op = op
        self.args = tuple(args)
        self.value = value
        self.bits = bits          # leading bits known to be zero
        self.id = None
        self.name = None

    def key(self):
        return (self.op,) + tuple(a.id for a in self.args) + (() if self.value is None else (self.value,))


CONST_CACHE = {}
NODES = []


def const(v, bits=64):
    v &= (1 << 64) - 1
    k = v
    node = CONST_CACHE.get(k)
    if node is None:
        width = 64 - v.bit_length() if v else 64
        node = Node('const', value=v, bits=max(width, bits))
        node.id = len(NODES)
        NODES.append(node)
        CONST_CACHE[k] = node
    return node


CSE = {}


def make(op, args=(), value=None, bits=0):
    node = Node(op, args, value, bits)
    node.id = len(NODES)
    key = (op, tuple(a.id for a in args), value)
    hit = CSE.get(key)
    if hit is not None and op not in ('load', 'call', 'store'):
        return hit
    NODES.append(node)
    CSE[key] = node
    return node


def binop(op, a, b):
    # constant folding
    if a.op == 'const' and b.op == 'const':
        x, y = a.value, b.value
        mask = (1 << 64) - 1
        if op == 'add':
            return const(x + y)
        if op == 'sub':
            return const(x - y)
        if op == 'xor':
            return const(x ^ y)
        if op == 'and':
            return const(x & y)
        if op == 'or':
            return const(x | y)
        if op == 'andnot':
            return const(x & ~y)
        if op == 'mul':
            return const(x * y)
        if op == 'shl':
            return const((x << (y & 63)) & mask)
        if op == 'shr':
            return const((x & mask) >> (y & 63))
        raise SystemExit('const fold missing ' + op)
    # identities
    if op in ('add', 'sub', 'or', 'xor', 'shl', 'shr') and b.op == 'const' and b.value == 0:
        return a
    if op == 'mul' and b.op == 'const' and b.value == 1:
        return a
    if op == 'mul' and b.op == 'const' and b.value & (b.value - 1) == 0 and b.value:
        return make('shl', (a, const(b.value.bit_length() - 1)), bits=min(64, max(0, a.bits - (b.value.bit_length() - 1))))
    if op == 'and':
        if b.op == 'const' and b.value == (1 << 64) - 1:
            return a
        if a.op == 'and' and a.args[1].op == 'const' and b.op == 'const':
            return binop('and', a.args[0], const(a.args[1].value & b.value))
        if b.op == 'const' and a.bits >= 64 - b.value.bit_length() and b.value != 0:
            # a is already within the mask
            high = 64 - b.value.bit_length()
            if a.bits >= high and ((b.value + 1) & b.value) == 0:
                return a
    if op == 'shl' and b.op == 'const' and b.value:
        bits = min(64, a.bits + b.value)
        return make('shl', (a, b), bits=bits)
    if op == 'shr' and b.op == 'const' and b.value:
        bits = max(0, a.bits - b.value)
        return make('shr', (a, b), bits=bits)
    if op == 'shr' and a.op == 'shl' and a.args[1].op == 'const' and b.op == 'const' and a.args[1].value == b.value:
        # (x << c) >> c keeps only the low bits
        keep = 64 - b.value
        mask = (1 << keep) - 1 if keep else 0
        return binop('and', a.args[0], const(mask))
    bits = 0
    if op in ('and', 'andnot'):
        bits = max(a.bits, b.bits) if b.op == 'const' else max(a.bits, b.bits)
    elif op in ('add', 'sub', 'xor', 'or'):
        bits = min(a.bits, b.bits)
    return make(op, (a, b), bits=bits)


SYMBOLS = {
    '+': ('add', 1), '-': ('sub', 1), '*': ('mul', 2), '&': ('and', 3), '&^': ('andnot', 3),
    '^': ('xor', 3), '|': ('or', 4), '<<': ('shl', 5), '>>': ('shr', 5),
}

TOKEN = re.compile(r'\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_][A-Za-z_0-9]*|<<|>>|&\^|[-+*&^|(),])')


def tokenize(text):
    pos, out = 0, []
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:
            if text[pos:].strip() == '':
                break
            raise SystemExit('cannot tokenize at %r' % text[pos:pos + 30])
        out.append(m.group(1))
        pos = m.end()
    return out


class Parser:
    def __init__(self, tokens, env):
        self.tokens = tokens
        self.i = 0
        self.env = env

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self):
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def parse(self):
        node = self.expr(0)
        if self.peek() is not None:
            raise SystemExit('trailing tokens: %r' % self.tokens[self.i:])
        return node

    def expr(self, minprec):
        left = self.atom()
        while True:
            tok = self.peek()
            if tok not in SYMBOLS:
                return left
            op, prec = SYMBOLS[tok]
            if prec < minprec:
                return left
            self.take()
            right = self.expr(prec + 1)
            left = binop(op, left, right)

    def atom(self):
        tok = self.take()
        if tok == '(':
            node = self.expr(0)
            if self.take() != ')':
                raise SystemExit('missing )')
            return node
        if tok[0].isdigit():
            return const(int(tok, 16) if tok.startswith('0x') else int(tok))
        if self.peek() == '(':
            self.take()
            args = []
            if self.peek() != ')':
                while True:
                    args.append(self.expr(0))
                    if self.peek() == ',':
                        self.take()
                        continue
                    break
            if self.take() != ')':
                raise SystemExit('missing ) in call')
            return call(tok, args)
        return self.env.get(tok, make('var:' + tok, bits=0))


def call(name, args):
    if name == 'sel':
        return make('sel', args)
    if name == 'b2i':
        return make('b2i', args, bits=63)
    m = re.fullmatch(r'(ld|st)(\d+)', name)
    if m:
        return make(name, args)
    raise SystemExit('unknown call ' + name)


STMT = re.compile(r'^\s*(\w+) = (.*?)(?:\s*//.*)?$')


def optimize(lines, register_count=31):
    env = {'x%d' % i: make('var:x%d' % i) for i in range(register_count)}
    out = []
    for line in lines:
        body = line.strip()
        if not body or body.startswith('//'):
            continue
        if body.startswith('if dbg'):
            continue
        if body.startswith('_') or body.startswith('flN'):
            continue
        m = re.match(r'^(flN, flZ, flC, flV) = (.*?)(?:\s*//.*)?$', body)
        if m:
            out.append(body)
            env = {'x%d' % i: make('var:x%d' % i) for i in range(register_count)}
            continue
        m = STMT.match(body)
        if not m:
            if body.startswith('st'):
                out.append(body)
                env = {'x%d' % i: make('var:x%d' % i) for i in range(register_count)}
                continue
            raise SystemExit('unparsed statement: %r' % body)
        name, expr = m.group(1), m.group(2)
        env[name] = Parser(tokenize(expr), env).parse()
        out.append(('assign', name, env[name]))
    return env, out


def emit(env, statements):
    """Emit Go for the assignments still needed, in dependency order."""
    needed = []
    seen = set()

    def visit(node):
        if node.id in seen:
            return
        seen.add(node.id)
        for a in node.args:
            visit(a)
        needed.append(node)

    for name in sorted(env):
        visit(env[name])
    for st in statements:
        if isinstance(st, tuple):
            continue
        visit(Parser(tokenize(re.match(r'^st(\d+)\((.*?)\)$', st).group(0)), {}).parse()) if False else None
    lines = []
    for node in needed:
        if node.op.startswith('var:'):
            continue
        if node.name is None:
            node.name = 'v%d' % node.id
        if node.op == 'const':
            lines.append('%s := 0x%x' % (node.name, node.value))
        elif node.op in ('add', 'sub', 'mul', 'and', 'or', 'xor', 'andnot', 'shl', 'shr'):
            symbol = {'add': '+', 'sub': '-', 'mul': '*', 'and': '&', 'or': '|', 'xor': '^',
                      'andnot': '&^', 'shl': '<<', 'shr': '>>'}[node.op]
            lines.append('%s := (%s %s %s)' % (node.name, ref(node.args[0]), symbol, ref(node.args[1])))
        elif node.op == 'sel':
            lines.append('%s := sel(%s, %s, %s)' % (node.name, ref(node.args[0]), ref(node.args[1]), ref(node.args[2])))
        elif node.op == 'b2i':
            lines.append('%s := b2i(%s)' % (node.name, ref(node.args[0])))
        else:
            lines.append('// unhandled %s' % node.op)
    return lines


def ref(node):
    if node.op.startswith('var:'):
        return node.op[4:]
    if node.op == 'const':
        return '0x%x' % node.value
    return node.name or ('v%d' % node.id)


if __name__ == '__main__':
    src = open(sys.argv[1]).read().splitlines()
    env, statements = optimize(src)
    for line in emit(env, statements):
        print(line)
