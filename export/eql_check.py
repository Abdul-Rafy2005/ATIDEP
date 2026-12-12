"""
A small evaluator for the EQL that export/eql_backend.py writes, used only to
test the export: it checks that an EQL query fires on the same events as the
SQL query the gate uses. It is not a full EQL engine.

Supported: <category> where <expr>; and / or / not; parentheses;
field : "pattern" and field : ("p1", "p2") (case-insensitive, * and ? wildcards);
field == "text" / number / null / true / false; field regex~ "re".
"""
import re

from export.eql_backend import ECS_FIELDS

TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<op>==|:|\(|\)|,)|(?P<word>regex~|`[^`]+`|[\w.~]+))')


def _tokens(text):
    pos, out = 0, []
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == "":
                break
            raise ValueError(f"cannot read EQL at: {text[pos:pos + 30]!r}")
        pos = m.end()
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
    return out


def _unescape(s):
    """Turn an EQL string body into a list of ('lit', ch) / ('any',) / ('one',) parts."""
    parts, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            parts.append(("lit", s[i + 1]))
            i += 2
            continue
        parts.append(("any",) if c == "*" else ("one",) if c == "?" else ("lit", c))
        i += 1
    return parts


def _wildcard_regex(body):
    out = []
    for p in _unescape(body):
        out.append(".*" if p[0] == "any" else "." if p[0] == "one" else re.escape(p[1]))
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE | re.DOTALL)


def _literal(body):
    return "".join(p[1] if p[0] == "lit" else "*" if p[0] == "any" else "?" for p in _unescape(body))


class _Parser:
    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, value=None):
        tok = self.peek()
        if value is not None and tok[1] != value:
            raise ValueError(f"expected {value!r}, got {tok[1]!r}")
        self.i += 1
        return tok

    def expr(self):
        node = self.and_()
        while self.peek()[1] == "or":
            self.take()
            left, right = node, self.and_()
            node = lambda e, a=left, b=right: a(e) or b(e)
        return node

    def and_(self):
        node = self.not_()
        while self.peek()[1] == "and":
            self.take()
            left, right = node, self.not_()
            node = lambda e, a=left, b=right: a(e) and b(e)
        return node

    def not_(self):
        if self.peek()[1] == "not":
            self.take()
            inner = self.not_()
            return lambda e, f=inner: not f(e)
        return self.primary()

    def primary(self):
        if self.peek()[1] == "(":
            self.take("(")
            node = self.expr()
            self.take(")")
            return node
        kind, field = self.take()
        if kind != "word":
            raise ValueError(f"expected a field, got {field!r}")
        field = field.strip("`")
        op = self.take()[1]
        if op == ":":
            if self.peek()[1] == "(":
                self.take("(")
                pats = [self._string()]
                while self.peek()[1] == ",":
                    self.take(",")
                    pats.append(self._string())
                self.take(")")
            else:
                pats = [self._string()]
            regs = [_wildcard_regex(p) for p in pats]
            return lambda e, f=field, rs=regs: e.get(f) is not None and any(r.match(str(e[f])) for r in rs)
        if op == "==":
            kind, val = self.take()
            if kind == "str":
                v = _literal(val[1:-1])
                return lambda e, f=field, v=v: str(e.get(f, "")) == v
            if val == "null":
                return lambda e, f=field: e.get(f) in (None, "")
            return lambda e, f=field, v=val: str(e.get(f, "")).lower() == v.lower()
        if op == "regex~":
            body = self._string_raw()
            rx = re.compile(body.replace('\\"', '"'), re.IGNORECASE)
            return lambda e, f=field, r=rx: e.get(f) is not None and r.search(str(e[f])) is not None
        raise ValueError(f"unsupported operator {op!r}")

    def _string_raw(self):
        kind, val = self.take()
        if kind != "str":
            raise ValueError(f"expected a string, got {val!r}")
        return val[1:-1]

    def _string(self):
        return self._string_raw()


def compile_eql(query):
    """Return (category, predicate) for an EQL query string."""
    toks = _tokens(query)
    if len(toks) < 3 or toks[1][1] != "where":
        raise ValueError("query must look like: <category> where <expression>")
    p = _Parser(toks[2:])
    pred = p.expr()
    if p.i != len(p.t):
        raise ValueError(f"unread tokens at the end: {p.t[p.i:]}")
    return toks[0][1], pred


def to_ecs_event(flat_event, category="process"):
    """Map one of our flat Sysmon-style events to ECS field names."""
    ev = {ECS_FIELDS.get(k, k): v for k, v in flat_event.items()}
    if category == "process":
        ev["event.type"] = "start"
    return ev


def eql_matches(query, flat_event):
    category, pred = compile_eql(query)
    return bool(pred(to_ecs_event(flat_event, category)))
