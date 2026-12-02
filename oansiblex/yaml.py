from .common import *  # noqa: F401,F403



# ═══════════════════════════════════════════════════════════════
# YAML-LITE PARSER (stdlib only)
# ═══════════════════════════════════════════════════════════════

class YamlError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.line = line



class LDict(dict):
    """dict that remembers the source line of itself and of each key."""
    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.line = 0
        self.klines: Dict[Any, int] = {}

    def kline(self, key: Any) -> int:
        return self.klines.get(key, self.line)



class LList(list):
    def __init__(self, *a: Any) -> None:
        super().__init__(*a)
        self.line = 0
        self.ilines: List[int] = []



class TStr(str):
    """String carrying a YAML tag (e.g. !vault, !unsafe)."""
    tag: str = ""



def _tagged(s: str, tag: str) -> TStr:
    t = TStr(s)
    t.tag = tag
    return t



def _strip_comment(text: str) -> str:
    """Remove a trailing ' # comment' while respecting quotes."""
    q = ""
    for i, ch in enumerate(text):
        if q:
            if ch == q:
                if q == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    continue
                q = ""
            elif ch == "\\" and q == '"':
                continue
            continue
        if ch in "\"'" and (i == 0 or text[i - 1] in " \t[{,:-"):
            q = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()



def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == s[-1] == '"':
        body = s[1:-1]
        try:
            return json.loads('"' + body.replace("\n", "\\n") + '"')
        except ValueError:
            return body.replace('\\"', '"')
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s



def scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s[0] in "\"'":
        return _unquote(s)
    low = s.lower()
    if low in ("~", "null"):
        return None
    if low in _BOOL_T:
        return True
    if low in _BOOL_F:
        return False
    if _OCT_RE.match(s):
        return s                       # keep file modes as text: "0777"
    if _INT_RE.match(s):
        try:
            return int(s.replace("_", ""))
        except ValueError:
            return s
    if _FLOAT_RE.match(s) and "." in s:
        try:
            return float(s)
        except ValueError:
            return s
    return s



class _Flow:
    """Tiny recursive parser for flow collections: [a, {b: c}] / {k: v}."""
    def __init__(self, text: str) -> None:
        self.t = text
        self.i = 0

    def ws(self) -> None:
        while self.i < len(self.t) and self.t[self.i] in " \t\r\n":
            self.i += 1

    def parse(self) -> Any:
        self.ws()
        v = self.value()
        self.ws()
        if self.i != len(self.t):
            raise YamlError("trailing data in flow collection")
        return v

    def value(self) -> Any:
        self.ws()
        if self.i >= len(self.t):
            return None
        ch = self.t[self.i]
        if ch == "[":
            return self.seq()
        if ch == "{" and not self.t.startswith("{{", self.i):
            return self.mapping()
        if ch in "\"'":
            return self.quoted()
        return scalar(self.plain())

    def quoted(self) -> str:
        q = self.t[self.i]
        j = self.i + 1
        while j < len(self.t):
            if self.t[j] == "\\" and q == '"':
                j += 2
                continue
            if self.t[j] == q:
                if q == "'" and j + 1 < len(self.t) and self.t[j + 1] == "'":
                    j += 2
                    continue
                break
            j += 1
        raw = self.t[self.i:j + 1]
        self.i = j + 1
        return _unquote(raw)

    def plain(self) -> str:
        j = self.i
        depth = 0
        while j < len(self.t):
            c = self.t[j]
            if self.t.startswith("{{", j):
                depth += 1; j += 2; continue
            if self.t.startswith("}}", j) and depth:
                depth -= 1; j += 2; continue
            if not depth and (c in ",]}" or (c == ":" and (j + 1 >= len(self.t) or self.t[j + 1] in " ,]}"))):
                break
            j += 1
        s = self.t[self.i:j].strip()
        self.i = j
        return s

    def seq(self) -> LList:
        self.i += 1
        out = LList()
        while True:
            self.ws()
            if self.i >= len(self.t):
                raise YamlError("unterminated [")
            if self.t[self.i] == "]":
                self.i += 1
                return out
            v = self.value()
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ":":
                self.i += 1
                d = LDict(); d[v] = self.value(); v = d
                self.ws()
            out.append(v)
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1

    def mapping(self) -> LDict:
        self.i += 1
        out = LDict()
        while True:
            self.ws()
            if self.i >= len(self.t):
                raise YamlError("unterminated {")
            if self.t[self.i] == "}":
                self.i += 1
                return out
            k = self.value()
            self.ws()
            v: Any = None
            if self.i < len(self.t) and self.t[self.i] == ":":
                self.i += 1
                v = self.value()
            out[k] = v
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1



def _flow_balanced(s: str) -> bool:
    depth = 0
    q = ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0



class _Line:
    __slots__ = ("no", "ind", "text", "raw")

    def __init__(self, no: int, ind: int, text: str, raw: str) -> None:
        self.no = no
        self.ind = ind
        self.text = text
        self.raw = raw



class YamlLite:
    """Indentation-driven YAML subset parser sufficient for Ansible content."""

    def __init__(self, text: str) -> None:
        self.text = text.replace("\r\n", "\n").replace("\t", "  ")
        self.anchors: Dict[str, Any] = {}
        self.errors: List[Tuple[int, str]] = []

    # -- document split ---------------------------------------
    def documents(self) -> List[Tuple[int, List[_Line]]]:
        docs: List[Tuple[int, List[_Line]]] = []
        cur: List[_Line] = []
        start = 1
        for no, raw in enumerate(self.text.split("\n"), 1):
            st = raw.strip()
            if raw.startswith("---") and (len(raw) == 3 or raw[3] in " \t"):
                if cur:
                    docs.append((start, cur))
                cur = []
                start = no
                rest = raw[3:].strip()
                if rest and not rest.startswith("#"):
                    cur.append(_Line(no, 0, _strip_comment(rest), rest))
                continue
            if raw.startswith("...") and st == "...":
                if cur:
                    docs.append((start, cur))
                cur = []
                continue
            if raw.startswith("%"):
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            cur.append(_Line(no, ind, _strip_comment(raw.strip()) if st else "", raw))
        if cur:
            docs.append((start, cur))
        return docs

    def load_all(self) -> List[Any]:
        out: List[Any] = []
        for _start, lines in self.documents():
            self.lines = lines
            self.pos = 0
            self._skip()
            if self.pos >= len(self.lines):
                continue
            try:
                v = self._block(self.lines[self.pos].ind)
                out.append(v)
            except YamlError as e:
                self.errors.append((e.line, str(e)))
                out.append(None)
            except (IndexError, RecursionError) as e:
                ln = self.lines[min(self.pos, len(self.lines) - 1)].no
                self.errors.append((ln, f"parser failure: {e}"))
                out.append(None)
        return out

    # -- helpers ----------------------------------------------
    def _skip(self) -> None:
        while self.pos < len(self.lines) and not self.lines[self.pos].text:
            self.pos += 1

    def _cur(self) -> Optional[_Line]:
        self._skip()
        return self.lines[self.pos] if self.pos < len(self.lines) else None

    @staticmethod
    def _is_seq(text: str) -> bool:
        return text == "-" or text.startswith("- ")

    def _block(self, ind: int) -> Any:
        ln = self._cur()
        if ln is None:
            return None
        if self._is_seq(ln.text):
            return self._seq(ln.ind)
        if _KEY_RE.match(ln.text) and not ln.text.startswith(("[", "{", "\"", "'")) \
                or (ln.text[:1] in "\"'" and _KEY_RE.match(ln.text)):
            return self._map(ln.ind)
        # bare scalar / flow document
        return self._scalar_lines(ind - 1, ln.text, ln)

    def _props(self, val: str) -> Tuple[str, str, str]:
        """Strip leading tag/anchor properties. Returns (tag, anchor, rest)."""
        tag = anchor = ""
        rest = val
        for _ in range(2):
            m = re.match(r"^(!\S*)\s*(.*)$", rest)
            if m:
                tag, rest = m.group(1), m.group(2)
                continue
            m = re.match(r"^&(\S+)\s*(.*)$", rest)
            if m:
                anchor, rest = m.group(1), m.group(2)
        return tag, anchor, rest

    def _value(self, parent_ind: int, val: str, ln: _Line, seq_ctx: bool = False) -> Any:
        tag, anchor, rest = self._props(val)
        if rest.startswith("*") and re.match(r"^\*\S+$", rest):
            v = self.anchors.get(rest[1:])
            self.pos += 1
            return v
        if rest == "":
            self.pos += 1
            nxt = self._cur()
            if nxt is not None and (nxt.ind > parent_ind or
                                    (nxt.ind == parent_ind and self._is_seq(nxt.text) and not seq_ctx)):
                v = self._block(nxt.ind)
            else:
                v = None
            if isinstance(v, str) and tag:
                v = _tagged(v, tag)
        elif rest[0] in "|>":
            v = self._block_scalar(parent_ind, rest, ln)
            if tag:
                v = _tagged(v, tag)
        else:
            v = self._scalar_lines(parent_ind, rest, ln)
            if tag and isinstance(v, str):
                v = _tagged(v, tag)
            elif tag in ("!!str", "!unsafe") and v is not None and not isinstance(v, str):
                v = _tagged(str(rest), tag)
        if anchor:
            self.anchors[anchor] = v
        return v

    def _scalar_lines(self, parent_ind: int, first: str, ln: _Line) -> Any:
        text = first
        self.pos += 1
        if text[:1] in "[{" and not text.startswith("{{"):
            while not _flow_balanced(text) and self.pos < len(self.lines):
                text += " " + self.lines[self.pos].text
                self.pos += 1
            try:
                return _Flow(text).parse()
            except YamlError:
                return text
        if text[:1] in "\"'" and (len(text) < 2 or text[-1] != text[0]):
            q = text[0]
            while self.pos < len(self.lines):
                nxt = self.lines[self.pos].raw.strip()
                self.pos += 1
                text += " " + nxt
                if nxt.endswith(q):
                    break
            return _unquote(text)
        # plain multi-line continuation
        while True:
            nxt = self._cur()
            if nxt is None or nxt.ind <= parent_ind or self._is_seq(nxt.text) or _KEY_RE.match(nxt.text):
                break
            text += " " + nxt.text
            self.pos += 1
        return scalar(text)

    def _block_scalar(self, parent_ind: int, header: str, ln: _Line) -> str:
        style = header[0]
        chomp = "clip"
        if "-" in header[1:3]:
            chomp = "strip"
        elif "+" in header[1:3]:
            chomp = "keep"
        self.pos += 1
        body: List[str] = []
        blk_ind: Optional[int] = None
        while self.pos < len(self.lines):
            l = self.lines[self.pos]
            if l.raw.strip() == "":
                body.append("")
                self.pos += 1
                continue
            if l.ind <= parent_ind:
                break
            if blk_ind is None:
                blk_ind = l.ind
            if l.ind < blk_ind:
                break
            body.append(l.raw[blk_ind:])
            self.pos += 1
        trailing = 0
        while body and body[-1] == "":
            body.pop()
            trailing += 1
        if style == "|":
            s = "\n".join(body)
        else:
            parts: List[str] = []
            for b in body:
                if b == "" or b.startswith(" "):
                    parts.append("\n" + b if parts else b)
                else:
                    parts.append((" " if parts and not parts[-1].endswith("\n") else "") + b)
            s = "".join(parts)
        if chomp == "clip":
            s += "\n" if body else ""
        elif chomp == "keep":
            s += "\n" * (trailing + 1)
        return s

    def _seq(self, ind: int) -> LList:
        out = LList()
        ln0 = self._cur()
        out.line = ln0.no if ln0 else 0
        while True:
            ln = self._cur()
            if ln is None or ln.ind != ind or not self._is_seq(ln.text):
                if ln is not None and ln.ind > ind:
                    self.errors.append((ln.no, "unexpected indentation in sequence"))
                    self.pos += 1
                    continue
                break
            rest = ln.text[1:].lstrip()
            off = len(ln.text) - len(rest)
            out.ilines.append(ln.no)
            if rest == "":
                self.pos += 1
                nxt = self._cur()
                if nxt is not None and nxt.ind > ind:
                    out.append(self._block(nxt.ind))
                else:
                    out.append(None)
                continue
            tag, anchor, body = self._props(rest)
            if self._is_seq(rest) or (_KEY_RE.match(body) and body[:1] not in "[{"):
                # inline map / nested seq: re-indent the remainder in place
                new_ind = ind + off
                self.lines[self.pos] = _Line(ln.no, new_ind, body if not self._is_seq(rest) else rest, ln.raw)
                v = self._block(new_ind)
                if anchor:
                    self.anchors[anchor] = v
                out.append(v)
            else:
                out.append(self._value(ind, rest, ln, seq_ctx=True))
        return out

    def _map(self, ind: int) -> LDict:
        out = LDict()
        ln0 = self._cur()
        out.line = ln0.no if ln0 else 0
        while True:
            ln = self._cur()
            if ln is None or ln.ind < ind:
                break
            if ln.ind > ind:
                self.errors.append((ln.no, "unexpected indentation"))
                self.pos += 1
                continue
            if self._is_seq(ln.text):
                break
            m = _KEY_RE.match(ln.text)
            if not m:
                self.errors.append((ln.no, f"cannot parse line: {ln.text[:40]}"))
                self.pos += 1
                continue
            key: Any = m.group("key").strip()
            key = _unquote(key) if key[:1] in "\"'" else key
            if key.startswith("? "):
                key = key[2:]
            val = (m.group("val") or "").strip()
            v = self._value(ind, val, ln)
            if key == "<<":
                srcs = v if isinstance(v, list) else [v]
                for src in srcs:
                    if isinstance(src, dict):
                        for k2, v2 in src.items():
                            out.setdefault(k2, v2)
                            out.klines.setdefault(k2, ln.no)
                continue
            out[key] = v
            out.klines[key] = ln.no
        return out



def yaml_load_all(text: str) -> Tuple[List[Any], List[Tuple[int, str]]]:
    y = YamlLite(text)
    docs = y.load_all()
    return docs, y.errors
