from .common import *  # noqa: F401,F403



# ═══════════════════════════════════════════════════════════════
# GENERIC HELPERS
# ═══════════════════════════════════════════════════════════════

def truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.strip().lower() in ("true", "yes", "on", "1", "y")
    return False



def falsy(v: Any) -> bool:
    if isinstance(v, bool):
        return not v
    if isinstance(v, (int, float)):
        return v == 0
    if isinstance(v, str):
        return v.strip().lower() in ("false", "no", "off", "0", "n")
    return False



def kv_split(s: str) -> Dict[str, str]:
    """Parse Ansible 'key=value key2="a b"' free-form arguments."""
    out: Dict[str, str] = {}
    try:
        parts = shlex.split(s, posix=True)
    except ValueError:
        parts = s.split()
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                out[k] = v
    return out



def read_text(p: Path, max_kb: int = 2048) -> Optional[str]:
    try:
        if p.stat().st_size > max_kb * 1024:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")



def line_of(text: str, needle: str, start: int = 1) -> int:
    lines = text.splitlines()
    for i in range(max(0, start - 1), len(lines)):
        if needle in lines[i]:
            return i + 1
    return start



def mode_to_int(mode: Any) -> Optional[int]:
    if mode is None or isinstance(mode, bool):
        return None
    if isinstance(mode, int):
        s = str(mode)
        if re.match(r"^[0-7]{3,4}$", s):
            return int(s, 8)
        return mode if mode <= 0o7777 else None
    s = str(mode).strip().strip("'\"")
    if re.match(r"^0?o?[0-7]{3,4}$", s.replace("0o", "0")):
        return int(s.replace("0o", "0"), 8)
    return None



def symbolic_world_writable(mode: Any) -> bool:
    s = str(mode)
    return bool(re.search(r"(^|,)(a|o|ugo)[+=][rwxXst]*w", s)) or bool(re.search(r"(^|,)\+[rwx]*w", s))



def walk_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_strings(v)



def parse_ini(text: str) -> Tuple[Dict[str, Dict[str, Tuple[str, int]]], List[Tuple[int, str]]]:
    """Lenient INI parser keeping line numbers. Returns ({section: {key: (val, line)}}, raw_lines)."""
    data: Dict[str, Dict[str, Tuple[str, int]]] = {}
    sec = "defaults"
    lines: List[Tuple[int, str]] = []
    last_key: Optional[str] = None
    for no, raw in enumerate(text.splitlines(), 1):
        lines.append((no, raw))
        st = raw.strip()
        if not st or st.startswith(("#", ";")):
            continue
        m = re.match(r"^\[([^\]]+)\]", st)
        if m:
            sec = m.group(1).strip().lower()
            data.setdefault(sec, {})
            last_key = None
            continue
        if raw[:1] in " \t" and last_key and sec in data:
            v, ln = data[sec][last_key]
            data[sec][last_key] = ((v + " " + st).strip(), ln)
            continue
        m = re.match(r"^([^=:]+?)\s*[=:]\s*(.*)$", st)
        if m:
            k = m.group(1).strip().lower()
            v = re.sub(r"\s+[#;].*$", "", m.group(2)).strip().strip("'\"")
            data.setdefault(sec, {})[k] = (v, no)
            last_key = k
    return data, lines
