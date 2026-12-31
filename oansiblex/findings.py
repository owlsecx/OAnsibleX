from .common import *  # noqa: F401,F403
from .rules import RULES
from .ui import C, _SEV_COLOR, color
from .yaml import TStr



def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))



def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)



def is_secret_key(key: Any) -> bool:
    k = str(key)
    if not _SECRET_KEY_RE.search(k):
        return False
    return not _SECRET_KEY_EXCLUDE_RE.search(k)



def is_vaulted(v: Any) -> bool:
    if isinstance(v, TStr) and v.tag == "!vault":
        return True
    return isinstance(v, str) and v.lstrip().startswith("$ANSIBLE_VAULT;")



def is_templated(v: Any) -> bool:
    return isinstance(v, str) and ("{{" in v or "{%" in v)



def is_literal_secret(v: Any) -> bool:
    """True when value is a clear-text literal (not vaulted/templated/empty/bool)."""
    if v is None or isinstance(v, bool) or isinstance(v, (dict, list)):
        return False
    if isinstance(v, (int, float)):
        return len(str(v)) >= 4
    s = str(v).strip()
    if not s or is_vaulted(s) or is_templated(s):
        return False
    if _PLACEHOLDER_RE.match(s):
        return False
    if re.match(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$", s):
        return False                   # environment reference, resolved at run time
    return True



def mask_value(v: Any) -> str:
    s = str(v)
    if not s:
        return ""
    return f"{s[:1]}{'*' * 6}(len={len(s)})" if len(s) > 3 else "******"



class Finding(dict):
    """A single result; behaves like a dict for export."""



def make_finding(rule_id: str, path: str, line: int, detail: str = "",
                 evidence: str = "", severity: Optional[str] = None) -> Finding:
    r = RULES[rule_id]
    f = Finding()
    f.update({
        "rule": rule_id, "severity": severity or r.severity, "category": r.category,
        "title": r.title, "file": path, "line": int(line or 0), "detail": detail,
        "evidence": evidence, "cwe": r.cwe, "mitre": r.mitre, "fix": r.fix,
    })
    return f



class FileSuppress:
    def __init__(self, text: str) -> None:
        self.by_line: Dict[int, set] = {}
        self.whole: set = set()
        for no, raw in enumerate(text.splitlines(), 1):
            m = _SUPPRESS_RE.search(raw)
            if not m:
                continue
            ids = {x.strip().upper() for x in m.group("ids").replace(" ", ",").split(",") if x.strip()}
            if m.group("file"):
                self.whole |= ids
            else:
                self.by_line.setdefault(no, set()).update(ids)
                if raw.strip().startswith("#"):
                    self.by_line.setdefault(no + 1, set()).update(ids)

    def suppressed(self, rule: str, line: int) -> bool:
        rule = rule.upper()
        if rule in self.whole or "ALL" in self.whole:
            return True
        ids = self.by_line.get(line, set())
        return rule in ids or "ALL" in ids



class ScanContext:
    def __init__(self, root: Path, disabled: Optional[Iterable[str]] = None) -> None:
        self.root = root
        self.disabled = {d.strip().upper() for d in (disabled or []) if d.strip()}
        self.findings: List[Finding] = []
        self.suppressed: List[Finding] = []
        self.secrets: set = set()
        self.files: Dict[str, str] = {}
        self.kinds: Dict[str, int] = {}
        self.errors: List[str] = []
        self.supp: Dict[str, FileSuppress] = {}
        self._seen: set = set()
        self.sudoers_requiretty = False
        self.pipelining_at: Optional[Tuple[str, int]] = None
        self.vault_files = 0
        self.unknown: set = set()      # files without anything Ansible in them

    def rel(self, p: Path) -> str:
        try:
            return str(p.resolve().relative_to(self.root.resolve()))
        except ValueError:
            return str(p)

    def remember_secret(self, v: Any) -> None:
        s = str(v).strip()
        if len(s) >= 3:
            self.secrets.add(s)

    def add(self, rule_id: str, path: str, line: int, detail: str = "",
            evidence: str = "", severity: Optional[str] = None) -> None:
        if rule_id.upper() in self.disabled or rule_id not in RULES:
            return
        key = (rule_id, path, line, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        f = make_finding(rule_id, path, line, detail, self.scrub(evidence)[:200], severity)
        f["detail"] = self.scrub(f["detail"])
        sp = self.supp.get(path)
        if sp and sp.suppressed(rule_id, line):
            self.suppressed.append(f)
            return
        self.findings.append(f)

    def scrub(self, text: str) -> str:
        """Mask any remembered secret literal and generic key=value secrets."""
        out = str(text)
        for s in sorted(self.secrets, key=len, reverse=True):
            if s in out:
                out = out.replace(s, mask_value(s))
        out = re.sub(r"(?i)\b([A-Za-z_]*(?:pass(?:word|wd)?|secret|token|api_?key)[A-Za-z_]*\s*[=:]\s*)"
                     r"(['\"]?)([^\s'\"{}]{3,})\2",
                     lambda m: m.group(1) + m.group(2) +
                     (m.group(3) if "*" in m.group(3) or "{{" in m.group(3) or re.search(r"_(file|path)\s*[=:]", m.group(1)) else mask_value(m.group(3))) + m.group(2),
                     out)
        out = re.sub(r"(://[^:/\s@]+:)([^@\s]+)(@)", lambda m: m.group(1) + "******" + m.group(3), out)
        for _name, rx in _CLOUDKEY_RES:
            out = rx.sub(lambda m: m.group(0)[:4] + "******", out)
        return out
