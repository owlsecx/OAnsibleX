from .common import *  # noqa: F401,F403
from .analyze import analyze_cfg, analyze_ini_inventory, analyze_playbook, analyze_raw, analyze_requirements, analyze_vars_file, analyze_vault_file, analyze_yaml_inventory, looks_like_yaml_inventory
from .config import CONFIG
from .findings import FileSuppress, ScanContext
from .scoring import compute_score
from .ui import progress_bar, stamp, terminal_width
from .util import read_text
from .yaml import yaml_load_all
from . import state



def classify(p: Path, root: Path, text: str) -> str:
    name = p.name
    parts = [x.lower() for x in p.relative_to(root).parts[:-1]] if _is_rel(p, root) else []
    low = name.lower()
    if text.lstrip().startswith("$ANSIBLE_VAULT;"):
        return "vault"
    if low in ("ansible.cfg", ".ansible.cfg"):
        return "cfg"
    if _VAULT_PASS_NAMES_RE.match(name):
        return "vaultpass"
    if "group_vars" in parts or "host_vars" in parts:
        return "vars"
    if low in ("requirements.yml", "requirements.yaml") or (parts[-1:] == ["collections"] and low.startswith("requirements")):
        return "galaxy"
    if len(parts) >= 2 and parts[-1] == "meta" and low in ("main.yml", "main.yaml"):
        return "role-meta"
    if len(parts) >= 1 and parts[-1] in ("vars", "defaults") and p.suffix.lower() in _YAML_EXT:
        return "rolevars"
    inv_dir = any(x in ("inventory", "inventories") for x in parts)
    if p.suffix.lower() in _YAML_EXT:
        if inv_dir or low.startswith(("inventory", "hosts")):
            return "inventory-yaml"
        return "yaml"
    if low in ("hosts", "inventory") or low.endswith((".ini", ".hosts", ".inventory")) or \
            (inv_dir and p.suffix.lower() in ("", ".ini", ".cfg", ".txt")):
        if re.search(r"^\s*\[[^\]]+\]\s*$", text, re.M) or re.search(r"ansible_\w+\s*=", text):
            if not re.search(r"^\s*\[(defaults|privilege_escalation|ssh_connection)\]", text, re.M):
                return "inventory-ini"
    if re.search(r"^\s*\[defaults\]\s*$", text, re.M) and p.suffix.lower() in (".cfg", ".ini", ""):
        return "cfg"
    return "other"



def _is_rel(p: Path, root: Path) -> bool:
    try:
        p.relative_to(root)
        return True
    except ValueError:
        return False



def discover(root: Path, follow: bool = False) -> List[Path]:
    if root.is_file():
        return [root]
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            out.append(Path(dirpath) / fn)
    return out



# ═══════════════════════════════════════════════════════════════
# SCAN ENGINE
# ═══════════════════════════════════════════════════════════════

def _fs_checks(ctx: ScanContext, p: Path, kind: str, text: str) -> None:
    rel = ctx.rel(p)
    try:
        st = p.lstat()
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    mode = st.st_mode & 0o777
    if kind == "vaultpass":
        ctx.add("OAX-FS-001", rel, 0, f"vault password file {p.name} in project", p.name)
        if text.strip():
            ctx.remember_secret(text.strip().splitlines()[0])
    sensitive = kind == "vaultpass" or bool(_PRIVKEY_RE.search(text))
    if sensitive and mode & 0o044:
        ctx.add("OAX-FS-002", rel, 0, f"{p.name} mode {oct(mode)}", oct(mode))
    if mode & 0o002 and p.suffix.lower() in (_YAML_EXT | {".cfg", ".j2", ".sh", ".ini", ""}):
        ctx.add("OAX-FS-003", rel, 0, f"{p.name} is world-writable ({oct(mode)})", oct(mode))



# one line that an ansible.cfg, an inventory, a playbook or a variables file has
_ANSIBLE_RE = re.compile(
    r"^\s*\[[\w:. -]+\]\s*$|\bansible_\w+\s*[=:]|^\s*-?\s*[\"']?[\w.]+[\"']?\s*:(?:\s|$)|"
    r"^\s*-\s+\S|^\$ANSIBLE_VAULT;", re.M)


def scan_file(ctx: ScanContext, p: Path, forced: Optional[str] = None) -> None:
    text = read_text(p, int(CONFIG.get("max_file_kb", 2048)))
    if text is None:
        return
    rel = ctx.rel(p)
    if rel in ctx.files:
        return
    kind = forced or classify(p, ctx.root if _is_rel(p, ctx.root) else p.parent, text)
    ctx.files[rel] = kind
    ctx.kinds[kind] = ctx.kinds.get(kind, 0) + 1
    ctx.supp[rel] = FileSuppress(text)
    if not _ANSIBLE_RE.search(text):
        ctx.unknown.add(rel)
    _fs_checks(ctx, p, kind, text)
    if kind == "vault":
        analyze_vault_file(ctx, p, text)
        return
    if kind == "vaultpass":
        return
    is_yaml = kind in ("yaml", "vars", "galaxy", "role-meta", "rolevars", "inventory-yaml") or \
        (kind == "vars" and p.suffix == "")
    if p.suffix.lower() in _TEXT_EXT or is_yaml or p.name in _RAW_SCAN_NAMES or kind in ("cfg", "inventory-ini"):
        analyze_raw(ctx, p, text)
    if kind == "cfg":
        analyze_cfg(ctx, p, text)
        return
    if kind == "inventory-ini":
        analyze_ini_inventory(ctx, p, text)
        return
    if not is_yaml:
        return
    docs, errors = yaml_load_all(text)
    for ln, msg in errors[:3]:
        ctx.add("OAX-FS-004", rel, ln, msg, "")
    if kind == "vars":
        if p.suffix.lower() in _YAML_EXT or p.suffix == "":
            analyze_vars_file(ctx, p, docs, "group_vars/host_vars")
        return
    if kind == "rolevars":
        analyze_vars_file(ctx, p, docs, "role vars/defaults")
        return
    if kind == "galaxy":
        analyze_requirements(ctx, p, docs)
        return
    if kind == "role-meta":
        analyze_requirements(ctx, p, docs)
        return
    if kind == "inventory-yaml" or (docs and looks_like_yaml_inventory(docs[0])):
        if docs and looks_like_yaml_inventory(docs[0]):
            ctx.files[rel] = "inventory-yaml"
            analyze_yaml_inventory(ctx, p, docs)
            return
    if p.name.startswith(".") and p.name not in (".gitlab-ci.yml",):
        return
    if p.name in (".gitlab-ci.yml", "docker-compose.yml", "mkdocs.yml") or ".github" in p.parts:
        return
    if docs and isinstance(docs[0], dict) and ("roles" in docs[0] or "collections" in docs[0]) and \
            isinstance(docs[0].get("roles", docs[0].get("collections")), list) and "hosts" not in docs[0]:
        analyze_requirements(ctx, p, docs)
        return
    origin = "role" if "roles" in [x.lower() for x in p.parts] else "playbook"
    analyze_playbook(ctx, p, text, docs, origin)



def run_scan(path: Optional[str] = None, cfg: Optional[str] = None,
             inventory: Optional[str] = None, disabled: Optional[Iterable[str]] = None,
             progress: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    targets: List[Tuple[Path, Optional[str]]] = []
    root = Path(path).expanduser() if path else (Path(cfg).expanduser().parent if cfg else
                                                    Path(inventory).expanduser().parent if inventory else Path.cwd())
    root_dir = root if root.is_dir() else root.parent
    ctx = ScanContext(root_dir, disabled)
    if path:
        if not root.exists():
            raise FileNotFoundError(f"path not found: {root}")
        for f in discover(root, bool(CONFIG.get("follow_symlinks", False))):
            targets.append((f, None))
    if cfg:
        cp = Path(cfg).expanduser()
        if not cp.is_file():
            raise FileNotFoundError(f"ansible.cfg not found: {cp}")
        targets.append((cp, "cfg"))
    if inventory:
        ip = Path(inventory).expanduser()
        if not ip.exists():
            raise FileNotFoundError(f"inventory not found: {ip}")
        for f in discover(ip):
            txt = read_text(f) or ""
            k = "inventory-yaml" if f.suffix.lower() in _YAML_EXT else "inventory-ini"
            if txt.lstrip().startswith("$ANSIBLE_VAULT;"):
                k = "vault"
            targets.append((f, k))
    # forced kinds first so their classification wins over directory walk
    targets.sort(key=lambda t: 0 if t[1] else 1)
    total = len(targets)
    for i, (f, kind) in enumerate(targets, 1):
        if progress and sys.stdout.isatty() and not state._NO_COLOR:
            sys.stdout.write("\r" + progress_bar(i, total, label=ctx.rel(f)[-40:]) + " " * 8)
            sys.stdout.flush()
        try:
            scan_file(ctx, f, kind)
        except (RecursionError, ValueError) as e:
            ctx.errors.append(f"{ctx.rel(f)}: {e}")
    if progress and sys.stdout.isatty() and not state._NO_COLOR:
        sys.stdout.write("\r" + " " * (terminal_width() - 1) + "\r")
    if ctx.pipelining_at and ctx.sudoers_requiretty:
        rel, ln = ctx.pipelining_at
        ctx.add("OAX-CFG-011", rel, ln, "pipelining = True while a sudoers file sets Defaults requiretty",
                "pipelining = True")
    for f in ctx.findings + ctx.suppressed:            # final pass: mask late-learned secrets
        f["detail"] = ctx.scrub(f["detail"])
        f["evidence"] = ctx.scrub(f["evidence"])
    ctx.findings.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["file"], f["line"], f["rule"]))
    known = {k: n for k, n in ctx.kinds.items() if k != "other"}
    empty = [n for n, k in ctx.files.items() if k in ("cfg", "inventory-ini", "inventory-yaml", "yaml") and n in ctx.unknown]
    if not known or len(empty) == sum(known.values()):
        raise ValueError("no Ansible content in " + str(path or cfg or inventory))
    score = compute_score(ctx.findings)
    return {
        "tool": "OAnsibleX", "version": __version__, "generated": stamp(),
        "root": str(root_dir), "files": dict(ctx.files), "kinds": dict(ctx.kinds),
        "findings": [dict(f) for f in ctx.findings],
        "suppressed": [dict(f) for f in ctx.suppressed],
        "errors": ctx.errors, "vault_files": ctx.vault_files,
        "score": score["score"], "grade": score["grade"], "counts": score["counts"],
        "elapsed": round(time.time() - t0, 3),
    }
