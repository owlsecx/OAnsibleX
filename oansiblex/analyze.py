from .common import *  # noqa: F401,F403
from .findings import ScanContext, is_literal_secret, is_secret_key, is_vaulted
from .ui import section
from .util import falsy, kv_split, mode_to_int, parse_ini, symbolic_world_writable, truthy, walk_strings
from .yaml import LDict, LList, _unquote



def _cfg_get(data: Dict[str, Dict[str, Tuple[str, int]]], sec: str,
             *keys: str) -> Optional[Tuple[str, int]]:
    s = data.get(sec, {})
    for k in keys:
        if k in s:
            return s[k]
    return None



def _resolve_cfg_path(cfg_path: Path, value: str) -> Path:
    v = os.path.expandvars(os.path.expanduser(value))
    p = Path(v)
    if not p.is_absolute():
        p = (cfg_path.parent / p)
    return p



def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False



def analyze_cfg(ctx: ScanContext, path: Path, text: str) -> None:
    rel = ctx.rel(path)
    data, _lines = parse_ini(text)
    d = "defaults"

    hk = _cfg_get(data, d, "host_key_checking")
    if hk and falsy(hk[0]):
        ctx.add("OAX-CFG-001", rel, hk[1], "host_key_checking = " + hk[0], f"host_key_checking = {hk[0]}")
    rh = _cfg_get(data, "paramiko_connection", "record_host_keys")
    if rh and falsy(rh[0]):
        ctx.add("OAX-CFG-017", rel, rh[1], "record_host_keys disabled", f"record_host_keys = {rh[0]}")

    lp = _cfg_get(data, d, "log_path")
    if lp and lp[0]:
        sev = "high" if re.match(r"^/(tmp|var/tmp|dev/shm)/", lp[0]) else None
        extra = " (world-writable temp directory)" if sev else ""
        ctx.add("OAX-CFG-003", rel, lp[1], f"log_path = {lp[0]}{extra}", f"log_path = {lp[0]}", sev)

    da = _cfg_get(data, d, "display_args_to_stdout")
    if da and truthy(da[0]):
        ctx.add("OAX-CFG-004", rel, da[1], "task arguments echoed to stdout", f"display_args_to_stdout = {da[0]}")

    nl = _cfg_get(data, d, "no_log")
    if nl and falsy(nl[0]):
        ctx.add("OAX-CFG-018", rel, nl[1], "no_log default explicitly False", f"no_log = {nl[0]}")

    be = _cfg_get(data, "privilege_escalation", "become")
    if be and truthy(be[0]):
        ctx.add("OAX-CFG-005", rel, be[1], "become = True for every task", f"become = {be[0]}")
    bap = _cfg_get(data, "privilege_escalation", "become_ask_pass")
    bm = _cfg_get(data, "privilege_escalation", "become_method")
    if be and truthy(be[0]) and bm and bm[0].strip() == "su" and not (bap and truthy(bap[0])):
        ctx.add("OAX-CFG-005", rel, bm[1], "become_method su without become_ask_pass — root password "
                "must be supplied from a variable", f"become_method = {bm[0]}", "medium")

    vp = _cfg_get(data, d, "vault_password_file", "vault_identity_list")
    if vp and vp[0]:
        for item in re.split(r"[,\s]+", vp[0]):
            if not item:
                continue
            target = item.split("@", 1)[1] if "@" in item else item
            if target in ("prompt", ""):
                continue
            vpath = _resolve_cfg_path(path, target)
            if _inside(vpath, ctx.root) or _inside(vpath, path.parent):
                ctx.add("OAX-CFG-006", rel, vp[1], f"vault password file resolves inside project: {target}",
                        f"vault_password_file = {target}")
            if vpath.exists():
                try:
                    st = vpath.stat()
                    exe = bool(st.st_mode & stat.S_IXUSR)
                    if st.st_mode & (stat.S_IRGRP | stat.S_IROTH) and not exe:
                        ctx.add("OAX-CFG-007", rel, vp[1],
                                f"{target} mode {oct(st.st_mode & 0o777)} (group/world readable)",
                                f"vault_password_file = {target}")
                    elif st.st_mode & stat.S_IROTH and exe:
                        ctx.add("OAX-CFG-007", rel, vp[1],
                                f"vault client script {target} world readable/executable ({oct(st.st_mode & 0o777)})",
                                f"vault_password_file = {target}", "medium")
                except OSError:
                    pass

    aw = _cfg_get(data, d, "allow_world_readable_tmpfiles")
    if aw and truthy(aw[0]):
        ctx.add("OAX-CFG-008", rel, aw[1], "remote temp files world readable", f"allow_world_readable_tmpfiles = {aw[0]}")
    cw = _cfg_get(data, d, "command_warnings")
    if cw and falsy(cw[0]):
        ctx.add("OAX-CFG-009", rel, cw[1], "command_warnings = False", f"command_warnings = {cw[0]}")

    cb = _cfg_get(data, d, "callbacks_enabled", "callback_whitelist", "callbacks_whitelist")
    if cb:
        for name in re.split(r"[,\s]+", cb[0]):
            short = name.split(".")[-1].strip()
            if short in _LEAKY_CALLBACKS and short not in ("debug",):
                ctx.add("OAX-CFG-010", rel, cb[1], f"callback '{name}' {_LEAKY_CALLBACKS[short]}",
                        f"callbacks_enabled = {cb[0]}")
    sc = _cfg_get(data, d, "stdout_callback")
    if sc and sc[0].split(".")[-1] in ("debug", "tree", "json") and sc[0]:
        ctx.add("OAX-CFG-010", rel, sc[1], f"stdout_callback '{sc[0]}' prints complete module results",
                f"stdout_callback = {sc[0]}", "low")

    pl = _cfg_get(data, "ssh_connection", "pipelining") or _cfg_get(data, d, "pipelining")
    if pl and truthy(pl[0]):
        ctx.pipelining_at = (rel, pl[1])

    sa = _cfg_get(data, "ssh_connection", "ssh_args", "ssh_common_args", "ssh_extra_args")
    if sa and re.search(r"StrictHostKeyChecking\s*=\s*(no|off|accept-new)|UserKnownHostsFile\s*=\s*/dev/null", sa[0], re.I):
        sev = "low" if re.search(r"accept-new", sa[0], re.I) and "/dev/null" not in sa[0] else None
        ctx.add("OAX-CFG-012", rel, sa[1], "ssh_args weaken host verification", f"ssh_args = {sa[0]}", sev)

    ru = _cfg_get(data, d, "remote_user")
    if ru and ru[0].strip() == "root":
        ctx.add("OAX-CFG-013", rel, ru[1], "remote_user = root", "remote_user = root")

    vb = _cfg_get(data, d, "verbosity")
    if vb:
        try:
            if int(vb[0]) >= 3:
                ctx.add("OAX-CFG-014", rel, vb[1], f"verbosity = {vb[0]}", f"verbosity = {vb[0]}")
        except ValueError:
            pass
    dbg = _cfg_get(data, d, "debug")
    if dbg and truthy(dbg[0]):
        ctx.add("OAX-CFG-014", rel, dbg[1], "debug = True", f"debug = {dbg[0]}")

    kr = _cfg_get(data, d, "keep_remote_files")
    if kr and truthy(kr[0]):
        ctx.add("OAX-CFG-015", rel, kr[1], "keep_remote_files = True", f"keep_remote_files = {kr[0]}")

    gi = _cfg_get(data, "galaxy", "ignore_certs")
    if gi and truthy(gi[0]):
        ctx.add("OAX-CFG-016", rel, gi[1], "galaxy ignore_certs = True", f"ignore_certs = {gi[0]}")
    for sec, keys in data.items():
        if sec == "galaxy" or sec.startswith("galaxy_server"):
            for k, (v, ln) in keys.items():
                if k in ("server", "url") and v.lower().startswith("http://"):
                    ctx.add("OAX-CFG-016", rel, ln, f"[{sec}] {k} uses http", f"{k} = {v}")
                if k in ("validate_certs",) and falsy(v):
                    ctx.add("OAX-CFG-016", rel, ln, f"[{sec}] validate_certs = {v}", f"{k} = {v}")
                if k in ("token", "password") and is_literal_secret(v):
                    ctx.remember_secret(v)
                    ctx.add("OAX-VAR-001", rel, ln, f"[{sec}] {k} stored in ansible.cfg", f"{k} = {v}")



def analyze_raw(ctx: ScanContext, path: Path, text: str) -> None:
    rel = ctx.rel(path)
    lines = text.splitlines()
    for no, ln in enumerate(lines, 1):
        if _HKC_ENV_RE.search(ln):
            ctx.add("OAX-CFG-002", rel, no, "environment override disables host key checking", ln.strip())
        m = _ANSIBLE_DEBUG_RE.search(ln)
        if m:
            rid = "OAX-CFG-014" if m.group(1).upper() == "DEBUG" else "OAX-CFG-004"
            ctx.add(rid, rel, no, f"ANSIBLE_{m.group(1).upper()} enabled via environment", ln.strip())
        for name, rx in _CLOUDKEY_RES:
            if rx.search(ln):
                ctx.add("OAX-VAR-003", rel, no, f"{name} pattern", ln.strip())
    if _REQUIRETTY_RE.search(text) and "!requiretty" not in text:
        ctx.sudoers_requiretty = True
    for m in _PRIVKEY_RE.finditer(text):
        block = text[m.start():m.start() + 400]
        if "ENCRYPTED" in m.group(0) or "Proc-Type: 4,ENCRYPTED" in block:
            continue
        if is_vaulted(text):
            continue
        no = text.count("\n", 0, m.start()) + 1
        ctx.add("OAX-VAR-002", rel, no, "unencrypted private key block", m.group(0))



def check_var(ctx: ScanContext, rel: str, line: int, key: str, val: Any, where: str,
              inventory: bool) -> None:
    """Assess one variable assignment (inventory, group_vars, host_vars, play vars)."""
    k = str(key).strip()
    kl = k.lower()
    if kl in _INV_PASS_KEYS:
        if is_literal_secret(val):
            ctx.remember_secret(val)
            ctx.add(_INV_PASS_KEYS[kl], rel, line, f"{k} set in clear text ({where})", f"{k}={val}")
        return
    if kl in _SSH_ARG_KEYS and isinstance(val, str) and _WEAK_SSH_RE.search(val):
        ctx.add("OAX-INV-004", rel, line, f"{k} disables host key verification ({where})", f"{k}={val}")
        return
    if kl in ("ansible_user", "ansible_ssh_user", "ansible_remote_user") and str(val).strip() == "root":
        ctx.add("OAX-INV-005", rel, line, f"{k}=root ({where})", f"{k}=root")
        return
    if kl == "ansible_winrm_server_cert_validation" and str(val).strip().lower() == "ignore":
        ctx.add("OAX-INV-006", rel, line, f"{k}=ignore ({where})", f"{k}=ignore")
        return
    if kl == "ansible_winrm_scheme" and str(val).strip().lower() == "http":
        ctx.add("OAX-INV-007", rel, line, f"WinRM over plain HTTP ({where})", f"{k}=http")
        return
    if kl == "ansible_winrm_transport" and str(val).strip().lower() in ("basic", "plaintext"):
        ctx.add("OAX-INV-007", rel, line, f"WinRM {val} transport ({where})", f"{k}={val}")
        return
    if kl == "ansible_port" and str(val).strip() in ("5985",):
        ctx.add("OAX-INV-007", rel, line, f"WinRM HTTP port 5985 ({where})", f"{k}={val}", "medium")
        return
    if kl in ("ansible_host_key_checking",) and falsy(val):
        ctx.add("OAX-INV-004", rel, line, f"{k} disabled ({where})", f"{k}={val}")
        return
    if isinstance(val, dict):
        for k2, v2 in val.items():
            ln2 = val.kline(k2) if isinstance(val, LDict) else line
            check_var(ctx, rel, ln2, f"{k}.{k2}", v2, where, inventory)
        return
    if isinstance(val, list):
        for i, item in enumerate(val):
            if isinstance(item, dict):
                for k2, v2 in item.items():
                    ln2 = item.kline(k2) if isinstance(item, LDict) else line
                    check_var(ctx, rel, ln2, f"{k}[{i}].{k2}", v2, where, inventory)
        return
    leaf = k.split(".")[-1]
    if is_secret_key(leaf) and is_literal_secret(val):
        ctx.remember_secret(val)
        rid = "OAX-INV-008" if inventory else ("OAX-VAR-005" if where.startswith("play") or where.startswith("role")
                                               else "OAX-VAR-001")
        ctx.add(rid, rel, line, f"{k} holds a clear-text value ({where})", f"{k}: {val}")



def analyze_ini_inventory(ctx: ScanContext, path: Path, text: str) -> None:
    rel = ctx.rel(path)
    section = "ungrouped"
    kind = "hosts"
    for no, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not st or st.startswith(("#", ";")):
            continue
        m = re.match(r"^\[([^\]:]+)(?::(vars|children))?\]", st)
        if m:
            section = m.group(1)
            kind = m.group(2) or "hosts"
            continue
        if kind == "children":
            continue
        st = re.sub(r"\s+#.*$", "", st)
        if kind == "vars":
            mm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", st)
            if mm:
                v = mm.group(2).strip()
                v = _unquote(v) if v[:1] in "\"'" else v
                check_var(ctx, rel, no, mm.group(1), v, f"group {section}", True)
            continue
        try:
            parts = shlex.split(st, posix=True)
        except ValueError:
            parts = st.split()
        if not parts:
            continue
        host = parts[0]
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                check_var(ctx, rel, no, k, v, f"host {host}", True)



def _walk_yaml_inventory(ctx: ScanContext, rel: str, name: str, node: Any) -> None:
    if not isinstance(node, dict):
        return
    vars_ = node.get("vars")
    if isinstance(vars_, dict):
        for k, v in vars_.items():
            check_var(ctx, rel, vars_.kline(k) if isinstance(vars_, LDict) else 0, k, v, f"group {name}", True)
    hosts = node.get("hosts")
    if isinstance(hosts, dict):
        for h, hv in hosts.items():
            if isinstance(hv, dict):
                for k, v in hv.items():
                    check_var(ctx, rel, hv.kline(k) if isinstance(hv, LDict) else 0, k, v, f"host {h}", True)
    children = node.get("children")
    if isinstance(children, dict):
        for cname, cnode in children.items():
            _walk_yaml_inventory(ctx, rel, str(cname), cnode)



def looks_like_yaml_inventory(doc: Any) -> bool:
    if not isinstance(doc, dict) or not doc:
        return False
    if "all" in doc and isinstance(doc["all"], dict):
        return True
    for v in doc.values():
        if not isinstance(v, dict) or not (set(v.keys()) & {"hosts", "children"}):
            return False
        if set(v.keys()) - {"hosts", "children", "vars"}:
            return False
    return True



def analyze_yaml_inventory(ctx: ScanContext, path: Path, docs: List[Any]) -> None:
    rel = ctx.rel(path)
    for doc in docs:
        if isinstance(doc, dict):
            for gname, gnode in doc.items():
                _walk_yaml_inventory(ctx, rel, str(gname), gnode)



def analyze_vars_file(ctx: ScanContext, path: Path, docs: List[Any], where: str) -> None:
    rel = ctx.rel(path)
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        for k, v in doc.items():
            ln = doc.kline(k) if isinstance(doc, LDict) else 0
            check_var(ctx, rel, ln, k, v, where, False)
            if is_vaulted(v):
                if str(v).lstrip().startswith("$ANSIBLE_VAULT;1.0"):
                    ctx.add("OAX-VAR-004", rel, ln, f"{k} uses vault format 1.0", "$ANSIBLE_VAULT;1.0")



def analyze_vault_file(ctx: ScanContext, path: Path, text: str) -> None:
    rel = ctx.rel(path)
    ctx.vault_files += 1
    head = text.lstrip().split("\n", 1)[0]
    if head.startswith("$ANSIBLE_VAULT;1.0"):
        ctx.add("OAX-VAR-004", rel, 1, "file encrypted with legacy vault 1.0", head)



def module_name(task: Dict[str, Any]) -> Tuple[str, str, Any]:
    """Return (short_name, full_name, args) for a task dict."""
    for k in task.keys():
        ks = str(k)
        if ks in _TASK_KEYWORDS or ks.startswith("with_"):
            continue
        short = ks.split(".")[-1]
        return short, ks, task[k]
    act = task.get("action") or task.get("local_action")
    if isinstance(act, str):
        parts = act.split(None, 1)
        return parts[0].split(".")[-1], parts[0], parts[1] if len(parts) > 1 else ""
    if isinstance(act, dict) and "module" in act:
        m = str(act.get("module"))
        rest = {k: v for k, v in act.items() if k != "module"}
        return m.split(".")[-1], m, rest
    return "", "", None



def task_args(task: Dict[str, Any], short: str, raw: Any) -> Tuple[Dict[str, Any], str]:
    """Normalise module arguments → (dict, free_form_string)."""
    args: Dict[str, Any] = {}
    free = ""
    if isinstance(raw, dict):
        args.update(raw)
        free = str(raw.get("cmd") or raw.get("_raw_params") or "")
        if short in ("shell", "command", "raw", "script") and not free:
            av = raw.get("argv")
            if isinstance(av, list):
                free = " ".join(str(x) for x in av)
    elif isinstance(raw, str):
        if short in ("shell", "command", "raw", "script", "win_shell", "win_command"):
            free = raw
            for k in ("chdir", "creates", "removes", "executable"):
                m = re.search(r"\b" + k + r"=(\S+)", raw)
                if m:
                    args[k] = m.group(1)
        else:
            parsed = kv_split(raw)
            args.update(parsed)
            if not parsed:
                free = raw
    extra = task.get("args")
    if isinstance(extra, dict):
        for k, v in extra.items():
            args.setdefault(k, v)
        if not free and extra.get("cmd"):
            free = str(extra.get("cmd"))
    return args, free



def _unsafe_template_vars(cmd: str) -> List[str]:
    bad: List[str] = []
    for m in _JINJA_VAR_RE.finditer(cmd):
        expr = m.group(1)
        if not expr:
            continue
        filters = [f.strip().split("(")[0] for f in expr.split("|")[1:]]
        if any(f in _SAFE_FILTERS for f in filters):
            continue
        base = expr.split("|")[0].strip()
        if base in _SAFE_VARS or base.startswith(("ansible_facts", "'", '"')) or re.match(r"^[\d.]+$", base):
            continue
        if base.startswith("ansible_") and "env" not in base:
            continue
        bad.append(base)
    return bad



class TaskWalker:
    def __init__(self, ctx: ScanContext, path: Path, text: str, origin: str) -> None:
        self.ctx = ctx
        self.path = path
        self.rel = ctx.rel(path)
        self.text = text
        self.origin = origin

    # -- entry points ------------------------------------------
    def run(self, docs: List[Any]) -> None:
        for doc in docs:
            if isinstance(doc, list):
                if doc and all(isinstance(x, dict) for x in doc) and \
                        any(set(map(str, x.keys())) & (_PLAY_KEYS | {"roles", "tasks"}) and
                            ("hosts" in x or "import_playbook" in x or
                             "ansible.builtin.import_playbook" in x) for x in doc):
                    self.plays(doc)
                else:
                    self.tasks(doc, inherited_become=False)
            elif isinstance(doc, dict) and self.origin == "role-meta":
                continue

    def plays(self, plays: List[Any]) -> None:
        real = [p for p in plays if isinstance(p, dict) and "hosts" in p]
        become_all = bool(real) and all(truthy(p.get("become")) for p in real)
        if become_all and len(real) >= 1:
            first = real[0]
            ln = first.kline("become") if isinstance(first, LDict) else 0
            n = len(real)
            self.ctx.add("OAX-PLY-001", self.rel, ln, f"all {n} play(s) set become: yes", "become: yes")
        for p in plays:
            if not isinstance(p, dict):
                continue
            pl = p.line if isinstance(p, LDict) else 0
            for ik in ("import_playbook", "ansible.builtin.import_playbook", "include"):
                v = p.get(ik)
                if isinstance(v, str) and re.match(r"^(https?|ftp)://", v.strip(), re.I):
                    self.ctx.add("OAX-PLY-004", self.rel, p.kline(ik) if isinstance(p, LDict) else pl,
                                 f"{ik} {v}", f"{ik}: {v}")
            if truthy(p.get("ignore_errors")):
                self.ctx.add("OAX-PLY-003", self.rel, p.kline("ignore_errors") if isinstance(p, LDict) else pl,
                             f"play '{p.get('name', p.get('hosts', '?'))}' ignores all errors", "ignore_errors: yes")
            self.play_vars(p)
            vp = p.get("vars_prompt")
            if isinstance(vp, list):
                for i, item in enumerate(vp):
                    if isinstance(item, dict) and is_secret_key(item.get("name", "")) and falsy(item.get("private", True)):
                        ln = vp.ilines[i] if isinstance(vp, LList) and i < len(vp.ilines) else pl
                        self.ctx.add("OAX-PLY-002", self.rel, ln, f"prompt '{item.get('name')}' echoed",
                                     "private: no")
            b = truthy(p.get("become"))
            for lst in _PLAY_TASK_LISTS:
                if isinstance(p.get(lst), list):
                    self.tasks(p[lst], inherited_become=b)
            roles = p.get("roles")
            if isinstance(roles, list):
                for i, r in enumerate(roles):
                    src = r if isinstance(r, str) else (r.get("role") or r.get("name") or r.get("src") or "") \
                        if isinstance(r, dict) else ""
                    if isinstance(src, str) and re.match(r"^(https?|git\+|git://)", src):
                        ln = roles.ilines[i] if isinstance(roles, LList) and i < len(roles.ilines) else pl
                        self.ctx.add("OAX-TSK-016", self.rel, ln, f"role referenced by URL {src}", src)
                    if isinstance(r, dict):
                        rv = r.get("vars")
                        if isinstance(rv, dict):
                            for k, v in rv.items():
                                check_var(self.ctx, self.rel, rv.kline(k) if isinstance(rv, LDict) else pl,
                                          k, v, "play role vars", False)

    def play_vars(self, p: Dict[str, Any]) -> None:
        v = p.get("vars")
        if isinstance(v, dict):
            for k, val in v.items():
                check_var(self.ctx, self.rel, v.kline(k) if isinstance(v, LDict) else 0, k, val, "play vars", False)

    def tasks(self, tasks: Any, inherited_become: bool) -> None:
        if not isinstance(tasks, list):
            return
        for t in tasks:
            if not isinstance(t, dict):
                continue
            b = inherited_become or truthy(t.get("become"))
            if "block" in t:
                bl = t.get("block")
                self.tasks(bl, b)
                self.tasks(t.get("rescue"), b)
                self.tasks(t.get("always"), b)
                if truthy(t.get("ignore_errors")) and isinstance(bl, list):
                    names = " ".join(str(x.get("name", "")) for x in bl if isinstance(x, dict))
                    mods = {module_name(x)[0] for x in bl if isinstance(x, dict)}
                    if mods & _SECURITY_MODS or _SECURITY_WORDS_RE.search(names + " " + str(t.get("name", ""))):
                        self.ctx.add("OAX-TSK-011", self.rel, t.kline("ignore_errors") if isinstance(t, LDict) else 0,
                                     "block of security tasks with ignore_errors", "ignore_errors: yes")
                continue
            self.task(t, b)

    # -- single task -------------------------------------------
    def L(self, t: Dict[str, Any], key: Optional[str] = None) -> int:
        if isinstance(t, LDict):
            return t.kline(key) if key else t.line
        return 0

    def task(self, t: Dict[str, Any], become: bool) -> None:
        ctx, rel = self.ctx, self.rel
        short, full, raw = module_name(t)
        if not short:
            return
        args, free = task_args(t, short, raw)
        tname = str(t.get("name", short))
        ln = self.L(t, full) or self.L(t)
        everything = " ".join(walk_strings(raw)) + " " + " ".join(walk_strings(t.get("args")))
        no_log = truthy(t.get("no_log"))
        lname = f"'{tname[:60]}'"

        # shell-family
        if short in ("shell", "command", "raw", "win_shell", "script"):
            cmd = free or everything
            if _PIPE_SHELL_RE.search(cmd):
                ctx.add("OAX-TSK-001", rel, ln, f"task {lname} pipes a download into an interpreter", cmd.strip())
            if short in ("shell", "raw", "win_shell"):
                bad = _unsafe_template_vars(cmd)
                if bad:
                    ctx.add("OAX-TSK-002", rel, ln, f"task {lname}: unquoted {', '.join(sorted(set(bad))[:4])}",
                            cmd.strip())
            if re.search(r"\bchmod\s+(-[A-Za-z]+\s+)*(0?777|a\+rwx|o\+w|ugo\+rwx)\b", cmd):
                ctx.add("OAX-TSK-019", rel, ln, f"task {lname} runs chmod 777", cmd.strip())
            if re.search(r"(^|[;&|]\s*|\s)sudo\s", cmd):
                ctx.add("OAX-TSK-020", rel, ln, f"task {lname} invokes sudo", cmd.strip())
            if re.search(r"\bsetenforce\s+0\b|SELINUX=(disabled|permissive)", cmd):
                ctx.add("OAX-TSK-013", rel, ln, f"task {lname} disables SELinux", cmd.strip())
            if re.search(r"\b(systemctl\s+(stop|disable|mask)\s+(firewalld|ufw|iptables|nftables)|"
                         r"ufw\s+(--force\s+)?disable|iptables\s+(-F|--flush)|nft\s+flush\s+ruleset|"
                         r"service\s+(firewalld|iptables|ufw)\s+stop|netsh\s+advfirewall\s+set\s+\S+\s+state\s+off)",
                         cmd):
                ctx.add("OAX-TSK-014", rel, ln, f"task {lname} disables the firewall", cmd.strip())
            if re.search(r"\bpip[0-9.]*\s+install\b.*(--trusted-host|--index-url\s+http://|-i\s+http://)", cmd):
                ctx.add("OAX-TSK-007", rel, ln, f"task {lname} pip install with insecure index", cmd.strip())
            if re.search(r"--allow-unauthenticated|--no-gpg-checks|--nogpgcheck|--allow-insecure-repositories", cmd):
                rid = "OAX-TSK-005" if "unauthenticated" in cmd or "insecure-repo" in cmd else "OAX-TSK-006"
                ctx.add(rid, rel, ln, f"task {lname} bypasses package signatures", cmd.strip())
            if re.search(r"\b(curl\s+[^|;]*(-k\b|--insecure)|wget\s+[^|;]*--no-check-certificate)", cmd):
                ctx.add("OAX-TSK-003", rel, ln, f"task {lname} disables TLS verification in curl/wget", cmd.strip())
            if re.search(r"(echo|printf)\s+[^|]*\{\{\s*\w*(pass|secret|token)\w*\s*\}\}", cmd, re.I) and not no_log:
                ctx.add("OAX-TSK-012", rel, ln, f"task {lname} echoes a secret into a shell", cmd.strip())
            if short == "raw":
                ctx.add("OAX-TSK-021", rel, ln, f"task {lname} uses raw", cmd.strip()[:120])

        # TLS validation
        for vk in _VALIDATE_KEYS:
            if vk in args and falsy(args[vk]):
                if vk in ("insecure",) and short not in ("uri", "get_url", "helm", "k8s"):
                    continue
                if vk == "verify" and short not in ("uri", "get_url", "k8s", "kubernetes"):
                    continue
                ctx.add("OAX-TSK-003", rel, self.L(raw, vk) if isinstance(raw, LDict) else ln,
                        f"task {lname} ({short}) {vk}: {args[vk]}", f"{vk}: {args[vk]}")
        if short == "yum_repository":
            if "gpgcheck" in args and falsy(args["gpgcheck"]):
                ctx.add("OAX-TSK-006", rel, ln, f"yum_repository {args.get('name', '')} gpgcheck: no", "gpgcheck: no")
            if "repo_gpgcheck" in args and falsy(args["repo_gpgcheck"]) and "gpgcheck" not in args:
                ctx.add("OAX-TSK-006", rel, ln, "repo_gpgcheck: no", "repo_gpgcheck: no", "low")

        # http URLs
        for key in _URL_MODS.get(short, ()):
            val = args.get(key)
            for s in walk_strings(val):
                for m in _HTTP_URL_RE.finditer(s):
                    if _LOCAL_HTTP_RE.match(m.group(0)):
                        continue
                    ctx.add("OAX-TSK-004", rel, ln, f"task {lname} ({short}.{key}) uses {m.group(0)[:80]}", m.group(0))
                if short == "git" and s.startswith("git://"):
                    ctx.add("OAX-TSK-004", rel, ln, "git over unauthenticated git:// protocol", s)
        if short in ("uri", "get_url") and isinstance(args.get("url"), str):
            u = str(args.get("url"))
            if re.match(r"^\w+://[^/@\s:]+:[^@\s]+@", u):
                ctx.add("OAX-TSK-022", rel, ln, f"task {lname} embeds credentials in URL", u)
            if short == "get_url" and not args.get("checksum") and \
                    re.search(r"\.(sh|bin|run|tar\.gz|tgz|zip|deb|rpm|exe|msi|jar|py)(\?|$)", u):
                ctx.add("OAX-TSK-018", rel, ln, f"get_url {u[:80]} without checksum", u)

        # package signatures
        if short in ("apt",) and truthy(args.get("allow_unauthenticated")):
            ctx.add("OAX-TSK-005", rel, ln, f"task {lname} apt allow_unauthenticated", "allow_unauthenticated: yes")
        if short in ("apt_repository", "deb822_repository"):
            repo = str(args.get("repo", "")) + " " + str(args.get("trusted", ""))
            if re.search(r"trusted\s*=\s*yes", repo) or truthy(args.get("trusted")):
                ctx.add("OAX-TSK-005", rel, ln, f"task {lname} marks repository trusted", repo.strip())
        if short in ("yum", "dnf", "package", "zypper") and truthy(args.get("disable_gpg_check")):
            ctx.add("OAX-TSK-006", rel, ln, f"task {lname} disable_gpg_check: yes", "disable_gpg_check: yes")
        if short == "pip":
            ea = str(args.get("extra_args", ""))
            if "--trusted-host" in ea or re.search(r"(--index-url|-i|--extra-index-url)\s+http://", ea):
                ctx.add("OAX-TSK-007", rel, ln, f"task {lname} pip extra_args {ea[:80]}", ea)
        if short in _PKG_MODS and str(args.get("state", "")).lower() == "latest":
            ctx.add("OAX-TSK-027", rel, ln, f"task {lname} {short} state: latest", "state: latest")

        # file modes
        if short in _WRITE_MODS or short in ("file", "copy", "template"):
            mode = args.get("mode")
            mi = mode_to_int(mode)
            dest = str(args.get("dest") or args.get("path") or args.get("name") or "")
            if mi is not None and mi & 0o002:
                ctx.add("OAX-TSK-008", rel, self.L(raw, "mode") if isinstance(raw, LDict) else ln,
                        f"task {lname} sets mode {mode} on {dest}", f"mode: {mode}")
            elif mode is not None and symbolic_world_writable(mode):
                ctx.add("OAX-TSK-008", rel, ln, f"task {lname} symbolic mode {mode} on {dest}", f"mode: {mode}")
            if short in ("copy", "template", "get_url", "file") and dest and _SECRET_PATH_RE.search(dest) \
                    and str(args.get("state", "file")) not in ("directory", "absent", "link"):
                if mode is None and short != "file":
                    ctx.add("OAX-TSK-009", rel, ln, f"task {lname} writes {dest} with no mode", f"dest: {dest}")
                elif mi is not None and mi & 0o004 and not mi & 0o002:
                    ctx.add("OAX-TSK-009", rel, ln, f"task {lname} writes {dest} mode {mode} (world readable)",
                            f"mode: {mode}", "high")
                if re.match(r"^/(tmp|var/tmp|dev/shm)/", dest):
                    ctx.add("OAX-TSK-026", rel, ln, f"secret rendered to temp path {dest}", f"dest: {dest}")
            if short == "copy" and isinstance(args.get("content"), str) and _PRIVKEY_RE.search(args["content"]):
                ctx.add("OAX-VAR-002", rel, ln, f"task {lname} inlines a private key", "content: -----BEGIN ... KEY-----")

        # user / credentials
        if short in ("user", "win_user"):
            pw = args.get("password")
            if pw is not None and not is_vaulted(pw):
                s = str(pw)
                hashed = bool(re.match(r"^\$(1|2[aby]?|5|6|y)\$", s)) or "password_hash" in s
                if short == "user" and not hashed and s not in ("*", "!", "!!", ""):
                    if is_literal_secret(pw):
                        ctx.remember_secret(pw)
                    ctx.add("OAX-TSK-010", rel, self.L(raw, "password") if isinstance(raw, LDict) else ln,
                            f"user {args.get('name', '?')} password is not a crypt hash", f"password: {pw}")
        secret_args = [k for k in args.keys() if is_secret_key(k)]
        secret_args += [k for k in (t.get("environment") or {}).keys() if is_secret_key(k)] \
            if isinstance(t.get("environment"), dict) else []
        if secret_args and not no_log and short not in ("debug", "set_fact", "include_vars", "assert"):
            vals = [args.get(k, (t.get("environment") or {}).get(k) if isinstance(t.get("environment"), dict) else None)
                    for k in secret_args]
            if any(v not in (None, "", False) for v in vals):
                ctx.add("OAX-TSK-012", rel, ln, f"task {lname} passes {', '.join(secret_args[:3])} without no_log",
                        f"{short}: {', '.join(secret_args[:3])}")
        if short not in ("debug", "assert", "set_fact"):
            for k in secret_args:
                v = args.get(k)
                if v is None and isinstance(t.get("environment"), dict):
                    v = t["environment"].get(k)
                if short == "user" and k == "password":
                    continue
                if is_literal_secret(v) and not isinstance(v, (int, float)):
                    ctx.remember_secret(v)
                    ctx.add("OAX-TSK-022", rel, ln, f"task {lname} {k} is a literal", f"{k}: {v}")
        if short == "set_fact":
            for k, v in args.items():
                if is_secret_key(k) and is_literal_secret(v):
                    ctx.remember_secret(v)
                    ctx.add("OAX-VAR-005", rel, ln, f"set_fact {k} literal", f"{k}: {v}")
        tv = t.get("vars")
        if isinstance(tv, dict):
            for k, v in tv.items():
                check_var(ctx, rel, tv.kline(k) if isinstance(tv, LDict) else ln, k, v, "task vars", False)

        # security-relevant ignore_errors
        if truthy(t.get("ignore_errors")):
            dest = str(args.get("path") or args.get("dest") or "")
            if short in _SECURITY_MODS or _SECURITY_WORDS_RE.search(tname + " " + dest) or \
                    (short in ("service", "systemd", "systemd_service") and
                     re.search(r"firewall|ufw|iptables|auditd|apparmor|fail2ban|sshd", str(args.get("name", "")))):
                ctx.add("OAX-TSK-011", rel, self.L(t, "ignore_errors"), f"task {lname} ignore_errors: yes",
                        "ignore_errors: yes")

        # SELinux / firewall modules
        if short == "selinux" and str(args.get("state", "")).lower() in ("disabled", "permissive"):
            ctx.add("OAX-TSK-013", rel, ln, f"selinux state: {args.get('state')}", f"state: {args.get('state')}")
        if short in ("lineinfile", "replace", "ini_file", "blockinfile"):
            body = " ".join(str(args.get(k, "")) for k in ("line", "replace", "value", "block", "option"))
            path_s = str(args.get("path") or args.get("dest") or "")
            if re.search(r"SELINUX\s*=\s*(disabled|permissive)", body) or \
                    ("selinux" in path_s.lower() and re.search(r"disabled|permissive", body)):
                ctx.add("OAX-TSK-013", rel, ln, f"task {lname} edits {path_s} to disable SELinux", body.strip())
            if "sshd_config" in path_s:
                if re.search(r"PermitRootLogin\s+yes", body, re.I):
                    ctx.add("OAX-TSK-017", rel, ln, "PermitRootLogin yes", body.strip())
                if re.search(r"PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes", body, re.I):
                    ctx.add("OAX-TSK-017", rel, ln, "password authentication enabled", body.strip())
            if re.search(r"(ENABLED|IPT_ENABLE)\s*=\s*(no|false|0)", body) and re.search(r"ufw|firewall|iptables", path_s):
                ctx.add("OAX-TSK-014", rel, ln, f"task {lname} disables firewall in {path_s}", body.strip())
            if "sudoers" in path_s and re.search(r"NOPASSWD:\s*ALL", body) and re.search(r"ALL\s*=\s*\(ALL", body) \
                    and not re.search(r"^%?(ansible|deploy|automation)", body):
                ctx.add("OAX-CFG-005", rel, ln, f"task {lname} grants passwordless sudo ALL", body.strip(), "medium")
            if "sudoers" in path_s and "requiretty" in body and "!requiretty" not in body:
                ctx.sudoers_requiretty = True
        if short in ("service", "systemd", "systemd_service", "win_service"):
            name = str(args.get("name", ""))
            if re.search(r"^(firewalld|ufw|iptables|ip6tables|nftables|MpsSvc)$", name) and \
                    (str(args.get("state", "")).lower() in ("stopped",) or falsy(args.get("enabled", True)) or
                     truthy(args.get("masked"))):
                ctx.add("OAX-TSK-014", rel, ln, f"service {name} stopped/disabled", f"name: {name}")
            if re.search(r"^(auditd|apparmor|fail2ban|aide)$", name) and str(args.get("state", "")).lower() == "stopped":
                ctx.add("OAX-TSK-013", rel, ln, f"security service {name} stopped", f"name: {name}", "medium")
        if short == "ufw" and str(args.get("state", "")).lower() == "disabled":
            ctx.add("OAX-TSK-014", rel, ln, "ufw state: disabled", "state: disabled")
        if short == "iptables" and truthy(args.get("flush")):
            ctx.add("OAX-TSK-014", rel, ln, "iptables flush: yes", "flush: yes")
        if short == "win_firewall" and str(args.get("state", "")).lower() == "disabled":
            ctx.add("OAX-TSK-014", rel, ln, "Windows firewall disabled", "state: disabled")

        # debug leaking secrets
        if short == "debug":
            target = str(args.get("var", "")) + " " + str(args.get("msg", "")) + " " + (free if isinstance(raw, str) else "")
            names = re.findall(r"[A-Za-z_][A-Za-z0-9_\.\[\]'\"]*", target)
            hits = [n for n in names if is_secret_key(n.split(".")[-1].strip("[]'\""))
                    and n not in ("msg", "var")]
            if hits and not no_log:
                ctx.add("OAX-TSK-015", rel, ln, f"debug prints {', '.join(sorted(set(hits))[:3])}", target.strip())

        # includes from URL
        if short in _INCLUDE_MODS:
            for s in walk_strings(raw):
                if re.match(r"^\s*(https?|ftp)://", s, re.I):
                    ctx.add("OAX-TSK-016", rel, ln, f"{short} from {s.strip()[:80]}", s.strip())
                    break

        if short == "git" and truthy(args.get("accept_hostkey")):
            ctx.add("OAX-TSK-023", rel, ln, f"git {args.get('repo', '')} accept_hostkey", "accept_hostkey: yes")
        if short in ("docker_container", "podman_container", "k8s") and truthy(args.get("privileged")):
            ctx.add("OAX-TSK-024", rel, ln, f"container {args.get('name', '')} privileged", "privileged: yes")
        if short == "sysctl":
            nm, val = str(args.get("name", "")), str(args.get("value", ""))
            weak = {"kernel.randomize_va_space": ("0", "1"), "net.ipv4.conf.all.accept_redirects": ("1",),
                    "net.ipv4.conf.all.send_redirects": ("1",), "kernel.kptr_restrict": ("0",),
                    "kernel.dmesg_restrict": ("0",), "fs.suid_dumpable": ("1", "2"),
                    "net.ipv4.conf.all.accept_source_route": ("1",), "kernel.yama.ptrace_scope": ("0",)}
            if nm in weak and val in weak[nm]:
                ctx.add("OAX-TSK-025", rel, ln, f"sysctl {nm}={val}", f"{nm}={val}")



def analyze_playbook(ctx: ScanContext, path: Path, text: str, docs: List[Any], origin: str) -> None:
    TaskWalker(ctx, path, text, origin).run(docs)



def _req_line(lst: Any, i: int, fallback: int) -> int:
    if isinstance(lst, LList) and i < len(lst.ilines):
        return lst.ilines[i]
    return fallback



def _check_requirement(ctx: ScanContext, rel: str, ln: int, item: Any, kind: str) -> None:
    if isinstance(item, str):
        item = {"name": item}
    if not isinstance(item, dict):
        return
    src = str(item.get("src") or item.get("source") or "")
    name = str(item.get("name") or src or "?")
    version = item.get("version")
    typ = str(item.get("type") or item.get("scm") or "").lower()
    is_git = typ == "git" or src.startswith(("git+", "git@", "git://")) or src.endswith(".git") or \
        name.startswith(("git+", "git@")) or name.endswith(".git")
    url = src or (name if re.match(r"^(\w+\+)?\w+://|^git@", name) else "")
    if re.match(r"^(git\+)?http://|^git://", url, re.I):
        ctx.add("OAX-GAL-003", rel, ln, f"{kind} {name} fetched via {url.split(':')[0]}", url)
    if is_git:
        v = str(version) if version is not None else ""
        if not _SHA_RE.match(v):
            what = f"version '{v}'" if v else "no version"
            ctx.add("OAX-GAL-002", rel, ln, f"{kind} {name} from git with {what}", f"src: {url or name}")
        return
    if url and re.match(r"^\w+://", url) and not _TRUSTED_SOURCES_RE.match(url):
        ctx.add("OAX-GAL-004", rel, ln, f"{kind} {name} from {url[:80]}", url)
    elif typ in ("url", "file", "dir", "subdirs") or str(name).endswith((".tar.gz", ".tgz")):
        ctx.add("OAX-GAL-004", rel, ln, f"{kind} {name} installed from type {typ or 'tarball'}", f"type: {typ}")
    srv = str(item.get("source") or "")
    if srv and srv.startswith("http://"):
        ctx.add("OAX-GAL-003", rel, ln, f"{kind} {name} source server over http", srv)
    if kind == "role":
        if version in (None, "", "latest", "main", "master", "HEAD"):
            ctx.add("OAX-GAL-001", rel, ln, f"role {name} version {version or 'unpinned'}", f"name: {name}")
    else:
        v = str(version).strip() if version is not None else ""
        if not v or v in ("*", "latest") or (v.startswith(">") and "<" not in v and "," not in v):
            ctx.add("OAX-GAL-005", rel, ln, f"collection {name} version '{v or 'unpinned'}'", f"name: {name}")



def analyze_requirements(ctx: ScanContext, path: Path, docs: List[Any]) -> None:
    rel = ctx.rel(path)
    for doc in docs:
        if isinstance(doc, list):
            for i, item in enumerate(doc):
                _check_requirement(ctx, rel, _req_line(doc, i, 1), item, "role")
        elif isinstance(doc, dict):
            for key, kind in (("roles", "role"), ("collections", "collection")):
                lst = doc.get(key)
                if isinstance(lst, list):
                    base = doc.kline(key) if isinstance(doc, LDict) else 1
                    for i, item in enumerate(lst):
                        _check_requirement(ctx, rel, _req_line(lst, i, base), item, kind)
            deps = doc.get("dependencies")
            if isinstance(deps, list):
                for i, item in enumerate(deps):
                    if isinstance(item, dict) and ("src" in item or "scm" in item):
                        _check_requirement(ctx, rel, _req_line(deps, i, 1), item, "role")
                    elif isinstance(item, str) and re.match(r"^(\w+\+)?\w+://", item):
                        _check_requirement(ctx, rel, _req_line(deps, i, 1), {"src": item, "name": item}, "role")
