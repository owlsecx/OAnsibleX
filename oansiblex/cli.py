from .report import offer_save
from .compare import DIFF_FORMATS
from .compare import render_diff
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import accepted_text
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
from .interrupt import single_interrupt
from .common import *  # noqa: F401,F403
from .config import CONFIG, save_config
from .demo import run_demo
from .findings import sev_at_least
from .report import FORMATS, filter_findings, offer_clipboard, offer_export, render_by_category, render_findings, render_summary, render_table, report_to_txt
from .rules import RULES, explain_rule, rule_listing
from .scan import run_scan
from .ui import C, _SEV_COLOR, ask, banner, clear, color, err, hint, info, ok, pause, print_header, section, spinner_run, table, terminal_width, warn
from . import state



def _disabled_list() -> List[str]:
    return [x.strip().upper() for x in str(CONFIG.get("disabled_rules", "")).split(",") if x.strip()]



def _ask_path(prompt: str, default: str = "") -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    if not p:
        err("No path entered.")
        return None
    if not Path(p).expanduser().exists():
        err(f"Not found: {p}")
        return None
    return p



def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _do_scan(path: Optional[str] = None, cfg: Optional[str] = None,
             inventory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    try:
        rep = _without_accepted(spinner_run(lambda: run_scan(path, cfg, inventory, _disabled_list()), "linting"))
    except (FileNotFoundError, ValueError) as e:
        err(str(e))
        return None
    _LAST["report"] = rep
    if path:
        CONFIG["last_path"] = str(Path(path).expanduser())
        save_config(CONFIG)
    return rep



def _present(rep: Dict[str, Any], detailed: bool = True) -> None:
    ms = str(CONFIG.get("min_severity", "info"))
    render_summary(rep)
    if detailed:
        render_findings(rep, ms)
    else:
        section("Findings")
        render_table(rep, ms)
    print(accepted_text(rep), end="")
    for e in rep.get("errors", [])[:5]:
        warn(e)
    offer_export(rep, ms)
    if filter_findings(rep, ms):
        offer_clipboard(report_to_txt(rep, ms))



def module_scan_project() -> None:
    print_header("Scan Ansible project / directory")
    p = _ask_path("Project path (file or directory)", str(CONFIG.get("last_path") or Path.cwd()))
    if not p:
        return
    rep = _do_scan(path=p)
    if rep:
        _present(rep)



def module_scan_cfg() -> None:
    print_header("Audit ansible.cfg")
    p = _ask_path("Path to ansible.cfg", "./ansible.cfg")
    if p:
        rep = _do_scan(cfg=p)
        if rep:
            _present(rep)



def module_scan_inventory() -> None:
    print_header("Audit inventory (INI / YAML)")
    p = _ask_path("Inventory file or directory", "./inventory")
    if p:
        rep = _do_scan(inventory=p)
        if rep:
            _present(rep)



def module_quick() -> None:
    print_header("Quick score / grade")
    p = _ask_path("Project path", str(CONFIG.get("last_path") or Path.cwd()))
    if not p:
        return
    rep = _do_scan(path=p)
    if not rep:
        return
    render_summary(rep)
    render_by_category(rep)



def module_secrets() -> None:
    print_header("Secrets & Vault hygiene")
    p = _ask_path("Project path", str(CONFIG.get("last_path") or Path.cwd()))
    if not p:
        return
    rep = _do_scan(path=p)
    if not rep:
        return
    sec = [f for f in rep["findings"] if f["category"] in ("var", "inv") or
           f["rule"] in ("OAX-TSK-010", "OAX-TSK-012", "OAX-TSK-015", "OAX-TSK-022", "OAX-FS-001",
                         "OAX-FS-002", "OAX-CFG-006", "OAX-CFG-007")]
    section("Vault coverage")
    info(f"Encrypted vault files: {rep['vault_files']}")
    sub = dict(rep)
    sub["findings"] = sec
    render_findings(sub, "info")
    hint("Values are masked; OAnsibleX never prints recovered secrets.")



def module_supply_chain() -> None:
    print_header("Galaxy / supply chain")
    p = _ask_path("Project path", str(CONFIG.get("last_path") or Path.cwd()))
    if not p:
        return
    rep = _do_scan(path=p)
    if not rep:
        return
    sub = dict(rep)
    sub["findings"] = [f for f in rep["findings"] if f["category"] == "gal" or
                       f["rule"] in ("OAX-TSK-001", "OAX-TSK-016", "OAX-PLY-004", "OAX-TSK-005",
                                     "OAX-TSK-006", "OAX-TSK-007", "OAX-TSK-018", "OAX-CFG-016")]
    render_findings(sub, "info")



def module_last() -> None:
    print_header("Last report")
    rep = _LAST.get("report")
    if not rep:
        warn("No scan performed in this session yet.")
        return
    _present(rep, detailed=False)



def module_rules() -> None:
    print_header(f"Rule catalogue ({len(RULES)} rules)")
    rows = [[color(r.severity.upper(), _SEV_COLOR[r.severity]), rid, r.cwe, r.mitre, r.title]
            for rid, r in RULES.items()]
    table(["SEV", "RULE", "CWE", "MITRE", "TITLE"], rows, max_col=52)
    print()
    rid = ask("Explain a rule (ID, blank to return)")
    if rid:
        txt = explain_rule(rid)
        if txt:
            print()
            for ln in txt.splitlines():
                print("  " + color(ln, C.WHITE))
        else:
            err(f"Unknown rule {rid}")



def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=True)
    (ok if rc == 0 else err)(f"Demo exit status {rc}")



def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OAnsibleX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oansiblex-comparison.html")



def module_settings() -> None:
    print_header("Settings")
    while True:
        print()
        keys = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(keys, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<16} = {color(str(CONFIG.get(k)), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)} reset defaults   {color('[B]', C.RED)} back")
        ch = ask("Option", "B").upper()
        if ch == "B":
            return
        if ch == "R":
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG)
            ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice.")
            continue
        k = keys[int(ch) - 1]
        cur = CONFIG.get(k)
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif isinstance(cur, int):
            v = ask(f"New value for {k}", str(cur))
            if v.isdigit():
                CONFIG[k] = int(v)
            else:
                err("Integer required.")
                continue
        else:
            v = ask(f"New value for {k}", str(cur))
            if k in ("min_severity",) and v not in SEVERITIES:
                err("Use: " + ", ".join(SEVERITIES))
                continue
            if k == "fail_on" and v not in SEVERITIES + ["none"]:
                err("Use: none, " + ", ".join(SEVERITIES))
                continue
            CONFIG[k] = v
        if save_config(CONFIG):
            ok(f"{k} saved to {_CONFIG_FILE}")



def module_about() -> None:
    print_header("About OAnsibleX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Coverage")
    for cat, name in CATEGORIES.items():
        n = sum(1 for r in RULES.values() if r.category == cat)
        print(f"  │ {name:<22} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Read-only: files are parsed offline, nothing is executed or modified.")
    hint("Suppress a finding with  # oansiblex:ignore=OAX-XXX-NNN  (or ignore-file=...).")
    hint("Critical findings cap the grade at E; ≥4 high findings cap it at D.")



# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Scan Project",       "playbooks, roles, inventory, cfg, vars"),
    ("2", C.GREEN,   "Quick Grade",        "score + per-category breakdown"),
    ("3", C.CYAN,    "ansible.cfg Audit",  "host keys, logging, vault, callbacks"),
    ("4", C.CYAN,    "Inventory Audit",    "plaintext passwords, ssh args, WinRM"),
    ("5", C.CYAN,    "Secrets & Vault",    "group_vars/host_vars vs $ANSIBLE_VAULT"),
    ("6", C.CYAN,    "Supply Chain",       "galaxy pins, git commits, remote code"),
    ("7", C.MAGENTA, "Last Report",        "re-display / export last scan"),
    ("8", C.MAGENTA, "Rule Catalogue",     "list rules, CWE/MITRE, explain"),
    ("9", C.BLUE,    "Self-test Demo",     "weak vs hardened sample projects"),
    ("C", C.CYAN,    "Compare Reports",    "what is new, what was resolved"),
    ("S", C.YELLOW,  "Settings",           "min severity, disabled rules ..."),
    ("A", C.YELLOW,  "About",              "version & coverage"),
    ("X", C.RED,     "Exit",               ""),
]



_DISPATCH = {
    "1": module_scan_project,
    "2": module_quick,
    "3": module_scan_cfg,
    "4": module_scan_inventory,
    "5": module_secrets,
    "6": module_supply_chain,
    "7": module_last,
    "8": module_rules,
    "9": module_demo,
    "C": module_compare,
    "S": module_settings,
    "A": module_about,
}



def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if state._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)



def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0



def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OAnsibleX",
        description="OAnsibleX — offline Ansible playbook / role / inventory / ansible.cfg security linter",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", "-p", metavar="FILE/DIR", help="project directory or single file to lint")
    ap.add_argument("--cfg", metavar="FILE", help="ansible.cfg to audit (in addition to --path)")
    ap.add_argument("--inventory", "-i", metavar="FILE", help="inventory file/dir (INI or YAML)")
    ap.add_argument("--scan", action="store_true", help="scan (implied by --path/--cfg/--inventory; "
                    "alone scans the current directory)")
    ap.add_argument("--min-severity", choices=SEVERITIES, default=None, help="hide findings below this level")
    ap.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                    help="exit 2 if any finding at or above this severity")
    ap.add_argument("--format", "-f", choices=list(FORMATS), default=None,
                    help="report format (default: coloured console)")
    ap.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    ap.add_argument("--txt", metavar="FILE", help="also export TXT")
    ap.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    ap.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    ap.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    ap.add_argument("--md", metavar="FILE", help="also export Markdown")
    ap.add_argument("--json", metavar="FILE", help="also export JSON")
    ap.add_argument("--csv", metavar="FILE", help="also export CSV")
    ap.add_argument("--sarif", metavar="FILE", help="also export SARIF 2.1.0")
    ap.add_argument("--html", metavar="FILE", help="also export a self-contained HTML page")
    ap.add_argument("--disable", metavar="IDS", default="", help="comma separated rule IDs to disable")
    ap.add_argument("--list-rules", action="store_true", help="list all rules")
    ap.add_argument("--explain", metavar="RULE", help="explain a rule")
    ap.add_argument("--score", action="store_true", help="print only score and grade")
    ap.add_argument("--demo", action="store_true", help="run built-in self-test (exit 3 on failure)")
    ap.add_argument("--quiet", "-q", action="store_true", help="summary only on console")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("--version", "-V", action="version", version=f"OAnsibleX {__version__}")
    return ap



def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        state._NO_COLOR = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in FORMATS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.list_rules:
        print(rule_listing())
        print(f"\n{len(RULES)} rules")
        return 0
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        print(txt)
        return 0
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if not (args.path or args.cfg or args.inventory or args.scan):
        build_parser().print_help()
        return 0
    path = args.path or (None if (args.cfg or args.inventory) else ".")
    disabled = [x for x in (args.disable or CONFIG.get("disabled_rules", "")).split(",") if x.strip()]
    unknown = [d for d in disabled if d.strip().upper() not in RULES]
    if unknown:
        print(f"[!] unknown rule id(s) ignored: {', '.join(unknown)}", file=sys.stderr)
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    try:
        rep = run_scan(path, args.cfg, args.inventory, disabled, progress=not args.format)
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    ms = args.min_severity or str(CONFIG.get("min_severity", "info"))
    rep["min_severity"] = ms
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 0
    if args.score:
        print(f"score={rep['score']} grade={rep['grade']} " +
              " ".join(f"{s}={rep['counts'][s]}" for s in SEVERITIES))
    elif args.format or args.output:
        rc = _emit(FORMATS[fmt](rep, ms), args.output)
    else:
        print_header(f"OAnsibleX v{__version__} — {rep['root']}")
        render_summary(rep)
        if not args.quiet:
            render_findings(rep, ms)
        print(accepted_text(rep), end="")
    for kind in FORMATS:
        target = getattr(args, kind, None)
        if target:
            rc = _emit(FORMATS[kind](rep, ms), target) or rc
    fo = args.fail_on or str(CONFIG.get("fail_on", "none"))
    if fo != "none" and any(sev_at_least(f["severity"], fo) for f in rep["findings"]):
        print(f"[!] fail-on {fo}: threshold reached", file=sys.stderr)
        return 2
    return rc



def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
