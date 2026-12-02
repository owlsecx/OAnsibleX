from .common import *  # noqa: F401,F403
from .config import CONFIG
from .findings import sev_at_least, sev_label
from .rules import RULES
from .ui import C, _GRADE_COLOR, _SEV_COLOR, color, err, info, ok, section, table, warn, wrap_print



# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 72: return "B"
    if score >= 58: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"



def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))



def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    per_rule: Dict[str, int] = {}
    penalty = 0.0
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        # diminishing penalty for repeats of the same rule
        penalty += _SEV_PENALTY.get(f["severity"], 0) / (1 + n * 0.5)
    score = max(0, round(100 - penalty))
    grade = _letter(score)
    if counts["critical"] and grade in ("A+", "A", "B", "C", "D"):
        grade = "E" if score >= 30 else "F"
    elif counts["high"] >= 4 and grade in ("A+", "A", "B", "C"):
        grade = "D"
    elif counts["high"] and grade == "A+":
        grade = "A"
    return {"score": score, "grade": grade, "counts": counts}



def filter_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]



# ═══════════════════════════════════════════════════════════════
# REPORT RENDERERS
# ═══════════════════════════════════════════════════════════════

def _loc(f: Dict[str, Any]) -> str:
    return f"{f['file']}:{f['line']}" if f.get("line") else f["file"]



def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    w("=" * 72 + "\n")
    w(f"OAnsibleX v{rep['version']} — Ansible Security Report\n")
    w(f"Generated : {rep['generated']}\nRoot      : {rep['root']}\n")
    w(f"Files     : {len(rep['files'])}   Vault-encrypted: {rep['vault_files']}\n")
    w(f"Score     : {rep['score']}/100   Grade: {rep['grade']}\n")
    c = rep["counts"]
    w("Findings  : " + "  ".join(f"{s}={c.get(s, 0)}" for s in SEVERITIES) + "\n")
    w("=" * 72 + "\n\n")
    fl = filter_findings(rep, min_sev)
    if not fl:
        w("No findings at or above severity '" + min_sev + "'.\n")
    for i, f in enumerate(fl, 1):
        w(f"[{i:03d}] {f['severity'].upper():<8} {f['rule']}  {f['title']}\n")
        w(f"      Location : {_loc(f)}\n")
        if f.get("detail"):
            w(f"      Detail   : {f['detail']}\n")
        if f.get("evidence"):
            w(f"      Evidence : {f['evidence']}\n")
        w(f"      Mapping  : {f['cwe']}  MITRE {f['mitre'] or '-'}\n")
        w(f"      Fix      : {f['fix']}\n\n")
    if rep.get("suppressed"):
        w(f"Suppressed inline: {len(rep['suppressed'])}\n")
        for f in rep["suppressed"]:
            w(f"  - {f['rule']} {_loc(f)}\n")
    return out.getvalue()



def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")



def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    lines = ["# OAnsibleX Security Report", "",
             f"- **Root:** `{rep['root']}`", f"- **Generated:** {rep['generated']}",
             f"- **Files scanned:** {len(rep['files'])} (vault-encrypted: {rep['vault_files']})",
             f"- **Score:** {rep['score']}/100 — **Grade {rep['grade']}**", "",
             "| Severity | Count |", "|---|---|"]
    for s in SEVERITIES:
        lines.append(f"| {s} | {rep['counts'].get(s, 0)} |")
    lines += ["", "## Findings", "",
              "| # | Severity | Rule | Title | Location | CWE | MITRE |", "|---|---|---|---|---|---|---|"]
    fl = filter_findings(rep, min_sev)
    for i, f in enumerate(fl, 1):
        lines.append(f"| {i} | {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | "
                     f"`{_md_escape(_loc(f))}` | {f['cwe']} | {f['mitre']} |")
    lines += ["", "## Details", ""]
    for i, f in enumerate(fl, 1):
        lines.append(f"### {i}. {f['rule']} — {_md_escape(f['title'])}")
        lines.append(f"- Location: `{_md_escape(_loc(f))}`")
        if f.get("detail"):
            lines.append(f"- Detail: {_md_escape(f['detail'])}")
        if f.get("evidence"):
            lines.append(f"- Evidence: `{_md_escape(f['evidence'])}`")
        lines.append(f"- Remediation: {_md_escape(f['fix'])}")
        lines.append("")
    return "\n".join(lines) + "\n"



def report_to_json(rep: Dict[str, Any], min_sev: str = "info") -> str:
    d = dict(rep)
    d["findings"] = filter_findings(rep, min_sev)
    return json.dumps(d, indent=2, ensure_ascii=False)



def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    cols = ["severity", "rule", "title", "file", "line", "detail", "evidence", "cwe", "mitre", "fix"]
    wr.writerow(cols)
    for f in filter_findings(rep, min_sev):
        wr.writerow([f.get(c, "") for c in cols])
    return buf.getvalue()



def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fl = filter_findings(rep, min_sev)
    used = sorted({f["rule"] for f in fl})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:60],
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.desc},
            "help": {"text": r.fix, "markdown": f"**Remediation:** {r.fix}"},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{r.cwe.split('-')[-1]}.html",
            "properties": {"tags": ["security", "ansible", r.cwe] + ([f"mitre/{r.mitre}"] if r.mitre else []),
                           "security-severity": _SARIF_SCORE[r.severity], "precision": "high"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
        })
    results = []
    for f in fl:
        region = {"startLine": max(1, int(f.get("line") or 1))}
        results.append({
            "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f.get('detail', '')}".strip(": ")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"].replace(os.sep, "/"), "uriBaseId": "SRCROOT"},
                "region": region}}],
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OAnsibleX", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "originalUriBaseIds": {"SRCROOT": {"uri": Path(rep["root"]).resolve().as_uri() + "/"}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)



FORMATS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json,
           "csv": report_to_csv, "sarif": report_to_sarif}



# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    kinds = ", ".join(f"{k}={v}" for k, v in sorted(rep["kinds"].items()))
    print(f"  │ Root      : {color(rep['root'], C.CYAN)}")
    print(f"  │ Files     : {len(rep['files'])}  ({kinds or 'none'})")
    print(f"  │ Vaulted   : {rep['vault_files']} encrypted file(s)")
    print(f"  │ Elapsed   : {rep['elapsed']}s")
    cnt = rep["counts"]
    bar = "  ".join(color(f"{s}:{cnt.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES)
    print(f"  │ Findings  : {bar}")
    print(f"  │ Score     : {color(str(rep['score']) + '/100', C.BOLD)}   Grade: {grade_color(rep['grade'])}")
    if rep.get("suppressed"):
        print(f"  │ Suppressed: {len(rep['suppressed'])} inline")



def render_findings(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    fl = filter_findings(rep, min_sev)
    section(f"Findings ({len(fl)})")
    if not fl:
        ok("No findings at or above " + min_sev + ".")
        return
    for f in fl:
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
        print(f"        {color(_loc(f), C.DIM)}")
        if verbose:
            if f.get("detail"):
                wrap_print(f["detail"], 8, C.WHITE)
            if f.get("evidence"):
                wrap_print("› " + f["evidence"], 8, C.DIM)
            wrap_print(f"{f['cwe']} · MITRE {f['mitre'] or '-'} · fix: {f['fix']}", 8, C.BLUE)



def render_table(rep: Dict[str, Any], min_sev: str = "info") -> None:
    fl = filter_findings(rep, min_sev)
    rows = [[color(f["severity"].upper(), _SEV_COLOR[f["severity"]]), f["rule"], f["title"], _loc(f)]
            for f in fl]
    if rows:
        table(["SEV", "RULE", "TITLE", "LOCATION"], rows, max_col=46)



def render_by_category(rep: Dict[str, Any]) -> None:
    section("By category")
    agg: Dict[str, Dict[str, int]] = {}
    for f in rep["findings"]:
        agg.setdefault(f["category"], {s: 0 for s in SEVERITIES})[f["severity"]] += 1
    rows = []
    for cat, name in CATEGORIES.items():
        a = agg.get(cat)
        if not a:
            continue
        rows.append([name] + [str(a[s]) for s in SEVERITIES])
    if rows:
        table(["CATEGORY"] + [s.upper() for s in SEVERITIES], rows)
    else:
        ok("Nothing to report.")



# ═══════════════════════════════════════════════════════════════
# SAVE / EXPORT / CLIPBOARD
# ═══════════════════════════════════════════════════════════════

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)



def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False



def offer_export(rep: Dict[str, Any], min_sev: str = "info") -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    for i, f in enumerate(FORMATS, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {f.upper()}")
    ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    keys = list(FORMATS)
    fmt = keys[int(ch) - 1] if ch.isdigit() and 1 <= int(ch) <= len(keys) else "txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oansiblex-{re.sub(r'[^A-Za-z0-9._-]', '_', Path(rep['root']).name or 'scan')[:40]}-{ts}"
    offer_save(FORMATS[fmt](rep, min_sev), base + _FMT_EXT[fmt], ask_first=False)



def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
