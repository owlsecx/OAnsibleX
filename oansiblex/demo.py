from .common import *  # noqa: F401,F403
from .findings import sev_at_least
from .report import FORMATS, _loc, render_by_category, report_to_sarif
from .rules import _DEMO_EXPECT
from .scan import run_scan
from .ui import err, info, ok, print_header, warn



def _write_tree(base: Path, files: Dict[str, str]) -> None:
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")



def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oansiblex-demo-"))
    rc = 0
    try:
        weak, hard = tmp / "weak", tmp / "hardened"
        _write_tree(weak, _WEAK_FILES)
        _write_tree(hard, _HARD_FILES)
        os.chmod(weak / ".vault_pass", 0o644)
        os.chmod(weak / "keys" / "id_rsa", 0o644)
        os.chmod(weak / "deploy.yml", 0o666)
        rw = run_scan(str(weak))
        rh = run_scan(str(hard))
        got = {f["rule"] for f in rw["findings"]}
        missing = [r for r in _DEMO_EXPECT if r not in got]
        if verbose:
            print_header("OAnsibleX self-test")
            info(f"weak project     : {len(rw['findings'])} findings, score {rw['score']} grade {rw['grade']}")
            info(f"hardened project : {len(rh['findings'])} findings, score {rh['score']} grade {rh['grade']}")
            info(f"rules expected   : {len(_DEMO_EXPECT)}   detected: {len(got & set(_DEMO_EXPECT))}")
        if missing:
            err("Missed detections: " + ", ".join(missing))
            rc = 3
        else:
            ok("All expected detections fired on the weak project.")
        if not rw["suppressed"]:
            err("Inline suppression did not work.")
            rc = 3
        else:
            ok(f"Inline suppression honoured ({len(rw['suppressed'])} suppressed).")
        serious = [f for f in rh["findings"] if sev_at_least(f["severity"], "medium")]
        if serious or len(rh["findings"]) > 2:
            err("Hardened project not clean:")
            for f in rh["findings"]:
                print(f"      {f['rule']} {f['severity']} {_loc(f)} {f['detail']}")
            rc = 3
        else:
            ok(f"Hardened project near-zero ({len(rh['findings'])} low/info finding(s)), grade {rh['grade']}.")
        leaks = []
        for fmt, fn in FORMATS.items():
            out = fn(rw)
            for s in _DEMO_SECRETS:
                if s in out:
                    leaks.append(f"{fmt}:{s[:3]}…")
        if leaks:
            err("Secret leaked in report output: " + ", ".join(leaks))
            rc = 3
        else:
            ok(f"No secret values leaked across {', '.join(FORMATS)} exports.")
        try:
            json.loads(report_to_sarif(rw))
            ok("SARIF output is valid JSON.")
        except ValueError:
            err("SARIF output invalid.")
            rc = 3
        if verbose and rc == 0:
            render_by_category(rw)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if verbose:
        (ok if not tmp.exists() else warn)(f"Temporary demo tree removed: {tmp}")
    return rc
