<h1 align="center">🦉 OAnsibleX</h1>

<p align="center"><b>Ansible Security Linter</b><br/>
playbooks · roles · inventory · ansible.cfg · vault · supply chain · offline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAudit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAnsibleX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Lint only Ansible projects and configs you are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAnsibleX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAnsibleX is an offline Ansible security linter written in pure Python. Point it at a project, playbook, role, inventory or ansible.cfg and it flags host_key_checking=False, plaintext secrets, weak vaults, curl|bash, cleartext get_url, loose modes, unpinned Galaxy collections, risky become/no_log gaps and more — with CWE/ATT&CK mappings, A+…F grading, and HTML/HTML/TXT/Markdown/JSON/CSV/SARIF export. Ships its own dependency-free YAML parser.

---

## 💭 Why I built this

Ansible estates get owned by the same handful of misconfigs, and the scanners I had wanted a full Ansible install. I wanted an offline linter with its own YAML parser, rule IDs, and SARIF for CI. That is OAnsibleX.

— Khaled.s.Haddad

---

## ✨ Features

- **Offline lint** of playbooks, roles, inventory and ansible.cfg
- **70+ rules** with CWE and ATT&CK mappings
- **A+…F grading** and `--fail-on` for CI gates
- **Dependency-free YAML parser** — nothing to install
- HTML / TXT / Markdown / JSON / CSV / SARIF export and `--demo` self-test
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Ansible setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAnsibleX` from the
[v2.0.0 release](https://github.com/owlsecx/OAnsibleX/releases/tag/v2.0.0):

```bash
chmod +x OAnsibleX
./OAnsibleX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAnsibleX.git
cd OAnsibleX
python3 OAnsibleX --help
# or:
python3 -m oansiblex --help
```

---

## 🚀 Usage

```bash
# scan a project
python3 OAnsibleX --path ./my-ansible-repo

# single file, Markdown out
python3 OAnsibleX --path site.yml --format md

# CI gate with SARIF
python3 OAnsibleX --path . --format sarif -o ansible.sarif --fail-on high

# list / explain rules
python3 OAnsibleX --list-rules
python3 OAnsibleX --explain OAX-CFG-001

# built-in self-test
python3 OAnsibleX --demo
OAnsibleX --path . -o report.html            # the file name decides the format
OAnsibleX --path . --accept accepted.json    # known exceptions, see below
OAnsibleX --path . --baseline old.json       # new and resolved findings
OAnsibleX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Ansible configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OAX-CFG-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

Run `OAnsibleX` with no flags for the interactive menu where available. `--help` lists every flag.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OAnsibleX
oansiblex/
oansiblex/__init__.py
oansiblex/analyze.py
oansiblex/cli.py
oansiblex/common.py
oansiblex/config.py
oansiblex/demo.py
oansiblex/findings.py
oansiblex/report.py
oansiblex/rules.py
oansiblex/scan.py
oansiblex/state.py
oansiblex/ui.py
oansiblex/util.py
oansiblex/accepted.py
oansiblex/compare.py
oansiblex/html_report.py
oansiblex/htmlkit.py
oansiblex/interrupt.py
oansiblex/view.py
oansiblex/scoring.py
oansiblex/yaml.py
```

---

## 🔍 Transparency

OAnsibleX is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Python standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAnsibleX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
