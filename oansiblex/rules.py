from .common import *  # noqa: F401,F403



# ═══════════════════════════════════════════════════════════════
# RULE REGISTRY
# ═══════════════════════════════════════════════════════════════

class Rule:
    __slots__ = ("id", "severity", "category", "title", "cwe", "mitre", "fix", "desc")

    def __init__(self, rid: str, severity: str, category: str, title: str,
                 cwe: str, mitre: str, fix: str, desc: str) -> None:
        self.id = rid
        self.severity = severity
        self.category = category
        self.title = title
        self.cwe = cwe
        self.mitre = mitre
        self.fix = fix
        self.desc = desc

    def as_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}



RULES: Dict[str, Rule] = {}



def _R(rid: str, sev: str, cat: str, title: str, cwe: str, mitre: str,
       fix: str, desc: str) -> None:
    RULES[rid] = Rule(rid, sev, cat, title, cwe, mitre, fix, desc)



# ── ansible.cfg ────────────────────────────────────────────────
_R("OAX-CFG-001", "high", "cfg", "host_key_checking disabled in ansible.cfg", "CWE-295", "T1557",
   "Set host_key_checking = True and distribute known_hosts (ssh-keyscan + review, or a CA).",
   "Disabling SSH host key verification lets an attacker on the path impersonate managed hosts and capture become passwords, vault-decrypted secrets and pushed files.")


_R("OAX-CFG-002", "high", "cfg", "ANSIBLE_HOST_KEY_CHECKING=False exported", "CWE-295", "T1557",
   "Remove the environment override from scripts/CI; manage known_hosts instead.",
   "The environment variable overrides ansible.cfg and silently disables host key checks for every run started from this script, Makefile or CI pipeline.")


_R("OAX-CFG-003", "medium", "cfg", "log_path enabled (secrets may be logged)", "CWE-532", "T1552.001",
   "Disable log_path or point it at a root-only 0600 location and use no_log on secret tasks.",
   "Ansible writes module arguments and results to log_path; any task without no_log can leak passwords and tokens to a file readable by other users.")


_R("OAX-CFG-004", "medium", "cfg", "display_args_to_stdout enabled", "CWE-532", "T1552.001",
   "Set display_args_to_stdout = False (default).",
   "Task arguments, including credentials passed to modules, are printed to stdout and CI logs.")


_R("OAX-CFG-005", "low", "cfg", "Privilege escalation enabled globally", "CWE-250", "T1548.003",
   "Remove become = True from [privilege_escalation]; enable become per task/play where required.",
   "Global become runs every task as root, enlarging the blast radius of any injected command.")


_R("OAX-CFG-006", "high", "cfg", "vault_password_file stored inside the project", "CWE-312", "T1552.001",
   "Keep vault passwords outside the repository (password manager, vault-id script, CI secret).",
   "A vault password file committed next to the encrypted data defeats Ansible Vault entirely.")


_R("OAX-CFG-007", "high", "cfg", "vault_password_file has weak permissions", "CWE-732", "T1552.001",
   "chmod 0600 the vault password file (or 0700 if it is an executable vault-id client).",
   "Group/world readable vault password files let any local user decrypt all vaulted secrets.")


_R("OAX-CFG-008", "high", "cfg", "allow_world_readable_tmpfiles enabled", "CWE-377", "T1222.002",
   "Remove allow_world_readable_tmpfiles; install ACL support or use pipelining safely.",
   "Module payloads (with arguments/secrets) become world readable in remote tmp directories when becoming an unprivileged user.")


_R("OAX-CFG-009", "low", "cfg", "command_warnings disabled", "CWE-1188", "T1059.004",
   "Leave command_warnings enabled so risky command/shell usage is surfaced.",
   "Suppresses Ansible's hints that a shell command should be a proper idempotent module.")


_R("OAX-CFG-010", "medium", "cfg", "Callback plugin that ships output externally", "CWE-532", "T1567",
   "Review callbacks_enabled; ensure no_log on secret tasks or drop external log shippers.",
   "Callbacks like log_plays, mail, slack, logstash, splunk, sumologic forward task results (potentially containing secrets) to files or third-party services.")


_R("OAX-CFG-011", "medium", "cfg", "pipelining enabled while sudoers uses requiretty", "CWE-1188", "T1548.003",
   "Remove 'Defaults requiretty' from sudoers or disable pipelining; mixing them breaks become and pushes teams to insecure workarounds.",
   "Pipelining with requiretty causes become failures; commonly 'fixed' by disabling security.")


_R("OAX-CFG-012", "high", "cfg", "ssh_args disable StrictHostKeyChecking / known_hosts", "CWE-295", "T1557",
   "Drop -o StrictHostKeyChecking=no and -o UserKnownHostsFile=/dev/null from ssh_args.",
   "Equivalent to host_key_checking = False at the SSH layer.")


_R("OAX-CFG-013", "medium", "cfg", "remote_user = root", "CWE-250", "T1078.003",
   "Connect as an unprivileged account and use become with sudo auditing.",
   "Direct root SSH logins remove accountability and require PermitRootLogin on every host.")


_R("OAX-CFG-014", "low", "cfg", "High verbosity / debug mode configured", "CWE-532", "T1552.001",
   "Remove verbosity >= 3 and ANSIBLE_DEBUG from shared configuration.",
   "-vvv and debug output include raw module arguments and connection details.")


_R("OAX-CFG-015", "medium", "cfg", "keep_remote_files enabled", "CWE-459", "T1552.001",
   "Set keep_remote_files = False.",
   "Module payloads, including embedded arguments and secrets, remain on target hosts.")


_R("OAX-CFG-016", "high", "cfg", "Galaxy TLS verification disabled / http server", "CWE-295", "T1195.002",
   "Remove ignore_certs and use https Galaxy/Automation Hub servers only.",
   "Content downloaded from Galaxy can be tampered with in transit.")


_R("OAX-CFG-017", "low", "cfg", "record_host_keys disabled", "CWE-295", "T1557",
   "Leave record_host_keys = True so first-seen keys are pinned.",
   "Without recording, keys are never pinned and every connection is trust-on-first-use.")


_R("OAX-CFG-018", "low", "cfg", "no_log hidden values revealed by policy", "CWE-532", "T1552.001",
   "Do not set ANSIBLE_DEBUG / no_log overrides that reveal censored output.",
   "Settings that force-show censored results defeat no_log protections.")



# ── inventory ─────────────────────────────────────────────────
_R("OAX-INV-001", "critical", "inv", "Plaintext ansible_password in inventory", "CWE-256", "T1552.001",
   "Use SSH keys, or move the password into an ansible-vault encrypted variable.",
   "Connection passwords stored in clear text grant direct login to managed hosts.")


_R("OAX-INV-002", "critical", "inv", "Plaintext become password in inventory", "CWE-256", "T1552.001",
   "Vault-encrypt ansible_become_pass/ansible_become_password or prompt with -K.",
   "The sudo/su password is effectively root on every host in scope.")


_R("OAX-INV-003", "critical", "inv", "Plaintext ansible_ssh_pass in inventory", "CWE-256", "T1552.001",
   "Switch to key authentication or vault-encrypt the value.", "Legacy SSH password variable stored in clear text.")


_R("OAX-INV-004", "high", "inv", "SSH args disable host key verification", "CWE-295", "T1557",
   "Remove StrictHostKeyChecking=no / UserKnownHostsFile=/dev/null from ansible_ssh_*_args.",
   "Per-host/group override disabling host key checks enables MITM.")


_R("OAX-INV-005", "medium", "inv", "Inventory connects as root", "CWE-250", "T1078.003",
   "Use a dedicated automation account and become.", "ansible_user/ansible_ssh_user is root.")


_R("OAX-INV-006", "high", "inv", "WinRM certificate validation disabled", "CWE-295", "T1557",
   "Use ansible_winrm_server_cert_validation=validate with a trusted CA.",
   "WinRM over HTTPS without validation is vulnerable to interception.")


_R("OAX-INV-007", "high", "inv", "WinRM over HTTP / basic auth", "CWE-319", "T1040",
   "Use HTTPS (port 5986) with kerberos/certificate/credssp transport and message encryption.",
   "Credentials and commands travel unencrypted or with Basic auth.")


_R("OAX-INV-008", "high", "inv", "Other plaintext secret in inventory", "CWE-256", "T1552.001",
   "Move secrets into vaulted group_vars/host_vars.",
   "Inventory variable name indicates a credential and the value is a literal.")



# ── play structure ─────────────────────────────────────────────
_R("OAX-PLY-001", "medium", "ply", "become: yes on every play", "CWE-250", "T1548.003",
   "Scope become to the tasks that need root; least privilege for the rest.",
   "Every play in the file escalates to root regardless of need.")


_R("OAX-PLY-002", "medium", "ply", "vars_prompt secret echoed (private: no)", "CWE-549", "T1552",
   "Leave private: yes (default) for password prompts.",
   "Password typed at the prompt is echoed on screen and in terminal recordings.")


_R("OAX-PLY-003", "medium", "ply", "Play-level ignore_errors", "CWE-390", "T1562",
   "Remove play-level ignore_errors; handle expected failures per task with failed_when.",
   "Failures of every security task in the play are silently ignored.")


_R("OAX-PLY-004", "high", "ply", "import_playbook / include from remote URL", "CWE-829", "T1195.002",
   "Vendor the content locally and pin it by commit/checksum.",
   "Remote includes execute whatever the URL serves at run time.")



# ── tasks ─────────────────────────────────────────────────────
_R("OAX-TSK-001", "critical", "tsk", "Remote script piped to shell (curl|bash)", "CWE-494", "T1059.004",
   "Download with get_url + checksum, review, then execute; prefer packages.",
   "Executes unauthenticated remote code as the become user.")


_R("OAX-TSK-002", "high", "tsk", "Shell injection via unquoted {{ var }}", "CWE-78", "T1059.004",
   "Use the command module with argv:, or apply the | quote filter to every variable.",
   "Template variables interpolated into a shell string allow metacharacter injection.")


_R("OAX-TSK-003", "high", "tsk", "TLS certificate validation disabled (validate_certs: no)", "CWE-295", "T1557",
   "Remove validate_certs: no; install the proper CA bundle.",
   "Downloads/API calls can be intercepted and tampered with.")


_R("OAX-TSK-004", "medium", "tsk", "Plain http:// URL used for content", "CWE-319", "T1105",
   "Use https:// and verify a checksum or signature.", "Content fetched over HTTP can be modified in transit.")


_R("OAX-TSK-005", "high", "tsk", "apt allow_unauthenticated / trusted repo", "CWE-347", "T1195.002",
   "Remove allow_unauthenticated and [trusted=yes]; import the repository signing key.",
   "Unsigned packages are installed as root.")


_R("OAX-TSK-006", "high", "tsk", "yum/dnf GPG check disabled", "CWE-347", "T1195.002",
   "Remove disable_gpg_check / gpgcheck: no and import the vendor key.",
   "Package signature verification is bypassed.")


_R("OAX-TSK-007", "high", "tsk", "pip trusted-host / insecure index", "CWE-295", "T1195.002",
   "Drop --trusted-host and http index URLs; use hashes (--require-hashes).",
   "pip skips TLS verification for the given host.")


_R("OAX-TSK-008", "high", "tsk", "World-writable file mode", "CWE-732", "T1222.002",
   "Use 0644/0640 for files and 0755/0750 for directories.",
   "Any local user can modify the file (privilege escalation / tampering).")


_R("OAX-TSK-009", "medium", "tsk", "Secret file deployed without restrictive mode", "CWE-276", "T1552.001",
   "Set mode: '0600' (or 0640 with a dedicated group) and owner/group explicitly.",
   "Keys/credentials inherit umask defaults and may be world readable.")


_R("OAX-TSK-010", "critical", "tsk", "user module password not hashed", "CWE-256", "T1078",
   "Pass a SHA-512 crypt hash: \"{{ vault_pw | password_hash('sha512') }}\".",
   "The user module expects a crypt hash; a plaintext literal leaks the password and breaks login.")


_R("OAX-TSK-011", "medium", "tsk", "ignore_errors on a security-relevant task", "CWE-390", "T1562",
   "Replace ignore_errors with explicit failed_when/changed_when conditions.",
   "Hardening tasks (firewall, SELinux, sshd, auditd, keys) can fail silently.")


_R("OAX-TSK-012", "high", "tsk", "Secret-bearing task without no_log", "CWE-532", "T1552.001",
   "Add no_log: true to tasks that pass passwords, tokens or keys.",
   "Arguments are printed on failure, with -v, and sent to callbacks/log_path.")


_R("OAX-TSK-013", "high", "tsk", "SELinux disabled or set permissive", "CWE-693", "T1562.001",
   "Keep SELinux enforcing; write a policy module or use seboolean/sefcontext.",
   "Removes mandatory access control protections from the host.")


_R("OAX-TSK-014", "high", "tsk", "Host firewall disabled / flushed", "CWE-693", "T1562.004",
   "Manage rules with firewalld/ufw/iptables modules instead of disabling the firewall.",
   "Stopping firewalld/ufw or flushing iptables exposes all services.")


_R("OAX-TSK-015", "high", "tsk", "debug prints a secret", "CWE-532", "T1552.001",
   "Remove the debug task or print a non-sensitive derived value.",
   "Secret values are written to stdout, CI logs and callbacks.")


_R("OAX-TSK-016", "high", "tsk", "include/import of tasks or roles from URL", "CWE-829", "T1195.002",
   "Vendor content locally; pin with checksums.", "Remote task files are executed without integrity verification.")


_R("OAX-TSK-017", "high", "tsk", "sshd weakened (root login / password auth)", "CWE-287", "T1021.004",
   "Set PermitRootLogin no (or prohibit-password) and PasswordAuthentication no.",
   "Enables brute-force / credential stuffing against root.")


_R("OAX-TSK-018", "low", "tsk", "Download without checksum", "CWE-494", "T1105",
   "Add checksum: sha256:<digest> to get_url.", "Integrity of downloaded artifacts is not verified.")


_R("OAX-TSK-019", "high", "tsk", "chmod 777 executed via shell", "CWE-732", "T1222.002",
   "Use the file module with a least-privilege mode.", "Recursive world-writable permissions applied by a command.")


_R("OAX-TSK-020", "low", "tsk", "sudo used inside shell/command", "CWE-250", "T1548.003",
   "Use become: true on the task instead of sudo in the command string.",
   "Bypasses Ansible's privilege model and can leak passwords via process lists.")


_R("OAX-TSK-021", "low", "tsk", "raw module used", "CWE-78", "T1059.004",
   "Prefer idempotent modules; raw is meant only for bootstrap.",
   "raw sends unfiltered shell commands, without module safety checks.")


_R("OAX-TSK-022", "high", "tsk", "Hard-coded credential literal in module args", "CWE-798", "T1552.001",
   "Reference a vaulted variable instead of a literal.",
   "Password/token literal in a task definition is committed to source control.")


_R("OAX-TSK-023", "medium", "tsk", "git accept_hostkey: yes", "CWE-295", "T1557",
   "Pre-populate known_hosts for the git server.", "Automatically trusts unknown SSH host keys of the git remote.")


_R("OAX-TSK-024", "medium", "tsk", "Privileged container", "CWE-250", "T1611",
   "Drop privileged: true; add only required capabilities.",
   "A privileged container is equivalent to root on the host.")


_R("OAX-TSK-025", "medium", "tsk", "Kernel hardening sysctl weakened", "CWE-693", "T1562.001",
   "Keep kernel.randomize_va_space=2, ip_forward/accept_redirects off unless required.",
   "Disables ASLR or enables routing/redirect features useful to attackers.")


_R("OAX-TSK-026", "medium", "tsk", "Unsafe template expansion of secrets to world-readable path", "CWE-276",
   "T1552.001", "Write secrets under /etc/<app> with 0600 rather than /tmp.",
   "Secret material rendered under /tmp or /var/tmp is readable by other users.")


_R("OAX-TSK-027", "low", "tsk", "Package installed with state: latest", "CWE-1357", "T1195.002",
   "Pin versions (name=pkg-1.2.3) for reproducible, reviewable deployments.",
   "Unpinned upgrades pull whatever the repository serves at run time.")



# ── variables / secrets ───────────────────────────────────────
_R("OAX-VAR-001", "high", "var", "Unencrypted secret in vars file", "CWE-312", "T1552.001",
   "Encrypt with ansible-vault encrypt_string or move to a vaulted vars file.",
   "Secret-looking variable holds a clear-text literal in group_vars/host_vars/vars.")


_R("OAX-VAR-002", "critical", "var", "Private key material committed", "CWE-321", "T1552.004",
   "Remove the key, rotate it, and vault-encrypt or fetch from a secrets manager.",
   "PEM/OpenSSH private key in clear text.")


_R("OAX-VAR-003", "critical", "var", "Cloud access key committed", "CWE-798", "T1552.001",
   "Rotate the key immediately; use vault or instance roles.",
   "AWS / GitHub / Slack style credential pattern detected.")


_R("OAX-VAR-004", "medium", "var", "Legacy vault format $ANSIBLE_VAULT;1.0", "CWE-327", "T1552.001",
   "Re-key with ansible-vault rekey to produce AES256 1.1/1.2 format.", "Old vault format uses obsolete crypto.")


_R("OAX-VAR-005", "medium", "var", "Plaintext secret in play/role vars", "CWE-312", "T1552.001",
   "Use vars_files with vaulted content or !vault inline values.",
   "Secret literal defined in a play vars: section or role defaults.")



# ── galaxy ─────────────────────────────────────────────────────
_R("OAX-GAL-001", "medium", "gal", "Galaxy role without version pin", "CWE-1357", "T1195.002",
   "Add version: <tag or commit sha>.", "Installs whatever is latest at install time.")


_R("OAX-GAL-002", "medium", "gal", "Git source not pinned to a commit", "CWE-1357", "T1195.002",
   "Pin version: to a full 40-char commit SHA.", "Branch or tag references are mutable.")


_R("OAX-GAL-003", "high", "gal", "Requirement fetched over http / git://", "CWE-319", "T1195.002",
   "Use https:// or git+ssh with verified host keys.", "Unauthenticated transport for executable content.")


_R("OAX-GAL-004", "medium", "gal", "Collection/role from untrusted source", "CWE-829", "T1195.002",
   "Prefer galaxy.ansible.com / Automation Hub / internal mirror; review third-party code.",
   "Direct tarball URLs, local files or unknown servers bypass curated distribution.")


_R("OAX-GAL-005", "medium", "gal", "Collection without version constraint", "CWE-1357", "T1195.002",
   "Pin collections with version: '==x.y.z' (or a narrow range).", "Unpinned or '*' collection versions.")



# ── repo files ─────────────────────────────────────────────────
_R("OAX-FS-001", "high", "fs", "Vault password file present in project", "CWE-312", "T1552.001",
   "Delete it from the repo, rotate the vault password, add to .gitignore.",
   "File named like a vault password file lives beside the encrypted content.")


_R("OAX-FS-002", "medium", "fs", "Sensitive file is group/world readable", "CWE-732", "T1552.001",
   "chmod 0600 the file.", "Local users can read the vault password or private key file.")


_R("OAX-FS-003", "low", "fs", "World-writable file in project", "CWE-732", "T1222.002", "chmod o-w the file.",
   "Any local user can alter playbooks executed with root privileges.")


_R("OAX-FS-004", "info", "fs", "YAML parse problem", "CWE-20", "",
   "Fix the YAML syntax so the file can be linted.",
   "OAnsibleX could not fully parse this file; results may be incomplete.")



def rule_listing() -> str:
    lines = []
    for rid, r in RULES.items():
        lines.append(f"{rid:<12} {r.severity:<8} {r.cwe:<8} {r.mitre:<10} {r.title}")
    return "\n".join(lines)



def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.strip().upper())
    if not r:
        return None
    return textwrap.dedent(f"""\
        {r.id} — {r.title}
        Severity    : {r.severity}
        Category    : {CATEGORIES.get(r.category, r.category)}
        CWE         : {r.cwe}  (https://cwe.mitre.org/data/definitions/{r.cwe.split('-')[-1]}.html)
        MITRE ATT&CK: {r.mitre or '-'}
        Why         : {r.desc}
        Remediation : {r.fix}
        Suppress    : add  # oansiblex:ignore={r.id}  on (or above) the offending line
        """)



_DEMO_EXPECT = [r for r in RULES if r != "OAX-FS-004"]
