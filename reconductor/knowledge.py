"""The methodology knowledge base.

This module is what makes reconductor more than a scanner wrapper. It encodes,
as data, the question a methodical tester asks after a scan: *given this
service, what do I do next, why, and which ATT&CK technique am I exercising?*

Everything here is advisory. reconductor recommends commands; it never runs an
exploit, brute-forces a credential, or touches a target beyond passive/active
service identification. The operator stays in the loop for anything intrusive.

ATT&CK mapping philosophy
-------------------------
Each recommendation is tagged with the technique that best characterizes *that
action*, under a single consistent rule:

* Discovery/enumeration steps (port sweeps, service/share/user enumeration, web
  content discovery) map to **Reconnaissance** (TA0043, the ``T1595`` family) or
  **Discovery** (TA0007, e.g. ``T1046``/``T1135``) techniques — an authorized
  tester is emulating exactly that adversary behaviour.
* Steps that exercise a concrete exploitable condition map to the technique an
  attacker would use if it succeeds — Initial Access (``T1190``), Credential
  Access (``T1110``/``T1558``), Remote Services (``T1021``), etc.

The intent is that a reviewer who knows ATT&CK sees a deliberate model, not tags
sprinkled on for show.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Phase, Priority

# --------------------------------------------------------------------------- #
# Port -> service hints used by the builtin scanner (nmap fills this in itself)
# --------------------------------------------------------------------------- #

COMMON_PORT_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 514: "syslog", 587: "submission", 631: "ipp", 636: "ldaps",
    873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql-s",
    1521: "oracle", 2049: "nfs", 2375: "docker", 3000: "http", 3128: "squid-http",
    3306: "mysql", 3389: "ms-wbt-server", 5060: "sip", 5432: "postgresql",
    5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "wsman", 5986: "wsman",
    6379: "redis", 8000: "http", 8009: "ajp13", 8080: "http-proxy", 8443: "https-alt",
    8888: "http", 9000: "http", 9090: "http", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

# --------------------------------------------------------------------------- #
# ATT&CK technique reference names (for human-readable report output)
# --------------------------------------------------------------------------- #

ATTACK_TECHNIQUES: dict[str, str] = {
    "T1595": "Active Scanning",
    "T1595.001": "Active Scanning: Scanning IP Blocks",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1046": "Network Service Discovery",
    "T1018": "Remote System Discovery",
    "T1040": "Network Sniffing",
    "T1087.002": "Account Discovery: Domain Account",
    "T1135": "Network Share Discovery",
    "T1590.002": "Gather Victim Network Information: DNS",
    "T1589.002": "Gather Victim Identity Information: Email Addresses",
    "T1078": "Valid Accounts",
    "T1078.001": "Valid Accounts: Default Accounts",
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1190": "Exploit Public-Facing Application",
    "T1210": "Exploitation of Remote Services",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.004": "Remote Services: SSH",
    "T1021.005": "Remote Services: VNC",
    "T1021.006": "Remote Services: Windows Remote Management",
    "T1558.003": "Steal or Forge Kerberos Tickets: Kerberoasting",
    "T1558.004": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
    "T1602.001": "Data from Configuration Repository: SNMP (MIB Dump)",
    "T1610": "Deploy Container",
    "T1059": "Command and Scripting Interpreter",
}


def attack_url(technique_id: str) -> str:
    """Return the canonical MITRE ATT&CK URL for a technique id."""

    return f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"


# --------------------------------------------------------------------------- #
# Recommendation templates
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class RecTemplate:
    """A parametrizable next-step. ``{ip}``, ``{port}`` and ``{scheme}`` in
    commands are substituted with the concrete host/port at render time."""

    title: str
    rationale: str
    phase: Phase
    priority: Priority
    commands: tuple[str, ...] = ()
    attack_techniques: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    # Evidence predicates: a template applies only when the port's enrichment
    # satisfies every non-empty predicate (empty tuple = always applies).
    # when_tech matches detected technologies/title; when_product matches the
    # product/version/banner. This is how recommendations react to what was
    # actually found, not just to the port number.
    when_tech: tuple[str, ...] = ()
    when_product: tuple[str, ...] = ()


@dataclass(frozen=True)
class ServiceProfile:
    """Maps an observed service to the recommendations it warrants."""

    key: str
    ports: tuple[int, ...] = ()
    name_matches: tuple[str, ...] = ()
    templates: tuple[RecTemplate, ...] = ()

    def matches(self, port_number: int, service_name: str) -> bool:
        if port_number in self.ports:
            return True
        name = (service_name or "").lower()
        return any(token in name for token in self.name_matches)


SERVICE_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        key="ftp",
        ports=(21,),
        name_matches=("ftp",),
        templates=(
            RecTemplate(
                title="Check for anonymous FTP access",
                rationale="Anonymous FTP frequently exposes readable or writable "
                "files. A writable root can be a foothold (e.g. dropping a webshell "
                "if the FTP root is also web-served).",
                phase=Phase.ENUMERATION,
                priority=Priority.HIGH,
                commands=(
                    "ftp {ip}        # try user 'anonymous', any password",
                    "nmap -p {port} --script ftp-anon,ftp-bounce,ftp-syst {ip}",
                ),
                attack_techniques=("T1078.001",),
            ),
            RecTemplate(
                title="Identify the FTP server version and search for exploits",
                rationale="Banner-grabbed FTP daemons (vsftpd, ProFTPD, etc.) map "
                "to known CVEs; confirm the version before assuming a vuln.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.MEDIUM,
                commands=(
                    "nc -nv {ip} {port}      # read the banner",
                    "searchsploit <product> <version>",
                ),
                attack_techniques=("T1190",),
            ),
        ),
    ),
    ServiceProfile(
        key="ssh",
        ports=(22,),
        name_matches=("ssh",),
        templates=(
            RecTemplate(
                title="Enumerate SSH auth methods and host key",
                rationale="Auth methods reveal whether password login is even "
                "possible; the version hints at the OS/distro and any CVEs.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "nmap -p {port} --script ssh-auth-methods,ssh2-enum-algos,ssh-hostkey {ip}",
                    "ssh -v {ip} -p {port}",
                ),
                attack_techniques=("T1021.004",),
            ),
            RecTemplate(
                title="Password-guess only with discovered/known credentials",
                rationale="If you have harvested usernames or a credential set, a "
                "controlled guess is in scope; avoid blind internet brute force.",
                phase=Phase.CREDENTIAL_ACCESS,
                priority=Priority.LOW,
                commands=(
                    "hydra -L users.txt -P pass.txt ssh://{ip}:{port} -t 4 -f",
                ),
                attack_techniques=("T1110.001", "T1021.004"),
            ),
        ),
    ),
    ServiceProfile(
        key="smtp",
        ports=(25, 465, 587),
        name_matches=("smtp", "submission"),
        templates=(
            RecTemplate(
                title="Enumerate SMTP users and check for an open relay",
                rationale="VRFY/EXPN/RCPT can confirm valid usernames for later "
                "spraying; an open relay is a finding in its own right.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "nmap -p {port} --script smtp-commands,smtp-enum-users,smtp-open-relay {ip}",
                    "smtp-user-enum -M VRFY -U users.txt -t {ip}",
                ),
                attack_techniques=("T1589.002",),
            ),
        ),
    ),
    ServiceProfile(
        key="dns",
        ports=(53,),
        name_matches=("domain", "dns"),
        templates=(
            RecTemplate(
                title="Attempt a DNS zone transfer",
                rationale="A misconfigured nameserver that allows AXFR hands you "
                "the full internal record set — hostnames, subdomains, sometimes "
                "internal IP layout.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "dig axfr @{ip} <domain>",
                    "nmap -p {port} --script dns-zone-transfer --script-args dns-zone-transfer.domain=<domain> {ip}",
                ),
                attack_techniques=("T1590.002",),
            ),
        ),
    ),
    ServiceProfile(
        key="http",
        ports=(80, 443, 3000, 8000, 8080, 8443, 8888, 9000, 9090),
        name_matches=("http", "ssl/http", "https"),
        templates=(
            RecTemplate(
                title="Fingerprint the web stack and read the obvious files",
                rationale="Server, framework and CMS dictate the whole web attack "
                "path. robots.txt, sitemap and source comments are free intel.",
                phase=Phase.ENUMERATION,
                priority=Priority.HIGH,
                commands=(
                    "whatweb {scheme}://{ip}:{port}",
                    "curl -ski {scheme}://{ip}:{port}/robots.txt",
                    "curl -ski {scheme}://{ip}:{port}/ | head -n 40",
                ),
                attack_techniques=("T1595.002",),
            ),
            RecTemplate(
                title="Content-discover directories and files",
                rationale="Hidden endpoints (admin panels, backups, API routes) are "
                "where most web footholds start. Use a wordlist appropriate to the "
                "detected stack and extensions.",
                phase=Phase.ENUMERATION,
                priority=Priority.HIGH,
                commands=(
                    "feroxbuster -u {scheme}://{ip}:{port} -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
                    "gobuster dir -u {scheme}://{ip}:{port} -w /usr/share/wordlists/dirb/common.txt -x php,txt,html",
                ),
                attack_techniques=("T1595.003",),
            ),
            RecTemplate(
                title="Run a baseline web vulnerability scan",
                rationale="A quick nikto pass surfaces dangerous defaults, outdated "
                "components and known-vulnerable paths to triage by hand.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "nikto -h {scheme}://{ip}:{port}",
                ),
                attack_techniques=("T1595.002", "T1190"),
            ),
            RecTemplate(
                title="WordPress detected — enumerate plugins, themes and users",
                rationale="Vulnerable plugins/themes are the usual WordPress foothold, "
                "and user enumeration feeds a focused login attack. This fires only "
                "because WordPress was fingerprinted on this service.",
                phase=Phase.ENUMERATION,
                priority=Priority.HIGH,
                commands=(
                    "wpscan --url {scheme}://{ip}:{port} --enumerate vp,vt,u",
                ),
                attack_techniques=("T1595.002", "T1190"),
                when_tech=("wordpress",),
            ),
            RecTemplate(
                title="Drupal detected — fingerprint version and check Drupalgeddon",
                rationale="Drupal core CVEs (Drupalgeddon 2/3) are reliable RCE on "
                "unpatched installs; identify the exact core version first.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "droopescan scan drupal -u {scheme}://{ip}:{port}",
                ),
                attack_techniques=("T1190",),
                references=("CVE-2018-7600 (Drupalgeddon2)",),
                when_tech=("drupal",),
            ),
            RecTemplate(
                title="Joomla detected — enumerate version and components",
                rationale="Joomla version and third-party components drive its CVE "
                "exposure; enumerate before picking an exploit.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "joomscan --url {scheme}://{ip}:{port}",
                ),
                attack_techniques=("T1595.002", "T1190"),
                when_tech=("joomla",),
            ),
        ),
    ),
    ServiceProfile(
        key="smb",
        ports=(139, 445),
        name_matches=("microsoft-ds", "netbios-ssn", "smb"),
        templates=(
            RecTemplate(
                title="Enumerate SMB shares, users and OS over null/guest session",
                rationale="SMB is the richest enumeration surface on Windows: shares, "
                "users, password policy and OS build often leak without creds.",
                phase=Phase.ENUMERATION,
                priority=Priority.CRITICAL,
                commands=(
                    "enum4linux-ng -A {ip}",
                    "smbclient -L //{ip}/ -N",
                    "smbmap -H {ip} -u guest -p ''",
                    "nmap -p {port} --script smb-os-discovery,smb-enum-shares,smb-enum-users {ip}",
                ),
                attack_techniques=("T1135", "T1087.002"),
            ),
            RecTemplate(
                title="Check for MS17-010 (EternalBlue) and other SMB CVEs",
                rationale="Unpatched SMBv1 (MS17-010) is a reliable remote-code path "
                "and a classic OSCP win; verify before exploiting.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "nmap -p {port} --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 {ip}",
                ),
                attack_techniques=("T1210", "T1190"),
                references=("CVE-2017-0144 (MS17-010)",),
            ),
        ),
    ),
    ServiceProfile(
        key="rpc",
        ports=(135, 111),
        name_matches=("msrpc", "rpcbind"),
        templates=(
            RecTemplate(
                title="Enumerate RPC endpoints",
                rationale="The RPC endpoint mapper reveals additional listening "
                "services and, on Windows, can be paired with SMB enumeration.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "rpcclient -U '' -N {ip}",
                    "rpcinfo -p {ip}",
                    "impacket-rpcdump {ip}",
                ),
                attack_techniques=("T1018",),
            ),
        ),
    ),
    ServiceProfile(
        key="ldap",
        ports=(389, 636, 3268, 3269),
        name_matches=("ldap",),
        templates=(
            RecTemplate(
                title="Query LDAP for the naming context and accounts",
                rationale="Anonymous LDAP binds frequently disclose the domain "
                "structure and user objects — high-value AD enumeration.",
                phase=Phase.ENUMERATION,
                priority=Priority.HIGH,
                commands=(
                    "ldapsearch -x -H ldap://{ip} -s base namingcontexts",
                    "ldapsearch -x -H ldap://{ip} -b '<base-dn>' '(objectClass=user)'",
                    "nmap -p {port} --script ldap-rootdse,ldap-search {ip}",
                ),
                attack_techniques=("T1087.002", "T1018"),
            ),
        ),
    ),
    ServiceProfile(
        key="kerberos",
        ports=(88,),
        name_matches=("kerberos",),
        templates=(
            RecTemplate(
                title="Kerberos is present — treat this host as a Domain Controller",
                rationale="Port 88 strongly implies AD. AS-REP roasting needs no "
                "creds; Kerberoasting needs any domain account. Enumerate users first.",
                phase=Phase.CREDENTIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "impacket-GetNPUsers <domain>/ -dc-ip {ip} -usersfile users.txt -no-pass",
                    "impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip {ip} -request",
                    "kerbrute userenum -d <domain> --dc {ip} users.txt",
                ),
                attack_techniques=("T1558.004", "T1558.003"),
            ),
        ),
    ),
    ServiceProfile(
        key="snmp",
        ports=(161,),
        name_matches=("snmp",),
        templates=(
            RecTemplate(
                title="Walk SNMP with common community strings",
                rationale="'public'/'private' are still everywhere. A MIB walk can "
                "leak running processes, users, ARP tables and software inventory.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "snmpwalk -v2c -c public {ip}",
                    "onesixtyone -c community.txt {ip}",
                ),
                attack_techniques=("T1602.001",),
            ),
        ),
    ),
    ServiceProfile(
        key="mssql",
        ports=(1433,),
        name_matches=("ms-sql", "mssql"),
        templates=(
            RecTemplate(
                title="Authenticate to MSSQL and test command execution",
                rationale="Weak/default sa credentials plus xp_cmdshell is a direct "
                "RCE path; even read access can dump credentials and linked servers.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "impacket-mssqlclient <user>:<pass>@{ip} -windows-auth",
                    "nmap -p {port} --script ms-sql-info,ms-sql-empty-password {ip}",
                ),
                attack_techniques=("T1190", "T1059", "T1078.001"),
            ),
        ),
    ),
    ServiceProfile(
        key="mysql",
        ports=(3306,),
        name_matches=("mysql", "mariadb"),
        templates=(
            RecTemplate(
                title="Test MySQL for weak/empty credentials and read access",
                rationale="Empty-password root and over-broad grants expose data and "
                "sometimes file read/write primitives.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.MEDIUM,
                commands=(
                    "mysql -h {ip} -u root --password=''",
                    "nmap -p {port} --script mysql-info,mysql-empty-password,mysql-users {ip}",
                ),
                attack_techniques=("T1190", "T1078.001"),
            ),
        ),
    ),
    ServiceProfile(
        key="postgres",
        ports=(5432,),
        name_matches=("postgres",),
        templates=(
            RecTemplate(
                title="Test PostgreSQL credentials and command execution",
                rationale="Default postgres:postgres and the COPY ... PROGRAM "
                "primitive can lead to code execution on misconfigured servers.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.MEDIUM,
                commands=(
                    "psql -h {ip} -U postgres",
                    "nmap -p {port} --script pgsql-brute {ip}",
                ),
                attack_techniques=("T1190", "T1078.001"),
            ),
        ),
    ),
    ServiceProfile(
        key="rdp",
        ports=(3389,),
        name_matches=("ms-wbt-server", "rdp"),
        templates=(
            RecTemplate(
                title="Enumerate RDP security settings and CVE exposure",
                rationale="NLA status and patch level matter; BlueKeep (CVE-2019-0708) "
                "is wormable RCE on old Windows. With creds, RDP is lateral movement.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "nmap -p {port} --script rdp-ntlm-info,rdp-enum-encryption {ip}",
                    "xfreerdp /v:{ip} /u:<user> /p:<pass> +clipboard",
                ),
                attack_techniques=("T1021.001",),
                references=("CVE-2019-0708 (BlueKeep)",),
            ),
        ),
    ),
    ServiceProfile(
        key="winrm",
        ports=(5985, 5986),
        name_matches=("wsman", "winrm"),
        templates=(
            RecTemplate(
                title="Use WinRM for authenticated shell once you have creds",
                rationale="WinRM gives a stable interactive shell with valid creds — "
                "often the cleanest path after credential access on Windows.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "nxc winrm {ip} -u <user> -p <pass>",
                    "evil-winrm -i {ip} -u <user> -p <pass>",
                ),
                attack_techniques=("T1021.006",),
            ),
        ),
    ),
    ServiceProfile(
        key="vnc",
        ports=(5900, 5901),
        name_matches=("vnc",),
        templates=(
            RecTemplate(
                title="Check VNC for no-auth access and weak passwords",
                rationale="Unauthenticated or weakly-protected VNC gives full "
                "interactive desktop control.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.MEDIUM,
                commands=(
                    "nmap -p {port} --script vnc-info,realvnc-auth-bypass {ip}",
                    "vncviewer {ip}:{port}",
                ),
                attack_techniques=("T1021.005",),
            ),
        ),
    ),
    ServiceProfile(
        key="redis",
        ports=(6379,),
        name_matches=("redis",),
        templates=(
            RecTemplate(
                title="Test Redis for unauthenticated access",
                rationale="Open Redis allows config writes that can plant an SSH key "
                "or a cron job, escalating to host access.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.HIGH,
                commands=(
                    "redis-cli -h {ip} info",
                    "redis-cli -h {ip} config get dir",
                ),
                attack_techniques=("T1190",),
            ),
        ),
    ),
    ServiceProfile(
        key="nfs",
        ports=(2049,),
        name_matches=("nfs",),
        templates=(
            RecTemplate(
                title="List and mount exported NFS shares",
                rationale="World-readable exports leak files; no_root_squash exports "
                "are a clean local-privilege-escalation primitive.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "showmount -e {ip}",
                    "mount -t nfs {ip}:/<export> /mnt/nfs -o nolock",
                ),
                attack_techniques=("T1135",),
            ),
        ),
    ),
    ServiceProfile(
        key="docker",
        ports=(2375, 2376),
        name_matches=("docker",),
        templates=(
            RecTemplate(
                title="Test for an exposed, unauthenticated Docker API",
                rationale="An open Docker daemon socket is effectively root on the "
                "host — you can run a privileged container that mounts the host FS.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.CRITICAL,
                commands=(
                    "docker -H tcp://{ip}:{port} info",
                    "docker -H tcp://{ip}:{port} ps",
                ),
                attack_techniques=("T1610",),
            ),
        ),
    ),
    ServiceProfile(
        key="elasticsearch",
        ports=(9200,),
        name_matches=("elasticsearch",),
        templates=(
            RecTemplate(
                title="Query Elasticsearch for unauthenticated data access",
                rationale="Open Elasticsearch clusters routinely expose entire "
                "datasets and sometimes scripting-based RCE.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "curl -s {scheme}://{ip}:{port}/_cat/indices?v",
                ),
                attack_techniques=("T1190",),
            ),
        ),
    ),
    ServiceProfile(
        key="mongodb",
        ports=(27017,),
        name_matches=("mongodb",),
        templates=(
            RecTemplate(
                title="Test MongoDB for unauthenticated access",
                rationale="Legacy/default MongoDB binds with no auth, exposing all "
                "databases to anyone who can reach the port.",
                phase=Phase.ENUMERATION,
                priority=Priority.MEDIUM,
                commands=(
                    "mongosh --host {ip} --port {port} --eval 'db.adminCommand({listDatabases:1})'",
                ),
                attack_techniques=("T1190",),
            ),
        ),
    ),
    ServiceProfile(
        key="telnet",
        ports=(23,),
        name_matches=("telnet",),
        templates=(
            RecTemplate(
                title="Note cleartext Telnet and test default credentials",
                rationale="Telnet is unencrypted (sniffable) and common on network "
                "gear/IoT with default creds; flag it and try the obvious logins.",
                phase=Phase.INITIAL_ACCESS,
                priority=Priority.MEDIUM,
                commands=(
                    "telnet {ip} {port}",
                    "nmap -p {port} --script telnet-encryption,telnet-ntlm-info {ip}",
                ),
                attack_techniques=("T1040", "T1078.001"),
            ),
        ),
    ),
)

# --------------------------------------------------------------------------- #
# Host-level recommendations that always apply
# --------------------------------------------------------------------------- #

GENERAL_RECON: tuple[RecTemplate, ...] = (
    RecTemplate(
        title="Run a full TCP port sweep to catch services on high ports",
        rationale="The default scan covers common ports only. A full 1-65535 sweep "
        "catches dev servers, custom apps and backdoors hiding on high ports — a "
        "step that wins boxes people otherwise miss.",
        phase=Phase.RECON,
        priority=Priority.MEDIUM,
        commands=(
            "nmap -p- --min-rate 2000 -T4 {ip} -oN {ip}-allports.txt",
            "nmap -p <new-ports> -sCV {ip}      # version-scan anything new",
        ),
        attack_techniques=("T1046", "T1595.001"),
    ),
    RecTemplate(
        title="Scan top UDP ports",
        rationale="UDP services (SNMP, DNS, TFTP, IKE, NFS) are easy to forget and "
        "often less hardened than their TCP neighbours.",
        phase=Phase.RECON,
        priority=Priority.LOW,
        commands=(
            "sudo nmap -sU --top-ports 50 -T4 {ip}",
        ),
        attack_techniques=("T1046",),
    ),
)
