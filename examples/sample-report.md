# reconductor report

| | |
|---|---|
| Generated | 2026-06-23T10:01:12-05:00 |
| Scanner backend | `nmap` (Nmap version 7.94) |
| Duration | 72.4s |
| Scope | `10.10.10.0/24` |
| Authorized | yes |
| reconductor | v0.1.0 |

## Summary

- **Hosts up:** 1
- **Open ports:** 7
- **Recommended next steps:** 18 (8 high/critical)

## 10.10.10.5 (dc01.corp.local)

*OS guess:* Microsoft Windows Server 2019

### Open ports

| Port | Proto | Service | Product / Version | Notes |
|------|-------|---------|-------------------|-------|
| 22 | tcp | ssh | OpenSSH 8.2p1 Ubuntu | - |
| 80 | tcp | http | Apache httpd 2.4.41 | HTTP 200; "Corp Intranet — Sign In"; Apache/2.4.41 (Ubuntu), PHP/7.4.3 |
| 443 | tcp | https | Apache httpd 2.4.41 | TLS:dc01.corp.local |
| 88 | tcp | kerberos | - | - |
| 389 | tcp | ldap | - | - |
| 445 | tcp | microsoft-ds | - | - |
| 3389 | tcp | ms-wbt-server | - | - |

### Recommended next steps

#### 1. [CRITICAL] Enumerate SMB shares, users and OS over null/guest session — port 445

*Phase: Enumeration*

SMB is the richest enumeration surface on Windows: shares, users, password policy and OS build often leak without creds.

```bash
enum4linux-ng -A 10.10.10.5
smbclient -L //10.10.10.5/ -N
smbmap -H 10.10.10.5 -u guest -p ''
nmap -p 445 --script smb-os-discovery,smb-enum-shares,smb-enum-users 10.10.10.5
```

**ATT&CK:** [T1135 Network Share Discovery](https://attack.mitre.org/techniques/T1135/), [T1087.002 Account Discovery: Domain Account](https://attack.mitre.org/techniques/T1087/002/)

#### 2. [HIGH] Fingerprint the web stack and read the obvious files — port 80

*Phase: Enumeration*

Server, framework and CMS dictate the whole web attack path. robots.txt, sitemap and source comments are free intel.

```bash
whatweb http://10.10.10.5:80
curl -ski http://10.10.10.5:80/robots.txt
curl -ski http://10.10.10.5:80/ | head -n 40
```

**ATT&CK:** [T1595.002 Active Scanning: Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)

#### 3. [HIGH] Content-discover directories and files — port 80

*Phase: Enumeration*

Hidden endpoints (admin panels, backups, API routes) are where most web footholds start. Use a wordlist appropriate to the detected stack and extensions.

```bash
feroxbuster -u http://10.10.10.5:80 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
gobuster dir -u http://10.10.10.5:80 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html
```

**ATT&CK:** [T1595.003 Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)

#### 4. [HIGH] Query LDAP for the naming context and accounts — port 389

*Phase: Enumeration*

Anonymous LDAP binds frequently disclose the domain structure and user objects — high-value AD enumeration.

```bash
ldapsearch -x -H ldap://10.10.10.5 -s base namingcontexts
ldapsearch -x -H ldap://10.10.10.5 -b '<base-dn>' '(objectClass=user)'
nmap -p 389 --script ldap-rootdse,ldap-search 10.10.10.5
```

**ATT&CK:** [T1087.002 Account Discovery: Domain Account](https://attack.mitre.org/techniques/T1087/002/), [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)

#### 5. [HIGH] Fingerprint the web stack and read the obvious files — port 443

*Phase: Enumeration*

Server, framework and CMS dictate the whole web attack path. robots.txt, sitemap and source comments are free intel.

```bash
whatweb https://10.10.10.5:443
curl -ski https://10.10.10.5:443/robots.txt
curl -ski https://10.10.10.5:443/ | head -n 40
```

**ATT&CK:** [T1595.002 Active Scanning: Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)

#### 6. [HIGH] Content-discover directories and files — port 443

*Phase: Enumeration*

Hidden endpoints (admin panels, backups, API routes) are where most web footholds start. Use a wordlist appropriate to the detected stack and extensions.

```bash
feroxbuster -u https://10.10.10.5:443 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
gobuster dir -u https://10.10.10.5:443 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html
```

**ATT&CK:** [T1595.003 Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)

#### 7. [HIGH] Check for MS17-010 (EternalBlue) and other SMB CVEs — port 445

*Phase: Initial Access*

Unpatched SMBv1 (MS17-010) is a reliable remote-code path and a classic OSCP win; verify before exploiting.

```bash
nmap -p 445 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 10.10.10.5
```

**ATT&CK:** [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/), [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

**References:** CVE-2017-0144 (MS17-010)

#### 8. [HIGH] Kerberos is present — treat this host as a Domain Controller — port 88

*Phase: Credential Access*

Port 88 strongly implies AD. AS-REP roasting needs no creds; Kerberoasting needs any domain account. Enumerate users first.

```bash
impacket-GetNPUsers <domain>/ -dc-ip 10.10.10.5 -usersfile users.txt -no-pass
impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip 10.10.10.5 -request
kerbrute userenum -d <domain> --dc 10.10.10.5 users.txt
```

**ATT&CK:** [T1558.004 Steal or Forge Kerberos Tickets: AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/), [T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)

#### 9. [MEDIUM] Run a full TCP port sweep to catch services on high ports

*Phase: Reconnaissance*

The default scan covers common ports only. A full 1-65535 sweep catches dev servers, custom apps and backdoors hiding on high ports — a step that wins boxes people otherwise miss.

```bash
nmap -p- --min-rate 2000 -T4 10.10.10.5 -oN 10.10.10.5-allports.txt
nmap -p <new-ports> -sCV 10.10.10.5      # version-scan anything new
```

**ATT&CK:** [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/), [T1595.001 Active Scanning: Scanning IP Blocks](https://attack.mitre.org/techniques/T1595/001/)

#### 10. [MEDIUM] Enumerate SSH auth methods and host key — port 22

*Phase: Enumeration*

Auth methods reveal whether password login is even possible; the version hints at the OS/distro and any CVEs.

```bash
nmap -p 22 --script ssh-auth-methods,ssh2-enum-algos,ssh-hostkey 10.10.10.5
ssh -v 10.10.10.5 -p 22
```

**ATT&CK:** [T1021.004 Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/)

#### 11. [MEDIUM] Run a baseline web vulnerability scan — port 80

*Phase: Enumeration*

A quick nikto pass surfaces dangerous defaults, outdated components and known-vulnerable paths to triage by hand.

```bash
nikto -h http://10.10.10.5:80
```

**ATT&CK:** [T1595.002 Active Scanning: Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/), [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

#### 12. [MEDIUM] Run a baseline web vulnerability scan — port 443

*Phase: Enumeration*

A quick nikto pass surfaces dangerous defaults, outdated components and known-vulnerable paths to triage by hand.

```bash
nikto -h https://10.10.10.5:443
```

**ATT&CK:** [T1595.002 Active Scanning: Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/), [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

#### 13. [MEDIUM] Enumerate RDP security settings and CVE exposure — port 3389

*Phase: Enumeration*

NLA status and patch level matter; BlueKeep (CVE-2019-0708) is wormable RCE on old Windows. With creds, RDP is lateral movement.

```bash
nmap -p 3389 --script rdp-ntlm-info,rdp-enum-encryption 10.10.10.5
xfreerdp /v:10.10.10.5 /u:<user> /p:<pass> +clipboard
```

**ATT&CK:** [T1021.001 Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)

**References:** CVE-2019-0708 (BlueKeep)

#### 14. [MEDIUM] Search for known exploits in OpenSSH 8.2p1 — port 22

*Phase: Initial Access*

Service detection pinned an exact product and version, which maps directly to public CVEs and PoCs. Confirm the version, then check the exploit databases before assuming it is vulnerable.

```bash
searchsploit OpenSSH 8.2p1
# also check NVD / Exploit-DB for: OpenSSH 8.2p1
```

**ATT&CK:** [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

#### 15. [MEDIUM] Search for known exploits in Apache httpd 2.4.41 — port 80

*Phase: Initial Access*

Service detection pinned an exact product and version, which maps directly to public CVEs and PoCs. Confirm the version, then check the exploit databases before assuming it is vulnerable.

```bash
searchsploit Apache httpd 2.4.41
# also check NVD / Exploit-DB for: Apache httpd 2.4.41
```

**ATT&CK:** [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

#### 16. [MEDIUM] Search for known exploits in Apache httpd 2.4.41 — port 443

*Phase: Initial Access*

Service detection pinned an exact product and version, which maps directly to public CVEs and PoCs. Confirm the version, then check the exploit databases before assuming it is vulnerable.

```bash
searchsploit Apache httpd 2.4.41
# also check NVD / Exploit-DB for: Apache httpd 2.4.41
```

**ATT&CK:** [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

#### 17. [LOW] Scan top UDP ports

*Phase: Reconnaissance*

UDP services (SNMP, DNS, TFTP, IKE, NFS) are easy to forget and often less hardened than their TCP neighbours.

```bash
sudo nmap -sU --top-ports 50 -T4 10.10.10.5
```

**ATT&CK:** [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/)

#### 18. [LOW] Password-guess only with discovered/known credentials — port 22

*Phase: Credential Access*

If you have harvested usernames or a credential set, a controlled guess is in scope; avoid blind internet brute force.

```bash
hydra -L users.txt -P pass.txt ssh://10.10.10.5:22 -t 4 -f
```

**ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/), [T1021.004 Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/)

## MITRE ATT&CK techniques referenced

- [T1018](https://attack.mitre.org/techniques/T1018/) — Remote System Discovery
- [T1021.001](https://attack.mitre.org/techniques/T1021/001/) — Remote Services: Remote Desktop Protocol
- [T1021.004](https://attack.mitre.org/techniques/T1021/004/) — Remote Services: SSH
- [T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery
- [T1087.002](https://attack.mitre.org/techniques/T1087/002/) — Account Discovery: Domain Account
- [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — Brute Force: Password Guessing
- [T1135](https://attack.mitre.org/techniques/T1135/) — Network Share Discovery
- [T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services
- [T1558.003](https://attack.mitre.org/techniques/T1558/003/) — Steal or Forge Kerberos Tickets: Kerberoasting
- [T1558.004](https://attack.mitre.org/techniques/T1558/004/) — Steal or Forge Kerberos Tickets: AS-REP Roasting
- [T1595.001](https://attack.mitre.org/techniques/T1595/001/) — Active Scanning: Scanning IP Blocks
- [T1595.002](https://attack.mitre.org/techniques/T1595/002/) — Active Scanning: Vulnerability Scanning
- [T1595.003](https://attack.mitre.org/techniques/T1595/003/) — Active Scanning: Wordlist Scanning
