# Memory Forensics Investigation: Meterpreter Compromise of a Domain Controller and Workstation

[![Volatility 3](https://img.shields.io/badge/Volatility-3%20(2.28.2)-1F6FEB)](https://github.com/volatilityfoundation/volatility3)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C8102E)](https://attack.mitre.org)
[![KQL](https://img.shields.io/badge/KQL-hunting%20queries-0078D4)](#10-detection-opportunities)
[![Sigma](https://img.shields.io/badge/Sigma-rule-555555)](#10-detection-opportunities)

Memory forensic examination of two Windows hosts from a simulated Active Directory intrusion:
a Windows Server 2012 R2 domain controller and a Windows 10 workstation. The report covers
evidence verification, process, network and registry analysis, offline decoding of a fileless
PowerShell stager, identification of injected Meterpreter components, a reconstructed timeline,
indicators of compromise, ATT&CK mapping, detections and recommendations.

> **Training data, not a real victim.** The memory images are from *Case 001: The Stolen
> Szechuan Sauce* by James Smith, [DFIR Madness](https://dfirmadness.com/the-stolen-szechuan-sauce/),
> used with credit as the author permits. All findings below were derived from the two memory
> images only, and every step can be reproduced with the scripts in this repository (section 5).

## Document control

| | |
|---|---|
| **Case reference** | MF-2026-001 |
| **Examiner** | Emmanuel Atwam |
| **Date of examination** | 22 December 2026 |
| **Report version** | 1.1 (revision history below) |
| **Evidence** | 2 physical memory images (section 3) |
| **Time zone** | Times are UTC as recorded by the hosts. The hosts' clocks run **1 hour ahead of true UTC** (section 5.9); the timeline gives both. |

**Revision history**

| Version | Date | Change |
|---|---|---|
| 1.0 | 22 Dec 2026 | First publication |
| 1.1 | 22 Dec 2026 | Post-publication review: every script was re-run from scratch against the same images: all 26 triage outputs and every deep-dive output came out byte-identical (two under the new name of a renamed Volatility plugin; only the custody logs' run times differ), and every quoted value was checked again. No finding changed. Wording made precise in F3 (non-zero bytes rather than "resident"), F5 (offset of the instruction that loads the address) and recommendation 4 (which clock); detection rules marked as not tested against live telemetry, with the Sigma rule validated by pySigma; two points updated with evidence from the companion network report, marked as such |

## Contents

1. [Executive summary](#1-executive-summary)
2. [Scope and questions](#2-scope-and-questions)
3. [Evidence](#3-evidence)
4. [Tools and environment](#4-tools-and-environment)
5. [Methodology](#5-methodology)
6. [Findings](#6-findings)
7. [Timeline](#7-timeline)
8. [Indicators of compromise](#8-indicators-of-compromise)
9. [MITRE ATT&CK mapping](#9-mitre-attck-mapping)
10. [Detection opportunities](#10-detection-opportunities)
11. [Recommendations](#11-recommendations)
12. [Limitations](#12-limitations)
13. [Conclusion](#13-conclusion)
14. [Validation against the published answers](#14-validation-against-the-published-answers)

## 1. Executive summary

Both hosts were compromised. An adversary holding the domain's built-in **Administrator**
account used **Remote Desktop** sessions to run a malicious executable, `coreupdater.exe`, on
the domain controller (CITADEL-DC01) and on the workstation (DESKTOP-SDN1RPT). On the domain
controller the executable connected to **203.78.103.109 on TCP port 443**.

The adversary installed two persistence mechanisms on the domain controller:

- a Windows service named `coreupdater`, set to start automatically as LocalSystem;
- a registry Run value named `coreupdate` that, at every logon, starts hidden PowerShell and
  executes an encoded payload stored in the registry. Decoded offline, that payload is 449 bytes
  of shellcode that connects back to the same address, 203.78.103.109:443.

**Meterpreter**, the post-exploitation agent of the Metasploit framework, was found injected into
the Print Spooler service (`spoolsv.exe`) on both hosts and into a PowerShell process on the
workstation. The components present give the adversary file system access, process control,
privilege escalation to SYSTEM and the ability to alter file timestamps. A domain controller
under this level of control means every credential in the domain should be treated as
compromised.

Raw memory also holds the delivery infrastructure: the domain controller contains the download
address `http://194.61.24.102/coreupdater.exe`, the workstation's browser history shows the
Administrator visiting `http://194.61.24.102/`, and the domain controller holds 377 distinct
connection strings from 194.61.24.102, consistent with repeated inbound connection attempts.

The memory images do not show, on their own, how the Administrator password was obtained, and do
not show whether files were copied out of the network. Section 12 lists what would close those
gaps. Section 14 compares these findings with the dataset author's published answers: every
memory finding agrees with them.

## 2. Scope and questions

The examination was limited to the two memory images. Disk images, network captures and event
logs from the same case were out of scope. The questions were:

1. Is there evidence of compromise on either host?
2. Which processes are malicious, and how were they started?
3. Which account and logon type did the adversary use?
4. What remote infrastructure did the malware communicate with?
5. Did the adversary establish persistence?
6. What capabilities did the adversary have on each host?
7. Is there evidence of access to sensitive data?

## 3. Evidence

| Item | Host | Role | Source archive (SHA-256) | Image file |
|---|---|---|---|---|
| E1 | CITADEL-DC01 | Domain controller | `DC01-memory.zip` `86658d85d8254e8d30dccc4f50d9c2a8b550a101d2e78a6d932316849e37ad80` | `citadeldc01.mem` |
| E2 | DESKTOP-SDN1RPT | Workstation | `DESKTOP-SDN1RPT-memory.zip` `fce1bdd584cd52d7830f7f9a209e960ca151ce174ebdef3fad03205ab7e33d01` | `DESKTOP-SDN1RPT.mem` |

| Item | Size (bytes) | SHA-256 | MD5 |
|---|---|---|---|
| E1 | 2,147,483,648 | `8079a7459b1739caf7d4fbf6dde5eb0ae7a9d24dbde657debf4d5202c8dc6b62` | `0623f97fc80c12aa508ed9926b2ec04e` |
| E2 | 2,147,483,648 | `ac6ee0e8c273103b94d776f54192d2c6acf8303aabbd6a199254030c69f667c3` | `2d12b71fda9060803dc09da907ecc352` |

System identification from `windows.info`:

| Item | Operating system | Build | Product type | Processors | Capture time (UTC) | IP address (from netscan) |
|---|---|---|---|---|---|---|
| E1 | Windows Server 2012 R2 (NT 6.3) | 9600 | LanManNt (domain controller) | 2 | 2020-09-19 04:39:59 | 10.42.85.10 |
| E2 | Windows 10 (NT 10.0) | 19041 | WinNt (workstation) | 2 | 2020-09-19 05:10:39 | 10.42.85.115 |

**Integrity.** Each image was hashed before and after analysis, and the hashes match, so the
examination did not alter the evidence. Custody logs: [E1](evidence/custody-log-dc.txt),
[E2](evidence/custody-log-desktop.txt). The images were also set to read-only at file system
level before analysis began.

## 4. Tools and environment

| Tool | Version | Purpose |
|---|---|---|
| Volatility 3 | 2.28.2 | Memory analysis |
| Python | 3.12.3 | Volatility runtime, offline decoding ([`decode_stager.py`](scripts/decode_stager.py)) |
| GNU coreutils `sha256sum`, `md5sum` | system | Hashing |
| Bash | system | [`triage.sh`](scripts/triage.sh), [`deep-dive.sh`](scripts/deep-dive.sh) |
| Analysis host | Ubuntu on WSL2, Linux 6.6 x86_64 | |

Volatility downloads Windows kernel symbol files from the Microsoft symbol server the first time
it analyses each image, so the first run needs internet access.

## 5. Methodology

This section lists every step taken, in order, so that another examiner can reproduce the results
and obtain the same hashes. Commands assume the repository root as the working directory.

### 5.1 Acquire the dataset

```bash
mkdir -p ~/case001/dl && cd ~/case001/dl
curl -fLO https://dfirmadness.com/case001/DC01-memory.zip
curl -fLO https://dfirmadness.com/case001/DESKTOP-SDN1RPT-memory.zip
sha256sum *.zip     # compare with the archive hashes in section 3
```

### 5.2 Extract, protect and hash the images

```bash
mkdir -p ~/case001/images
python3 -m zipfile -e DC01-memory.zip ~/case001/images            # or: unzip <archive> -d <dir>
python3 -m zipfile -e DESKTOP-SDN1RPT-memory.zip ~/case001/images
chmod a-w ~/case001/images/*.mem          # write-protect the evidence
sha256sum ~/case001/images/*.mem          # compare with section 3
md5sum    ~/case001/images/*.mem
```

### 5.3 Prepare the analysis environment

```bash
python3 -m venv ~/case001/venv
~/case001/venv/bin/pip install volatility3==2.28.2
export VOL=~/case001/venv/bin/vol         # the scripts use $VOL
$VOL -h | head -1                          # expect: Volatility 3 Framework 2.28.2
```

### 5.4 Run the triage on each image

[`scripts/triage.sh`](scripts/triage.sh) hashes the image, writes a custody log, and runs the
plugins below, saving each plugin's output as a separate CSV file. A plugin that fails is logged
and skipped.

```bash
scripts/triage.sh ~/case001/images/citadeldc01.mem      output/citadeldc01
scripts/triage.sh ~/case001/images/DESKTOP-SDN1RPT.mem  output/DESKTOP-SDN1RPT
```

| Order | Plugin | Question it answers |
|---|---|---|
| 1 | `windows.info` | Which OS and build, and when was memory captured? |
| 2 | `windows.pslist` | Which processes are on the active process list? |
| 3 | `windows.psscan` | Are there processes that are hidden or have exited (found by scanning memory, not by walking the list)? |
| 4 | `windows.pstree` | Is any parent and child relationship abnormal for Windows? |
| 5 | `windows.cmdline` | How was each process started? |
| 6 | `windows.netscan` | Which process holds which connection or listening port? |
| 7 | `windows.malware.malfind` | Is there executable private memory that no file on disk accounts for? |
| 8 | `windows.dlllist` | Which modules does each process load? |
| 9 | `windows.svcscan` | Which services exist, including ones installed for persistence? |
| 10 | `windows.getsids` | Which account, groups and logon type does each process run with? |
| 11 | `windows.filescan` | Which file objects are present in memory? |
| 12 | `windows.registry.hivelist` | Which registry hives are loaded? |
| 13 | `windows.registry.userassist` | Which programs did each user start through the GUI, how often and when? |

Note: the triage for this report ran on 22 December 2026 under the plugin's earlier name,
`windows.malfind`, which Volatility 2.28.2 still accepts as an alias. The scripts now use the
current name, `windows.malware.malfind`. Output is identical.

### 5.5 Review triage output against a known-good baseline

Each process was compared with how Windows normally behaves:

- `wininit.exe` starts `services.exe` and `lsass.exe`, each exactly once.
- Services, including `svchost.exe` (with `-k`) and `spoolsv.exe`, have `services.exe` as parent
  and normally start within seconds of boot.
- System binaries run from `C:\Windows\System32`, have a resolvable path and a command line.
- A process whose parent no longer exists, with no path and no command line, needs explaining.
- Workstations and domain controllers rarely hold direct connections to unknown internet hosts
  from non-browser processes.
- `PAGE_EXECUTE_READWRITE` private memory (malfind) is normal for .NET and script engines (JIT),
  so a hit is only significant when its content is code or a PE file that the process should not
  have.

The examination then compared the two hosts: the same anomaly on both hosts is unlikely to be
benign.

### 5.6 Targeted examination

[`scripts/deep-dive.sh`](scripts/deep-dive.sh) runs the commands behind findings F2 to F7 and
hashes every extracted artefact:

```bash
scripts/deep-dive.sh ~/case001/images/citadeldc01.mem ~/case001/images/DESKTOP-SDN1RPT.mem
```

| Step | Command (simplified) | Purpose |
|---|---|---|
| a | `windows.registry.printkey --key 'ControlSet001\Services\coreupdater'` (E1) | Read the service configuration and its last write time |
| b | `windows.registry.printkey --key 'Microsoft\Windows\CurrentVersion\Run'` (E1) | Read machine-wide Run values |
| c | `windows.registry.printkey --key '9sEoCawv'` (E1), JSON output | Read the registry value the Run entry loads its payload from |
| d | `python3 -I scripts/decode_stager.py ... 45SVAG2o ...` | Decode the payload offline (section 5.7) |
| e | `windows.malware.malfind --pid 3724 --dump` (E1), `--pid 3316 2188 --dump` (E2) | Extract the injected memory regions |
| f | `windows.dumpfiles --physaddr 0x2082ff20` (E1) | Extract the cached image of `coreupdater.exe` |
| g | `windows.registry.printkey --key '...\ProfileList\<SID ending -1106>'` (E2) | Map the workstation user's SID to a profile |

### 5.7 Decode the registry-stored stager without executing it

[`scripts/decode_stager.py`](scripts/decode_stager.py) performs only decoding, never execution:

1. Base64 decode the registry value and read it as UTF-16LE text (stage 1 PowerShell).
2. Extract the inner Base64 string from stage 1, Base64 decode it and decompress it with gzip
   (stage 2 PowerShell).
3. Extract the Base64 shellcode from stage 2 and decode it (stage 3, raw bytes).
4. Search the shellcode for the `sockaddr_in` structure loaded with `mov r12, imm64`
   (bytes `49 BC 02 00`), and read the port and IPv4 address that follow.

Run Python with `-I` (isolated mode) because the input comes from evidence.

### 5.8 Identify the injected code

The extracted regions were searched for printable ASCII and UTF-16LE strings of six characters
or more, and the results were compared with known component and command names:

```bash
cd output/deep-dive
for f in dc-malfind/*.dmp desk-malfind/*.dmp; do
  echo "== $f"
  { strings -a -n 6 "$f"; strings -a -n 6 -e l "$f"; } \
    | grep -E 'ReflectiveLoader|core_|stdapi_|priv_|ext_server|metsrv' | sort -u | head -20
done
```

### 5.9 Time handling and confidence

All timestamps in the findings are as recorded in memory, in UTC. Memory alone cannot prove a
clock is wrong. The dataset's author states that the virtual machines' time zone was set to UTC-7
while the site is at UTC-6, which makes the UTC the hosts record **1 hour ahead of true UTC**. Two
memory artefacts agree with the author's independently timed events to the second or minute
after subtracting one hour (service key 03:27:49 against the author's 02:27:49 install; workstation
`coreupdater.exe` at 03:40:49 against the author's 02:40 download), so the correction is applied
in the timeline (section 7) as a second column. Findings carry one of three confidence levels:

| Level | Meaning |
|---|---|
| **High** | Supported by two or more independent artefacts, or by one artefact that admits no benign reading |
| **Medium** | Supported by one artefact, or by several that are consistent but circumstantial |
| **Low** | A plausible reading that the memory images alone cannot confirm |

### 5.10 Search raw memory for strings the plugins do not reach

Structured plugins only parse known data structures. Browser history, cached URLs and freed
buffers survive as plain text, mostly UTF-16LE. [`scripts/raw-search.sh`](scripts/raw-search.sh)
searches the whole image for a literal string in ASCII and UTF-16LE and prints each distinct match
with its context and count:

```bash
scripts/raw-search.sh ~/case001/images/citadeldc01.mem     "194.61.24.102/coreupdater"
scripts/raw-search.sh ~/case001/images/DESKTOP-SDN1RPT.mem "Visited: Administrator@http://194.61.24.102"
# distinct source ports seen with the address on E1:
LC_ALL=C grep -a -o -P '1\x009\x004\x00\.\x006\x001\x00\.\x002\x004\x00\.\x001\x000\x002\x00:\x00(?:[0-9]\x00){2,5}' \
  ~/case001/images/citadeldc01.mem | tr -d '\0' | sort -u | wc -l
```

The search term 194.61.24.102 came from the published answers (section 5.11); the strings it
found are in the images and are reported as memory evidence in F9.

### 5.11 Validation

The findings in F1 to F8 were derived from the memory images before the dataset author's published
answers were read. The answers were then compared with the report (section 14). The one search
prompted by the answers (5.10) is reported separately as F9 so that the order of work is clear.

## 6. Findings

### F1. `coreupdater.exe` ran on both hosts and connected to 203.78.103.109:443 (High)

`windows.psscan` recovered a process named `coreupdater.exe` on each host. Both had exited before
capture, their parent processes no longer exist, and neither has a path or command line in
memory, which is why they are absent from the live process list but present in the scan.

```
Host  PID   PPID  Session  Name             Created (UTC)        Exited (UTC)
E1    3644  2244  2        coreupdater.ex   2020-09-19 03:56:37  2020-09-19 03:56:52
E2    8324  4008  3        coreupdater.ex   2020-09-19 03:40:49  2020-09-19 03:43:10
```

On the domain controller `windows.netscan` attributes a connection to it:

```
Proto  Local                  Foreign                State        PID   Owner
TCPv4  10.42.85.10:62613      203.78.103.109:443     ESTABLISHED  3644  coreupdater.ex
```

The workstation holds two connections to the same address and port. Volatility could not
resolve their owning process, most likely because the structures that link them to a process
had already been freed:

```
TCPv4  10.42.85.115:50875     203.78.103.109:443     ESTABLISHED  -     -
TCPv4  10.42.85.115:50972     203.78.103.109:443     ESTABLISHED  -     -
```

A domain controller and a workstation contacting the same external address, from a binary with
the same name, is not benign. The connection record on E1 survived after the process exited,
which happens when the kernel has not yet released the socket.

Evidence: [process excerpts E1](evidence/pstree-citadeldc01.txt),
[E2](evidence/pstree-DESKTOP-SDN1RPT.txt); [netscan E1](evidence/netscan-citadeldc01.txt),
[E2](evidence/netscan-DESKTOP-SDN1RPT.txt).

### F2. The adversary used the domain Administrator account over Remote Desktop (High)

`windows.getsids` shows that `coreupdater.exe` ran on both hosts as the built-in domain
Administrator (relative ID 500), with full domain privileges and the **Remote Interactive Logon**
SID, which Windows assigns to Remote Desktop sessions:

```
PID   Process         SID                                             Name
3644  coreupdater.ex  S-1-5-21-2232410529-1445159330-2725690660-500   Administrator
3644  coreupdater.ex  S-1-5-14                                        Remote Interactive Logon
3644  coreupdater.ex  S-1-5-21-...-512 / -519                         Domain Admins / Enterprise Admins
3644  coreupdater.ex  S-1-16-12288                                    High Mandatory Level
8324  coreupdater.ex  (same account, same logon type, same groups on E2)
```

On E1, UserAssist in the Administrator's profile records that `coreupdater.exe` was started from
the GUI three times, most recently at 03:56:37, the same second the process was created:

```
Value                                   Count  Last run (UTC)
%windir%\system32\coreupdater.exe       3      2020-09-19 03:56:37
```

On E2, the process ran in session 3. A Microsoft Edge process ran in the same session from 03:36:40
to 03:44:52, and `coreupdater.exe` started inside that window, at 03:40:49. This is consistent with
the adversary downloading the binary with the browser and running it in the same Remote Desktop
session, but memory alone does not prove where the file came from.

Evidence: [getsids E1](evidence/getsids-citadeldc01.txt), [E2](evidence/getsids-DESKTOP-SDN1RPT.txt);
[UserAssist E1](evidence/userassist-dc.txt).

### F3. `coreupdater.exe` is in System32 and installed as an auto-start service (High)

`windows.svcscan` lists a service named `coreupdater` on both hosts, set to `SERVICE_AUTO_START`
and stopped at capture. On E1 the service registry key gives its full configuration. Registry timestamps belong to
the key, not to individual values, so 03:27:49 is when the key was last written, which is
consistent with the time the service was created:

```
Key last write (UTC)    Value             Data
2020-09-19 03:27:49     ImagePath         C:\Windows\System32\coreupdater.exe
2020-09-19 03:27:49     Start             2 (automatic)
2020-09-19 03:27:49     DelayedAutostart  1
2020-09-19 03:27:49     ObjectName        LocalSystem
2020-09-19 03:27:49     Type              16 (own process)
```

The name imitates a legitimate update component and the binary sits among Windows system files,
which is masquerading. On E2 the service entry exists but its binary path was not resident in
memory.

`windows.filescan` on E1 also recovered file objects for the binary, including one whose name ends
in `.partial`. That suffix is consistent with a browser download in progress, but the recovered
names are partly garbled (`coreupdater.exereupdater.exe`), most likely because Volatility read a
reused name buffer, so this point is medium confidence.

The copy of the binary cached in memory was extracted (`windows.dumpfiles`), but only 858 of the
10,240 bytes in the extracted image are non-zero: Volatility fills pages that were not in memory
with zeros, so most of the file was not resident. Its hash does not identify the file and is not
used as an indicator. *Update (v1.1):* the complete file was later recovered from the network
capture in the companion report, [Network-Forensics-Investigation](https://github.com/EW-TechSec/Network-Forensics-Investigation): 7,168 bytes, SHA-256
`10f3b92002bb98467334161cf85d0b1730851f9256f83c27db125e9a0c1cfda6`.

Evidence: [svcscan](evidence/svcscan.txt), [service registry key E1](evidence/registry-dc-service.txt),
[filescan E1](evidence/filescan-dc.txt).

### F4. A fileless PowerShell stager persists in the registry of the domain controller (High)

The machine-wide Run key on E1 holds a value named `coreupdate`. The Run key was last written at
03:30:01, two minutes after the service key. That timestamp is shared by every value in the key
(the two VMware entries show the same time), so it dates the most recent change to the key, which
is consistent with, but does not by itself prove, the moment `coreupdate` was added:

```
coreupdate = %COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0;
  iex([System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String(
  (Get-Item 'HKLM:Software\9sEoCawv').GetValue('45SVAG2o'))))"
```

At every logon, this starts a hidden PowerShell window that reads the value `45SVAG2o` from the
randomly named key `HKLM\Software\9sEoCawv`, decodes it from Base64 and executes it. The payload
is never written to disk as a file. Random key and value names with this exact launcher pattern
are consistent with Metasploit's registry persistence module.

Evidence: [Run key E1](evidence/registry-dc-run.txt).

### F5. The stager decodes to shellcode that connects to 203.78.103.109:443 (High)

The value `45SVAG2o` (6,566 characters; its key, `HKLM\Software\9sEoCawv`, was last written at 03:30:01) was decoded offline in three stages
(section 5.7):

| Stage | Content | Size |
|---|---|---|
| 1 | PowerShell that starts a hidden 64-bit PowerShell and passes it a gzip-compressed, Base64-encoded script | 2,461 characters |
| 2 | PowerShell that resolves `VirtualAlloc`, `CreateThread` and `WaitForSingleObject` through reflection, allocates executable memory (`0x3000`, `0x40`) and runs a shellcode buffer | 2,762 characters |
| 3 | x64 shellcode | 449 bytes |

```
stage 3 (shellcode):    449 bytes, sha256 3019b358522d0ae32ee0a4fc1d4906e2dd8c771f814bbbded5f19840f4804ad4
first 16 bytes:         fc 48 83 e4 f0 e8 cc 00 00 00 41 51 41 50 52 51
connect target:         203.78.103.109:443 (sockaddr_in loaded by mov r12 at offset 240)
```

The opening bytes match the API-resolution routine used by Metasploit's x64 payloads, and the
stage 2 loader is a known Metasploit PowerShell pattern. The link to Meterpreter specifically
rests on F6, not on the shellcode alone. The connect address matches the connection held by `coreupdater.exe` in F1, which ties the
persistence on E1 to the same adversary infrastructure.

Evidence: [stage 1 excerpt](evidence/stager-stage1-excerpt.txt). The decoded stages are produced
locally by the script and are not published in this repository.

### F6. Meterpreter is injected into `spoolsv.exe` on both hosts and into PowerShell on the workstation (High)

`windows.malware.malfind` flagged private, `PAGE_EXECUTE_READWRITE` regions in three processes:

```
Host  PID   Process         Region                           Notes      First bytes
E1    3724  spoolsv.exe     0x4afbf20000-0x4afbf51fff         code       fc 48 89 ce 48 81 ec 00 20 00 00 48 83 e4 f0 e8
E1    3724  spoolsv.exe     0x4afc070000-0x4afc0a8fff         MZ header  4d 5a 41 52 55 48 89 e5 48 83 ec 20 48 83 e4 f0
E1    3724  spoolsv.exe     0x4afc1f0000-0x4afc25afff         MZ header  4d 5a 90 00 03 00 ...
E1    3724  spoolsv.exe     0x4afc260000-0x4afc283fff         MZ header  4d 5a 90 00 03 00 ...
E2    2188  spoolsv.exe     0x1840000-0x1863fff               MZ header  4d 5a 90 00 03 00 ...
E2    3316  powershell.exe  0x10c6c070000-0x10c6c093fff       MZ header  4d 5a 90 00 03 00 ...
E2    3316  powershell.exe  0x10c6bfc0000-0x10c6bff8fff       (paged out at the start)
E2    3316  powershell.exe  0x10c6c000000-0x10c6c06afff       (paged out at the start)
```

The Print Spooler has no reason to hold PE files in private executable memory. The region
starting `4d 5a 41 52 55 48 89 e5` ("MZARUH") is a PE header that is also valid x64 code: the
signature of a **reflective DLL loader**, which lets a DLL load itself from memory without the
Windows loader. Every region with an MZ header, and the shellcode region on E1, contains the string
`ReflectiveLoader`, the export name reflective DLLs use. Two further regions in E2 PID 3316
(starting `0x7df4f5a8` and `0x7df4f5a9`) contained no identifying strings and are not relied on;
private executable memory of that kind is normal for PowerShell's .NET JIT compiler.

String analysis of the extracted regions (section 5.8) identifies the components:

| Strings found | Component | Capability | Found in |
|---|---|---|---|
| `core_migrate`, `core_channel_*`, `core_loadlib`, `core_negotiate_tlv_encryption`, `core_pivot_add` | Meterpreter core (metsrv) | Session control, encrypted channel, moving into other processes, pivoting | E1 PID 3724, E2 PID 3316 |
| `ext_server_stdapi.x64.dll`, `stdapi_fs_ls`, `stdapi_fs_file_copy`, `stdapi_fs_delete_file`, `stdapi_fs_search`, ... | Meterpreter `stdapi` extension | Browse, search, copy and delete files; process and network commands | E1 PID 3724, E2 PID 3316 |
| `ext_server_priv.x64.dll`, `priv_elevate_getsystem`, `priv_fs_set_file_mace`, `lsass.exe` | Meterpreter `priv` extension | Escalate to SYSTEM; read and **change file timestamps (timestomping)** | E1 PID 3724, E2 PID 2188, E2 PID 3316 |
| `metsrv`, `WinHttpOpen`, `HttpSendRequestW`, `SeDebugPrivilege`, `ReflectiveLoader` | Meterpreter server DLL, loader and transport code | Network transport, debug privilege | E1 PID 3724 |

Three of the regions are exactly the same size on both hosts (0x6b000, 0x39000 and 0x24000 bytes),
in E1 `spoolsv.exe` and in E2 `powershell.exe`, which indicates the same payload was loaded on
both hosts.

On E1 `spoolsv.exe` (PID 3724) started at 03:29:40, more than two hours after boot and between the
last writes of the service key and the Run key (F3, F4). A Print Spooler starting that late
means the service was started or restarted after boot. Combined with the injected code, this is consistent with the adversary migrating the
Meterpreter session into a SYSTEM service process. On E2 `spoolsv.exe` (PID 2188) has been running
since boot, so the adversary injected into the existing process. The listening ports held by both
spoolers (62475 on E1, 49669 on E2) are in the dynamic RPC range and are not by themselves
indicators.

Evidence: [malfind E1](evidence/malfind-citadeldc01.txt), [E2](evidence/malfind-DESKTOP-SDN1RPT.txt);
[hashes of the extracted regions](evidence/extracted-sha256.txt).

### F7. On the workstation, Meterpreter started at user logon (Medium)

User `ricksanchez` (domain SID ending `-1106`, resolved through the ProfileList registry key to
`C:\Users\ricksanchez`, member of Domain Admins) logged on at the console at 05:08:16. Twenty-one
seconds later a PowerShell process started whose parent no longer exists, and it immediately
started a second PowerShell:

```
PID   PPID  Session  Name             Created (UTC)        Exited (UTC)
5204  6456  2        userinit.exe     2020-09-19 05:08:16  2020-09-19 05:08:42
5896  5204  2        explorer.exe     2020-09-19 05:08:16  N/A
508   1380  2        powershell.exe   2020-09-19 05:08:37  2020-09-19 05:08:43
3316  508   2        powershell.exe   2020-09-19 05:08:43  N/A
```

PowerShell PID 3316 holds the Meterpreter core, `stdapi` and `priv` components (F6). A hidden
PowerShell that starts unprompted at logon and loads Meterpreter matches the behaviour of the
Run key found on E1 (F4). The workstation's Run key values were not resident in memory, so the
exact trigger on E2 is not confirmed. The responder then started FTK Imager at 05:09:56 in the
same session, so this Meterpreter session appears to have been live while the workstation's
memory was being captured.

Evidence: [process excerpt E2](evidence/pstree-DESKTOP-SDN1RPT.txt),
[getsids E2](evidence/getsids-DESKTOP-SDN1RPT.txt).

### F8. Sensitive files were open on the domain controller, but access cannot be attributed (Low)

`windows.filescan` on E1 recovered file objects for the file share that the client asked about:

```
\FileShare\Secret\Szechuan Sauce.txt
\FileShare\Secret\Beth_Secret.txt
\FileShare\Secret\SECRET_beth.txt
\FileShare\Secret\NoJerry.txt
\Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent\Secret.lnk
```

These files were opened at some point since boot, and the shortcut shows the Administrator
account opened the `Secret` folder or a file in it through Explorer. However, the responder's own
session on E1 (Explorer PID 3472, started 04:36:03, used to launch FTK Imager) also ran as
Administrator, and memory does not record when the shortcut was created. Whether the adversary
read or copied these files must be decided from the disk image (shortcut and file timestamps,
`$MFT`) and the network capture.

Evidence: [filescan E1](evidence/filescan-dc.txt).

### F9. The delivery server 194.61.24.102 is in raw memory on both hosts (High for the URL, Medium for the connections)

A raw string search (section 5.10) found:

| Host | String (UTF-16LE) | Occurrences | Reading |
|---|---|---|---|
| E1 | `http://194.61.24.102/coreupdater.exe` | 13 | The address `coreupdater.exe` was downloaded from over plain HTTP. Together with the `.partial` file object (F3), consistent with a browser download |
| E2 | `Visited: Administrator@http://194.61.24.102/` | 4 | A browser history record: the Administrator account visited the same server on the workstation |
| E1 | `194.61.24.102:<port>` | 377 distinct ports (39344 to 40240) | Hundreds of separate connections from the same address, consistent with repeated inbound connection attempts such as password guessing |

The URL and the history record admit no benign reading on these hosts. The source-port strings
have no readable context around them, so memory shows that hundreds of connections came from
194.61.24.102 but not which service they targeted; the dataset author's network capture shows
they were a Remote Desktop brute force (section 14).

Evidence: [URL on E1](evidence/raw-search-dc-url.txt),
[history on E2](evidence/raw-search-desktop-history.txt),
[source ports on E1](evidence/raw-search-dc-source-ports.txt).

## 7. Timeline

All times on 19 September 2020. **Recorded** is UTC as the hosts recorded it; **Corrected** is true
UTC after subtracting the hosts' 1-hour clock error (section 5.9). Local time is UTC-6.

| Recorded | Corrected | Host | Source | Event |
|---|---|---|---|---|
| 01:22:38 | 00:22:38 | E1 | psscan | Domain controller boots |
| 01:24:07 | 00:24:07 | E2 | psscan | Workstation boots; `spoolsv.exe` PID 2188 starts at 01:24:09 (recorded) |
| 03:16:05 | 02:16:05 | E2 | psscan | Edge runs in session 1 until 03:17:00 (recorded) |
| 03:17:00 | 02:17:00 | E2 | psscan | New interactive session 2 created (`winlogon.exe` PID 6456) |
| **03:27:49** | **02:27:49** | E1 | service key last write | Service key `coreupdater` last written (consistent with service creation): `C:\Windows\System32\coreupdater.exe`, auto-start, LocalSystem |
| **03:29:40** | **02:29:40** | E1 | psscan | `spoolsv.exe` PID 3724 starts, more than two hours after boot; later found holding Meterpreter |
| **03:30:01** | **02:30:01** | E1 | key last writes | Run key (holding `coreupdate`) and `HKLM\Software\9sEoCawv` (holding the payload) last written |
| 03:36:40 | 02:36:40 | E2 | psscan | Edge starts in Remote Desktop session 3 (runs until 03:44:52 recorded) |
| **03:40:49** | **02:40:49** | E2 | psscan, getsids | `coreupdater.exe` PID 8324 runs as domain Administrator over RDP, session 3, until 03:43:10 (recorded) |
| **03:56:37** | **02:56:37** | E1 | psscan, getsids, UserAssist | `coreupdater.exe` PID 3644 runs as domain Administrator over RDP (third GUI launch), until 03:56:52 (recorded); connection to 203.78.103.109:443 |
| 04:36:03 | 03:36:03 | E1 | psscan | Responder logs on at the console (Explorer PID 3472) |
| 04:37:04 | 03:37:04 | E1 | psscan | Responder starts FTK Imager |
| 04:39:59 | 03:39:59 | E1 | windows.info | Domain controller memory captured |
| 05:08:16 | 04:08:16 | E2 | psscan, ProfileList | User `ricksanchez` logs on at the console |
| **05:08:37** | **04:08:37** | E2 | psscan | PowerShell PID 508 starts with no surviving parent, then PID 3316 at 05:08:43 recorded (Meterpreter) |
| 05:09:56 | 04:09:56 | E2 | psscan | Responder starts FTK Imager |
| 05:10:39 | 04:10:39 | E2 | windows.info | Workstation memory captured |

On E1 the service key was last written at 03:27:49, before the only `coreupdater.exe` launch whose
time survives in memory (03:56:37). UserAssist counts three GUI launches on E1 but records only the
most recent, so the two earlier launches happened before 03:56:37 at times memory does not show.

## 8. Indicators of compromise

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| URL | `http://194.61.24.102/coreupdater.exe` | Delivery of the malware (E1 memory, F9) | High |
| IPv4 | `194.61.24.102` | Delivery server; source of hundreds of inbound connections to E1 (F9) | High |
| IPv4:port | `203.78.103.109:443` | C2 for `coreupdater.exe` (E1), connections from E2, connect address in the decoded stager | High |
| File path | `C:\Windows\System32\coreupdater.exe` | Malicious binary (both hosts) | High |
| Service | `coreupdater` (auto-start, delayed, LocalSystem) | Persistence (both hosts) | High |
| Registry value | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\coreupdate` | Persistence launcher (E1) | High |
| Registry value | `HKLM\Software\9sEoCawv\45SVAG2o` | Encoded PowerShell stager (E1) | High |
| SHA-256 | `3019b358522d0ae32ee0a4fc1d4906e2dd8c771f814bbbded5f19840f4804ad4` | Decoded 449-byte stage 3 shellcode | High |
| Behaviour | `spoolsv.exe` with private RWX regions holding a PE that exports `ReflectiveLoader` | Meterpreter injection | High |
| Account | Domain `Administrator` (RID 500) in Remote Interactive sessions | Account used by the adversary | High |

The hashes of the injected memory regions are listed in
[extracted-sha256.txt](evidence/extracted-sha256.txt) for reproducibility, but they are not
portable indicators, because memory regions contain addresses and data specific to each process.

## 9. MITRE ATT&CK mapping

| Tactic | Technique | ID | Evidence | Confidence |
|---|---|---|---|---|
| Initial Access, Lateral Movement | Remote Services: Remote Desktop Protocol | T1021.001 | F2 | High |
| Initial Access, Persistence, Privilege Escalation | Valid Accounts: Domain Accounts | T1078.002 | F2 | High |
| Credential Access | Brute Force: Password Guessing | T1110.001 | F9 (377 connections from one address); method confirmed by the author's network capture | Medium |
| Command and Control | Ingress Tool Transfer | T1105 | F3, F9 (download URL, `.partial` file, browser history) | High |
| Persistence | Create or Modify System Process: Windows Service | T1543.003 | F3 | High |
| Defense Evasion | Masquerading: Masquerade Task or Service | T1036.004 | F3 | High |
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 | F4, F7 | High (E1), Medium (E2) |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | F4, F5, F7 | High |
| Defense Evasion | Obfuscated Files or Information: Fileless Storage | T1027.011 | F4 | High |
| Defense Evasion | Deobfuscate/Decode Files or Information | T1140 | F5 | High |
| Defense Evasion, Privilege Escalation | Process Injection | T1055 | F6 | High |
| Defense Evasion | Reflective Code Loading | T1620 | F6 | High |
| Command and Control | Non-Application Layer Protocol / Non-Standard Port | T1095 / T1571 | F1, F5: TCP 443 to 203.78.103.109. *Update (v1.1):* the companion network report shows this traffic is not TLS but Meterpreter's own framing over TCP 443 | High (with the network report) |

Capabilities present but not observed in use: timestomping (T1070.006, `priv_fs_set_file_mace`)
and privilege escalation to SYSTEM (`priv_elevate_getsystem`). The case notes list a timestomped
file among the questions, which the disk image can confirm.

## 10. Detection opportunities

The findings translate into rules for telemetry a SOC already collects. They follow the same
format as my [SOC Automation Lab Toolkit](https://github.com/EW-TechSec/Emma-soc-automation-lab-toolkit).
None of them has been run against live telemetry, because no EDR or SIEM data exists for this
case. The Sigma rule parses with pySigma 2.0.1 and passes its 19 offline validators with no
issues (the ATT&CK tag validator, which needs a download, was not run).

**Run key that starts hidden PowerShell loading a payload from the registry (F4).**
Microsoft Defender for Endpoint / Sentinel:

```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has @"\Software\Microsoft\Windows\CurrentVersion\Run"
| where RegistryValueData has "powershell"
    and RegistryValueData has "FromBase64String"
    and RegistryValueData has_any ("-w hidden", "-windowstyle hidden", "-win hidden")
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          RegistryKey, RegistryValueName, RegistryValueData
```

**New service whose binary was written to System32 in the last day (F3).**

```kql
let newSystemBinaries = DeviceFileEvents
    | where Timestamp > ago(1d) and ActionType == "FileCreated"
    | where FolderPath startswith @"C:\Windows\System32\"
    | project DeviceId, FileName = tolower(FileName), FileCreated = Timestamp;
DeviceRegistryEvents
| where Timestamp > ago(1d) and ActionType == "RegistryValueSet"
| where RegistryKey has @"\Services\" and RegistryValueName == "ImagePath"
| extend FileName = tolower(extract(@'([^\\"]+\.exe)', 1, RegistryValueData))
| join kind=inner newSystemBinaries on DeviceId, FileName
| project Timestamp, DeviceName, RegistryKey, RegistryValueData, FileCreated
```

**Contact with the C2 address (F1, F5).**

```kql
DeviceNetworkEvents
| where RemoteIP == "203.78.103.109"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
          LocalIP, RemotePort
```

**Sigma rule for the Run key behaviour (F4), for any SIEM:**

```yaml
title: Run Key Starts Hidden PowerShell That Loads a Payload From the Registry
id: 6e6861d7-c79c-441b-9f98-a91418974042
status: experimental
description: >
  Detects a Run key value that launches hidden PowerShell which reads a Base64 payload
  from another registry value and executes it, a fileless persistence pattern used by
  Metasploit's registry persistence module.
references:
  - https://github.com/EW-TechSec/Memory-Forensics-Investigation
author: Emmanuel Atwam
date: 2026-12-22
tags:
  - attack.persistence
  - attack.t1547.001
  - attack.defense-evasion
  - attack.t1027.011
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run'
  selection_payload:
    Details|contains|all:
      - 'powershell'
      - 'FromBase64String'
      - 'Get-Item'
  selection_hidden:
    Details|contains:
      - '-w hidden'
      - '-windowstyle hidden'
      - '-win hidden'
  condition: all of selection_*
falsepositives:
  - Unlikely; legitimate software does not store executable PowerShell in the registry
level: high
```

**Memory-level detection.** EDR memory scanning or a scheduled YARA scan for PE images that
export `ReflectiveLoader` inside service processes such as `spoolsv.exe` would have caught F6
directly.

## 11. Recommendations

**Immediate containment**

1. Isolate both hosts from the network, keeping them powered on until any further memory or disk
   acquisition is complete.
2. Block 203.78.103.109 at the perimeter and search all proxy, firewall and EDR logs for earlier
   or other contact with it.
3. On every host, remove the `coreupdater` service, the `coreupdate` Run value and the
   `HKLM\Software\9sEoCawv` key, and delete `C:\Windows\System32\coreupdater.exe` after a copy
   has been preserved from the disk image. Hunt for the same artefacts across the domain.

**Credential recovery**

4. Treat the domain as fully compromised: the adversary held Domain Admin and SYSTEM on a domain
   controller. Reset the built-in Administrator and all privileged account passwords, reset the
   `krbtgt` account password twice (allowing replication between resets), and review accounts,
   group memberships and Group Policy for changes made after 02:00 UTC (true time; 03:00 as the
   hosts record it) on 19 September 2020.

**Hardening**

5. Remove direct Remote Desktop exposure. Allow RDP only through a gateway or VPN with
   multi-factor authentication, enable Network Level Authentication, and deny RDP logon for the
   built-in Administrator.
6. Use a tiered administration model: domain admin accounts log on only to domain controllers,
   and workstations use separate, unprivileged accounts. Deploy LAPS for local administrator
   passwords.
7. Block outbound internet access from domain controllers, and restrict outbound traffic from
   servers to known destinations.
8. Enable PowerShell Script Block Logging (event 4104) and Module Logging, deploy Sysmon or an
   EDR with memory scanning, and forward service creation (event 7045) and Run key changes to the
   SIEM with the rules in section 10.

**Incident response practice**

9. Acquire memory before rebooting any host. On both hosts the most important evidence (the
   injected Meterpreter, the stager key and the connections) existed only in memory.
10. Responders should not use the account under investigation. Using the Administrator account to
    run FTK Imager on E1 mixed responder activity with adversary activity (F8).

## 12. Limitations

- **One moment in time.** A memory image shows the state at capture. Processes that exited earlier
  leave partial traces at best, which is why the earlier `coreupdater.exe` launches on E1 have no
  times.
- **Initial access is only partly shown.** Memory shows valid Administrator credentials used over
  RDP and hundreds of connections from 194.61.24.102 (F9), but not which service those connections
  targeted or whether they were failed logons. Security event logs (4625, 4624 logon type 10) or
  the network capture are needed to prove a brute force. *Update (v1.1):* the companion network
  report, [Network-Forensics-Investigation](https://github.com/EW-TechSec/Network-Forensics-Investigation), shows 29,308 RDP connections from that address in just over three minutes.
- **Data theft is not shown.** File objects prove a file was opened, not by whom or whether it left
  the network (F8).
- **Partial artefacts.** The `coreupdater.exe` image in memory is mostly not resident (F3), the
  workstation's Run key values are not resident (F7), and the owners of the workstation's C2
  connections could not be resolved (F1).
- **Responder activity.** FTK Imager and Explorer sessions run by the responder as Administrator
  overlap with adversary artefacts on E1.
- **Training data.** The dataset's author states that the scenario contains deliberate
  simplifications and compressed timelines.
- **Registry timestamps are per key.** A key's last write time dates the most recent change to
  any of its values, so it cannot date a single value on its own (F3, F4, F5).
- **Clocks.** The 1-hour correction rests on the dataset author's statement, corroborated by two
  artefacts (section 5.9). Memory alone cannot establish true time.

## 13. Conclusion

Both hosts were compromised by an adversary operating as the domain Administrator over Remote
Desktop. The adversary deployed `coreupdater.exe`, which communicated with 203.78.103.109:443,
persisted on the domain controller through an auto-start service and a fileless registry stager
pointing to the same address, and ran Meterpreter inside the Print Spooler on both hosts and
inside PowerShell on the workstation, with the ability to escalate to SYSTEM and tamper with file
timestamps. The Meterpreter session on the workstation appears to have been active when its memory
was captured. The malware was delivered over HTTP from 194.61.24.102, which also made hundreds
of connections to the domain controller. Data theft cannot be established from memory alone. The next steps
are analysis of the disk images, event logs and network capture, and domain-wide credential
recovery.

## 14. Validation against the published answers

The dataset author published answers and a timeline built from the attack log, the disk images
and the network capture
([Answers to Case 001](https://dfirmadness.com/answers-to-szechuan-case-001/),
[Case 001 Memory Analysis](https://dfirmadness.com/case-001-memory-analysis/)). The comparison
below was made after F1 to F8 were written (section 5.11). Published times are true UTC; this
report's are converted with the 1-hour correction.

| Question | Published answer | This report | Result |
|---|---|---|---|
| Server OS | Windows 2012 | Windows Server 2012 R2, build 9600 (section 3) | Agrees |
| Desktop OS | Windows 10 | Windows 10, build 19041 (section 3) | Agrees |
| Breach? | Yes | Yes, both hosts | Agrees |
| Malicious process on the DC | `coreupdater`, migrated to `spoolsv.exe` | `coreupdater.exe` PID 3644; Meterpreter in `spoolsv.exe` PID 3724, consistent with migration (F1, F6) | Agrees |
| C2 address | 203.78.103.109 | 203.78.103.109:443 from `coreupdater.exe` and in the decoded stager (F1, F5) | Agrees |
| Delivery address | 194.61.24.102, Internet Explorer download over HTTP | `http://194.61.24.102/coreupdater.exe` in DC memory; history record on the workstation (F9) | Agrees |
| Malware type and availability | Meterpreter, Metasploit Framework, freely available | Meterpreter components identified by string analysis (F6) | Agrees |
| Location on disk | `C:\Windows\System32\coreupdate.exe` | `C:\Windows\System32\coreupdater.exe` (service ImagePath, UserAssist, download URL) | Agrees on location. The published file name lacks the final "r"; the author's own walkthrough and process name use `coreupdater`, so this appears to be a typo in the answers |
| Persistence | Registry and service, on both hosts | Service and Run key on E1; service on E2, Run-key trigger on E2 inferred (F3, F4, F7) | Agrees; E2 registry entry not resident in memory |
| Service install time on DC | 02:27:49 | Service key last written 02:27:49 corrected (F3) | Agrees to the second |
| Lateral movement | RDP from the DC to the desktop, same Administrator credentials, 02:35:54 | Administrator over RDP on the desktop, session 3 active from 02:36:40 corrected (F2) | Agrees. The source host of the RDP session is not visible in memory |
| Download on the desktop | 02:40 | `coreupdater.exe` runs 02:40:49 corrected, during a browser session (F2) | Agrees |
| Initial access | RDP brute force with Hydra from 194.61.24.102 | 377 connections from 194.61.24.102 to the DC (F9); service not identifiable from memory | Consistent; memory alone cannot prove the method |
| Szechuan Sauce accessed or stolen | Accessed 02:32:21; `secret.zip` exfiltrated about 02:31 | File objects present, access not attributable from memory (F8) | Not contradicted; correctly left open |
| Timestomped file | `Beth_Secret.txt` | Timestomp capability present (`priv_fs_set_file_mace`), not observed (F6, section 9) | Consistent |
| Network layout | 10.42.85.0/24; DC .10, desktop .115 | DC 10.42.85.10, desktop 10.42.85.115 (section 3) | Agrees |

**Points the published answers do not cover.** The decoding of the registry stager to its connect
address (F5), the Meterpreter components present in each process (F6) and the PowerShell
Meterpreter on the workstation starting at user logon (F7) are not addressed in the published
answers, which the author marks as not final.

**Result.** No finding in this report is contradicted by the published answers. The comparison
surfaced one correction, the 1-hour clock error, which is now applied in section 7.

## Repository contents

| Path | Content |
|---|---|
| [`scripts/triage.sh`](scripts/triage.sh) | Hashing, custody log and the 13-plugin triage (section 5.4) |
| [`scripts/deep-dive.sh`](scripts/deep-dive.sh) | Targeted examination and extraction (section 5.6) |
| [`scripts/decode_stager.py`](scripts/decode_stager.py) | Offline, non-executing decoder for the registry stager (section 5.7) |
| [`scripts/raw-search.sh`](scripts/raw-search.sh) | ASCII and UTF-16LE string search across a whole image (section 5.10) |
| [`evidence/`](evidence/) | Trimmed plugin output cited by each finding, custody logs and hashes |

Memory images, full plugin output and decoded payloads are not committed (see `.gitignore`).

## Credits

Dataset: James Smith, *Case 001: The Stolen Szechuan Sauce*, DFIR Madness,
<https://dfirmadness.com/the-stolen-szechuan-sauce/>. Memory analysis framework: the
[Volatility Foundation](https://volatilityfoundation.org/).
