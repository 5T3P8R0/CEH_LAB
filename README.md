# Consolidated Base-Image Setup Scripts

A first-cut consolidation of the whole 20-module course onto **4 base ISO images**.
Each script builds one base image that is reused across every module that needs
that operating system. Challenge/scenario text is **unchanged** — this is a
build-side consolidation only.

## The 4 base images

| Script | Base ISO | Serves |
|---|---|---|
| `setup_kali.sh` | Kali Linux | Attacker/learner box for **all 20 modules** |
| `setup_ubuntu.sh` | Ubuntu Server 22.04/24.04 | app01, db01, legacy01, victim01, M02 target |
| `setup_winserver.ps1` | Windows Server 2022 (Eval) | TB-FILES01 file server → DC (M03, M04, M05 scan target, M06) |
| `setup_win10_ws01.ps1` | Windows 10/11 (Eval) | WS01 domain workstation (M06) |

## How each one works

**Kali** — build-once. Installs the full tool superset and lays down every
module's resource folder under the learner's home. No per-module conflicts, so
everything is generated in a single run.

**Ubuntu** — one golden image, specialised per clone:
- `sudo bash setup_ubuntu.sh --build` — install the package superset + stage
  payloads. Starts no module services.
- `sudo bash setup_ubuntu.sh --activate <module> <role>` — apply exactly one
  module's config, after stopping every other module's services. This is what
  keeps the config-exclusive modules (M03 clean ports, M05 vuln versions, M12
  IDS/firewall) from polluting each other on a shared image.

**Windows Server / Windows 10** — phase-aware. Re-run after each reboot; the
script detects its state and advances: base → DC promotion → domain content +
Module 06 hardening gaps (server), and join → workstation setup (client).

## Module → role matrix (Ubuntu)

```
m02  m02target(10.10.20.10)   DNS + web + whois        (separate /24, external)
m03  app01(.10) | db01(.20)   scan targets, exact clean port lists
m04  app01(.10)               SMB/SNMP/NFS/SMTP/NTP enumeration
m05  legacy01(.40)            deliberately-vulnerable web + banners
m08  victim01(.66)            cleartext traffic generator
m09  app01(.10) | victim01    mail relay + portal / mail auto-agent
m10  app01(.10)               weakened DoS baseline
m11  app01(.10)               insecure session portal :8080
m12  app01(.10)               Suricata IDS + iptables + traps
m13  legacy01(.40)            LegacyStack web :80
m14  app01(.10)               vulnerable web app :8088
m15  app01(.10)               SQLi vendor portal :8090
m18  app01(.10)               IoT :2323 + PLC/Modbus :502
m19  app01(.10)               mock cloud S3/SSRF/IMDS
```

Modules 01, 07, 16, 17, 20 are Kali-only (no Ubuntu/Windows machine).

## External payload files still required

These scripts install payloads and stage binaries from `/opt/lab-artifacts/<mNN>/`.
They are the files each module's original lab-setup doc says are "delivered with
the module" — they are **not regenerated here**, so stage them before building:

- **Kali** (`/opt/lab-artifacts/`): `m08/capture.pcap`,
  `m09/gophish-*-linux-64bit.zip` + `sample1..3.eml`, `m10/flood_capture.txt`,
  `m11/session_capture.pcap`, `m13/webpass.txt`,
  `m16/survey.pcap` + `tealbrook_handshake.22000` + `wifi-wordlist.txt`,
  `m17/TealbrookGo-decompiled[.zip]`, `m18/smartcam_fw_v1.2.bin` + `modbus_client.py`,
  `m20/crypto-challenge[.zip]`.
- **Ubuntu** (`/opt/lab-artifacts/`): `m09/victim-agent.py`, `m11/portal_app.py`,
  `m12/trap_services.py`, `m13/legacyweb.py`, `m14/webapp2.py`, `m15/sqliapp.py`,
  `m18/iot_device.py` + `plc_sim.py`, `m19/cloud_sim.py`.

Flags that live inside those payloads (e.g. the SQLi/web-app/cloud/IoT flags) are
therefore not in these scripts — the scripts install the payloads that carry them.

## Recheck performed

- `bash -n` syntax check passed on both shell scripts.
- All 14 flags embedded directly in setup logic verified verbatim against the
  originals; the rest correctly reside in the external payload files.
- `deactivate_all` stops every auto-starting service so a shared Ubuntu clone
  always presents only the active module's ports (critical for M03/M12 determinism).

## Open dependency

The Ubuntu saving assumes the lab platform runs `--activate <module>` (or restores
a per-module snapshot) when a learner starts a lab. If the platform can only boot
one static always-on image, the config-exclusive modules need their own snapshots.
PowerShell scripts were reviewed by hand (no PowerShell linter in this environment).
