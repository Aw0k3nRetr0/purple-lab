# Active Directory Purple-Team Lab

A hands-on home lab where I run real Active Directory attacks, hunt them in the logs, build the detections, and prove the fixes. Each lab is documented end to end — attack, detection, and remediation — from both the attacker's and the defender's side.

Built and maintained by **Shawnterio McIver** — IT Security Officer · CISSP · SecurityX · PJPT. After a decade on the defensive side of security, I'm building these labs in public as I move toward purple-team and detection-engineering work. Learning the attack makes the detection sharper.

---

## Lab environment

A fully isolated lab with no route to any production or home network.

| Host | Role |
|---|---|
| DC01 | Windows Server domain controller (`lab.internal`) |
| WS01 / WS02 | Windows domain workstations |
| KALI01 | Attacker (Kali Linux) |

**Detection pipeline:** Windows Security logs → Grafana Alloy → Loki → Grafana (LogQL detections and alerts), running on Docker.

---

## Labs

| # | Lab | Technique (ATT&CK) | Attack → Detection → Fix |
|---|---|---|---|
| 01 | [Kerberoasting](Lab01/Lab-01-Kerberoasting.md) | T1558.003 | SPN ticket request → crack → 4769 RC4 detection → AES / gMSA |
| 04 | [LLMNR Poisoning & NTLM Relay](Lab04/Lab-04-LLMNR-Relay.md) | T1557.001, T1003 | Poison → relay → credential dump → RID-500 NTLM detection → SMB signing |

Each lab folder contains the full write-up with screenshots, the detection queries, and the remediation.

---

## Skills demonstrated

- **Offensive:** Active Directory attack paths, Kerberoasting, LLMNR/NBT-NS poisoning, NTLM relay, credential dumping (Impacket, Responder, hashcat)
- **Detection engineering:** LogQL detections and alerts in Grafana/Loki, Windows event analysis (4624, 4769), MITRE ATT&CK mapping
- **Remediation:** SMB signing, Kerberos AES enforcement, gMSA, LAPS, disabling legacy protocols — validated in the lab
- **Infrastructure:** self-hosted logging pipeline (Alloy, Loki, Grafana), Proxmox/VMware, Docker

---

## Approach

Every lab follows the same loop: run the attack, find its fingerprint in the logs, write a detection that fires on it, apply the fix, and confirm the attack no longer works. The goal isn't just to show an attack — it's to show what it looks like to a defender and how to stop it.

---

> **Disclaimer:** All activity is performed in an isolated lab environment that I own, for education and defensive research. Nothing here targets systems I am not authorized to test. Do not use these techniques against systems you do not own or have explicit permission to test.
