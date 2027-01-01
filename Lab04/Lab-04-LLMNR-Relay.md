# Lab 04 — LLMNR Poisoning, NTLM Relay & Credential Dump

**Date:** 2026-12-28
**Environment:** Isolated Purple Lab — `lab.internal`
**Attacker:** KALI01 (10.10.128.5) · **Relayed victim:** WS02 (10.10.128.4) · **Target:** WS01 (10.10.128.3)
**MITRE ATT&CK:** [T1557.001 — LLMNR/NBT-NS Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/) · [T1003 — OS Credential Dumping](https://attack.mitre.org/techniques/T1003/)

---

## Summary

When a Windows machine tries to resolve a name that DNS can't answer, it falls back to broadcast protocols (LLMNR and NBT-NS) and trusts whoever replies. An attacker on the same subnet can answer those broadcasts, capture the victim's NTLM authentication, and either crack it offline or relay it straight to another machine where that account is privileged.

In this lab I ran the full chain: poisoned name resolution with Responder, captured and cracked an NTLMv2 hash, relayed the captured authentication to a second host with ntlmrelayx, and used the resulting SOCKS session to dump every credential on the target with secretsdump. I then built a detection for the relayed logon and proved the fix (SMB signing) stops the attack cold.

**Result:** full credential compromise of WS01, followed by a working detection and a verified fix.

---

## Lab setup

| Host | Role | IP |
|---|---|---|
| DC01 | Domain controller (`lab.internal`) | 10.10.128.2 |
| WS01 | Workstation (relay target) | 10.10.128.3 |
| WS02 | Workstation (relayed victim) | 10.10.128.4 |
| KALI01 | Attacker | 10.10.128.5 |

Logging: Windows Security log → Grafana Alloy → Loki → Grafana.

---

## The attack

### 1. Poison name resolution with Responder

Responder answers LLMNR / NBT-NS / MDNS broadcasts, impersonating whatever host the victim was looking for. When the victim authenticates to the fake service, Responder captures the NTLMv2 hash.

```bash
sudo responder -I eth1 -wv
```

![Responder poisoning and capturing NTLMv2 hashes](responder-2.png)

It captured `LAB\Administrator` NTLMv2 hashes from 10.10.128.3.

### 2. Crack the hash offline

```bash
hashcat -m 5600 hashes.txt /usr/share/wordlists/rockyou.txt.gz
```

![hashcat cracks the NetNTLMv2 hash](hashcat-2.png)

Cracked in about 1 second — `LAB\Administrator : P@ssword1`. A weak password falls instantly; this is why offline capture is so dangerous.

### 3. Relay the authentication instead of cracking it

Cracking isn't even necessary. With `ntlmrelayx`, the captured authentication is forwarded in real time to another host where the account has access. Running with `-socks` keeps the authenticated session open for reuse.

```bash
impacket-ntlmrelayx -tf targets.txt -smb2support -socks
```

![ntlmrelayx running in relay + SOCKS mode](impacket-ntlmrelayx-1.png)

WS02's Administrator authentication was relayed to WS01 and **succeeded**, adding a live SOCKS session:

![Relay from WS02 to WS01 succeeds; SOCKS session added](impacket-ntlmrelayx-2.png)

### 4. Dump the target through the relayed session

Using the SOCKS session with proxychains, secretsdump runs against WS01 with `-no-pass` — no password needed, because the authenticated session is doing the work.

```bash
proxychains impacket-secretsdump 'LAB/Administrator@10.10.128.3' -no-pass
```

![secretsdump dumps SAM, LSA secrets, cached creds, and the machine account](proxychains-secertsdump-1.png)

This pulled the local SAM hashes, cached domain logon credentials, LSA secrets, the machine account key, and DPAPI keys — a complete credential compromise of WS01.

---

## Detection

The relayed logon lands on WS01 as **Event ID 4624, LogonType 3 (network), NTLM**, for the built-in Administrator (SID ending in **-500**). The giveaway: the logon authenticates over NTLM from the attacker's address (`10.10.128.5`) while carrying a workstation name that doesn't match — the signature of a relayed session.

A network NTLM logon by the built-in Administrator (RID 500) is almost never legitimate, which makes it a high-fidelity detection.

![Detection query and the matched RID-500 NTLM logon in Grafana](grafana-ntlm-admin-500-1.png)

### Detection query (LogQL)

```logql
{job="windows-security"} | json | event_id=`4624`
  | line_format "{{.event_data}}"
  |~ "LogonType'>3<"
  |~ "AuthenticationPackageName'>NTLM<"
  |~ "TargetUserSid'>S-1-5-21-[0-9]+-[0-9]+-[0-9]+-500<"
```

### Alert

Configured as a Grafana alert rule (`NTLM Admin-500`), firing when the count is above 0 over a 5-minute window.

```logql
sum(count_over_time(
  {job="windows-security"} | json | event_id=`4624`
  | line_format "{{.event_data}}"
  |~ "LogonType'>3<" |~ "AuthenticationPackageName'>NTLM<"
  |~ "TargetUserSid'>S-1-5-21-[0-9]+-[0-9]+-[0-9]+-500<"
  [5m]
)) > 0
```

![Grafana alert rule NTLM Admin-500](grafana-ntlm-admin-500-alert-1.png)

### Coverage gap worth noting

secretsdump starts the **RemoteRegistry** service on the target to read the SAM/LSA hives. That activity logs in the **System** channel (service start), but this pipeline currently collects only the **Security** channel — so the dump itself isn't captured. Adding the System channel to Alloy would catch the credential-dumping stage as a second, independent detection. _(A DC-only or Security-only logging scope leaves real blind spots — a recurring lesson in this lab.)_

---

## The fix — and proof it works

| Control | Stage it kills |
|---|---|
| **Require SMB signing** | The relay — a signing-enforced target rejects relayed sessions |
| **Disable LLMNR and NBT-NS** (GPO) | The poisoning — Responder gets no broadcast to answer |
| **LAPS / unique local admin passwords** | Credential reuse — a cracked or relayed admin password works nowhere else |
| **Restrict / disable NTLM** where possible | Removes the legacy auth the whole chain depends on |

After enabling SMB signing on WS01, the relayed connection is rejected outright — `Invalid Signature`:

![SMB signing blocks the relay — Invalid Signature](ws01-relay.png)

That's the before/after: the attack succeeded against the default config, and failed the moment signing was enforced. SMB signing cryptographically ties each session to the authenticating party, so a man-in-the-middle can't forward the authentication to a different target.

---

## Lessons learned

- **Trust is the vulnerability.** LLMNR/NBT-NS exist only as a fallback, yet they let any machine on the subnet impersonate any service. Disabling them removes a whole attack class.
- **Relaying beats cracking.** The attacker never needed the password — the relayed session did everything. Strong passwords help, but SMB signing is what actually stops the relay.
- **One foothold becomes total compromise.** A single poisoned lookup led to a full credential dump. Defense in depth (signing + LLMNR off + LAPS) breaks the chain at multiple points.
- **Logging scope defines detection.** The relay was visible in the Security log, but the credential dump hid in the System log I wasn't collecting. You can only detect what you ingest.
