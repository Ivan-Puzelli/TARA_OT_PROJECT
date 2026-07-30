# Threat Analysis & Risk Assessment (TARA) — OT Security of a Tier-1 Chemical Plant

> End-to-end industrial cybersecurity risk assessment of a continuous chemical manufacturing
> facility built on the **Tennessee Eastman Process (TEP)**: from architecture modelling and
> threat intelligence, through semi-quantitative risk scoring, to a budgeted 24-week mitigation
> programme with residual-risk re-evaluation.

**Course:** Threat Intelligence and Incident Management · **Team:** Group 6 (5 members) ·
**Deliverable:** [`Report_Group6.pdf`](./Report_Group6.pdf) (68 pages)

---

## TL;DR (the 60-second version)

I modelled a fictional Tier-1 chemical plant — *ChemNova Advanced Materials* — as a realistic
Purdue/ISA-95 OT architecture (11 assets, 10 authorised network flows, two boundary firewalls,
one deliberately **flat OT subnet**). I then:

1. Enumerated **12 structural weaknesses** and mapped **5 real threat actors** (XENOTIME,
   SANDWORM, VOLTZITE, BAUXITE, ransomware syndicates) onto the **ICS Cyber Kill Chain**.
2. Applied **STRIDE-by-element (+ Lateral Movement)** to 9 assets and derived **20 concrete
   attack paths**, each annotated with real **CVEs, CWEs and MITRE ATT&CK for ICS** techniques.
3. Scored every path with a **semi-quantitative model** (8 independent building blocks →
   Likelihood × Impact → Risk Score), with OT-correct weighting: Safety ×3, Availability ×2,
   Quality ×1, IP ×1.
4. Identified **13 non-acceptable risks** (RS ≥ 9), of which **7 Critical** (RS ≥ 15).
5. Designed **10 mitigation measures (M1–M10)** inside a hard **€500,000 / 24-week** envelope,
   mapped to **IEC 62443-3-3** and **NIST SP 800-82 r3**, and re-scored all 20 paths.

**Result: the Critical tier is eliminated (7 → 0).** Five paths remain High and are formally
accepted under ALARP with explicit monitoring obligations and a deferred firmware-patch plan.

| Metric | Pre-mitigation | Post-mitigation |
|---|---|---|
| Critical paths (RS ≥ 15) | 7 | **0** |
| High paths (RS 9–14) | 6 | 5 |
| Medium / ALARP (RS 5–8) | 7 | 8 |
| Low / Negligible (RS ≤ 4) | 0 | 7 |
| Highest single risk | **RS 25** (TRITON RAT on SIS) | **RS 12** (SIS forced shutdown) |

---

## 1. The system under analysis

ChemNova is a continuous, highly volatile process plant: two-phase exothermic reactor →
condenser → vapour/liquid separator → stripper, producing high-purity solvent precursors.
The TEP benchmark was chosen because its nonlinear dynamics and tightly coupled control loops
make cyber-physical consequences *modellable* rather than hand-waved.

| Category | Value |
|---|---|
| Workforce | 1,250 employees, 3 shifts |
| Annual revenue | $840M ($2.4M/day production value) |
| Operating cycle | 350 days/year, 24/7 continuous |
| RTO after a cyber-kinetic event | **21 days** (pipe purging, catalyst replacement, federal recertification) |
| Sensitive data subjects | 3,500 (defence-classified recipes + employee PII) |

**Security objectives, in OT priority order:** ① Plant Safety → ② Operational Continuity →
③ Product Purity → ④ Protection of Intellectual Property. This ordering is not decorative —
it is encoded directly in the impact formula (§4).

### Architecture (Purdue / ISA-95, levels 0 → 3.5)

| Level | Assets | Notable security property |
|---|---|---|
| **L0** Physical process | Sensors, valves, pumps | SIS trip signals are **hardwired 4–20 mA** — no network path |
| **L1** Basic control | Schneider Modicon M580 PLC (fw 2.80), Triconex Tricon MP 3008 SIS (fw 10.4) | Effectively unpatchable: firmware updates wipe memory / require IEC 61511 recertification |
| **L2** Supervisory | OpenPLC ScadaBR v1.0 CE on Windows Server 2016 | Local web auth (independent of the OT IdP); patched only at 5–7 year turnarounds |
| **L3** Site operations | PostgreSQL 14.5 Historian, AD/LDAP IdP, EWS-PLC (Win10 LTSC 2021), EWS-SIS (Win10 LTSC 2019) | EWS hold full read/write over PLC and SIS logic |
| **L3.5** Industrial DMZ | Fortinet FortiOS 7.4.1, Palo Alto PAN-OS 11.1.2, Apache Guacamole 1.5.4 jump host | "Termination and initiation" paradigm; hardware atomic clock as tamper-proof NTP source |

**The deliberate design flaw:** Levels 1, 2 and 3 all share a single flat subnet
`10.3.0.0/24`. There is no VLAN or physical segmentation inside OT — security rests entirely on
the L3.5 boundary and per-host hardening. Everything downstream in the analysis flows from
this one decision, which mirrors what is actually deployed in a large share of brownfield plants.

### Deliberate nuance (what makes the model non-trivial)

Rather than declaring "OT protocols are insecure", the model draws precise boundaries:

- **The PLC exposes two channels simultaneously.** Unauthenticated **Modbus TCP/502**, restricted by
  IP ACL to the SCADA host only → spoofing requires *impersonating the HMI*. And authenticated
  **Modbus Security/802 over TLS 1.3** from EWS-PLC → attacking it requires *credential theft*.
- **The JDBC/TLS trap.** SCADA → Historian is TLS-encrypted, but the 2016 SCADA lacks an X.509
  keystore, so it runs the equivalent of `sslmode=require`. Neither side validates the other's
  certificate: encrypted against passive sniffing, fully MITM-able by an active ARP spoofer.
  A **false sense of security** is a finding in its own right.
- **IT and OT Active Directory are separate islands** (no forest trust, no replication). Credential
  spillage is therefore a *procedural* failure (admins reusing passwords), not an architectural one.
- **An IdP outage does not blind the plant**, because the HMI authenticates locally — which is why
  Path 16 (AD DoS) scores far lower than intuition suggests.

Scope assumptions: offline USB patching, **assumed breach in the DMZ**, malicious insider in scope,
no wireless vectors, no physical NTP tampering.

---

## 2. Threat landscape

Five actor profiles, each tied to intent, capability, target assets and a chronological
**ICS Cyber Kill Chain** TTP sequence (Phase 1 IT intrusion → Phase 2 OT attack):

| Actor | Archetype | Intent | Primary target |
|---|---|---|---|
| **XENOTIME** (TEMP.Veles) | Nation-state saboteur | Kinetic damage — explosion, thermal runaway | Triconex SIS via EWS-SIS (TriStation UDP/1502) |
| **SANDWORM** (APT44 / ELECTRUM) | Strategic disruptor | Maximum downtime, wipers | SCADA, Historian, PLC |
| **VOLTZITE** (Volt Typhoon) | Espionage / pre-positioning | Multi-year undetected access, LOTL | Active Directory, EWS configs, Historian |
| **BAUXITE** (CyberAv3ngers) | Hacktivist disruptor | Propaganda, opportunistic OT exposure | Internet-reachable HMI/PLC endpoints |
| **LockBit / BlackCat class** | Financial syndicate | Extortion (avg. 42-day dwell) | Windows OT hosts: SCADA, EWS, IdP |

---

## 3. Threat modelling — STRIDE-LM → 20 attack paths

STRIDE is applied **by element** to nine assets (PLC, SIS, SCADA/HMI, Historian, Jump Host,
Active Directory, IT firewall, OT firewall, **Personnel**), extended with a **Lateral Movement**
category to capture the flat-subnet amplification effect. Each STRIDE cell carries an
architectural weakness, a CWE, a real NVD CVE, and MITRE ATT&CK for ICS tactic/technique IDs.

*Scoping decision:* Information Disclosure is limited to business-critical IP (recipes, historical
process data). Raw Modbus register reads are excluded — reverse-engineering a chemical process from
individual payloads is not a credible standard-threat-model vector, and pretending otherwise would
inflate the scores.

Paths are written as boolean STRIDE compositions, e.g.:

```
Path 6 — TRITON RAT (SIS)
  [Spoofing] EWS-SIS impersonation via ARP (CWE-287)
      ∨ [Elevation of Privilege] PrintNightmare on EWS-SIS (CVE-2021-34527)
  ∧ [Tampering] Firmware RAT injection over TriStation UDP/1502 (CVE-2018-8872)
  ∧ [Tampering] Telemetry masking back to the HMI
  → [Loss of Safety] (T0828, T0879) → physical explosion
```

The 20 paths, with their pre-mitigation scores:

| # | Path | Asset | L | I | RS | Class |
|---|---|---|---|---|---|---|
| 1 | PLC setpoint manipulation (Modbus spoof) | PLC | 5 | 4 | 20 | Critical |
| 2 | PLC resource exhaustion (Modbus flood) | PLC | 5 | 4 | 20 | Critical |
| 3 | Forced emergency shutdown (trip thresholds) | SIS | 4 | 4 | 16 | Critical |
| 4 | Plant shutdown via native TriStation client | SIS | 5 | 4 | 20 | Critical |
| 5 | Explosion — coordinated PLC+SIS, no RAT | SIS | 4 | 5 | 20 | Critical |
| 6 | **TRITON/TRISIS firmware RAT** | SIS | 5 | 5 | **25** | Critical |
| 7 | IP theft via ARP-MITM on cleartext Modbus | SCADA | 5 | 2 | 10 | High |
| 8 | Structural IP theft (ScadaBR JSP RCE) | SCADA | 4 | 2 | 8 | ALARP |
| 9 | EKANS-style ransomware (EternalBlue) | SCADA | 5 | 4 | 20 | Critical |
| 10 | Historian poisoning via unverified JDBC | SCADA | 4 | 2 | 8 | ALARP |
| 11 | Historian data poisoning (SQLi / pg_dump) | Historian | 3 | 2 | 6 | ALARP |
| 12 | Historian information disclosure | Historian | 4 | 2 | 8 | ALARP |
| 13 | Historian DoS & destruction | Historian | 5 | 2 | 10 | High |
| 14a | Jump-host pivot into OT (Guacamole RCE) | Jump Host | 4 | 2 | 8 | ALARP |
| 14b | Jump-host DoS (loss of remote access) | Jump Host | 5 | 1 | 5 | ALARP |
| 15 | AD identity dominance (Golden Ticket) | AD | 5 | 2 | 10 | High |
| 16 | AD denial of service | AD | 4 | 2 | 8 | ALARP |
| 17 | Perimeter breach (FortiOS SSL-VPN RCE) | IT FW | 5 | 2 | 10 | High |
| 18 | OT boundary collapse (PAN-OS auth bypass) | OT FW | 5 | 2 | 10 | High |
| 19 | Spear phishing & credential harvesting | Personnel | 5 | 2 | 10 | High |

Key CVEs referenced: `CVE-2024-21762` (FortiOS SSL-VPN OOB write, 9.8) · `CVE-2024-0012`
(PAN-OS auth bypass, 9.8) · `CVE-2024-35164` (Guacamole SSH RCE) · `CVE-2017-0144` (EternalBlue) ·
`CVE-2021-26828` (ScadaBR JSP RCE) · `CVE-2018-8872` (Triconex firmware) ·
`CVE-2023-28252` (CLFS EoP) · `CVE-2021-34527` (PrintNightmare) · `CVE-2025-1094` (libpq SQLi) ·
`CVE-2024-7348` (pg_dump TOCTOU) · `CVE-2019-9193` (COPY TO PROGRAM RCE).

Two **attack trees** (Figures 2–3) synthesise these paths into AND/OR graphs, showing that a
physical explosion requires the attacker to *concurrently* defeat the BPCS **and** the SIS **and**
mask telemetry — i.e. the minimal cut sets, not just isolated exploits.

---

## 4. Risk assessment methodology

Semi-quantitative, at **attack-path granularity**. Eight independent building blocks are scored,
then combined by explicit formulas — so every number is auditable and challengeable.

**Likelihood side** (each 1–3): `T` threat capability · `X` exploitability · `R` residual controls ·
`F` threat event frequency.

```
V_p = clamp(1..5)( T + X − R )        # path vulnerability
L_p = clamp(1..5)( V_p + (F − 2) )    # frequency adjustment
```

**Impact side:** `S` safety (0–3) · `A` availability (0–3) · `Q` quality (0–2) · `P` IP (0–2).

```
I_raw = 3S + 2A + 1Q + 1P             # OT priority weighting
I_p   = map(I_raw): 0–2→1, 3–5→2, 6–8→3, 9–11→4, >=12→5
RS_p  = L_p × I_p
```

Why this design matters: because Safety carries a 3× weight, any SIS-defeat path with `S = 3`
lands at `I ≥ 4` **organically** — no hard-coded "SIS impact floor" fudge is needed. The
methodology produces the right answer instead of being told the right answer.

**Acceptability:** RS ≥ 15 Critical (immediate treatment) · RS 9–14 High (mandatory treatment
plan) · RS 5–8 Medium/**ALARP** (cost-benefit review) · RS ≤ 4 Low (monitor).
Threshold set at **RS ≥ 9** = non-acceptable, justified by the chemical-process context and the
ALARP principle.

Assumptions are stated explicitly: attacker has already reached the IT network; impact is scored
**worst-credible-case**, not average; the flat subnet is treated as a given, elevating every
intra-OT path by one Likelihood level versus a segmented reference architecture.

---

## 5. Risk treatment — €500k / 24 weeks

Hard constraints drove the design as much as the threat model did:

- The TEP must stay in **continuous production** — no unscheduled full shutdown.
- **SIS and PLC firmware cannot be patched** (IEC 61511 recertification + vendor on-site).
  Their residual risk is handled by *compensating detective controls*.
- The legacy SCADA cannot be replaced within budget → hardened in place.
- 50 OT engineering accounts need FIDO2 tokens without interrupting shifts.

### Budget allocation

| Item | Cost |
|---|---|
| M1 Network segmentation (VLAN/SDN) | €170,000 |
| M1/M3 OT-aware IDS / DPI (Claroty / Nozomi) | €90,000 |
| M6/M7 SIEM + tamper-evident log forwarding | €60,000 |
| M4 SCADA patching & hardening | €40,000 |
| M5 Internal PKI / mTLS infrastructure | €30,000 |
| M8 FIDO2 hardware tokens (≈50 accounts) | €25,000 |
| M1/M2/M7 EWS & IdP OS patching | €15,000 |
| M9 Firewall upgrades | €15,000 |
| M2 SIS physical key policy enforcement | €5,000 |
| M10 Security awareness training | €5,000 |
| Contingency (10%) | €45,000 |
| **Total** | **€500,000** |

### Four-phase rollout

| Phase | Weeks | Focus |
|---|---|---|
| 1 | 1–4 | Zero-downtime quick wins: EternalBlue patch, EWS OS patching, Jump-Host MFA, SIS key policy |
| 2 | 5–12 | Structural: VLAN design + staged rollout (L1 isolated first), OT-IDS passive sensors |
| 3 | 13–18 | PKI + mTLS on JDBC, SIEM ingestion from all OT assets, EWS MFA, awareness training |
| 4 | 19–24 | Residual-risk re-evaluation, penetration test, risk-register update, final report |

### The ten measures

Strategy = three pillars: **reduce attack surface** (M1, M2) → **raise the exploitation barrier**
(M4, M5, M7, M8, M9, M10) → **increase detectability** (M3, M6). Measures are deliberately
layered so reductions compound: M1 makes M3's IDS meaningful; M4 protects the host M5 depends on.

| # | Measure | Addresses |
|---|---|---|
| **M1** | 802.1Q micro-segmentation into 4 zones (VLAN 10 L1 / 20 L2 / 30 L3 / 31 EWS-SIS / 35 IDMZ) + OT-aware IDS on a SPAN port with Modbus DPI (source-IP deviation, write-rate > 10/s, out-of-band register ranges) + EWS-PLC patching | P1, P2 |
| **M2** | SIS physical key locked in **RUN** mode — four-eyes principle, Safety Officer authorisation, SIEM alert on `CONFIG CHANGE` — plus VLAN 31 ACL isolation and EWS-SIS patching (PrintNightmare, CLFS) | P3, P4, P6 |
| **M3** | Compensating control for unpatchable SIS firmware: 15-minute integrity polling of trip setpoints and logic checksums against a **WORM NAS** baseline + TRITON memory-write IDS signatures (per CISA ICSA-18-107-01) | P5, P6 |
| **M4** | MS17-010 emergency patch (PLCs hold control loops autonomously → no plant shutdown) + WDAC whitelisting in audit-then-enforce + SMB/445 blocked east-west | P9 |
| **M5** | mTLS on the JDBC pipeline via **`stunnel` loopback proxies** — works around ScadaBR's missing X.509 keystore without touching the legacy app — plus **static ARP inspection bindings** on managed switches | P7, P10 |
| **M6** | Historian hardening: pgBouncer connection cap, PostgreSQL 14.12 upgrade, Win2019 cumulative update, append-only SIEM log offload | P13 |
| **M7** | AD Tier-0 OU isolation, IdP patching, **double krbtgt rotation** (24h apart), stale SPN removal, SIEM rules for RC4 downgrade / anomalous TGT lifetime | P15 |
| **M8** | Guacamole → 1.5.5, mandatory FIDO2 (YubiKey 5 NFC), full RDP/SSH session recording, AD OU boundary enforcing IT/OT credential separation | P14a, P14b, cross-cutting |
| **M9** | FortiOS → 7.4.2+, PAN-OS → 11.1.2-h3+, admin consoles moved to out-of-band interfaces with MFA | P17, P18 |
| **M10** | OT-specific phishing simulations, role-based threat training, enforced credential-separation policy with automated hash-overlap audits | P19 |

### Standards mapping

Every measure is traced to **IEC 62443-3-3** security requirements and **NIST SP 800-82 r3**
controls — e.g. M1 → SR 5.1 / SC-7, SC-39, SI-2; M8 → SR 1.1 / IA-2; M3 → SR 7.6 / SI-4, AU-6;
M10 → IEC 62443-2-1 §4.3 / AT-2, AC-2.

---

## 6. Residual risk

All 20 paths re-scored with the same formulas, with every Δ justified by a named measure.

| Path | Pre-RS | Post-RS | Class | Accepted? |
|---|---|---|---|---|
| P6 TRITON RAT | 25 | 10 | High | No — active monitoring |
| P1 / P2 PLC manipulation & flood | 20 / 20 | 9 / 9 | High | ALARP-accepted |
| P4 SIS plant shutdown | 20 | 12 | High | No — active monitoring |
| P5 Explosion (no RAT) | 20 | 5 | Medium | Yes |
| P9 SCADA ransomware | 20 | 9 | High | ALARP-accepted |
| P3 Emergency shutdown | 16 | 8 | Medium | Yes |
| P7 IP theft MITM | 10 | 4 | Low | Yes |
| P13 Historian DoS | 10 | 6 | Medium | Yes |
| P15 AD identity dominance | 10 | 4 | Low | Yes |
| P17 / P18 Firewall breach | 10 / 10 | 4 / 4 | Low | Yes |
| P19 Spear phishing | 10 | 4 | Low | Yes |
| P8, P10, P12, P16 | 8 each | 6 each | Medium | Yes |
| P11 Historian poisoning | 6 | 4 | Low | Yes |
| P14a / P14b Jump host | 8 / 5 | 4 / 2 | Low / Negligible | Yes |

**The Critical quadrant (L ≥ 4, I ≥ 4) is completely cleared.** Five paths remain High:

- **P1, P2, P9 sit exactly on the RS = 9 boundary** and are accepted under ALARP, on the strength
  of the IDS detective control, WORM offline backups, and a firmware patch scheduled for the
  FY2027 turnaround (projected to bring them to RS ≤ 4).
- **P4 and P6 stay High because their Impact cannot be reduced** — an explosion is catastrophic
  once initiated, so only Likelihood moves (5→3 and 5→2). This is the honest answer, and the
  report says so rather than massaging the impact score downward.

Each accepted residual risk carries a written **monitoring obligation** (daily IDS review, Modbus
write-rate dashboards, bi-monthly SIS key audits, quarterly VLAN ACL reviews, TriStation
`CONFIG CHANGE` SIEM rules).

### Acknowledged limitations

- SIS/PLC firmware remediation is **deferred**, not solved — detective controls buy time, they do
  not remove the vulnerability.
- The DMZ jump host queries the internal IdP directly; an IEC 62443-compliant design would place
  an LDAP proxy or **RODC** in the DMZ. Documented as an accepted architectural simplification.
- Impact reduction generally requires capital projects (SIS replacement, SCADA modernisation)
  outside a single-year budget.

---

## 7. Repository contents

```
.
├── Report_Group6.pdf   # Full 68-page assessment: M1 architecture · M2 threat model
│                       # · M3 risk assessment · M4 treatment & residual risk
└── README.md           # This overview
```

**Report structure:** §1 System & scenario definition (architecture, asset inventory, interface
map, firewall rulebases, weaknesses) · §2 Security analysis & threat modelling (12 weaknesses,
5 APTs on the ICS Kill Chain, STRIDE-LM per asset, MITRE ATT&CK ICS matrices, 20 attack paths,
2 attack trees) · §3 Identification of non-acceptable risks (methodology, scoring + rationale
tables per asset, consolidated 5×5 matrix) · §4 Risk treatment (constraints, M1–M10, standards
mapping, residual re-evaluation, post-mitigation matrix, final reflection).

---

## 8. Frameworks and skills demonstrated

**Frameworks:** Purdue Model / ISA-95 · IEC 62443-3-3 & 62443-2-1 · IEC 61511 (SIS lifecycle) ·
NIST SP 800-82 r3 · MITRE ATT&CK for ICS · ICS Cyber Kill Chain · STRIDE-LM · CWE / CVE / CVSS ·
ALARP · attack trees & minimal cut sets.

**Technologies reasoned about:** Modbus TCP & Modbus Security, Modbus RTU, TriStation UDP/1502,
Schneider Modicon M580, Triconex Tricon MP 3008, OpenPLC ScadaBR, PostgreSQL/JDBC & pgBouncer,
Apache Guacamole, FortiOS, PAN-OS, Active Directory / Kerberos / LDAP, 802.1Q VLANs, mTLS &
`stunnel`, PKI/ADCS, WDAC, FIDO2, SIEM, OT IDS (Claroty / Nozomi).

**Transferable capabilities:** translating architecture into quantified, defensible risk;
building scoring models whose weightings encode domain priorities instead of hiding them;
designing security programmes under real budget, downtime and regulatory constraints; and
distinguishing what was actually mitigated from what was merely deferred.

---

## 9. Team

| Member | ID | Role |
|---|---|---|
| Ivan Maria Puzelli | s348538 | System Architect & Threat Hunter |
| Salvatore Di Franco | s346785 | Risk Strategist |
| Hicham El Kettani | s344121 | Control Architect |
| Rafiu Abdul | s359460 | System Architect |
| Francesca Serra | s347351 | Threat Hunter |

---

*ChemNova Advanced Materials is a fictional facility created for academic analysis. All CVEs
referenced are real and publicly disclosed; no proprietary or operational data from any real
plant is included.*
