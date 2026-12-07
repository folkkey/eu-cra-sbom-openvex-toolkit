# EU Cyber Resilience Act (CRA) Annex III/IV Dataset & OpenVEX v0.2.0 Templates

Open JSON dataset of all **25 EU Cyber Resilience Act (Regulation (EU) 2024/2847)** product classification tiers & Annex I controls plus spec-compliant **OpenVEX v0.2.0** templates, maintained by **[CRAGate](https://cra.novaerp.vn/)**.

## Free Browser-Local EU CRA Tools (Zero Manifest Upload)

- **[CycloneDX 1.5 SBOM & OpenVEX v0.2.0 Studio](https://cra.novaerp.vn/)** — Convert `package.json`, `requirements.txt`, `go.mod`, or `Cargo.toml` to CycloneDX 1.5 JSON in browser RAM, screen against 420k+ CVEs & CISA KEV, and export OpenVEX v0.2.0 JSON + EU CRA Audit CSVs.
- **[ENISA Article 14 24-Hour Early Warning Builder](https://cra.novaerp.vn/enisa-24h/)** — Compute statutory `T+24h`, `T+72h`, and `T+14d` UTC deadlines (in force since **September 11, 2026**).
- **[Annex III / IV Product Class Wizard](https://cra.novaerp.vn/classifier/)** — Determine Default vs Important Class I vs Class II vs Critical Annex IV conformity modules.
- **[EU CRA Engineering Playbooks](https://cra.novaerp.vn/guides/)** · **[EN](https://cra.novaerp.vn/en/)** · **[DE](https://cra.novaerp.vn/de/)** · **[FR](https://cra.novaerp.vn/fr/)**

## Included Files

- [`data/eu-cra-2024-2847-categories.json`](./data/eu-cra-2024-2847-categories.json) — Structured JSON of 25 EU CRA product categories, legal references, and engineering checklists.
- [`templates/sample-openvex-0.2.0.json`](./templates/sample-openvex-0.2.0.json) — Valid OpenVEX v0.2.0 statement template for EU CRA technical files.

## EU CRA Classification Matrix

| Tier | Category / Requirement | Legal Reference | Conformity Path |
| :--- | :--- | :--- | :--- |
| `DEFAULT` | [Default Products with Digital Elements (General Hardware & Software)](https://cra.novaerp.vn/en/cra/default-products-with-digital-elements/) | Regulation (EU) 2024/2847 Art. 3(1) & Art. 32(1) | Self-Assessment (Module A) |
| `CLASS-I` | [Identity Management Systems & Privileged Access Management (PAM)](https://cra.novaerp.vn/en/cra/identity-management-pam/) | Regulation (EU) 2024/2847 Annex III Class I (1) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Standalone and Embedded Browsers](https://cra.novaerp.vn/en/cra/standalone-embedded-browsers/) | Regulation (EU) 2024/2847 Annex III Class I (2) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Password Managers & Credential Vaults](https://cra.novaerp.vn/en/cra/password-managers/) | Regulation (EU) 2024/2847 Annex III Class I (3) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Software for Searching, Removing, or Quarantining Malicious Software](https://cra.novaerp.vn/en/cra/malware-detection-removal-software/) | Regulation (EU) 2024/2847 Annex III Class I (4) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Virtual Private Network (VPN) Products](https://cra.novaerp.vn/en/cra/vpn-products/) | Regulation (EU) 2024/2847 Annex III Class I (5) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Network Management Systems (NMS)](https://cra.novaerp.vn/en/cra/network-management-systems/) | Regulation (EU) 2024/2847 Annex III Class I (6) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Security Information and Event Management (SIEM) Systems](https://cra.novaerp.vn/en/cra/siem-systems/) | Regulation (EU) 2024/2847 Annex III Class I (7) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Boot Managers & Secure Bootloaders](https://cra.novaerp.vn/en/cra/boot-managers/) | Regulation (EU) 2024/2847 Annex III Class I (8) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Public Key Infrastructure (PKI) & Digital Certificate Issuance Software](https://cra.novaerp.vn/en/cra/pki-digital-certificate-issuance/) | Regulation (EU) 2024/2847 Annex III Class I (9) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Physical and Virtual Network Interfaces](https://cra.novaerp.vn/en/cra/physical-virtual-network-interfaces/) | Regulation (EU) 2024/2847 Annex III Class I (10) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Operating Systems (Desktop, Server, Mobile & Embedded OS)](https://cra.novaerp.vn/en/cra/operating-systems/) | Regulation (EU) 2024/2847 Annex III Class I (11) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Routers, Modems, Switches & Microcontrollers/ASICs/FPGAs with Security Functionalities](https://cra.novaerp.vn/en/cra/routers-modems-switches-security-chips/) | Regulation (EU) 2024/2847 Annex III Class I (12) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-II` | [Hypervisors and Container Runtime Systems](https://cra.novaerp.vn/en/cra/hypervisors-container-runtime-systems/) | Regulation (EU) 2024/2847 Annex III Class II (1) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Firewalls, Intrusion Detection and Prevention Systems (IDS/IPS)](https://cra.novaerp.vn/en/cra/firewalls-ids-ips/) | Regulation (EU) 2024/2847 Annex III Class II (2) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Tamper-Resistant Microprocessors](https://cra.novaerp.vn/en/cra/tamper-resistant-microprocessors/) | Regulation (EU) 2024/2847 Annex III Class II (3) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Tamper-Resistant Microcontrollers](https://cra.novaerp.vn/en/cra/tamper-resistant-microcontrollers/) | Regulation (EU) 2024/2847 Annex III Class II (4) & Art. 32(3) | Harmonised Std or Notified Body |
| `CRITICAL` | [Hardware Devices with Security Boxes (HSMs & Hardware Crypto Appliances)](https://cra.novaerp.vn/en/cra/hardware-devices-security-boxes-hsm/) | Regulation (EU) 2024/2847 Annex IV (1) & Art. 32(4) | Harmonised Std or Notified Body |
| `CRITICAL` | [Smart Meter Gateways & Devices for Advanced Security Purposes](https://cra.novaerp.vn/en/cra/smart-meter-gateways-advanced-security-devices/) | Regulation (EU) 2024/2847 Annex IV (2) & Art. 32(4) | Harmonised Std or Notified Body |
| `CRITICAL` | [Smartcards or Similar Devices, Including Secure Elements](https://cra.novaerp.vn/en/cra/smartcards-secure-elements/) | Regulation (EU) 2024/2847 Annex IV (3) & Art. 32(4) | Harmonised Std or Notified Body |
| `ANNEX-I` | [Machine-Readable SBOM Generation (CycloneDX 1.5 / SPDX 2.3)](https://cra.novaerp.vn/en/cra/annex-i-sbom-machine-readable/) | Regulation (EU) 2024/2847 Annex I Part II (1) | Self-Assessment (Module A) |
| `ANNEX-I` | [Secure-by-Default Configuration & Factory Reset Controls](https://cra.novaerp.vn/en/cra/annex-i-secure-by-default-configuration/) | Regulation (EU) 2024/2847 Annex I Part I (2)(b)–(f) | Self-Assessment (Module A) |
| `ANNEX-I` | [Automatic Security Updates & Prompt Patch Distribution](https://cra.novaerp.vn/en/cra/annex-i-automated-security-updates/) | Regulation (EU) 2024/2847 Annex I Part I (2)(c) & Part II (2)/(7) | Self-Assessment (Module A) |
| `ANNEX-I` | [Vulnerability Handling, CVD Policy & OpenVEX Triage](https://cra.novaerp.vn/en/cra/annex-i-vulnerability-handling-vd-policy/) | Regulation (EU) 2024/2847 Annex I Part II (3)–(6) & (8) | Self-Assessment (Module A) |
| `ANNEX-I` | [ENISA & CSIRT 24h Early Warning Reporting (Article 14)](https://cra.novaerp.vn/en/cra/article-14-enisa-24h-reporting/) | Regulation (EU) 2024/2847 Article 14(1)–(8) | Self-Assessment (Module A) |

## License

MIT
