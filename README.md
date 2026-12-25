# EU CRA Gate — SBOM, OpenVEX v0.2.0 & OASIS CSAF 2.0 GitHub Action + Annex III/IV Dataset

[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-folkkey%2Feu--cra--sbom--openvex--toolkit%40v1-2563eb?logo=githubactions&logoColor=white)](https://github.com/folkkey/eu-cra-sbom-openvex-toolkit/releases/tag/v1.1.0)
[![OpenVEX](https://img.shields.io/badge/OpenVEX-v0.2.0-0f766e)](https://openvex.dev/)
[![OASIS CSAF](https://img.shields.io/badge/OASIS%20CSAF-2.0%20csaf__vex-0369a1)](https://cra.novaerp.vn/openvex-generator/?utm_source=github_repo)
[![EU CRA](https://img.shields.io/badge/Regulation%20(EU)-2024%2F2847-1d4ed8)](https://cra.novaerp.vn/?utm_source=github_repo)
[![PyPI: cragate](https://img.shields.io/pypi/v/cragate?logo=pypi&label=pypi%3A%20cragate)](https://pypi.org/project/cragate/)
[![npm CLI](https://img.shields.io/npm/v/exploitfirst-sbom-guard?logo=npm&label=npx%20CLI)](https://www.npmjs.com/package/exploitfirst-sbom-guard)
[![PyPI: exploitfirst](https://img.shields.io/pypi/v/exploitfirst?logo=pypi&label=pypi%3A%20exploitfirst)](https://pypi.org/project/exploitfirst/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Drop-in **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** reusable GitHub Action (`@v1`), spec-compliant **OpenVEX v0.2.0** generator, and open JSON dataset of all **25 EU CRA Annex III / IV product tiers & Annex I controls**, maintained by **[CRAGate](https://cra.novaerp.vn/?utm_source=github_repo)**.

- **Automated OpenVEX v0.2.0 & OASIS CSAF 2.0 (`csaf_vex`) Artifacts:** Parses `package.json`, `package-lock.json` (v1/v2/v3 -> CycloneDX 1.5), `requirements.txt`, CycloneDX JSON, or `go.mod` and emits a timestamped `cra-openvex.json` and optional BSI TR-03183-2 compatible `cra-csaf-vex.json` ready for **EU CRA Annex VII** technical documentation archives.
- **Article 14 ENISA 24-Hour Early Warning Gate:** Screens components against **430,000+ CVEs**, **1,860+ CISA Known Exploited Vulnerabilities (KEV)**, **FIRST EPSS 30-day probabilities**, and **47,000+ OSV fixed versions** — blocking merges when active CISA KEVs or high-EPSS vulnerabilities threaten EU CRA **Annex I Part I (2)(a)** & **Article 14(1)–(4)** compliance (mandatory 24h ENISA reporting active since **September 11, 2026**).
- **Strictly Zero-PoC:** Outputs defensive patch targets, PURL subcomponents, OpenVEX/CSAF `action_statement` guidance, and statutory compliance summaries only.
- **Browser-Local Studio & `$29` Pro Vault:** Need air-gapped on-device SBOM/OpenVEX/CSAF 2.0 generation, Annex VII Technical File snapshots, or **ENISA Article 14 24h / 72h / 14d / 1-month Dossiers** without uploading private manifests? Open **[cra.novaerp.vn](https://cra.novaerp.vn/?utm_source=github_repo)** (`$29` Pro Technical File Vault & ENISA 24h Dossier).

---

## Quick Start: GitHub Actions Workflow (`.github/workflows/eu-cra-gate.yml`)

Copy and paste into `.github/workflows/eu-cra-gate.yml`:

```yaml
name: EU Cyber Resilience Act (CRA) SBOM & OpenVEX Gate

on:
  pull_request:
    paths:
      - "**/package.json"
      - "**/package-lock.json"
      - "**/requirements.txt"
      - "**/go.mod"
      - "**/*sbom*.json"
  push:
    branches: [main]
  schedule:
    - cron: "0 5 * * 1" # Weekly EU CRA Annex I Part II continuous vulnerability check

permissions:
  contents: read

jobs:
  eu-cra-compliance:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run EU CRA Gate (SBOM, CISA KEV & OpenVEX 0.2.0)
        id: cra
        uses: folkkey/eu-cra-sbom-openvex-toolkit@v1
        with:
          # Supports package.json, package-lock.json, requirements.txt, CycloneDX JSON, go.mod,
          # comma-separated paths ("package-lock.json,api/requirements.txt"), or "auto"
          manifest-path: "auto"
          product-name: ${{ github.repository }}
          fail-on-kev: "true"
          max-epss: "0.50"
          openvex-output: "cra-openvex.json"
          # Optional BSI TR-03183-2 compatible OASIS CSAF 2.0 csaf_vex JSON export
          csaf-output: "cra-csaf-vex.json"
          # Optional Polar Pro key (scans up to 10,000 packages per manifest)
          api-key: ${{ secrets.CRAGATE_API_KEY }}

      - name: Archive OpenVEX v0.2.0 for EU CRA Annex VII Technical File
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: eu-cra-openvex-0.2.0
          path: ${{ steps.cra.outputs.openvex-path }}
          retention-days: 90
```

---

## Action Inputs & Outputs

### Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `manifest-path` | `package.json` | Path to `package.json`, `package-lock.json`, `requirements.txt`, CycloneDX JSON, `go.mod`, comma-separated paths, or `"auto"` |
| `product-name` | `${{ github.repository }}` | Product with digital elements identifier recorded in OpenVEX `products[0]["@id"]` and `$GITHUB_STEP_SUMMARY` |
| `fail-on-kev` | `true` | Exit non-zero (`exit 1`) when one or more active CISA KEV vulnerabilities are detected |
| `max-epss` | `0.50` | Maximum permitted FIRST EPSS 30-day exploitation probability (`0.00`–`1.00`); set `"1.0"` for warn-only EPSS mode |
| `openvex-output` | `cra-openvex.json` | File path for the generated spec-valid **OpenVEX v0.2.0** JSON artifact |
| `csaf-output` | `""` | Optional file path for a BSI TR-03183-2 aligned **OASIS CSAF 2.0 `csaf_vex`** JSON artifact |
| `api-key` | `""` | Optional Polar Pro license key (`X-Polar-License-Key`) to scan up to 10,000 packages (free tier scans 25 packages/manifest) |

### Outputs

| Output | Description |
| :--- | :--- |
| `openvex-path` | Path to the generated OpenVEX v0.2.0 JSON document |
| `csaf-path` | Path to the generated OASIS CSAF 2.0 `csaf_vex` JSON document (when `csaf-output` is set) |
| `findings-count` | Total deduplicated CVE findings matched across scanned manifests |
| `kev-count` | Number of matched findings in the CISA KEV catalog |
| `high-epss-count` | Number of matched findings exceeding `max-epss` |
| `enisa-article14-triggered` | `'true'` when active CISA KEVs require EU CRA Article 14(2)(a) 24-hour ENISA early warning triage |

---

## Local & Multi-CI CLI Tools (npm & PyPI)

Run the same Zero-PoC CISA KEV + EPSS + OSV dependency checks locally or inside GitLab CI, Jenkins, Bitbucket Pipelines, or Azure DevOps:

- **Node.js / npx CLI (Zero Dependencies):**
  ```bash
  npx exploitfirst-sbom-guard package.json --fail-on-kev
  ```
  Package on npm: [`exploitfirst-sbom-guard`](https://www.npmjs.com/package/exploitfirst-sbom-guard)

- **Python EU CRA CLI (`cragate` on PyPI — Zero Dependencies):**
  ```bash
  pip install cragate
  uvx cragate --manifest package-lock.json --emit-openvex vex.json --fail-on-kev
  ```
  Package on PyPI: [`cragate`](https://pypi.org/project/cragate/)

- **Python CISA KEV / SARIF / OpenVEX CLI (`exploitfirst==1.1.0` on PyPI):**
  ```bash
  pip install exploitfirst==1.1.0
  exploitfirst --format openvex --output exploitfirst.openvex.json
  ```
  Package on PyPI: [`exploitfirst`](https://pypi.org/project/exploitfirst/)

---

## Browser-Local EU CRA Tools & `$29` Pro Technical File Vault

1. **[CRAGate — CycloneDX 1.5/1.6 SBOM, OpenVEX v0.2.0 & CSAF 2.0 Studio (`$29` Pro Vault & ENISA 24h Dossier)](https://cra.novaerp.vn/?utm_source=github_repo)** — Full EU CRA compliance workspace 100% locally in your browser.
2. **[Standalone OpenVEX v0.2.0 & OASIS CSAF 2.0 Generator](https://cra.novaerp.vn/openvex-generator/?utm_source=github_repo)** & **[CycloneDX 1.5/1.6 SBOM Generator](https://cra.novaerp.vn/cyclonedx-sbom-generator/?utm_source=github_repo)** — Convert `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock`, or `pom.xml` to CycloneDX JSON and author `not_affected` OpenVEX v0.2.0 or CSAF 2.0 justifications 100% on-device.
3. **[ENISA Article 14 24-Hour Early Warning & 72h Notification Builder](https://cra.novaerp.vn/enisa-24h/?utm_source=github_repo)** — Compute statutory `T+24h` Early Warning, `T+72h` Notification, `Patch+14d` Vulnerability Final Report, and **Art. 14(4)(c) 1-month Severe Incident Final Report** UTC deadlines (in force since **September 11, 2026**) and export structured CSIRT/ENISA dossiers.
4. **[Local IndexedDB Technical File Vault](https://cra.novaerp.vn/vault/?utm_source=github_repo)** — Persist release SBOMs, OpenVEX statements, and conformity snapshots strictly in local browser storage with zero cloud upload of proprietary source trees.
5. **[Annex III / IV Product Classification Wizard](https://cra.novaerp.vn/classifier/?utm_source=github_repo)** — Determine Default (Module A Self-Assessment) vs Important Class I vs Important Class II vs Critical Annex IV conformity routes.
6. **[Continuous CISA KEV & EPSS Alerts (`$19/mo` API Key)](https://cve.novaerp.vn/alerts/?utm_source=github_repo)** — Unlock 10,000-package CI scans, webhook KEV alerts, and SOC 2 / NIS2 / CRA CSV exports.
7. **[EU CRA Engineering Playbooks](https://cra.novaerp.vn/guides/?utm_source=github_repo)** · **[EN](https://cra.novaerp.vn/en/?utm_source=github_repo)** · **[DE](https://cra.novaerp.vn/de/?utm_source=github_repo)** · **[FR](https://cra.novaerp.vn/fr/?utm_source=github_repo)**

---

## Included Open Datasets & Templates

- [`action.yml`](./action.yml) & [`scripts/cra-gate.mjs`](./scripts/cra-gate.mjs) — Reusable composite GitHub Action (`node --test tests/cra-gate.test.mjs`).
- [`data/eu-cra-2024-2847-categories.json`](./data/eu-cra-2024-2847-categories.json) — Structured JSON of 25 EU CRA product categories, legal references, and engineering checklists.
- [`templates/sample-openvex-0.2.0.json`](./templates/sample-openvex-0.2.0.json) — Valid OpenVEX v0.2.0 statement template for EU CRA technical files.

## EU CRA Classification Matrix (Regulation (EU) 2024/2847)

| Tier | Category / Requirement | Legal Reference | Conformity Path |
| :--- | :--- | :--- | :--- |
| `DEFAULT` | [Default Products with Digital Elements (General Hardware & Software)](https://cra.novaerp.vn/en/cra/default-products-with-digital-elements/?utm_source=github_repo) | Regulation (EU) 2024/2847 Art. 3(1) & Art. 32(1) | Self-Assessment (Module A) |
| `CLASS-I` | [Identity Management Systems & Privileged Access Management (PAM)](https://cra.novaerp.vn/en/cra/identity-management-pam/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (1) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Standalone and Embedded Browsers](https://cra.novaerp.vn/en/cra/standalone-embedded-browsers/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (2) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Password Managers & Credential Vaults](https://cra.novaerp.vn/en/cra/password-managers/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (3) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Software for Searching, Removing, or Quarantining Malicious Software](https://cra.novaerp.vn/en/cra/malware-detection-removal-software/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (4) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Virtual Private Network (VPN) Products](https://cra.novaerp.vn/en/cra/vpn-products/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (5) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Network Management Systems (NMS)](https://cra.novaerp.vn/en/cra/network-management-systems/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (6) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Security Information and Event Management (SIEM) Systems](https://cra.novaerp.vn/en/cra/siem-systems/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (7) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Boot Managers & Secure Bootloaders](https://cra.novaerp.vn/en/cra/boot-managers/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (8) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Public Key Infrastructure (PKI) & Digital Certificate Issuance Software](https://cra.novaerp.vn/en/cra/pki-digital-certificate-issuance/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (9) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Physical and Virtual Network Interfaces](https://cra.novaerp.vn/en/cra/physical-virtual-network-interfaces/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (10) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Operating Systems (Desktop, Server, Mobile & Embedded OS)](https://cra.novaerp.vn/en/cra/operating-systems/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (11) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-I` | [Routers, Modems, Switches & Microcontrollers/ASICs/FPGAs with Security Functionalities](https://cra.novaerp.vn/en/cra/routers-modems-switches-security-chips/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class I (12) & Art. 32(2) | Harmonised Std or Notified Body |
| `CLASS-II` | [Hypervisors and Container Runtime Systems](https://cra.novaerp.vn/en/cra/hypervisors-container-runtime-systems/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class II (1) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Firewalls, Intrusion Detection and Prevention Systems (IDS/IPS)](https://cra.novaerp.vn/en/cra/firewalls-ids-ips/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class II (2) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Tamper-Resistant Microprocessors](https://cra.novaerp.vn/en/cra/tamper-resistant-microprocessors/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class II (3) & Art. 32(3) | Harmonised Std or Notified Body |
| `CLASS-II` | [Tamper-Resistant Microcontrollers](https://cra.novaerp.vn/en/cra/tamper-resistant-microcontrollers/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex III Class II (4) & Art. 32(3) | Harmonised Std or Notified Body |
| `CRITICAL` | [Hardware Devices with Security Boxes (HSMs & Hardware Crypto Appliances)](https://cra.novaerp.vn/en/cra/hardware-devices-security-boxes-hsm/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex IV (1) & Art. 32(4) | Harmonised Std or Notified Body |
| `CRITICAL` | [Smart Meter Gateways & Devices for Advanced Security Purposes](https://cra.novaerp.vn/en/cra/smart-meter-gateways-advanced-security-devices/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex IV (2) & Art. 32(4) | Harmonised Std or Notified Body |
| `CRITICAL` | [Smartcards or Similar Devices, Including Secure Elements](https://cra.novaerp.vn/en/cra/smartcards-secure-elements/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex IV (3) & Art. 32(4) | Harmonised Std or Notified Body |
| `ANNEX-I` | [Machine-Readable SBOM Generation (CycloneDX 1.5 / SPDX 2.3)](https://cra.novaerp.vn/en/cra/annex-i-sbom-machine-readable/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex I Part II (1) | Self-Assessment (Module A) |
| `ANNEX-I` | [Secure-by-Default Configuration & Factory Reset Controls](https://cra.novaerp.vn/en/cra/annex-i-secure-by-default-configuration/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex I Part I (2)(b)–(f) | Self-Assessment (Module A) |
| `ANNEX-I` | [Automatic Security Updates & Prompt Patch Distribution](https://cra.novaerp.vn/en/cra/annex-i-automated-security-updates/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex I Part I (2)(c) & Part II (2)/(7) | Self-Assessment (Module A) |
| `ANNEX-I` | [Vulnerability Handling, CVD Policy & OpenVEX Triage](https://cra.novaerp.vn/en/cra/annex-i-vulnerability-handling-vd-policy/?utm_source=github_repo) | Regulation (EU) 2024/2847 Annex I Part II (3)–(6) & (8) | Self-Assessment (Module A) |
| `ANNEX-I` | [ENISA & CSIRT 24h Early Warning Reporting (Article 14)](https://cra.novaerp.vn/en/cra/article-14-enisa-24h-reporting/?utm_source=github_repo) | Regulation (EU) 2024/2847 Article 14(1)–(8) | Self-Assessment (Module A) |

## License

[MIT](./LICENSE) — © 2026 [CRAGate](https://cra.novaerp.vn/?utm_source=github_repo)
