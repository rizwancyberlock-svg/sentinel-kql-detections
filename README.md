<div align="center">

# 🔷 sentinel-kql-detections

### Production-grade detection library for Microsoft Sentinel and Defender XDR

**208 analytics rules · 148 MITRE ATT&CK techniques · 33 data tables + ASIM · every query validated against Microsoft's Sentinel schemas on every commit**

[![Validate](https://github.com/rizwancyberlock-svg/sentinel-kql-detections/actions/workflows/validate.yml/badge.svg)](https://github.com/rizwancyberlock-svg/sentinel-kql-detections/actions/workflows/validate.yml)
![Rules](https://img.shields.io/badge/rules-208-blue)
![ATT&CK](https://img.shields.io/badge/ATT%26CK-148%20techniques-red)
![License](https://img.shields.io/badge/license-MIT-green)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

[Catalog](docs/CATALOG.md) · [Coverage](#coverage) · [How validation works](#how-every-query-is-validated) · [Deploy](#deploy-a-rule)

</div>

---

## What this is

A detection library I built for SOC teams running **Microsoft Sentinel** with **Defender XDR**, **Microsoft 365**, multi-cloud and network telemetry. Every rule is a ready-to-deploy **Sentinel scheduled analytics rule** with:

- a query written against the real table schemas, **validated by Microsoft's own KQL analyzer** in CI
- MITRE ATT&CK tactics and techniques
- entity mappings (Account, Host, IP, URL, File, Mailbox, Azure resource, Cloud app), so incidents arrive investigation-ready
- tuning knobs exposed as `let` variables
- honest **false-positive notes** and how to tune them

## Coverage

| Area | Rules | Data sources |
|---|---:|---|
| 🔑 **Identity: Entra ID & Active Directory (incl. AD CS, Kerberos, device code, service principals / AI agents)** | 39 | SigninLogs, AuditLogs, AADUserRiskEvents, AADServicePrincipalSignInLogs, SecurityEvent, IdentityInfo |
| 🪟 **Windows** | 18 | SecurityEvent, Event (System, PowerShell, PrintService, Application) |
| 💻 **Endpoint: Defender for Endpoint** | 42 | DeviceProcessEvents, DeviceEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceRegistryEvents, DeviceFileCertificateInfo |
| 📧 **Email: Defender for Office 365 & Exchange Online** | 14 | EmailEvents, EmailAttachmentInfo, EmailPostDeliveryEvents, UrlClickEvents, OfficeActivity |
| 🗂️ **Microsoft 365: SharePoint, OneDrive, Teams, Power Automate, eDiscovery** | 7 | OfficeActivity, CloudAppEvents |
| ☁️ **Defender for Cloud Apps (incl. GitHub)** | 6 | CloudAppEvents, DeviceEvents |
| 🛡️ **Defender XDR: Cloud (incl. AI threat protection), Identity, Endpoint alerts** | 7 | SecurityAlert, AlertInfo, AlertEvidence, IdentityQueryEvents, AzureActivity |
| 🌩️ **Cloud: Azure, AWS, Google Cloud (incl. Bedrock / Azure OpenAI LLMjacking)** | 47 | AzureActivity, AzureDiagnostics, StorageBlobLogs, AzureDevOpsAuditing, AWSCloudTrail, GCPAuditLogs |
| 🌐 **Network, web & SIEM health** | 19 | CommonSecurityLog (any CEF firewall/proxy), ASIM DNS (`_Im_Dns`), Application Gateway WAF, Threat Intelligence |
| 🗄️ **Data: Azure SQL, PAM vaults** | 6 | SQL auditing (AzureDiagnostics), CyberArk / ARCON (CommonSecurityLog) |
| 🐧 **Linux & VMware ESXi** | 3 (+3 in endpoint) | Syslog, Defender for Endpoint on Linux |

Full list with ATT&CK links: **[docs/CATALOG.md](docs/CATALOG.md)**

## Highlights

A few detections that show the level of detail I aimed for:

- **Password spray that found a password.** Error **50055** (password expired) and **50074 / 53003** (stopped by MFA or Conditional Access) all mean the attacker guessed the *correct* password. The rule treats them as hits, not failures.
- **MFA fatigue that knows the difference.** It counts real denials (500121), never the normal "MFA required" interrupt, and flags `ApprovedAfterFatigue` when the user gave in.
- **Token theft and AiTM.** ID Protection's anomalous-token and attacker-in-the-middle detections, which MFA does not stop.
- **App-only permission grants and federated credentials.** Tenant-wide `Mail.Read` grants and secretless workload-identity backdoors on apps and managed identities.
- **Cloud key harvesting.** One rule covers `listKeys` / `regenerateKey` / connection-string reads across ~15 Azure services. Keys bypass Entra ID and Conditional Access entirely.
- **Beaconing.** Uses the jitter (standard deviation / mean) of connection intervals, not just a connection count.
- **Per-host traffic anomalies.** `series_decompose_anomalies` against each host's own 7-day baseline.
- **Behavioural ransomware.** Mass renames, ransom notes in many folders, backup files deleted, backup and security services stopped.
- **Email that got through.** Delivered phish, delivered malware, ZAP failures, DMARC-failing spoofs of your own domain and VIP display-name impersonation.
- **Data-plane exfiltration.** Anonymous blob reads, mass blob deletion/overwrite (cloud ransomware), database and disk exports, and SQL table dumps.

## Rule format

Each file in `detections/` uses the same YAML schema Microsoft uses for Sentinel analytics rules:

```yaml
id: <stable GUID>
name: Entra ID - Password spray from a single IP
severity: High
requiredDataConnectors: [...]
queryFrequency: 30m
queryPeriod: 30m
tactics: [CredentialAccess]
relevantTechniques: [T1110.003]
query: |
  ...
entityMappings: [...]
```

## Deploy a rule

- **Portal:** Microsoft Sentinel / Defender portal → **Analytics → Create → Scheduled query rule**. Paste the `query`, then copy the frequency, period, tactics and entity mappings from the YAML.
- **As code:** the YAML works with Sentinel Repositories and ARM conversion tooling. Stable `id`s mean redeploys update rules in place.

Some rules use **watchlists** (`VIPUsers`, `SensitiveSites`) or **UEBA** (`IdentityInfo`). This is noted in each rule's description.

Before enabling incident creation, run each query over 7–14 days in **Logs** and tune it using the false-positive notes.

## How every query is validated

```
detections/*.yaml ──► tools/lint.py ──────► required fields, IDs, tactics, ATT&CK IDs,
                 │                          entity columns actually produced by the query
                 └──► tools/validator ───► Microsoft Sentinel KQL analyzer
                                            + built-in Sentinel table schemas + ASIM functions
                                            + Azure-Sentinel custom table schemas
```

The validator uses `Microsoft.Azure.Sentinel.KustoServices`, the analyzer Microsoft runs in the Azure-Sentinel repository's own CI. It catches unknown columns, wrong types, non-existent functions and syntax errors before a rule ever reaches a workspace.

```bash
python tools/lint.py detections --catalog docs/CATALOG.md --json docs/catalog.json
bash tools/validator/fetch-schemas.sh
dotnet run --project tools/validator -c Release -- detections .schemas/azure-sentinel/.script/tests/KqlvalidationsTests
```

Requires Python 3.10+ and the .NET 8 SDK.

> **What validation proves:** each query is valid KQL against the real schemas. Detection quality in *your* environment still depends on your data and tuning, so test before you alert.

## Related projects

| Repo | What it does |
|---|---|
| [siem-onboarding-kit](https://github.com/rizwancyberlock-svg/siem-onboarding-kit) | Onboard the log sources these rules need, and size them |
| [open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections) | The same depth for Google SecOps (YARA-L 2.0) |
| [soc-triage-playbooks](https://github.com/rizwancyberlock-svg/soc-triage-playbooks) | Decision-tree playbooks for when these alerts fire |
| [rosetta-siem](https://github.com/rizwancyberlock-svg/rosetta-siem) | Translate detections between YARA-L, KQL, SPL and AQL |

## Roadmap

- [ ] Hunting queries for each area (`hunting/`)
- [ ] Okta, Palo Alto, Zscaler and Kubernetes (AKS audit) packs
- [ ] Sample data and expected results for regression tests
- [ ] One-click ARM template deployment

## Contributing

PRs welcome. CI tells you within minutes whether your query is valid. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

Built and maintained by **Rizwan Ahmed** · [LinkedIn](https://www.linkedin.com/in/rizwan-ahmed-cdc/) · MIT licensed
