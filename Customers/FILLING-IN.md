# Filling in a customer file

This page shows what to change in `_Template.json` for a new customer, field by field. To learn what the tool does with a customer file, see [README.md](README.md).

## In short

| Field | Must you change it? | What to enter |
| --- | --- | --- |
| `type`, `version` | **No, never** | Leave them as they are |
| `customer` | **Yes, always** | The customer's name |
| `tenantId` | **Strongly advised** | The customer's tenant ID (a GUID) |
| `description` | Optional | Free text for yourself |
| `_help`, `_examples` | No | Ignored by the tool; you can keep or delete them |
| Everything else | Only what applies | Leave the rest empty (`[]`, `""` or `null`) |

A file that only has `customer` and `tenantId` filled in is valid: it does nothing on the Customer Settings page and uses the plain blueprints.

## Step by step

1. On the **Customer Settings** page, click **New from Template...** and enter the customer's name. The tool creates `Customers\<name>.json` and opens it in Notepad. Never edit `_Template.json` itself.
2. Fill in the three **header fields** (see below).
3. Go through the **sections** and fill in only what this customer needs. Copy the shape of an entry from `_examples` at the bottom of the file.
4. Save, then click **Reload** in the tool. If anything is wrong, the tool lists every problem with the name of the field. Fix them and click **Reload** again.

## The header fields

```json
"type": "DefenderConfigurator.Customer",
"version": 1,
"customer": "Contoso",
"tenantId": "00000000-0000-0000-0000-000000000000",
"description": "Contoso Belgium, onboarded November 2026",
```

- **`customer`**: required. The tool uses it in the customer list, in reports and in the reason of every blueprint value you override.
- **`tenantId`**: optional, but fill it in. With a tenant ID, the tool refuses to read or apply this file while you are signed in to another tenant, so you cannot apply one customer's settings to another customer by mistake. To find it, open Entra ID > Overview > *Tenant ID*.
- **`description`**: optional, free text.

## The sections

The sections are explained below in the order of the file. "Leave empty" shows what an unused section looks like.

### `blueprintOverrides`: a blueprint value this customer wants differently

```json
"blueprintOverrides": [
  { "area": "MdiFeatures", "name": "IsAutoActivationEnabled", "value": false, "reason": "This customer activates servers one by one." }
]
```

| Field | What to enter |
| --- | --- |
| `area`, `name` | Copy both from the setting's line in the blueprint file of its menu, for example `Blueprint\Endpoints.json`: `{ "area": "AdvancedFeatures", "name": "TamperProtection", ... }`. Upper and lower case must match. [Blueprint/README.md](../Blueprint/README.md) explains what each setting does |
| `value` | It depends on the setting. For on/off settings use `true` or `false`, **without quotes**. For threat policy levels use `"Standard"` or `"Strict"`. For the enforcement scope of a platform use `"Off"`, `"AllDevices"` or `"TaggedDevices"`. For name settings use a name in quotes. For Intune policies use `true` or an object with the options this customer wants, for example `{ "NetworkProtection": "Audit" }`; the other options keep their default |
| `reason` | Optional: why this customer differs. It is shown in the comparison and the report |

Leave empty: `[]`. List each setting once.

Customer files made before the rename to blueprints call this section `baselineOverrides`. The tool still reads that name, so older files keep working. Use only one of the two names in a file.

#### Settings you can override

The tables below list every setting, per menu, with the value the blueprint file sets for it (**Blueprint**). An override changes that value for this customer only.

- *Not in the blueprint* means the blueprint file does not set this setting. An override adds it for this customer.
- Some Endpoints advanced features need a licence or an integration. Without it, the Apply Blueprints page shows them as *Cannot be compared or set*.

##### Defender Portal (`Blueprint\DefenderPortal.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `PreviewFeatures` | `XdrAndMdi` | Defender XDR and Defender for Identity | `true` / `false` | `true` (on) |
| `PreviewFeatures` | `Mde` | Defender for Endpoint | `true` / `false` | `true` (on) |
| `PreviewFeatures` | `Mda` | Defender for Cloud Apps | `true` / `false` | `true` (on) |

##### Endpoints (`Blueprint\Endpoints.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `AdvancedFeatures` | `EnableEDRInBlockMode` | Enable EDR In Block Mode | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `EnableMicrosoftDefenderAntivirusInAuditMode` | Enable Microsoft Defender Antivirus In Audit Mode | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `DeviceDiscovery` | Device Discovery | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `HidePotentialDuplicateDeviceRecords` | Hide Potential Duplicate Device Records | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `AllowOrBlockFile` | Allow Or Block File | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `SkypeForBusinessIntegration` | Skype For Business Integration | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `ShowUserDetails` | Show User Details | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `MicrosoftDefenderForIdentityIntegration` | Microsoft Defender For Identity Integration | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `AutomaticallyResolveAlerts` | Automatically Resolve Alerts | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `MicrosoftDefenderForCloudApps` | Microsoft Defender For Cloud Apps | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `AzureInformationProtection` | Azure Information Protection | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `TamperProtection` | Tamper Protection | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `CustomNetworkIndicators` | Custom Network Indicators | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `WebContentFiltering` | Web Content Filtering | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `MicrosoftEndpointDLP` | Microsoft Endpoint DLP | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `DownloadQuarantinedFiles` | Download Quarantined Files | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `RestrictCorrelationToWithinScopedDeviceGroups` | Restrict Correlation To Within Scoped Device Groups | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `ExcludeDevices` | Exclude Devices | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `ActiveIncidentResponse` | Active Incident Response | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `AggregatedReporting` | Aggregated Reporting | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `LowFidelityEnrichmentEnabled` | Low Fidelity Enrichment Enabled | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `IsolationExclusionRules` | Isolation Exclusion Rules | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal` | Default To Streamlined Connectivity When Onboarding Devices In Defender Portal | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud` | Apply Streamlined Connectivity Settings To Devices Managed By Intune And Defender For Cloud | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `PreviewFeatures` | Preview Features | `true` / `false` | not in the blueprint |
| `AdvancedFeatures` | `PurviewSharing` | Purview Sharing | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `MicrosoftIntuneConnection` | Microsoft Intune Connection | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `AuthenticatedTelemetry` | Authenticated Telemetry | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `LiveResponse` | Live Response | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `LiveResponseForServers` | Live Response For Servers | `true` / `false` | `true` (on) |
| `AdvancedFeatures` | `LiveResponseUnsignedScriptExecution` | Live Response Unsigned Script Execution | `true` / `false` | `false` (off) |
| `MdeScope` | `Enabled` | Use MDE to enforce security configuration settings from Intune | `true` / `false` | `true` (on) |
| `MdeScope` | `WindowsClient` | Enforcement scope: Windows Client devices | `"Off"` / `"AllDevices"` / `"TaggedDevices"` | `"TaggedDevices"` |
| `MdeScope` | `WindowsServer` | Enforcement scope: Windows Server devices | `"Off"` / `"AllDevices"` / `"TaggedDevices"` | `"TaggedDevices"` |
| `MdeScope` | `DomainControllers` | Enforcement scope: Windows Server Domain Controller devices | `"Off"` / `"TaggedDevices"` | `"TaggedDevices"` |
| `MdeScope` | `Linux` | Enforcement scope: Linux devices | `"Off"` / `"AllDevices"` / `"TaggedDevices"` | `"TaggedDevices"` |
| `MdeScope` | `MacOS` | Enforcement scope: macOS devices | `"Off"` / `"AllDevices"` / `"TaggedDevices"` | `"TaggedDevices"` |

##### Intune (`Blueprint\Intune.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `IntunePolicies` | `DefenderAntivirus` | Defender Antivirus policy 'Defender Antivirus - Baseline' | `true`, or an object with `NetworkProtection` (`"Block"` / `"Audit"`), `PotentiallyUnwantedApps` (`"Block"` / `"Audit"`), `CloudBlockLevel` (`"High"` / `"HighPlus"` / `"ZeroTolerance"`), `SampleSubmission` (`"SendAll"` / `"SendSafe"`), `QuickScanTime` (`"HH:mm"`), `CpuLimit` (5 to 100), `IgnoreLocalAdminExclusions` (`true` / `false`) | Block, Block, High, SendAll, `"12:00"`, 50, `true` |
| `IntunePolicies` | `AsrRules` | Attack surface reduction rules policy 'ASR Rules - Baseline' | `true`, or an object with `Mode` (`"Standard"` / `"Block"` / `"Audit"`) and `ControlledFolderAccess` (`"Audit"` / `"Block"` / `"NotConfigured"`) | Standard, Audit |
| `IntunePolicies` | `ForgottenSettings` | Forgotten Defender settings policy 'Defender - Forgotten Settings' | `true`, or an object with `EnableFileHashComputation`, `AllowSwitchToAsyncInspection`, `EnableConvertWarnToBlock`, `OobeEnableRtpAndSigUpdate`, `HideExclusionsFromLocalAdmins`, `HideExclusionsFromLocalUsers`, `QuickScanIncludeExclusions` (each `true` / `false` / `"NotConfigured"`) and `IntelTDTEnabled` (`"On"` / `"Off"` / `"Default"` / `"NotConfigured"`) | `true` for all, except `AllowSwitchToAsyncInspection` `false`; `IntelTDTEnabled` `"On"` |
| `IntunePolicies` | `AiAgentProtection` | AI agent runtime protection policy 'AI Agent Runtime Protection - Baseline' | `true`, or an object with `Mode` (`"Audit"` / `"Block"`) | Audit |

An override with an object only changes the options it names. An Intune policy that already exists in the tenant is never changed: the override only affects a policy the tool creates, and what the comparison expects.

##### Identities (`Blueprint\Identities.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `MdiFeatures` | `IsAutoWindowsAuditingEnabled` | Automatic Windows auditing configuration | `true` / `false` | `true` (on) |
| `MdiFeatures` | `IsAutoActivationEnabled` | Automatic sensor v3.x activation | `true` / `false` | `true` (on) |
| `MdiActionAccount` | `UseLocalSystem` | Response actions use the Local System account of the sensor | `true` / `false` | `true` (on) |

##### Cloud Apps (`Blueprint\CloudApps.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `MdaSettings` | `FileMonitoring` | File monitoring | `true` / `false` | `true` (on) |
| `MdaSettings` | `EnforceAppAccess` | Enforce app access (Defender for Endpoint) | `true` / `false` | `true` (on) |
| `MdaSettings` | `UserEnrichment` | User enrichment (Cloud Discovery) | `true` / `false` | `true` (on) |
| `MdaSettings` | `M365Components` | All Microsoft 365 app connector components on | **only `true`** | `true` (on) |
| `MdaSettings` | `AzureConnector` | Microsoft Azure app connector enabled | **only `true`** | `true` (on) |

##### Email and Collaboration (`Blueprint\EmailAndCollaboration.json`)

| `area` | `name` | Setting | Allowed `value` | Blueprint |
| --- | --- | --- | --- | --- |
| `MdoPolicies` | `AntiPhishing` | Anti-phishing policy 'Baseline anti-phishing' | `"Standard"` / `"Strict"` | `"Standard"` |
| `MdoPolicies` | `AntiSpam` | Anti-spam policies 'Baseline anti-spam' | `"Standard"` / `"Strict"` | `"Standard"` |
| `MdoPolicies` | `AntiMalware` | Anti-malware policy 'Baseline anti-malware' | `"Standard"` / `"Strict"` | `"Standard"` |
| `MdoPolicies` | `SafeAttachments` | Safe Attachments policy 'Baseline Safe Attachments' | `"Standard"` / `"Strict"` | `"Standard"` |
| `MdoPolicies` | `SafeLinks` | Safe Links policy 'Baseline Safe Links' | `"Standard"` / `"Strict"` | `"Standard"` |
| `MdoTenant` | `SafeAttachmentsForSpoTeamsOdb` | Safe Attachments for SharePoint, OneDrive and Teams | `true` / `false` | `true` (on) |
| `MdoTenant` | `PriorityAccountProtection` | Priority account protection | `true` / `false` | `true` (on) |
| `MdoTeams` | `ZapEnabled` | Zero-hour auto purge (ZAP) for Teams | `true` / `false` | `true` (on) |
| `MdoTeams` | `MalwareQuarantineTag` | Quarantine policy for malware | a quarantine policy name | `"AdminOnlyAccessPolicy"` |
| `MdoTeams` | `HighConfidencePhishQuarantineTag` | Quarantine policy for high confidence phishing | a quarantine policy name | `"AdminOnlyAccessPolicy"` |
| `MdoReported` | `TeamsReporting` | Users can report messages in Teams | `true` / `false` | `true` (on) |
| `MdoAutomation` | `EmailSimilarityClustersAutoRemediationEnabled` | Remediate similar email message clusters automatically | `true` / `false` | `true` (on) |
| `MdoAutomation` | `UrlSimilarityClustersAutoRemediationEnabled` | Remediate similar URL clusters automatically | `true` / `false` | `true` (on) |
| `MdoAutomation` | `FileSimilarityClustersAutoRemediationEnabled` | Remediate similar file clusters automatically | `true` / `false` | `true` (on) |

If you change a blueprint file, its new values are used for every customer without an override for that setting.

### `endpoints.deviceGroups`: device groups

```json
"deviceGroups": [
  {
    "Name": "Servers",
    "Description": "Servers whose name starts with SRV-",
    "AutoRemediationLevel": 7,
    "IsUnassignedMachineGroup": false,
    "MachineGroupAssignments": [],
    "GroupRules": [
      { "OperatorType": 1, "Property": 0, "PropertyValue": "SRV-" },
      { "OperatorType": 0, "Property": 1, "PropertyValue": "" },
      { "OperatorType": 0, "Property": 2, "PropertyValue": "" },
      { "OperatorType": 4, "Property": 3, "PropertyValue": "[]" }
    ]
  }
]
```

The fields are the portal's own, with number codes:

- `AutoRemediationLevel`:

  | Code | Automation level |
  | --- | --- |
  | `3` | Full - remediate threats automatically |
  | `7` | Semi - require approval for non-temp folders remediation |
  | `6` | Semi - require approval for core folders remediation |
  | `2` | Semi - require approval for any remediation |
  | `1` | No automated response |

- `GroupRules`: always all four rules, in this order. A rule you don't use keeps an empty value.

  | `Property` | Field | `OperatorType` | `PropertyValue` |
  | --- | --- | --- | --- |
  | `0` | Name | `0` contains, `1` starts with, `2` ends with | text |
  | `1` | Domain | `0` contains, `1` starts with, `2` ends with | text |
  | `2` | Tag | `0` contains, `1` starts with, `2` ends with | text |
  | `3` | OS | `4` (is one of) | a list as text, for example `"[\"Windows11\",\"WindowsServer2022\"]"`, or `"[]"` |

  A device joins the group when all filled-in rules match. Fill in at least one rule: a group without rules takes every device that no higher-ranked group has.
- `MachineGroupAssignments`: the Entra ID groups with access. Keep it `[]` and add access in the portal afterwards. That part was not recorded.
- Leave out `MachineGroupId` and `Priority`. The tool adds the group as a new one (`MachineGroupId -1`), just above *Ungrouped devices*.

**Easier:** create the group with **New Group...** on the *Device Groups* page of a reference tenant, or set it up there by hand. Then use **Export...** and paste the group from that file here. The tool removes its identifiers. *Ungrouped devices* is skipped automatically.

Leave empty: `[]`.

### `endpoints.deviceTags`: tags on devices

```json
"deviceTags": [
  { "tag": "Server", "devices": ["SRV-DC01", "SRV-FILE01"] }
]
```

- `tag`: 1 to 200 characters, no comma or semicolon.
- `devices`: device names as Defender for Endpoint shows them. Each name must match exactly one device.

Leave empty: `[]`.

### `endpoints.deviceTagRules`: rules that tag devices automatically

```json
"deviceTagRules": [
  {
    "name": "Servers",
    "tag": "Server",
    "match": "AND",
    "conditions": [
      { "property": "DeviceName", "operator": "StartsWith", "value": "SRV-" },
      { "property": "OnboardingStatus", "operator": "In", "value": ["Onboarded"] }
    ]
  }
]
```

A rule adds its tag to every device that matches, now and later (Settings > Microsoft Defender XDR > Asset rule management).

- `name`: at most 100 characters. If the tenant already has a rule with this name, the tool leaves that rule alone.
- `tag`: 1 to 200 characters, no comma or semicolon.
- `match`: `AND` (all conditions) or `OR` (any condition). If you leave it out, the tool uses `AND`.
- `conditions`: one or more, each with a `property`, an `operator` and a `value`:

| `property` | `operator` | `value` |
| --- | --- | --- |
| `DeviceName` | `Equals` or `StartsWith` | text |
| `Domain` | `StartsWith` or `Equals` | text |
| `OSPlatform` | `In` | a list of the portal's names, for example `["WindowsServer2025"]` |
| `InternetFacing` | `Equals` | `true` or `false`, without quotes |
| `OnboardingStatus` | `In` | a list of `Onboarded`, `NotOnboarded`, `Unsupported`, `InsufficientInfo` |
| `Tags` | `In` | a list of device tags |

Before creating a rule, the tool asks the portal how many devices match, as the portal itself does. If the portal refuses a condition, the rule is not created. Use the *Device Tag Rules* page under Endpoints to try a rule first.

Leave empty: `[]`.

### `identities.directoryServicesAccounts`: Defender for Identity gMSA

```json
"directoryServicesAccounts": [
  { "accountName": "gmsa_MDI", "domain": "contoso.local" }
]
```

- `accountName`: the gMSA name only, **without** the domain and **without** the `$` at the end.
- `domain`: the DNS name of the Active Directory domain, not the NetBIOS name (`contoso.local`, not `CONTOSO`).

Leave empty: `[]`.

### `rbac.roles`: Defender XDR roles (Unified RBAC)

```json
"roles": [
  {
    "name": "SOC analyst",
    "description": "Investigates and handles alerts and incidents.",
    "permissions": ["microsoft.xdr/secops/securitydata/alerts/manage"],
    "groups": ["SG-SOC-Analysts"],
    "scopes": ["/"]
  }
]
```

- `name`: at most 100 characters. If the tenant already has a role with this name, the tool leaves that role alone.
- `permissions`: Defender permission names, all starting with `microsoft.xdr/`. To get the right names, export a role from a configured tenant on the RBAC page.
- `groups`: Entra ID groups, given as an object ID or as a display name. A display name must match exactly one group.
- `scopes`: `/` for all workloads, or one or more of `Mde`, `Mdo`, `Mdi`, `Mda`, `Mdc`. If you leave it out, the tool uses `/`.

Applying roles needs a Graph sign-in with the Defender RBAC option. Leave empty: `[]`.

### `cloudApps.managedDomains`: the customer's own domains

```json
"managedDomains": ["contoso.com", "contoso.be"]
```

These are plain domain names, without `https://` or `*.`. Leave empty: `[]`.

### `cloudApps.ipRanges`: named IP ranges

```json
"ipRanges": [
  { "name": "Head office", "category": "Corporate", "subnets": ["203.0.113.0/24"], "tags": [] }
]
```

- `name`: 1 to 100 characters, without `<`, `>`, `"` or `\`.
- `category`: exactly one of `Corporate`, `Administrative`, `Risky`, `VPN`, `Cloud provider`, `Other`.
- `subnets`: single IP addresses or CIDR ranges (`198.51.100.10`, `203.0.113.0/24`).
- `tags`: optional, may stay `[]`.

Leave empty: `[]`.

### `email.reportedMessages`: where user-reported messages go

```json
"reportedMessages": { "destination": "Both", "mailbox": "reportedmessages@contoso.com" }
```

- `destination`: `Microsoft`, `Both` (Microsoft and the mailbox) or `Mailbox`.
- `mailbox`: required unless `destination` is `Microsoft`. It must be a user or shared mailbox in the customer's tenant.

Leave empty: `null`. Unlike the other sections, this one **is not a list**, and it **replaces** the current setting in the tenant.

### `email.priorityAccounts`: priority accounts

```json
"priorityAccounts": ["ceo@contoso.com", "cfo@contoso.com"]
```

Enter email addresses or user principal names, at most 250. Leave empty: `[]`.

### `email.impersonationProtection`: users and domains to protect against impersonation

```json
"impersonationProtection": {
  "users": ["Jane Doe;jane.doe@contoso.com"],
  "domains": ["fabrikam.com"]
}
```

- `users`: each entry is `Display name;address`, with a **semicolon** in between and no comma in the name. If you enter an address only, the tool uses it as the name too. At most 350 users.
- `domains`: partner domains, as plain domain names.

Leave empty: keep both lists as `[]`. Don't remove the object.

### `email.safeLinksDoNotRewrite`: URLs that Safe Links must not rewrite

```json
"safeLinksDoNotRewrite": ["https://intranet.contoso.com/*"]
```

A URL cannot contain spaces or commas. Use `*` as a wildcard. Leave empty: `[]`.

### `email.malwareAdminNotification`: who hears about malware from internal senders

```json
"malwareAdminNotification": "secops@contoso.com"
```

Enter one email address. Leave empty: `""`.

## Common mistakes

| Problem | Fix |
| --- | --- |
| *not valid JSON* | Usually a missing or extra comma. Every entry in a list or object needs a comma after it **except the last one**. Check the line in the message, or paste the file into a JSON checker |
| A `\` in a value | JSON reads `\` as an escape character. Write `\\`, for example `"CONTOSO\\svc"` |
| `"true"` instead of `true` | On/off values in `blueprintOverrides` are written without quotes |
| A single value where a list is expected | Lists always use `[ ]`, even for one item: `["contoso.com"]` |
| Notepad saved the file in another encoding | Save it as UTF-8 |
| The section was deleted | Missing sections are treated as empty, so this is allowed. Keeping them makes the file easier to read |
| The wrong customer applied to a tenant | Fill in `tenantId`. The tool then refuses to apply the file anywhere else |

## A complete example

This file fills in every section, so you can see all options together. Replace the names, addresses and IDs with the customer's own, and remove what this customer does not need.

**What this example does:**

- **Blueprint overrides:**
  - Defender for Identity sensors are activated one by one, not automatically.
  - Anti-spam and anti-phishing are created with the Strict level.
  - Teams uses its own quarantine policy for malware.
  - User enrichment stays off, because this customer's Cloud Discovery logs are already uploaded.
  - Security settings management stays off for macOS, because this customer manages its Macs with another tool.
  - The Defender Antivirus policy is created with network protection in audit mode and the daily quick scan at 13:00.
- **Endpoints:**
  - Creates the device group *Servers* for devices whose name starts with `SRV-`, with the automation level *Semi - require approval for non-temp folders remediation*.
  - Tags the servers and the kiosk devices.
  - Tags a file server and two pilot PCs with `MDE-Management`. With the enforcement scope on *On tagged devices* (as in the Endpoints blueprint), these devices get the Intune endpoint security policies.
  - Creates two tag rules: onboarded devices whose name starts with `SRV-` get the tag *Server*, and internet-facing devices get the tag *Internet facing*. Both rules also tag devices onboarded later.
- **Identities:** registers two gMSAs, one per Active Directory domain.
- **Defender roles:** creates a SOC analyst role for all workloads and a read-only role for the endpoint and identity workloads.
- **Cloud Apps:** adds three managed domains and three IP ranges (head office, VPN and the admin jump hosts).
- **Email:**
  - Sends reported messages to Microsoft and a mailbox.
  - Tags three priority accounts.
  - Protects two executives and a partner domain against impersonation.
  - Keeps two internal URLs out of Safe Links rewriting.
  - Notifies the security team about malware from internal senders.

The `tags` of an IP range stay empty. Add range tags in the portal.

```json
{
  "type": "DefenderConfigurator.Customer",
  "version": 1,
  "customer": "Contoso",
  "tenantId": "00000000-0000-0000-0000-000000000000",
  "description": "Contoso Belgium, onboarded November 2026",
  "blueprintOverrides": [
    { "area": "MdiFeatures", "name": "IsAutoActivationEnabled", "value": false, "reason": "Servers are activated one by one after a change request." },
    { "area": "MdoPolicies", "name": "AntiSpam", "value": "Strict", "reason": "Strict protection on request of the customer." },
    { "area": "MdoPolicies", "name": "AntiPhishing", "value": "Strict", "reason": "The finance department is a frequent phishing target." },
    { "area": "MdoTeams", "name": "MalwareQuarantineTag", "value": "AdminOnlyAccessPolicy", "reason": "Only the security team may release malware from quarantine." },
    { "area": "MdaSettings", "name": "UserEnrichment", "value": false, "reason": "Cloud Discovery logs are already uploaded; enrichment now would show users twice." },
    { "area": "MdeScope", "name": "MacOS", "value": "Off", "reason": "The Macs are managed with another tool." },
    { "area": "IntunePolicies", "name": "DefenderAntivirus", "value": { "NetworkProtection": "Audit", "QuickScanTime": "13:00" }, "reason": "Network protection starts in audit for the first month; most devices are on at 13:00." }
  ],
  "endpoints": {
    "deviceGroups": [
      { "Name": "Servers", "Description": "Servers whose name starts with SRV-", "AutoRemediationLevel": 7, "IsUnassignedMachineGroup": false, "MachineGroupAssignments": [],
        "GroupRules": [ { "OperatorType": 1, "Property": 0, "PropertyValue": "SRV-" }, { "OperatorType": 0, "Property": 1, "PropertyValue": "" }, { "OperatorType": 0, "Property": 2, "PropertyValue": "" }, { "OperatorType": 4, "Property": 3, "PropertyValue": "[]" } ] }
    ],
    "deviceTags": [
      { "tag": "Server", "devices": ["SRV-DC01", "SRV-DC02", "SRV-FILE01"] },
      { "tag": "Kiosk", "devices": ["KIOSK-RECEPTION", "KIOSK-WAREHOUSE"] },
      { "tag": "MDE-Management", "devices": ["SRV-FILE01", "PC-PILOT01", "PC-PILOT02"] }
    ],
    "deviceTagRules": [
      { "name": "Servers", "tag": "Server", "match": "AND", "conditions": [ { "property": "DeviceName", "operator": "StartsWith", "value": "SRV-" }, { "property": "OnboardingStatus", "operator": "In", "value": ["Onboarded"] } ] },
      { "name": "Internet-facing devices", "tag": "Internet facing", "conditions": [ { "property": "InternetFacing", "operator": "Equals", "value": true } ] }
    ]
  },
  "identities": {
    "directoryServicesAccounts": [
      { "accountName": "gmsa_MDI", "domain": "contoso.local" },
      { "accountName": "gmsa_MDI", "domain": "emea.contoso.local" }
    ]
  },
  "rbac": {
    "roles": [
      {
        "name": "SOC analyst",
        "description": "Investigates and handles alerts and incidents.",
        "permissions": [
          "microsoft.xdr/secops/rawdata/huntingschema/read",
          "microsoft.xdr/secops/securitydata/alerts/manage",
          "microsoft.xdr/secops/securitydata/response/manage"
        ],
        "groups": ["SG-SOC-Analysts"],
        "scopes": ["/"]
      },
      {
        "name": "Security reader (endpoints and identities)",
        "description": "Reads the security configuration and the security posture of devices and identities.",
        "permissions": [
          "microsoft.xdr/configuration/security/read",
          "microsoft.xdr/securityposture/read"
        ],
        "groups": ["SG-Security-Readers", "00000000-0000-0000-0000-000000000001"],
        "scopes": ["Mde", "Mdi"]
      }
    ]
  },
  "cloudApps": {
    "managedDomains": ["contoso.com", "contoso.be", "contoso.onmicrosoft.com"],
    "ipRanges": [
      { "name": "Head office", "category": "Corporate", "subnets": ["203.0.113.0/24"], "tags": [] },
      { "name": "VPN", "category": "VPN", "subnets": ["198.51.100.10", "198.51.100.11"], "tags": [] },
      { "name": "Admin jump hosts", "category": "Administrative", "subnets": ["192.0.2.16/29"], "tags": [] }
    ]
  },
  "email": {
    "reportedMessages": { "destination": "Both", "mailbox": "reportedmessages@contoso.com" },
    "priorityAccounts": ["ceo@contoso.com", "cfo@contoso.com", "hr.director@contoso.com"],
    "impersonationProtection": {
      "users": ["Jane Doe;jane.doe@contoso.com", "John Smith;john.smith@contoso.com"],
      "domains": ["fabrikam.com"]
    },
    "safeLinksDoNotRewrite": ["https://intranet.contoso.com/*", "https://erp.contoso.com/*"],
    "malwareAdminNotification": "secops@contoso.com"
  }
}
```

The IDs and addresses in this example are placeholders: `00000000-...` GUIDs, and the IP ranges reserved for documentation (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`).
