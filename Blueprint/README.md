# Blueprints

This folder has one blueprint per menu of Defender Configurator. A blueprint lists the value each setting should have in a new customer tenant, and the reason for it. The **Apply Blueprints** page compares a blueprint with the tenant and applies the settings you tick. Choose **All menus** there to compare and apply all of them at once.

This document explains what each blueprint changes, what that means for the customer, and what the tool sends to apply it.

## What a blueprint does and does not do

- A blueprint holds only **settings that fit any tenant**. Things that belong to one customer are never part of a blueprint. They go in a customer file (see [Customers/README.md](../Customers/README.md)): device groups and tags, directory services accounts, Defender RBAC roles, managed domains, IP address ranges, priority accounts and email values. A customer file can also override blueprint values for that customer. While a customer is chosen on the Customer Settings page, the Apply Blueprints page uses those overrides.
- Nothing is changed until you tick a setting, click **Apply Selected Settings** and confirm. The confirmation shows the tenant, every change, and a warning for the settings with a large effect.
- Before writing, the tool reads the tenant again. It then writes only the ticked settings that still differ, checks the tenant in the same call as every read and write, and reads everything back to verify. A setting the tenant refuses is shown as *Not applied*.
- If the Defender portal sign-in and the Exchange sign-in belong to different tenants, the tool refuses to apply.
- The tool **never changes an existing email or Intune policy**. A policy is only created when it is missing.
- If the sign-ins one apply needs (Defender, Exchange, Graph) belong to different tenants, the tool refuses to apply.

### Status of a setting after *Read Tenant and Compare*

| Status | Meaning |
| --- | --- |
| Matches the blueprint | Nothing to do. |
| Differs from the blueprint | The tool can apply the blueprint value. |
| Missing: '...' is created | An email policy with the blueprint's name does not exist yet; applying creates it. |
| Exists with other values: change it in the portal | An email policy with the blueprint's name exists but does not match Standard or Strict. The tool leaves it alone. |
| Not read, Not available, Cannot be set | The setting cannot be compared or applied here. The usual causes are a sign-in that is not connected, a missing licence, or a setting this tenant does not offer. The reason is shown. |

## Defender Portal (`DefenderPortal.json`)

Sign-in needed: **Defender Sign-in**.

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Preview features: Defender XDR and Defender for Identity (`PreviewFeatures/XdrAndMdi`) | On | New Defender XDR and Defender for Identity capabilities appear as soon as Microsoft releases them in preview. |
| Preview features: Defender for Endpoint (`PreviewFeatures/Mde`) | On | The same for Defender for Endpoint. This is the same portal setting as *Preview features* under Endpoints advanced features. |
| Preview features: Defender for Cloud Apps (`PreviewFeatures/Mda`) | On | The same for Defender for Cloud Apps. |

**Impact:** preview features are supported, but they can still change. They apply to every user of the tenant.

**How it is applied:** `Set-XdrConfigurationPreviewFeatures` (XDRInternals), one call for all workloads that differ.

## Endpoints (`Endpoints.json`)

Sign-in needed: **Defender Sign-in**. These are the Defender for Endpoint *Advanced features* (Settings > Endpoints > Advanced features).

| Setting | Blueprint | What it does |
| --- | --- | --- |
| EDR in block mode (`EnableEDRInBlockMode`) | On | Defender blocks malicious behaviour found by EDR, also when another antivirus product is the primary one. |
| Automatically resolve alerts (`AutomaticallyResolveAlerts`) | On | Alerts are closed when automated investigation finds nothing or remediates everything. |
| Allow or block file (`AllowOrBlockFile`) | On | Required for file indicators (allow and block lists). |
| Hide potential duplicate device records (`HidePotentialDuplicateDeviceRecords`) | On | Keeps the device inventory free of duplicates. |
| Custom network indicators (`CustomNetworkIndicators`) | On | Required for IP, URL and domain indicators, and for blocking unsanctioned cloud apps. |
| Tamper protection (`TamperProtection`) | On | Stops attackers and local administrators from switching off Defender protection. |
| Show user details (`ShowUserDetails`) | On | Shows Entra ID user details in the portal during investigations. |
| Microsoft Defender for Cloud Apps (`MicrosoftDefenderForCloudApps`) | On | Sends endpoint signals to Defender for Cloud Apps for cloud discovery without a proxy. Needed for *Enforce app access* in the Cloud Apps blueprint. |
| Web content filtering (`WebContentFiltering`) | On | Enables web content filtering policies and web activity reports. |
| Device discovery (`DeviceDiscovery`) | On | Finds unmanaged devices on the network so they can be onboarded or assessed. |
| Download quarantined files (`DownloadQuarantinedFiles`) | On | Quarantined files stay available for analysis. |
| Streamlined connectivity for new onboarding (`DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal`) | On | New onboarding packages use the consolidated Defender URL set. |
| Streamlined connectivity for Intune and Defender for Cloud (`ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud`) | On | Devices onboarded through Intune and Defender for Cloud use the consolidated URL set. |
| Live response (`LiveResponse`) | On | Analysts can open a remote shell on a device during an incident. |
| Live response for servers (`LiveResponseForServers`) | On | The same for servers. |
| Live response unsigned script execution (`LiveResponseUnsignedScriptExecution`) | **Off** | Only signed scripts may run through live response. |
| Microsoft Intune connection (`MicrosoftIntuneConnection`) | On | Shares device risk with Intune for compliance policies and Conditional Access. |
| Authenticated telemetry (`AuthenticatedTelemetry`) | On | Rejects telemetry from devices that cannot prove their identity. |
| Share endpoint alerts with Microsoft Purview (`PurviewSharing`) | On | Shares endpoint alerts with Purview for insider risk and compliance. |

**Impact:** most of these only switch on features. Review the settings that send data to another service (Defender for Cloud Apps, Purview, Intune) against the customer's agreements. A feature the tenant has no licence for is shown as *Cannot be set*.

**How it is applied:** `Set-XdrEndpointAdvancedFeatures` (XDRInternals), one call with only the settings that differ.

### Enforcement scope

Security settings management, under Settings > Endpoints > Configuration management > Enforcement scope. Defender for Endpoint applies the endpoint security policies from Intune, also to devices that are not enrolled in Intune.

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Use MDE to enforce security configuration settings from Intune (`MdeScope/Enabled`) | On | The main switch. |
| Windows Client devices (`MdeScope/WindowsClient`) | Tagged devices | Only devices with the tag `MDE-Management` get the policies. |
| Windows Server devices (`MdeScope/WindowsServer`) | Tagged devices | The same for servers. |
| Windows Server Domain Controller devices (`MdeScope/DomainControllers`) | Tagged devices | The same for domain controllers. The portal offers no *all devices* option for them. |
| Linux devices (`MdeScope/Linux`) | Tagged devices | The same for Linux. |
| macOS devices (`MdeScope/MacOS`) | Tagged devices | The same for macOS. |

The platform values are `Off`, `AllDevices` or `TaggedDevices` (domain controllers: `Off` or `TaggedDevices`).

**Impact:**
- With *tagged devices*, nothing happens on a device until it has the tag `MDE-Management`. Tag the devices on the *Device Tags* page, or in a customer file.
- `AllDevices` applies the Intune endpoint security policies to every device of that platform. The confirmation warns about it.
- Security settings management also needs the *Microsoft Defender for Endpoint* connector in Intune, with *Allow Microsoft Defender for Endpoint to enforce Endpoint Security Configurations* turned on.
- Turning the main switch **on** in the portal resets every platform to *all devices*, and the Configuration Manager setting to off. The tool sends the blueprint's platform values in the same request instead. Only platforms without a blueprint value get the portal's reset.

**How it is applied:**
- The tool reads the setting again in the same call: `GET apiproxy/mtp/siamApi/mdestatus`.
- It sends the whole object back with `PUT` to the same URL, as the portal does: `{"ascEnabled":true,"mdeEnabledWithSccm":...,"osFamilies":[{"osFamily":"Windows Client devices","mdeEnabled":2}, ...]}`.
- `mdeEnabled` is `0` (off), `1` (all devices) or `2` (tagged devices).
- The Configuration Manager setting (`mdeEnabledWithSccm`) is kept as it is. Turning the main switch off also turns it off, as in the portal.

The **Advanced Settings** and **Compare and Apply** pages under Endpoints use this same file. They only handle the advanced features and skip the enforcement scope settings.

## Intune (`Intune.json`)

Sign-in needed: **Graph Sign-in**, with `DeviceManagementConfiguration.ReadWrite.All`. These are Defender policies in Intune, the same ones the *Defender AV*, *Attack Surface Reduction*, *Forgotten Settings* and *AI Agent Protection* pages create.

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Defender Antivirus policy *Defender Antivirus - Baseline* (`IntunePolicies/DefenderAntivirus`) | The options below | A *Microsoft Defender Antivirus* policy (Endpoint security > Antivirus, Windows) with real-time, behaviour, script, email, archive and cloud-delivered protection on, the same 25 settings as *Preview Baseline* on the Defender AV page. |
| Attack surface reduction rules policy *ASR Rules - Baseline* (`IntunePolicies/AsrRules`) | Standard, controlled folder access in audit | An *Attack Surface Reduction Rules* policy (Endpoint security > Attack surface reduction) with Microsoft's three standard protection rules in block mode and the other rules in audit. |
| Forgotten Defender settings policy *Defender - Forgotten Settings* (`IntunePolicies/ForgottenSettings`) | Every setting at the value the Forgotten Settings page proposes | A settings catalog policy (Devices > Configuration) with the Defender settings the antivirus profile does not show: file hash computation, warn verdicts converted to block, protection during Windows setup, exclusions hidden from local admins and users, excluded files in the quick scan, Intel TDT. |
| AI agent runtime protection policy *AI Agent Runtime Protection - Baseline* (`IntunePolicies/AiAgentProtection`) | Audit | A *Microsoft Defender AI agent runtime protection* policy (Endpoint security, Windows). Defender inspects supported local AI agents for prompt injection and high-risk actions; in audit mode it reports detections and blocks nothing. |

The value of a policy is `true` (all options at their default) or an object with the options you want. Options you leave out keep their default.

```json
{ "area": "IntunePolicies", "name": "DefenderAntivirus", "value": { "NetworkProtection": "Audit", "CloudBlockLevel": "HighPlus" }, "reason": "..." }
{ "area": "IntunePolicies", "name": "AsrRules", "value": true, "reason": "..." }
```

| Policy | Option | Values | Default |
| --- | --- | --- | --- |
| `DefenderAntivirus` | `NetworkProtection` | `Block`, `Audit` | `Block` |
| | `PotentiallyUnwantedApps` | `Block`, `Audit` | `Block` |
| | `CloudBlockLevel` | `High`, `HighPlus`, `ZeroTolerance` | `High` |
| | `SampleSubmission` | `SendAll` (all samples automatically), `SendSafe` (safe samples automatically) | `SendAll` |
| | `QuickScanTime` | the time of the daily quick scan, as `"HH:mm"` | `"12:00"` |
| | `CpuLimit` | the CPU limit during scans, a whole number from 5 to 100 | `50` |
| | `IgnoreLocalAdminExclusions` | `true` (exclusions and settings added by local administrators are ignored) or `false` | `true` |
| `AsrRules` | `Mode` | `Standard` (standard protection rules in block, the others in audit), `Block` (all rules in block), `Audit` (all rules in audit) | `Standard` |
| | `ControlledFolderAccess` | `Audit`, `Block`, `NotConfigured` | `Audit` |
| `ForgottenSettings` | `EnableFileHashComputation`, `EnableConvertWarnToBlock`, `OobeEnableRtpAndSigUpdate`, `HideExclusionsFromLocalAdmins`, `HideExclusionsFromLocalUsers`, `QuickScanIncludeExclusions` | `true` (on), `false` (off) or `"NotConfigured"` (left out of the policy) | `true` |
| | `AllowSwitchToAsyncInspection` | `true` (network protection may switch to asynchronous inspection), `false` or `"NotConfigured"` | `false` |
| | `IntelTDTEnabled` | `"On"`, `"Off"`, `"Default"` (controlled by security intelligence updates) or `"NotConfigured"` | `"On"` |
| `AiAgentProtection` | `Mode` | `Audit` (every protection method reports, nothing is blocked) or `Block` (every protection method blocks) | `Audit` |

**Forgotten Defender settings.** At least one setting must be configured. As on the Forgotten Settings page, the tool checks every setting and value against Intune's own definition before it creates the policy; one Intune does not offer is left out and named in the result. The comparison then keeps showing that setting as different, because Intune cannot hold it. The policy has no template, so the tool finds it by its name among the settings catalog policies. Its description contains *Forgotten Defender settings*, so the Intune Documentation page finds it too.

**AI agent runtime protection.** This profile is new, so its settings are not written into the tool. The tool finds the template *Microsoft Defender AI agent runtime protection* for Windows in Intune (the newest version that is not deprecated) and reads its settings. For `Audit`, every choice setting with an audit option gets that option; for `Block`, the block option, or the audit option when a setting has no block option. A setting that Intune only shows under an option of a parent setting (for example a main switch) gets that parent option too. Settings without an audit or block option stay *Not configured*: the *AI Agent Protection* page lists them in its preview, so you can set them in Intune. When the tenant does not offer the profile yet, the setting shows *Cannot be compared or set*.

**How the tenant is compared:** the tool looks for a policy of the same profile with the blueprint's policy name.
- *Missing*: there is no such policy; applying creates it.
- *Matches the blueprint*: the policy has every setting of the blueprint with the blueprint's value. Settings the policy has in addition are not compared.
- *Exists with other values: change it in Intune*: a setting is missing or has another value. The status names the settings. The tool never changes an existing policy, so change it in Intune or rename it so the tool creates a new one.

**Impact:**
- **A new policy has no assignment.** No device gets it until you assign it to a group in the Intune admin center. The confirmation says so.
- Devices that are not enrolled in Intune only get these policies through security settings management (the enforcement scope in the Endpoints blueprint).
- Block mode for network protection and the ASR rules can block legitimate tools. Assign the policies to a pilot group first.

**How it is applied:** Microsoft Graph (beta), the same requests as the Defender AV and Attack Surface Reduction pages:
- Read: `GET deviceManagement/configurationPolicies?$filter=templateReference/templateFamily eq '...'`, and `GET deviceManagement/configurationPolicies('<id>')/settings` for a policy with the blueprint's name.
- Create: `POST deviceManagement/configurationPolicies` with the policy's settings.

Exploit Protection, App and Browser Isolation and Application control are not part of the Intune blueprint: they depend on files and choices that differ per customer. Create them on their own pages.

## Identities (`Identities.json`)

Sign-in needed: **Defender Sign-in**. These are Defender for Identity settings (Settings > Identities).

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Automatic Windows auditing configuration (`MdiFeatures/IsAutoWindowsAuditingEnabled`) | On | Defender for Identity configures the Windows event auditing it needs on the servers that have a sensor. Missing auditing is a common cause of health issues and missed detections. |
| Automatic sensor v3.x activation (`MdiFeatures/IsAutoActivationEnabled`) | On | Every eligible server onboarded to Defender for Endpoint is activated with the Defender for Identity sensor v3.x, starting within about an hour. |
| Response actions use Local System (`MdiActionAccount/UseLocalSystem`) | On | Response actions, such as disabling a user, run as the Local System account of the sensor, so no extra account is needed. |

**Impact:**
- **Automatic activation affects domain controllers and other eligible servers.** The confirmation warns about it. Set it to `false` when the customer wants to activate servers one by one.
- If you set `UseLocalSystem` to `false`, register a dedicated account (preferably a gMSA) under *Manage action accounts*, or response actions fail. The confirmation warns about this too.

**How it is applied:**
- The two advanced features: the portal API `apiproxy/aatp/api/defensor/defensorConfiguration`, one POST per switch with only that field, as recorded from the portal.
- The action account: `Set-XdrIdentityConfigurationRemediationActionAccount` (XDRInternals).

## Cloud Apps (`CloudApps.json`)

Sign-in needed: **Defender Sign-in**. These are Defender for Cloud Apps settings (Settings > Cloud apps).

| Setting | Blueprint | What it does |
| --- | --- | --- |
| File monitoring (`MdaSettings/FileMonitoring`) | On | Defender for Cloud Apps scans the files of the connected apps. Needed for file policies and for malware detection on files. |
| Enforce app access (`MdaSettings/EnforceAppAccess`) | On | Apps marked *Unsanctioned* are blocked on devices onboarded to Defender for Endpoint. |
| User enrichment (`MdaSettings/UserEnrichment`) | On | Cloud Discovery replaces the user identifiers from firewall, proxy and endpoint logs with Microsoft Entra ID user names (Cloud Discovery > User enrichment). |
| All Microsoft 365 app connector components on (`MdaSettings/M365Components`) | On | Turns on the six components of the Microsoft 365 connector: Entra ID users and groups, management events, sign-in events and apps, Microsoft 365 activities and files. Without them, activity policies, file policies and many detections get no data. |
| Microsoft Azure app connector enabled (`MdaSettings/AzureConnector`) | On | Enables the Microsoft Azure app connector when it is disabled, so Defender for Cloud Apps collects Azure activity for alerts and investigations. |

**Impact:**
- **Before applying Enforce app access, check which apps are marked Unsanctioned**: users lose access to them on their devices. The confirmation warns about it.
- Enforce app access needs Defender for Endpoint, the *Microsoft Defender for Cloud Apps* advanced feature (Endpoints blueprint), and network protection in block mode on the devices.
- Without the Defender for Endpoint licence, the setting is shown as *Cannot be set*.
- User enrichment: users from Cloud Discovery logs uploaded **before** it was turned on can show up twice.
- Microsoft 365 components:
  - The setting needs an existing Microsoft 365 app connector. Without one, it shows *Cannot be compared or set*, because connecting the connector needs consent in the portal.
  - Only `true` is allowed. Turning components off was not recorded, so it is done in the portal.
  - If the portal shows a component the tool does not know, nothing is sent.
- Microsoft Azure app connector:
  - The setting needs an existing Azure connector. Without one, it shows *Cannot be compared or set*, because connecting it needs consent in the portal.
  - Enabling uses the connection that was set up before. If that connection no longer works, the connector is enabled but stays disconnected: connect it again in the portal.
  - Only `true` is allowed. Disabling was not recorded, so it is done in the portal.

**How it is applied:** the portal API `apiproxy/mcas/cas/api`, with the requests recorded from the portal:
- File monitoring: `v1/settings/file_monitoring/`.
- Enforce app access: `v1/settings/`, with the other fields of that portal page sent unchanged.
- User enrichment: `v1/tenant_config/set_config/` with `{"pk":"resolveDiscoveryUserWithAAD","value":true}`.
- Microsoft 365 components: `app_connectors/set_app_settings/` with all six components `"true"`, as *Edit settings* in the portal sends them. The components are read again in the same call first.
- Microsoft Azure app connector: `v1/app_connectors/12260/enable_app_connector/` with `{"saasId":12260,"appName":"Microsoft Azure","appInstanceName":null}`, for each Azure connector that is still disabled when read again in the same call.

## Email and Collaboration (`EmailAndCollaboration.json`)

Sign-ins needed: **Exchange Sign-in**, and **Defender Sign-in** for MDO automation. Most settings need Defender for Office 365. Teams protection and priority account protection need Plan 2. Without the licence, a setting is shown as *Not available*.

### Threat policies

The policies keep their names, such as *Baseline anti-phishing*, which they had before baselines were renamed to blueprints. Tenants that already have these policies are then recognised, and no second policy is created.

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Anti-phishing (`MdoPolicies/AntiPhishing`) | Standard | Policy *Baseline anti-phishing*: spoof intelligence, DMARC handling, safety tips. With Defender for Office 365 it adds impersonation protection for your own domains and mailbox intelligence. |
| Anti-spam (`MdoPolicies/AntiSpam`) | Standard | Policy *Baseline anti-spam*: spam, bulk and phishing actions, quarantine policies, bulk threshold 6, zero-hour auto purge. Also the outbound policy *Baseline anti-spam - outbound*: sending limits (500 external and 1,000 internal recipients per hour, 1,000 per day), a user who exceeds them is blocked, and automatic forwarding to external addresses is blocked. |
| Anti-malware (`MdoPolicies/AntiMalware`) | Standard | Policy *Baseline anti-malware*: the common attachments filter rejects risky file types, zero-hour auto purge, only admins can release malware. |
| Safe Attachments (`MdoPolicies/SafeAttachments`) | Standard | Policy *Baseline Safe Attachments*: attachments are opened in a sandbox and malicious ones are blocked; only admins can release them. |
| Safe Links (`MdoPolicies/SafeLinks`) | Standard | Policy *Baseline Safe Links*: links in email, Teams and Office apps are rewritten and checked when clicked, including internal mail; users cannot click through to a malicious site. |

`Standard` and `Strict` are Microsoft's two recommended levels, the same values the policy pages of the tool use. Strict quarantines more instead of moving to Junk, and uses tighter thresholds and sending limits.

**Impact:**
- **A new policy applies to all accepted domains of the tenant and is turned on immediately.** The confirmation lists the domains.
- Custom policies win over the default policy. Preset security policies (Standard or Strict protection in the portal) win over custom policies.
- An existing policy with the same name is never changed. If it has other values, change it in the portal or rename it.

**How it is applied:** the Exchange Online cmdlets `New-<type>Policy` and `New-<type>Rule`, as on the policy pages. If the rule cannot be created, the new policy is removed again.

### Other email settings

| Setting | Blueprint | What it does |
| --- | --- | --- |
| Safe Attachments for SharePoint, OneDrive and Teams (`MdoTenant/SafeAttachmentsForSpoTeamsOdb`) | On | Files in SharePoint, OneDrive and Teams are checked by Safe Attachments too. Applies to the whole tenant. |
| Priority account protection (`MdoTenant/PriorityAccountProtection`) | On | Extra protection and reporting for the users tagged as priority accounts. Which users are tagged is managed on the Priority Accounts page. |
| ZAP for Teams (`MdoTeams/ZapEnabled`) | On | Zero-hour auto purge removes malicious Teams messages that are detected after delivery. |
| Teams: quarantine policy for malware (`MdoTeams/MalwareQuarantineTag`) | AdminOnlyAccessPolicy | Only admins can release Teams messages with malware. A tenant where this is not set already uses this policy, so it counts as a match. |
| Teams: quarantine policy for high confidence phishing (`MdoTeams/HighConfidencePhishQuarantineTag`) | AdminOnlyAccessPolicy | Only admins can release Teams messages with high confidence phishing. |
| Users can report messages in Teams (`MdoReported/TeamsReporting`) | On | Users can report suspicious Teams messages. Where Outlook reports go (Microsoft, a reporting mailbox) differs per customer and stays on the User Reported Settings page. |
| Remediate similar email clusters automatically (`MdoAutomation/EmailSimilarityClustersAutoRemediationEnabled`) | On | Automated investigation removes messages similar to a confirmed threat without waiting for approval. |
| Remediate similar URL clusters automatically (`MdoAutomation/UrlSimilarityClustersAutoRemediationEnabled`) | On | The same for messages with similar URLs. |
| Remediate similar file clusters automatically (`MdoAutomation/FileSimilarityClustersAutoRemediationEnabled`) | On | The same for messages with similar files. |

**Impact:**
- With automatic remediation, messages are removed from mailboxes without an analyst approving each action. The actions stay visible in the Action center.
- Like the portal, saving the automation settings records the signed-in account as the *automation approver*. The confirmation names that account.

**How it is applied:**
- Exchange Online cmdlets:
  - `Set-AtpPolicyForO365 -EnableATPForSPOTeamsODB`
  - `Set-EmailTenantSettings -EnablePriorityAccountProtection`
  - `Set-TeamsProtectionPolicy`, with only the fields that differ
  - `Set-ReportSubmissionPolicy -ReportChatMessageEnabled`
- MDO automation: the portal API `apiproxy/di/Save/AirConfiguration`, with the whole configuration read fresh in the same call, as recorded from the portal.

## Changing a blueprint

- Edit a value or reason in the JSON file, then click **Reload** on the Apply Blueprints page.
- Remove a line to leave that setting out of the blueprint.
- For one customer, copy the file, change the copy and load it with **Other File...**.
- The tool checks a file when it loads it and lists every problem: an unknown area or setting, a wrong value type, a duplicate, or an area that belongs to another menu.

```json
{
  "menu": "Identities",
  "name": "Identities blueprint",
  "version": "1.0",
  "description": "Defender for Identity settings for a new customer tenant.",
  "settings": [
    { "area": "MdiFeatures", "name": "IsAutoActivationEnabled", "value": false, "reason": "This customer activates servers one by one." }
  ]
}
```

Value types:
- `true` or `false` for switches;
- `"Standard"` or `"Strict"` for email policies;
- `true` or an object with options for Intune policies (see *Intune* above);
- the name of a quarantine policy for the Teams quarantine settings.
