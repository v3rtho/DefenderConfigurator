# DefenderConfigurator

A PowerShell tool with a graphical interface for setting a **Defender blueprint on a new customer tenant** when you onboard a new customer. It has two parts:

- **Defender portal.** Signs in to the customer's Defender portal, reads the tenant settings, shows them next to your blueprint, applies the settings you tick and writes a before/after report for the customer file. Every menu has its own blueprint file in the `Blueprint` folder; the *Apply Blueprints* page compares and applies them.
- **Intune policies.** Signs in to Microsoft Graph and creates Defender policies in Intune with a best-practice baseline: antivirus, forgotten Defender settings and attack surface reduction. It can also write an HTML document of those policies.

> **Built on unofficial APIs.** The tool uses the community module [XDRInternals](https://github.com/MSCloudInternals/XDRInternals), which calls the internal APIs of the Defender portal. Microsoft does not document or support those APIs, so a portal update can break a setting without warning. Always check the result in the portal.

## What it covers (version 0.5)

**Defender portal**

| Area | Read | Change |
| --- | --- | --- |
| Endpoint advanced features (EDR in block mode, tamper protection, web content filtering, live response, streamlined connectivity, Intune connection, and so on) | Yes | Yes |
| Preview features (Defender XDR and Identity, Endpoint, Cloud Apps) | Yes | Yes |
| Enforcement scope of security settings management (main switch and scope per platform) | Yes | Yes |
| Rule-based device tags (asset rule management) | Yes | Yes |
| Active Defender workloads | Yes | No, shown for information |

Separate pages, each with its own read, confirmation and verification. Device Groups, Device Tags, Enforcement Scope and Device Tag Rules are in the *Endpoints* menu; Preview Features and Defender RBAC in *Defender Portal*:

| Page | XDRInternals cmdlet | What you can do |
| --- | --- | --- |
| Preview Features | `Set-XdrConfigurationPreviewFeatures` | Turn preview features on or off per workload (XDR and Identity, Endpoint, Cloud Apps) |
| Device Groups | `Set-XdrEndpointDeviceRbacGroup` | Create a group with **New Group...** (name, description, automation level, and rules on name, domain and tag with *contains*, *starts with* or *ends with*, plus a list of OS names), reorder, edit (JSON), duplicate and delete device groups; export them to a file and import them into another tenant. A new group is built exactly as the portal sends it (recorded from the portal). User access (Entra ID groups) is added in the portal |
| Device Tags | `Set-XdrEndpointDeviceTag` | Find devices by name and add or remove manual tags on the selected devices. A new tag is created by adding it to a device; a tag without devices does not exist. For tags that devices get automatically, see Device Tag Rules |
| Enforcement Scope | `Invoke-XdrRestMethod` (portal API `mtp/siamApi/mdestatus`) | Security settings management: turn *Use MDE to enforce security configuration settings from Intune* on or off, and choose per platform (Windows Client, Windows Server, domain controllers, Linux, macOS) *Off*, *On all devices* or *On tagged devices* (tag `MDE-Management`). Ticking the switch starts the platforms on *tagged devices*, not the portal's *all devices* |
| Device Tag Rules | `Invoke-XdrRestMethod` (portal API `mtp/ndr/rulesengine/rules`) | Rule-based tags (asset rule management): list the rules with their conditions, tag, state and number of matching devices. Create a rule with up to four conditions (device name, domain, OS platform, internet facing, onboarding status, device tag), combined with AND or OR, after a preview of how many devices match. Rename a rule, change its tag, turn it off or on, or delete it. The conditions of an existing rule are changed in the portal. A customer file can also create rules (`endpoints.deviceTagRules`), with the same conditions |
| Defender RBAC | Microsoft Graph beta `roleManagement/defender` (not XDRInternals) | Show the unified RBAC status per workload; list roles and assignments; create custom roles from templates, your own selection of permissions or a JSON file; assign them to Entra ID groups for all or chosen workloads; export roles |

**Defender RBAC.** XDRInternals cannot create roles, so this page uses Microsoft's documented Graph beta API for Defender XDR unified RBAC, through the Graph sign-in with the option *Also request the Defender RBAC permission* (`RoleManagement.ReadWrite.Defender`, admin consent needed). Microsoft does not publish the full list of Defender permissions: the templates use only the permission names from Microsoft's Graph examples, and the page loads the tenant's own list when Graph returns it (otherwise the documented names plus the ones existing roles use). An existing role is never changed; when the assignment fails, the new role is removed again. Defender roles only apply to workloads where unified RBAC is turned on, which the page shows through the Defender portal session.

The portal stores all device groups as one list, and `Set-XdrEndpointDeviceRbacGroup` replaces that whole list. The Device Groups page therefore keeps every field exactly as the portal returned it, changes only what you edit, and saves only when the tenant still has the list you read. When you import groups from another tenant, the tool offers to remove their Entra ID group references, because those belong to the other tenant.

**Identities** (Defender for Identity, through the Defender portal sign-in)

| Page | How | What you can do |
| --- | --- | --- |
| Sensors | `Invoke-XdrRestMethod` (portal API, GET only) | Read-only: the sensors (domain, type, version, status, health, open issues, connection time, operating system, delayed update), the health issues with Microsoft's recommendations, and how many domain controllers, AD CS, AD FS and Entra Connect servers have a sensor. Warns about disconnected or unhealthy sensors and uncovered servers. Export to JSON (everything) or CSV (sensor list for Excel) |
| Advanced Features | `Invoke-XdrRestMethod` (portal API `api/defensor/defensorConfiguration`) | Turn *Automatic Windows auditing configuration* and *Automatic sensor v3.x activation* on or off. Turning on automatic activation shows an extra warning, because every eligible server onboarded to Defender for Endpoint then gets the sensor v3.x |
| Directory Accounts | `Invoke-XdrRestMethod` (portal API `odata/directoryServices`) | List the directory services accounts and add a gMSA (account name and domain). Accounts with a password are not added by the tool, and removing is done in the portal |
| Action Account | `Set-XdrIdentityConfigurationRemediationActionAccount` | Switch the response-action account between Local System and a dedicated account |

XDRInternals has no cmdlets for sensors, advanced features or directory services accounts, so these pages call the API behind the portal's own pages (under `https://security.microsoft.com/apiproxy/aatp/`) through `Invoke-XdrRestMethod`. The Sensors page only sends GET requests. The write requests of Advanced Features and Directory Accounts were recorded from the portal itself and are sent exactly as the portal sends them: one `POST` per switch with only that setting, and for a gMSA the same body as the portal's *Add credentials*. Like the other pages, every change checks the tenant in the same call, asks for confirmation and is read back. The API is undocumented, so check the portal when something looks wrong.

**Cloud Apps** (Defender for Cloud Apps, through the Defender portal sign-in)

| Page | How | What you can do |
| --- | --- | --- |
| Overview | `Invoke-XdrRestMethod` (portal API under `apiproxy/mcas/cas/api`) | A check of what a new tenant often misses: no or disconnected Microsoft 365 connector, connector components turned off, file monitoring off, no managed domains, user enrichment off, *Enforce app access* off or no Defender for Endpoint licence |
| App Connectors | portal API `v1/app_connectors`, `oauth/config`, `enable_app_connector` and `set_app_settings` | Shows the app connectors (connected, last connection) and the six components of the Microsoft 365 connector. **Enable Selected Connector** enables a connector that is disabled; **Turn On All Components** turns on the Microsoft 365 components that are off. Only switching on is offered; disabling a connector or turning a component off is done in the portal |
| Defender for Endpoint | portal API `v1/settings` | See whether Defender for Endpoint is licensed and connected, and turn *Enforce app access* on or off (block apps marked Unsanctioned on devices onboarded to Defender for Endpoint) |
| Organization and Files | portal API `v1/settings`, `v1/settings/file_monitoring` and `v1/tenant_config` | Change the managed domains; turn file monitoring on or off; turn Cloud Discovery *User enrichment* (Microsoft Entra ID user names for discovered users) on or off |
| IP Address Ranges | `Invoke-XdrRestMethod` (portal API `v1/subnet`) | List the custom ranges (optionally the built-in ones too), add a range with its addresses, category (Corporate, VPN, ...) and tags, and delete selected custom ranges. Warns when a private address is entered, because Defender for Cloud Apps only sees public addresses |

These requests were recorded from the portal and are sent the same way: the settings as the same multipart forms, read again in the same call so only the chosen value changes (when *Enforce app access* is turned off, the portal also asks to remove the app domains it gave to Defender for Endpoint, and so does the tool). The managed domains are only saved when the tenant still has the list that was read. Every change asks for confirmation, checks the tenant in the same call and is read back; a new range is only added when no custom range with that name exists. The API is undocumented, so check the portal when something looks wrong.

**Intune policies** (in the *Endpoints* menu, under *Intune policies*)

| Page | Creates |
| --- | --- |
| Defender AV | An Endpoint security antivirus policy with a best-practice baseline, and a read-only comparison of the existing antivirus policies with that baseline |
| Forgotten Settings | A settings catalog policy with Defender settings the antivirus profile does not show (file hash computation, hide exclusions, convert warn to block, and so on). You choose each setting and value |
| Attack Surface Reduction | ASR rules, Exploit Protection, App and Browser Isolation and Application control policies |
| AI Agent Protection | A *Microsoft Defender AI agent runtime protection* policy (detects prompt injection and high-risk actions of supported local AI agents) with every protection method in audit mode, or in block mode. The settings and options are read from the Intune template, so the policy follows what Intune offers; a setting without an audit or block option stays Not configured and is listed in the preview |
| Intune Documentation | Nothing: reads the endpoint security policies (and the Forgotten Settings policies) and writes an HTML document |

Every Intune policy is created **without an assignment**, and an existing policy is never changed.

**Email and collaboration** (Exchange Online PowerShell)

| Page | Creates |
| --- | --- |
| Anti-phishing | Anti-phishing policy and rule: spoof protection, DMARC handling, safety tips; with Defender for Office 365 also impersonation protection (users and domains), mailbox intelligence and the phishing threshold |
| Anti-spam | Inbound anti-spam policy and rule; optionally an outbound spam policy and rule with sending limits and automatic external forwarding blocked |
| Anti-malware | Anti-malware policy and rule with the common attachments filter, zero-hour auto purge and admin-only quarantine |
| Safe Attachments | Safe Attachments policy and rule (Block); optionally Safe Attachments for SharePoint, OneDrive and Teams (tenant-wide) |
| Safe Links | Safe Links policy and rule for email, Teams and Office apps |

Each page offers Microsoft's **Standard** or **Strict** values from [Recommendations for Microsoft 365 security settings](https://learn.microsoft.com/defender-office-365/recommended-settings-for-eop-and-office365). The rule is created **turned off** unless you tick "Turn the policy on now". An existing policy is never changed: when a policy or rule with the same name exists, nothing is created. When the rule cannot be created, the policy is removed again. In a tenant without Defender for Office 365, the settings that need it are left out and listed. After creating, the tool reads the policy back and reports any setting with a different value.

**Your own policy (on every email policy page).** Each policy page has a section *Your own policy: import or export*. Import policies of that type from a JSON file instead of using the Standard or Strict values. Start from **Save Example File** (Microsoft's Standard values for that policy type) or from **Export to File**, which writes the policies of that type from a tenant you configured by hand. Imported policies use the page's *Apply to domains* and *Turn the policy on now*, and the import has the same safety as **Create Policy**. **Check Against Tenant** shows beforehand which policies already exist and which settings the tenant does not offer. One file can hold all policy types: each page imports only its own types (Anti-spam: inbound and outbound; Safe Attachments: also the SharePoint, OneDrive and Teams setting).

```json
{
  "type": "DefenderConfigurator.EmailPolicies",
  "version": 1,
  "policies": [
    {
      "kind": "HostedContentFilter",
      "name": "Contoso anti-spam",
      "settings": { "BulkThreshold": 5, "SpamAction": "Quarantine", "QuarantineRetentionPeriod": 30 },
      "rule": { "domains": ["contoso.com"] }
    }
  ],
  "tenantSettings": { "EnableATPForSPOTeamsODB": true }
}
```

- **kind**: `AntiPhish`, `HostedContentFilter` (anti-spam), `HostedOutboundSpamFilter` (outbound spam), `MalwareFilter`, `SafeAttachment` or `SafeLinks`.
- **settings**: parameter names of the matching `New-<kind>Policy` cmdlet, with text, numbers, true/false or lists as values.
- **rule.domains**: used when they are accepted domains of the tenant; otherwise the page's *Apply to domains* are used (for example for a file from another tenant). Only domain conditions are supported, and imported rules start turned off unless *Turn the policy on now* is ticked.

**Email and collaboration settings.** These pages change existing tenant settings instead of creating policies. Each reads the current state, asks for confirmation (with the tenant), checks the tenant again in the same call and reads the result back.

| Page | How | What you can do |
| --- | --- | --- |
| User Reported Settings | `Get-`/`Set-ReportSubmissionPolicy` and the report submission rule (Exchange) | See where messages reported in Outlook and Teams go. Send Outlook reports to *Microsoft only*, *Microsoft and my reporting mailbox* or *My reporting mailbox only*, with the parameter combinations Microsoft documents; the reporting mailbox must be a user or shared mailbox of the tenant, and the same address is set in the policy and the rule. Turn reporting in Teams on or off, and send Teams reports to the mailbox. A third-party tool or turning reporting off is done in the portal |
| Teams Protection | `Get-`/`Set-TeamsProtectionPolicy` (Exchange) | Turn zero-hour auto purge (ZAP) for Teams on or off and choose the quarantine policies for malware and high-confidence phishing. Exclusions are shown for information. Needs Defender for Office 365 Plan 2 |
| Priority Accounts | `Get-`/`Set-EmailTenantSettings`, `Get-User -IsVIP`, `Set-User -VIP` (Exchange) | Turn priority account protection on or off; list the priority accounts, add users (at most 250) and remove the selected ones |
| User Tags | `Invoke-XdrRestMethod` (portal API `di/Find`, `di/Save` and `di/Delete/CustomTag`, Defender Sign-in) | List the user tags with their users; create a tag; for a custom tag, change the description, add users (looked up by user principal name or email address), remove the selected users and delete the tag. The built-in *Priority account* tag is managed on the Priority Accounts page |
| MDO Automation | `Invoke-XdrRestMethod` (portal API `di/Find` and `di/Save/AirConfiguration`, Defender Sign-in) | Choose whether automated investigation and response remediates similar email message, URL and file clusters automatically or waits for approval. The other values are shown for information. Like the portal, saving records the signed-in account as the automation approver |

The Exchange session loads only the cmdlets the tool uses. After updating the tool, sign in to Exchange again before you use these pages; the pages say so when the session lacks a cmdlet. The User Tags and MDO Automation requests were recorded from the portal and are sent the same way: a tag is saved with its full list of users, users are looked up through the portal's own Graph proxy, and the automation settings are read again and saved as a whole with their version (`_etag`), so a change made meanwhile in the portal is not overwritten. Removing a user from a tag was not recorded; the tool sends the list without that user and reports the user as *not removed* when the tag still has the user after reading back. The API is undocumented, so check the portal when something looks wrong.

## Requirements

- Windows with **PowerShell 7** (`pwsh`). Windows PowerShell 5.1 is not supported, because XDRInternals itself needs PowerShell 7.
- For the Defender portal pages:
  - **XDRInternals 1.0.29**. The tool uses this exact version and offers to install it for your user account if it is missing.
  - An account in the customer tenant that may change Defender settings, such as Security Administrator.
- For the Intune pages, one of these (no PowerShell module is needed):
  - **User sign-in:** the delegated Graph permission `DeviceManagementConfiguration.ReadWrite.All` and an Intune role such as Endpoint Security Manager or Intune Administrator.
  - **Service principal** (client secret or certificate): an app registration with the Graph application permission `DeviceManagementConfiguration.ReadWrite.All` and admin consent.
- For the Defender RBAC page: the Graph permission `RoleManagement.ReadWrite.Defender` (delegated through the sign-in option, or as an application permission), with admin consent. For a user sign-in, Microsoft documents Privileged Role Administrator as the least privileged Entra role. The workload status also needs the Defender portal connection.
- For the Email and Collaboration pages:
  - The **ExchangeOnlineManagement** module, version 3.0 or later (the tool offers to install it). Version 3.7.2 or later adds the option to sign in through the browser instead of the Windows sign-in window.
  - An account that may manage threat policies, such as Security Administrator. CSP partners can enter the customer tenant for a delegated sign-in.
  - Safe Attachments, Safe Links and impersonation protection need Microsoft Defender for Office 365 Plan 1 or 2.

[APIs.md](APIs.md) lists every service, endpoint and cmdlet the tool contacts, with the sign-in each one needs and whether it reads or writes.

## Usage

```powershell
pwsh -File .\DefenderConfigurator.ps1
# or with another blueprint file
pwsh -File .\DefenderConfigurator.ps1 -BlueprintPath .\Blueprint\customer-x.json
```

`-BaselinePath` is the old name of `-BlueprintPath` and still works. `Get-Help .\DefenderConfigurator.ps1 -Full` shows every parameter (also `-ModulePath` and `-ExoModulePath`, to use another XDRInternals or ExchangeOnlineManagement module) and the examples.

Click a section title in the left menu, such as *Endpoints*, to open or close that section. The section of the page you are on is always open.

### Blueprints per menu

**Apply Blueprints** (under *Blueprints*) applies one blueprint per menu (Defender Portal, Endpoints, Intune, Identities, Cloud Apps, and Email and Collaboration), or all of them at once with *All menus*.

1. Sign in on the pages the blueprint needs. The page shows which ones those are and whether they are connected. Email and Collaboration needs both the Exchange sign-in and the Defender sign-in, because MDO automation goes through the portal. Intune needs the Graph sign-in. When the sign-ins of one apply belong to different tenants, the tool refuses to apply.
2. Choose the menu. The tool loads `Blueprint\<Menu>.json`. **Other File...** loads a copy instead, for example one made for a single customer. **All menus** (the last choice) loads the blueprints of every menu together, so one read and one apply cover everything. Areas are then labelled with their menu, for example *Endpoints: Advanced features*. With *All menus*, **Other File...** and **Edit** are off: choose one menu for those.
3. Click **Read Tenant and Compare**. Each setting shows one of these:
   - *Matches*.
   - *Differs*: the tool can apply it.
   - *Change it in the portal*: an email policy with the blueprint's name already exists but has other values. The tool never changes an existing policy.
   - *Cannot be compared or set*: for example, a licence is missing or a sign-in is not connected.

   **Open in Window** shows the comparison in a large, resizable window with the full texts. There you can show only the settings that differ, and tick settings. The ticks are kept on the page.
4. Tick the settings to change, then click **Apply Selected Settings**. The confirmation shows the tenant, every change, and warnings where they matter. Examples: automatic MDI sensor activation, the enforcement scope, Enforce app access, user enrichment, the app connectors, new email policies for all accepted domains, and the MDO automation approver.
5. **Save Report** writes an HTML report with the changes and the full comparison.

An apply works the same way as the menu's own pages. The tool reads again just before it writes, sends the same requests with the tenant checked in the same call, and reads everything back afterwards. If the Defender and Exchange sessions belong to different tenants, it refuses to apply.

A blueprint only holds settings that fit any tenant. Things that belong to one customer go in a customer file (see below) or stay on their own pages.

### Customer settings

**Customer Settings** (under *Blueprints*) works with one file per customer in the `Customers` folder, made from `Customers\_Template.json` with **New from Template...**. A customer file holds:

- device groups, written by hand in the portal's format (the codes are in `Customers/FILLING-IN.md`) or exported from the *Device Groups* page;
- device tags, for example the tag `MDE-Management` for the devices that get the Intune policies when the enforcement scope is *On tagged devices*. These are manual tags on the devices that exist now;
- device tag rules, which tag devices automatically, also devices onboarded later (the same conditions as the *Device Tag Rules* page);
- MDI directory services accounts;
- Defender roles with their Entra ID groups;
- managed domains and IP ranges;
- the reporting mailbox, priority accounts, users and partner domains to protect, Safe Links URLs not to rewrite, and the malware admin;
- the blueprint values this customer wants differently.

How it works:
- **Read Tenant and Compare**, then **Apply Selected Items**, with the same confirmation, fresh read and read-back as everywhere else.
- **Open in Window** shows the comparison in a large, resizable window, as on the Apply Blueprints page. There you can show only the items that are missing or need attention, and tick items. The ticks are kept on the page.
- **Apply only adds** what is missing. Items in the tenant that are not in the file are shown but never removed.
- **Choosing a customer** also makes the Apply Blueprints page use that customer's overrides, and new email policies get the customer's values.
- **Tenant lock:** with a `tenantId` in the file, nothing of this customer is applied to another tenant.

Filling in a customer file:
- [Customers/FILLING-IN.md](Customers/FILLING-IN.md) goes through every field. It lists every blueprint setting a customer can override and ends with a complete example that uses all options.
- `_examples` in the template holds the same complete example.
- [Customers/README.md](Customers/README.md) describes what Apply does with every entry.

Customer files hold customer data, so git ignores them (only the template is committed).

### Endpoints: Advanced Settings and Compare and Apply

These two older pages compare and apply the Endpoints settings outside the Apply Blueprints page.

1. **Defender Sign-in** (under *Authentication*). Sign in to the customer tenant in a browser window. A private browser session is the default, so a sign-in from another customer is never reused. The tenant you are working on is always shown at the top right.
2. **Advanced Settings** (under *Endpoints*, together with *Compare and Apply*, *Device Groups* and *Device Tags*). Check the loaded blueprint, choose another file, or open it in an editor and reload it.
3. **Compare and Apply.** Read the tenant. Each setting shows *Matches*, *Differs* or *Cannot be set in this tenant* (for example when a licence is missing). Tick the settings to change, or use *Select All Differences*, then click *Apply Selected Settings*.
4. **Save Report.** This writes an HTML report with the changes made (before and after), the full comparison, and the device groups and workloads of the tenant.

Before anything is changed, the tool asks for confirmation and shows the tenant and every change. It then:

1. reads the tenant again, to make sure the session still belongs to the same tenant;
2. writes only the ticked settings that still differ;
3. reads the tenant once more, to verify each setting.

A setting the portal refuses is shown as *Not applied*.

**Save Tenant as Blueprint** turns a tenant you configured by hand into a new blueprint file.

### Intune policies

1. **Graph Sign-in** (under *Authentication*). Sign in to Microsoft Graph with your account or a service principal. This sign-in is separate from the Defender portal session. Tokens and secrets stay in memory only.
2. In the *Endpoints* menu, under *Intune policies*, open **Defender AV**, **Forgotten Settings**, **Attack Surface Reduction** or **AI Agent Protection**. Check the values, use **Preview** to see every setting, then **Create Policy in Intune**. The confirmation shows the tenant. If the Defender portal pages are connected to a different tenant, it warns you. On the Defender AV page, **Compare with Baseline** first shows how the existing Windows antivirus policies differ from the baseline, setting by setting (read only).
3. **Intune Documentation** lists the policies; select them and save one HTML document with the settings and assignments of each.

The **Intune** blueprint on the Apply Blueprints page does the same for the Defender Antivirus, ASR rules, Forgotten Settings and AI agent runtime protection policies, as part of a blueprint: it creates a policy that is missing and shows whether an existing one still has the blueprint's values.

The tool checks each setting against Intune's own definitions before it creates a policy. A setting or value Intune does not offer is left out and named in the confirmation.

## Blueprint files

Blueprints live in the `Blueprint` folder, one file per menu. Each setting has an area, a name, the wanted value and the reason. The reason appears in the tool and in the report. [Blueprint/README.md](Blueprint/README.md) explains what every setting in the blueprints does, what it means for the customer and how the tool applies it.

```json
{
  "menu": "Identities",
  "name": "Identities blueprint",
  "version": "1.0",
  "description": "Defender for Identity settings for a new customer tenant.",
  "settings": [
    { "area": "MdiFeatures", "name": "IsAutoWindowsAuditingEnabled", "value": true, "reason": "..." }
  ]
}
```

| File | Area | Settings |
| --- | --- | --- |
| `DefenderPortal.json` | `PreviewFeatures` | `XdrAndMdi`, `Mde`, `Mda` |
| `Endpoints.json` | `AdvancedFeatures` | The parameter names of `Set-XdrEndpointAdvancedFeatures`, such as `EnableEDRInBlockMode` and `TamperProtection` |
| | `MdeScope` | `Enabled` (the main switch of the enforcement scope), plus `WindowsClient`, `WindowsServer`, `DomainControllers`, `Linux` and `MacOS`, each `Off`, `AllDevices` or `TaggedDevices` (domain controllers: `Off` or `TaggedDevices`) |
| `Intune.json` | `IntunePolicies` | `DefenderAntivirus`, `AsrRules`, `ForgottenSettings` and `AiAgentProtection`: the policies *Defender Antivirus - Baseline*, *ASR Rules - Baseline*, *Defender - Forgotten Settings* and *AI Agent Runtime Protection - Baseline*. The value is `true` (the default options) or an object with options, see [Blueprint/README.md](Blueprint/README.md). A missing policy is created without an assignment; an existing one is compared but never changed |
| `Identities.json` | `MdiFeatures` | `IsAutoWindowsAuditingEnabled`, `IsAutoActivationEnabled` |
| | `MdiActionAccount` | `UseLocalSystem` |
| `CloudApps.json` | `MdaSettings` | `FileMonitoring`, `EnforceAppAccess`, `UserEnrichment`, plus `M365Components` (all Microsoft 365 connector components on) and `AzureConnector` (the Microsoft Azure app connector enabled). The last two only accept `true` |
| `EmailAndCollaboration.json` | `MdoPolicies` | `AntiPhishing`, `AntiSpam`, `AntiMalware`, `SafeAttachments`, `SafeLinks`, each with the value `Standard` or `Strict` (Microsoft's recommended values, as on the policy pages) |
| | `MdoTenant` | `SafeAttachmentsForSpoTeamsOdb`, `PriorityAccountProtection` |
| | `MdoTeams` | `ZapEnabled`, plus `MalwareQuarantineTag` and `HighConfidencePhishQuarantineTag` (the name of a quarantine policy) |
| | `MdoReported` | `TeamsReporting` |
| | `MdoAutomation` | `EmailSimilarityClustersAutoRemediationEnabled`, `UrlSimilarityClustersAutoRemediationEnabled`, `FileSimilarityClustersAutoRemediationEnabled` |

An email policy in the blueprint is created with the name of its policy page, for example *Baseline anti-phishing*. It applies to all accepted domains and is turned on. These policy names stayed the same when baselines were renamed to blueprints, so policies created before are still recognised.

The tool checks a file when it loads it and lists every unknown area or name, wrong value, duplicate, and area that belongs to another menu. `M365Components` and `AzureConnector` set to `false` are refused, because only switching them on was recorded from the portal.

The **Advanced Settings** and **Compare and Apply** pages under *Endpoints* still work with `Endpoints.json`, or with any file holding `AdvancedFeatures` or `PreviewFeatures` settings. There, `Mde` is the same portal setting as `AdvancedFeatures/PreviewFeatures`, so use only one of the two. These two pages skip the `MdeScope` settings; the Apply Blueprints page and the Enforcement Scope page handle those.

The values in the files are a starting point. Review them against your own standard, in particular:

- the settings that send data to other services: Defender for Cloud Apps, Purview sharing and preview features;
- the settings with a large effect: automatic MDI sensor activation, the enforcement scope (`AllDevices` applies the Intune endpoint security policies to every device of a platform), Enforce app access and MDO automatic remediation.

## License

Defender Configurator is released under the [MIT License](LICENSE). It is provided as is, without warranty. Check every change in the portal, in particular because the tool relies on unofficial Defender portal APIs.
