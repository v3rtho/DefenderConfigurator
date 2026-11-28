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
| `value` | It depends on the setting. For on/off settings use `true` or `false`, **without quotes**. For threat policy levels use `"Standard"` or `"Strict"`. For the enforcement scope of a platform use `"Off"`, `"AllDevices"` or `"TaggedDevices"`. For name settings use a name in quotes |
| `reason` | Optional: why this customer differs. It is shown in the comparison and the report |

Leave empty: `[]`. List each setting once.

Customer files made before the rename to blueprints call this section `baselineOverrides`. The tool still reads that name, so older files keep working. Use only one of the two names in a file.

#### Settings you can override

| Menu | `area` | `name` | `value` |
| --- | --- | --- | --- |
| Defender Portal | `PreviewFeatures` | `XdrAndMdi`, `Mde`, `Mda` | `true` / `false` |
| Endpoints | `AdvancedFeatures` | Every name in `Blueprint\Endpoints.json`, for example `TamperProtection` or `EnableEDRInBlockMode` | `true` / `false` |
| Endpoints | `MdeScope` | `Enabled` | `true` / `false` |
| Endpoints | `MdeScope` | `WindowsClient`, `WindowsServer`, `Linux`, `MacOS` | `"Off"` / `"AllDevices"` / `"TaggedDevices"` |
| Endpoints | `MdeScope` | `DomainControllers` | `"Off"` / `"TaggedDevices"` |
| Identities | `MdiFeatures` | `IsAutoWindowsAuditingEnabled`, `IsAutoActivationEnabled` | `true` / `false` |
| Identities | `MdiActionAccount` | `UseLocalSystem` | `true` / `false` |
| Cloud Apps | `MdaSettings` | `FileMonitoring`, `EnforceAppAccess`, `UserEnrichment` | `true` / `false` |
| Cloud Apps | `MdaSettings` | `M365Components`, `AzureConnector` | **only `true`**. Turning components off or disabling a connector is done in the portal |
| Email and Collaboration | `MdoPolicies` | `AntiPhishing`, `AntiSpam`, `AntiMalware`, `SafeAttachments`, `SafeLinks` | `"Standard"` / `"Strict"` |
| Email and Collaboration | `MdoTenant` | `SafeAttachmentsForSpoTeamsOdb`, `PriorityAccountProtection` | `true` / `false` |
| Email and Collaboration | `MdoTeams` | `ZapEnabled` | `true` / `false` |
| Email and Collaboration | `MdoTeams` | `MalwareQuarantineTag`, `HighConfidencePhishQuarantineTag` | A quarantine policy name, for example `"AdminOnlyAccessPolicy"` |
| Email and Collaboration | `MdoReported` | `TeamsReporting` | `true` / `false` |
| Email and Collaboration | `MdoAutomation` | `EmailSimilarityClustersAutoRemediationEnabled`, `UrlSimilarityClustersAutoRemediationEnabled`, `FileSimilarityClustersAutoRemediationEnabled` | `true` / `false` |

You can also override a setting that is not in the blueprint file, as long as it is in this table. The Apply Blueprints page then adds it for this customer.

### `endpoints.deviceGroups`: device groups

Don't type these by hand. Configure the groups in one tenant, use **Export...** on the **Device Groups** page, and paste the group objects from that export between the `[ ]`. Every group needs a `Name`. *Ungrouped devices* is skipped automatically.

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
- **Endpoints:**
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

`deviceGroups` is the only section left empty. A device group has to be pasted from an **Export...** on the *Device Groups* page, because the rule format comes from the portal itself (see [`endpoints.deviceGroups`](#endpointsdevicegroups-device-groups)). The `tags` of an IP range also stay empty. Add range tags in the portal.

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
    { "area": "MdeScope", "name": "MacOS", "value": "Off", "reason": "The Macs are managed with another tool." }
  ],
  "endpoints": {
    "deviceGroups": [],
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
