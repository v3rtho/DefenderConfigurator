# APIs that Defender Configurator contacts

This page lists every service, endpoint and cmdlet the tool uses, which sign-in it goes through, and whether it only reads or also writes.

## Overview

| Service | Host | Through | Sign-in in the tool | Documented by Microsoft |
| --- | --- | --- | --- | --- |
| Microsoft Defender portal | `security.microsoft.com` | XDRInternals cmdlets, and `Invoke-XdrRestMethod` for the portal's own API (`/apiproxy/...`) | **Defender Sign-in** | No. These are the portal's internal APIs |
| Exchange Online | Exchange Online PowerShell | Cmdlets from the ExchangeOnlineManagement module | **Exchange Sign-in** | Yes |
| Microsoft Graph | `graph.microsoft.com` | Direct REST calls (`Invoke-RestMethod`) | **Graph Sign-in** | Yes, mostly the `beta` version |
| Microsoft Entra ID | `login.microsoftonline.com` | OAuth 2.0 token endpoint | **Graph Sign-in** | Yes |
| PowerShell Gallery | `www.powershellgallery.com` | `Install-Module` | None | Yes |

The tool sends nothing anywhere else. It has no telemetry, no update check and no third-party services. Besides the endpoints above, it only opens links in the browser, such as the Intune admin center (`intune.microsoft.com`) and Microsoft Learn pages.

### How calls are made safely

- **Tenant check in the same call.** Before every write, the tool checks the tenant of the session in the same call:
  - Defender portal: `Invoke-PortalAction`;
  - Exchange: `Invoke-ExoAction`;
  - Graph: the tenant in the token.
  
  A customer file with a `tenantId` adds a second check.
- **Fresh read before writing.** Every Apply reads the current state just before it writes, and reads back afterwards to verify.
- **Limited Exchange commands.** The Exchange session only loads the cmdlets listed below (`Connect-ExchangeOnline -CommandName`).
- **Recorded portal writes only.** The portal's `apiproxy` writes in this document were recorded from the portal's own requests, not guessed. The recordings kept no headers and no cookies.

---

## 1. Defender portal (Defender Sign-in)

The Defender portal session comes from the **XDRInternals** PowerShell module. Version `1.0.29` is pinned, the one the tool was built and tested against. The session runs in a separate worker runspace.

### Sign-in

| Cmdlet | Purpose |
| --- | --- |
| `Connect-XdrBySSO` | Sign-in with the Windows account (single sign-on) |
| `Connect-XdrByBrowser` | Sign-in in a browser window, optionally private |
| `Get-XdrTenantContext` | Reads the signed-in user and tenant. Used after the sign-in and before every write |
| `Get-XdrCache` | Fallback for the tenant ID stored by the module (read only) |

### XDRInternals cmdlets

| Page | Read | Write |
| --- | --- | --- |
| Endpoints: Advanced features (and Compare and Apply) | `Get-XdrEndpointAdvancedFeatures`, `Get-XdrEndpointConfigurationAdvancedFeatures`, `...IntuneConnection`, `...LiveResponse`, `...PotentiallyUnwantedApplications`, `...PreviewFeature`, `...PurviewSharing`, `...AuthenticatedTelemetry`, `Get-XdrTenantWorkloadStatus` | `Set-XdrEndpointAdvancedFeatures` |
| Defender portal: Preview features | `Get-XdrConfigurationPreviewFeatures` | `Set-XdrConfigurationPreviewFeatures` |
| Endpoints: Device groups | `Get-XdrEndpointDeviceRbacGroup` | `Set-XdrEndpointDeviceRbacGroup` (always the full list of groups, sent as `PUT /apiproxy/mtp/rbacManagementApi/rbac/machine_groups`). A group made with *New Group...* has the shape recorded from the portal: `MachineGroupId: -1`, all four `GroupRules` (`Property` 0 name, 1 domain, 2 tag, 3 OS; `OperatorType` 0 contains, 1 starts with, 2 ends with, 4 is one of) and `AutoRemediationLevel` 1, 2, 6, 7 or 3 |
| Endpoints: Device tags | `Get-XdrEndpointDevice`, `Get-XdrEndpointDeviceTag` | `Set-XdrEndpointDeviceTag` |
| Identities: MDI action account | `Get-XdrIdentityConfigurationRemediationActionAccount` | `Set-XdrIdentityConfigurationRemediationActionAccount` |
| Defender RBAC: workload status | `Get-XdrConfigurationUnifiedRBACWorkload` | none |

These cmdlets call the portal on `security.microsoft.com`. The module decides the exact URLs.

### Portal API through `Invoke-XdrRestMethod`

XDRInternals has no cmdlet for these, so the tool sends the same requests as the portal page, on the same signed-in session. All URLs start with `https://security.microsoft.com/apiproxy`.

#### Defender for Endpoint (`/mtp`)

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `/mtp/siamApi/mdestatus` | Enforcement scope (security settings management): read the main switch and the scope per platform |
| GET | `/mtp/ndr/rulesengine/rules` | Device Tag Rules: list the rules (the same request as `Get-XdrConfigurationAssetRuleManagement`) |
| POST | `/mtp/ndr/rulesengine/rules/preview/devices/count` | Device Tag Rules page and customer files: count the devices that match the conditions of a new rule, with body `{"Condition":<ruleDefinition>}` (read only). Runs before every create |
| POST | `/mtp/ndr/rulesengine/rules` | Device Tag Rules: create a rule `{"ruleId":"","ruleName":...,"ruleDefinition":{"logicalOperator":"AND","conditions":[{"conditionType":"Simple","predicate":{"property":...,"operator":...,"value":...}}],"conditionType":"Operational"},"isDisabled":false,"actions":[{"actionType":"TaggingAction","value":"<tag>"}],"ruleType":"Other"}`, from the Device Tag Rules page or a customer file (`endpoints.deviceTagRules`). Only when no rule with that name exists |
| PATCH | `/mtp/ndr/rulesengine/rules/<ruleId>` | Device Tag Rules: rename, change the tag, turn off or on, with the whole rule. Only when the rule is still as it was read |
| DELETE | `/mtp/ndr/rulesengine/rules/<ruleId>` | Device Tag Rules: delete a rule, after confirmation |
| GET | `/mtp/ndr/machines/allMachinesTags` | Device Tag Rules: the device tags in the tenant (read only) |
| PUT | `/mtp/siamApi/mdestatus` | Enforcement scope: save the whole object `{"ascEnabled":...,"mdeEnabledWithSccm":...,"osFamilies":[{"osFamily":"...","mdeEnabled":0/1/2}]}`. Used by the Enforcement Scope page and the Endpoints blueprint, after reading it again in the same call |

#### Defender for Identity (`/aatp`)

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `/aatp/odata/sensors?$count=true&$top=100&$skip=n` | Sensors page (read only) |
| GET | `/aatp/odata/healthIssues?$count=true&$top=100&$skip=n` | Sensors page: health issues |
| GET | `/aatp/api/sensors/sensorsCoverage` | Sensors page: coverage. Falls back to `/aatp/api/sensors/domainControllerCoverage` |
| GET | `/aatp/api/defensor/defensorConfiguration` | Advanced features: read |
| POST | `/aatp/api/defensor/defensorConfiguration` | Advanced features: one switch per request, for example `{"IsAutoActivationEnabled":false}` |
| GET | `/aatp/odata/directoryServices?$count=true&$top=100&$skip=n` | Directory services accounts: read |
| POST | `/aatp/odata/directoryServices` | Directory services accounts: add a gMSA. The tool never removes accounts |

#### Defender for Cloud Apps (`/mcas/cas/api`)

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `/mcas/cas/api/v1/settings/` | Settings: read (Overview, settings pages, managed domains) |
| POST | `/mcas/cas/api/v1/settings/` | Settings: save (multipart form, the same fields the portal sends) |
| POST | `/mcas/cas/api/v1/settings/file_monitoring/` | File monitoring on or off (multipart form) |
| GET | `/mcas/cas/api/v1/tenant_config/resolveDiscoveryUserWithAAD/` | Cloud Discovery user enrichment: read |
| POST | `/mcas/cas/api/v1/tenant_config/set_config/` | Cloud Discovery user enrichment: on or off, with body `{"pk":"resolveDiscoveryUserWithAAD","value":true}` |
| POST | `/mcas/cas/api/v1/app_connectors/` | App connectors: list (read only, body `{"limit":500}`) |
| GET | `/mcas/cas/api/oauth/config/?appId=11161` | Microsoft 365 connector components: read |
| POST | `/mcas/cas/api/v1/app_connectors/<appId>/enable_app_connector/` | App connectors: enable a disabled connector (App Connectors page, and the Azure connector in the Cloud Apps blueprint), with body `{"saasId":<appId>,"appName":"...","appInstanceName":null}`. The tool never disables connectors |
| POST | `/mcas/cas/api/app_connectors/set_app_settings/` | Microsoft 365 components: turn all six on, with body `{"appId":11161,"workloadSelectionStatus.<component>":"true", ...}`. The tool never turns a component off |
| GET | `/mcas/cas/api/v1/MDATP/is_mdatp_license_enabled/` | Whether the Defender for Endpoint integration is licensed (read only) |
| POST | `/mcas/cas/api/v1/subnet/` | IP address ranges: list. This is a paged read, despite the POST |
| POST | `/mcas/cas/api/v1/subnet/create_rule/` | IP address ranges: add |
| DELETE | `/mcas/cas/api/v1/subnet/<id>/` | IP address ranges: remove. Only on the IP ranges page, after confirmation. Blueprints and customer files never remove ranges |

#### Defender for Office 365 (`/di`)

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `/di/Find/CustomTag?tenantid=<tenant>&Filter=IncludeMembers eq True` | User tags: read |
| POST | `/di/Save/CustomTag?tenantid=<tenant>` | User tags: create, or change the description and users |
| POST | `/di/Delete/CustomTag?tenantid=<tenant>` | User tags: delete. Only on the User tags page, after confirmation |
| GET | `/msgraph/v1.0/users?$filter=...&$select=id,displayName,userPrincipalName,mail` | User tags: find a user, the same way the portal's user picker does (read only) |
| GET | `/di/Find/AirConfiguration?tenantid=<tenant>` | MDO automation settings: read |
| POST | `/di/Save/AirConfiguration?tenantid=<tenant>` | MDO automation settings: save the whole object as read (with its `_etag`), with the changed switches |

---

## 2. Exchange Online (Exchange Sign-in)

The session comes from the **ExchangeOnlineManagement** module (`Connect-ExchangeOnline`, then `Get-ConnectionInformation` for the tenant). It loads only these cmdlets:

| Area | Cmdlets |
| --- | --- |
| Session | `Get-AcceptedDomain` |
| Threat policies: anti-phishing, anti-spam (inbound and outbound), anti-malware, Safe Attachments, Safe Links | `Get-`, `New-` and `Remove-` for `AntiPhishPolicy`/`Rule`, `HostedContentFilterPolicy`/`Rule`, `HostedOutboundSpamFilterPolicy`/`Rule`, `MalwareFilterPolicy`/`Rule`, `SafeAttachmentPolicy`/`Rule`, `SafeLinksPolicy`/`Rule` |
| Customer file: add users, domains and URLs to the blueprint policies | `Set-AntiPhishPolicy`, `Set-SafeLinksPolicy`, `Set-MalwareFilterPolicy` |
| Safe Attachments for SharePoint, OneDrive and Teams | `Get-AtpPolicyForO365`, `Set-AtpPolicyForO365` |
| User reported settings | `Get-`/`Set-ReportSubmissionPolicy`, `Get-`/`New-`/`Set-`/`Remove-ReportSubmissionRule` |
| Microsoft Teams protection | `Get-`/`Set-TeamsProtectionPolicy`, `Get-TeamsProtectionPolicyRule`, `Get-QuarantinePolicy` |
| Priority accounts | `Get-EmailTenantSettings`, `Set-EmailTenantSettings`, `Get-User`, `Set-User`, `Get-Recipient` |

The blueprints create the threat policies only when they are missing. An existing policy is never changed by the blueprint.

---

## 3. Microsoft Graph (Graph Sign-in)

### Sign-in and permissions

| Method | Flow | App |
| --- | --- | --- |
| User sign-in | Authorization code with PKCE, in the default browser. The answer comes back to a temporary listener on `http://localhost:<random port>` | By default *Microsoft Graph Command Line Tools* (`14d82eec-204b-4c2f-b7e8-296a70dab67e`), or your own app registration |
| Service principal | Client credentials with a client secret | Your own app registration |
| Service principal | Client credentials with a certificate (signed JWT assertion) | Your own app registration |

Token requests go to:

- `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize`;
- `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`.

Tokens stay in memory only and are dropped when you disconnect or close the tool.

| Permission | Needed for |
| --- | --- |
| `DeviceManagementConfiguration.ReadWrite.All` | All Intune pages |
| `RoleManagement.ReadWrite.Defender` | Defender RBAC page and customer roles. A user sign-in only asks for it when *Defender RBAC* is ticked |

A user sign-in also requests `offline_access openid profile`. A service principal uses `https://graph.microsoft.com/.default`.

### Endpoints

All paths are under `https://graph.microsoft.com/beta/` unless a different version is shown.

#### Intune (Endpoint security)

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `deviceManagement/configurationPolicies` (with `$filter`, `$select`, `$top`) | Existing policies, name checks, Documentation page; the Intune blueprint (finds the policies with the blueprint's names) |
| POST | `deviceManagement/configurationPolicies` | Create an antivirus, attack surface reduction, exploit protection, app isolation or *forgotten settings* policy; the Intune blueprint creates a missing Defender Antivirus or ASR rules policy |
| GET | `deviceManagement/configurationPolicies('<id>')/settings?$expand=settingDefinitions` | Documentation page; *Compare with Baseline* on the Defender AV page; the Intune blueprint compares an existing policy (read only) |
| GET | `deviceManagement/configurationPolicies('<id>')/assignments` | Documentation page |
| GET | `deviceManagement/configurationPolicyTemplates` | AI agent runtime protection: find the template *Microsoft Defender AI agent runtime protection* for Windows (newest version that is not deprecated) |
| GET | `deviceManagement/configurationPolicyTemplates('<id>')` and `.../settingTemplates?$expand=settingDefinitions` | Read the setting IDs of a template before creating a policy (Exploit Protection, App and Browser Isolation, AI agent runtime protection) |
| GET | `deviceManagement/configurationSettings('<id>')` | Check that a settings catalog setting exists (Forgotten Defender settings, also from the Intune blueprint) |
| GET | `deviceManagement/templates` | Find the *Application control* template (older format) |
| GET | `deviceManagement/templates/<id>/settings`, `.../categories`, `.../categories/<id>/recommendedSettings`, `.../categories/<id>/settingDefinitions` | Application control: setting definitions |
| POST | `deviceManagement/templates/<id>/createInstance` | Create an Application control policy |
| GET | `deviceManagement/intents` (with `$select`), `intents/<id>/settings`, `intents/<id>/assignments` | Application control policies: list and document |
| GET | `v1.0/groups/<id>?$select=displayName` | Show group names in policy assignments |

The tool creates Intune policies but never assigns, changes or deletes them.

#### Defender XDR unified RBAC

| Method | Endpoint | Used for |
| --- | --- | --- |
| GET | `roleManagement/defender/resourceNamespaces/microsoft.xdr/resourceActions` | Permissions available in the tenant |
| GET | `roleManagement/defender/roleDefinitions` | Existing roles |
| GET | `roleManagement/defender/roleDefinitions/<id>` | Read back a new role |
| GET | `roleManagement/defender/roleAssignments` | Existing assignments |
| POST | `roleManagement/defender/roleDefinitions` | Create a role |
| POST | `roleManagement/defender/roleAssignments` | Assign a new role to groups |
| DELETE | `roleManagement/defender/roleDefinitions/<id>` | Only to undo a role the tool has just created, when its assignment failed. Existing roles are never removed |
| GET | `groups?$filter=displayName eq '...'&$select=id,displayName` | Turn a group name in a role file or customer file into an object ID |

---

## 4. PowerShell Gallery

The tool installs a module only after you confirm it, for your own user account:

- `Install-Module XDRInternals -RequiredVersion 1.0.29 -Scope CurrentUser -Repository PSGallery`
- `Install-Module ExchangeOnlineManagement -Scope CurrentUser -Repository PSGallery`
