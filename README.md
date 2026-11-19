# DefenderConfigurator

A PowerShell tool with a graphical interface for setting a **Defender baseline on a new customer tenant** when you onboard a new customer. It has two parts:

- **Defender portal.** Signs in to the customer's Defender portal, reads the tenant settings, shows them next to your baseline, applies the settings you tick and writes a before/after report for the customer file.
- **Intune policies.** Signs in to Microsoft Graph and creates Defender policies in Intune with a best-practice baseline: antivirus, forgotten Defender settings and attack surface reduction. It can also write an HTML document of those policies.

> **Built on unofficial APIs.** The tool uses the community module [XDRInternals](https://github.com/MSCloudInternals/XDRInternals), which calls the internal APIs of the Defender portal. Microsoft does not document or support those APIs, so a portal update can break a setting without warning. Always check the result in the portal.

## What it covers (version 0.2)

**Defender portal**

| Area | Read | Change |
| --- | --- | --- |
| Endpoint advanced features (EDR in block mode, tamper protection, web content filtering, live response, streamlined connectivity, Intune connection, and so on) | Yes | Yes |
| Preview features (Defender XDR and Identity, Endpoint, Cloud Apps) | Yes | Yes |
| Device groups and active Defender workloads | Yes | No, shown for information |

**Intune policies**

| Page | Creates |
| --- | --- |
| Defender AV | An Endpoint security antivirus policy with a best-practice baseline |
| Forgotten Settings | A settings catalog policy with Defender settings the antivirus profile does not show (file hash computation, hide exclusions, convert warn to block, and so on). You choose each setting and value |
| Attack Surface Reduction | ASR rules, Exploit Protection, App and Browser Isolation and Application control policies |
| Documentation | Nothing: reads the endpoint security policies (and the Forgotten Settings policies) and writes an HTML document |

Every Intune policy is created **without an assignment**, and an existing policy is never changed.

## Requirements

- Windows with **PowerShell 7** (`pwsh`). Windows PowerShell 5.1 is not supported, because XDRInternals itself needs PowerShell 7.
- For the Defender portal pages:
  - **XDRInternals 1.0.29**. The tool uses this exact version and offers to install it for your user account if it is missing.
  - An account in the customer tenant that may change Defender settings, such as Security Administrator.
- For the Intune pages, one of these (no PowerShell module is needed):
  - **User sign-in:** the delegated Graph permission `DeviceManagementConfiguration.ReadWrite.All` and an Intune role such as Endpoint Security Manager or Intune Administrator.
  - **Service principal** (client secret or certificate): an app registration with the Graph application permission `DeviceManagementConfiguration.ReadWrite.All` and admin consent.

## Usage

```powershell
pwsh -File .\DefenderConfigurator.ps1
# or with another baseline file
pwsh -File .\DefenderConfigurator.ps1 -BaselinePath .\baselines\customer-x.json
```

1. **Connect.** Sign in to the customer tenant in a browser window. A private browser session is the default, so a sign-in from another customer is never reused. The tenant you are working on is always shown at the top right.
2. **Baseline.** Check the loaded baseline, choose another file, or open it in an editor and reload it.
3. **Compare and Apply.** Read the tenant. Each setting shows *Matches*, *Differs* or *Cannot be set in this tenant* (for example when a licence is missing). Tick the settings to change, or use *Select All Differences*, then click *Apply Selected Settings*.
4. **Save Report.** This writes an HTML report with the changes made (before and after), the full comparison, and the device groups and workloads of the tenant.

Before anything is changed, the tool asks for confirmation and shows the tenant and every change. It then:

1. reads the tenant again, to make sure the session still belongs to the same tenant;
2. writes only the ticked settings that still differ;
3. reads the tenant once more, to verify each setting.

A setting the portal refuses is shown as *Not applied*.

**Save Tenant as Baseline** turns a tenant you configured by hand into a new baseline file.

### Intune policies

1. **Intune Sign-in.** Sign in to Microsoft Graph with your account or a service principal. This sign-in is separate from the Defender portal session. Tokens and secrets stay in memory only.
2. Open **Defender AV**, **Forgotten Settings** or **Attack Surface Reduction**, check the values, use **Preview** to see every setting, then **Create Policy in Intune**. The confirmation shows the tenant. If the Defender portal pages are connected to a different tenant, it warns you.
3. **Documentation** lists the policies; select them and save one HTML document with the settings and assignments of each.

The tool checks each setting against Intune's own definitions before it creates a policy. A setting or value Intune does not offer is left out and named in the confirmation.

## Baseline file

Baselines live in the `baselines` folder. Each setting has an area, a name, the wanted value and the reason, which appears in the tool and in the report:

```json
{
  "name": "Default Defender XDR baseline",
  "version": "1.0",
  "description": "Tenant settings applied when a new customer is onboarded.",
  "settings": [
    { "area": "AdvancedFeatures", "name": "EnableEDRInBlockMode", "value": true, "reason": "..." },
    { "area": "PreviewFeatures",  "name": "XdrAndMdi",            "value": true, "reason": "..." }
  ]
}
```

- **AdvancedFeatures** names are the parameter names of `Set-XdrEndpointAdvancedFeatures`.
- **PreviewFeatures** names are `XdrAndMdi`, `Mde` and `Mda`. `Mde` is the same portal setting as `AdvancedFeatures/PreviewFeatures`, so use only one of the two.

The tool checks the file when it loads it, and lists every unknown name, wrong value or duplicate.

The values in `baselines/default.json` are a starting point. Review them against your own standard, in particular the ones that send data to other services: Defender for Cloud Apps, Purview sharing and preview features.
