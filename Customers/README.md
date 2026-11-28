# Customer files

A **blueprint** (`Blueprint` folder) holds what every tenant gets. A **customer file** (this folder) holds what only one customer gets, plus the blueprint values this customer wants differently. Both are applied from the *Blueprints* menu of Defender Configurator.

Customer files contain customer data, such as tenant IDs, users, domains and IP ranges. The `.gitignore` in this folder keeps them out of the repository; only `_Template.json` is committed.

## Making a customer file

[FILLING-IN.md](FILLING-IN.md) goes through every field of the template: what to change, what to enter, common mistakes, and a complete example.

1. On the **Customer Settings** page, click **New from Template...** and enter the customer's name. The tool copies `_Template.json` to `Customers\<name>.json` and opens it in Notepad.
2. Fill in what applies to this customer and leave the rest empty. `_examples` at the bottom of the file shows the shape of every entry. Fields that start with `_` are ignored.
3. Fill in `tenantId`. With a tenant ID, the tool refuses to read or apply this customer's file in any other tenant, on both the Customer Settings and the Apply Blueprints page.
4. Save the file and click **Reload**. The tool checks the file and lists every problem it finds.

## What a customer file can hold

| Section | Entry | What Apply does | Sign-in |
| --- | --- | --- | --- |
| `blueprintOverrides` | `{ "area", "name", "value", "reason" }`, the same areas and names as the blueprint files (see `Blueprint/README.md`) | Nothing on this page. While this customer is chosen, the **Apply Blueprints** page uses these values instead of the blueprint's. The reason starts with *Customer \<name\>*. Older files that use the name `baselineOverrides` still work | |
| `endpoints.deviceGroups` | Device group objects in the portal's format, written by hand (see FILLING-IN.md for the codes) or exported on the **Device Groups** page | Adds the groups whose name does not exist yet, above *Ungrouped devices*. The portal stores all groups as one list, so the whole list is sent; the existing groups are kept unchanged | Defender |
| `endpoints.deviceTags` | `{ "tag": "Server", "devices": ["SRV01"] }` | Adds the tag to each device that lacks it. A device name must match exactly one Defender for Endpoint device | Defender |
| `endpoints.deviceTagRules` | `{ "name", "tag", "match": "AND", "conditions": [{ "property", "operator", "value" }] }` (see FILLING-IN.md for the properties and operators) | Creates the rule when no rule with that name exists. It first asks the portal how many devices match; a condition the portal refuses creates nothing. An existing rule is never changed: one with another tag or other conditions shows *Exists with other values* | Defender |
| `identities.directoryServicesAccounts` | `{ "accountName": "gmsa_MDI", "domain": "contoso.local" }` | Registers the gMSA when it is not registered yet | Defender |
| `rbac.roles` | `{ "name", "description", "permissions": [...], "groups": [...], "scopes": ["/"] }` | Creates the role when no role with that name exists, and assigns it to the groups for the scopes. A group is an object ID, or a display name that matches exactly one Entra ID group. Scopes: `/` (all workloads), `Mde`, `Mdo`, `Mdi`, `Mda`, `Mdc` | Graph, with the Defender RBAC option |
| `cloudApps.managedDomains` | `"contoso.com"` | Adds the missing domains; the existing ones are kept | Defender |
| `cloudApps.ipRanges` | `{ "name", "category", "subnets": [...], "tags": [...] }` | Adds a range when no custom range with that name exists. Category: Corporate, Administrative, Risky, VPN, Cloud provider or Other | Defender |
| `email.reportedMessages` | `{ "destination": "Both", "mailbox": "reported@contoso.com" }` | Sets where Outlook reports go: `Microsoft`, `Both` (Microsoft and the mailbox) or `Mailbox`. It also creates or updates the report submission rule. This is the one setting that is replaced, not added to | Exchange |
| `email.priorityAccounts` | `"ceo@contoso.com"` | Tags the missing users as priority accounts | Exchange |
| `email.impersonationProtection` | `{ "users": ["Jane Doe;jane@contoso.com"], "domains": ["fabrikam.com"] }` | Adds the missing users and partner domains to *Baseline anti-phishing* and turns user or domain impersonation protection on | Exchange |
| `email.safeLinksDoNotRewrite` | `"https://intranet.contoso.com/*"` | Adds the missing URLs to *Baseline Safe Links* | Exchange |
| `email.malwareAdminNotification` | `"secops@contoso.com"` | Sets this admin in *Baseline anti-malware* to be notified about malware from internal senders | Exchange |

The email entries go into the policies that the **Email and Collaboration** blueprint creates.
- If such a policy does not exist yet, the Customer Settings page shows *does not exist yet*. Apply Blueprints then creates the policy with these values already in it, while the customer is chosen.
- If the policy exists, Customer Settings adds the entries and keeps what is already in it.

## Applying a customer file

1. Sign in on the pages the customer file needs. The page names them and shows their tenants.
2. Choose the customer and click **Read Tenant and Compare**. Each item shows one of these:
   - *In place* (green).
   - *Missing*: the tool can add it.
   - *Exists with other values*: for example an IP range with other subnets, or a role without a permission. Change it on its own page or in the portal; the tool does not replace it.
   - *Cannot be compared or added*, with the reason: for example a device that is not found, a group name that matches two groups, a sign-in that is missing, or an email policy that does not exist yet.
   - *In the tenant, not in the customer file*: for domains, IP ranges, device groups, device tag rules and priority accounts. These are shown for information and **never removed**.
3. Tick the items to add, or use **Select All Missing**, then click **Apply Selected Items**. The confirmation shows the tenants, every item and what to watch out for.
4. The tool reads the tenant again just before it writes, so only what is still missing is sent. It uses the same requests as the item's own page, checks the tenant in the same call, and reads everything back to verify.
5. **Save Report** writes an HTML report with the items added, the full comparison and the blueprint overrides.

## Choosing a customer also changes the Apply Blueprints page

While a customer is chosen:

- the Apply Blueprints page uses the customer's `blueprintOverrides`, and its file line names the customer;
- new email policies are created with the customer's users and domains to protect, URLs not to rewrite and malware admin;
- if the customer file has a `tenantId`, Apply on the Blueprints page is refused in any other tenant.

Choose *(no customer)* to work with the plain blueprints.
