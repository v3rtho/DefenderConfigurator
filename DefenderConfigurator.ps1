<#
.SYNOPSIS
    Defender Configurator: applies your blueprints and customer settings to a new customer tenant: Defender portal
    (endpoints, identities, cloud apps), email and collaboration, Defender RBAC and Intune Defender policies.

.DESCRIPTION
    Built for onboarding new customer tenants. The tool reads the tenant, shows it next to your blueprints (one JSON
    file per menu in the Blueprint folder, or all menus at once), applies the settings you select and writes a
    before/after report. A customer file (Customers folder) adds what only one customer gets, such as device groups
    and tags, tag rules, accounts, roles, domains, IP ranges and email values, and can override blueprint values.
    Every change is confirmed first, checked against the tenant in the same call and read back afterwards.

    The Defender portal pages use the community module XDRInternals and, where it has no cmdlet, the portal's own
    requests recorded from the portal (through Invoke-XdrRestMethod). These internal APIs are not documented or
    supported by Microsoft and can change without notice.

    The Email and Collaboration pages create anti-phishing, anti-spam, anti-malware, Safe Attachments and Safe Links
    policies with Microsoft's Standard or Strict values, and change user reported settings, Teams protection and
    priority accounts, through the Exchange Online PowerShell module.

    The Intune pages (under Endpoints) create and document Defender policies in Intune, and the Defender RBAC page
    creates unified RBAC roles, through Microsoft Graph with their own sign-in. APIs.md lists every API the tool uses.

.PARAMETER BlueprintPath
    Blueprint file to load at start on the Advanced Settings page. Default: Blueprint\Endpoints.json next to this script.
    The Apply Blueprints page uses one file per menu from the Blueprint folder. Alias: BaselinePath (the old name).

.PARAMETER ModulePath
    Path of an XDRInternals module manifest (.psd1) to use instead of the installed, pinned version.

.PARAMETER ExoModulePath
    Path of an ExchangeOnlineManagement module manifest (.psd1) to use instead of the newest installed version.

.EXAMPLE
    pwsh -File .\DefenderConfigurator.ps1

.EXAMPLE
    pwsh -File .\DefenderConfigurator.ps1 -BlueprintPath .\Blueprint\customer-x.json

.NOTES
    Author : Thomas Verheyden (vertho.tech)
    Disclaimer: provided as is, use at your own risk.
#>
#Requires -Version 7.0
[CmdletBinding()]
param(
    [Alias('BaselinePath')][string]$BlueprintPath,
    [string]$ModulePath,
    [string]$ExoModulePath
)

$ScriptVersion       = '0.5.0'
$PinnedModuleVersion = '1.0.29'    # the XDRInternals version this tool was built and tested against
$MinimumExoVersion   = '3.0.0'     # Get-ConnectionInformation (used for the tenant check) exists from 3.0.0
$ProgressPreference  = 'SilentlyContinue'

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data

# ==================== EMAIL AND COLLABORATION: POLICY PAGE DEFINITIONS ====================
# One definition per page. The page layout is generated from it (below), and the settings come from Microsoft's
# "Recommendations for Microsoft 365 security settings" (Standard and Strict columns), with the PowerShell parameter names.
# Options: extra controls on the page. Parts: the policy/rule pairs (or tenant setting) the page creates.
$script:MdoPages = [ordered]@{
    Phish = @{
        Title = 'Anti-phishing'; Menu = '&#x1F3A3;  Anti-phishing'; DefaultName = 'Baseline anti-phishing'
        Description = "Creates an anti-phishing policy with Microsoft's recommended spoof and impersonation protection. Impersonation protection, mailbox intelligence and the phishing threshold need Defender for Office 365; in a tenant without it, those settings are left out and listed."
        Options = @(
            @{ Id = 'Users'; Label = 'Users to protect (impersonation):'; Kind = 'Text'; Default = ''; Tip = 'Senior staff and other key people, as Name;address, separated by commas. For example: Jane Doe;jane@contoso.com, John Roe;john@contoso.com' }
            @{ Id = 'PartnerDomains'; Label = 'Other domains to protect:'; Kind = 'Text'; Default = ''; Tip = 'Domains you do not own but often work with, such as partners and suppliers, separated by commas. Your own domains are always protected.' }
        )
        Parts = @(@{ Id = 'Main'; Label = 'Anti-phishing policy'; Noun = 'AntiPhish'; RulePolicyParam = 'AntiPhishPolicy'; Scope = 'RecipientDomainIs'; NeedsMdo = $false })
    }
    Spam = @{
        Title = 'Anti-spam'; Menu = '&#x1F4E7;  Anti-spam'; DefaultName = 'Baseline anti-spam'
        Description = "Creates an inbound anti-spam policy with Microsoft's recommended actions, quarantine policies and bulk threshold, and optionally an outbound spam policy with sending limits."
        Options = @(
            @{ Id = 'Outbound'; Label = 'Outbound spam:'; Kind = 'Check'; Default = $true; Text = 'Also create an outbound spam policy (sending limits per hour and per day)' }
            @{ Id = 'BlockForwarding'; Label = 'Automatic forwarding:'; Kind = 'Check'; Default = $true; Text = 'Block automatic forwarding to external addresses (recommended; applies to the senders of the outbound policy)' }
        )
        Parts = @(
            @{ Id = 'Main'; Label = 'Inbound anti-spam policy'; Noun = 'HostedContentFilter'; RulePolicyParam = 'HostedContentFilterPolicy'; Scope = 'RecipientDomainIs'; NeedsMdo = $false }
            @{ Id = 'Outbound'; Label = 'Outbound spam policy'; Noun = 'HostedOutboundSpamFilter'; RulePolicyParam = 'HostedOutboundSpamFilterPolicy'; Scope = 'SenderDomainIs'; NeedsMdo = $false; NameSuffix = ' - outbound'; OnlyIf = 'Outbound' }
        )
    }
    Malware = @{
        Title = 'Anti-malware'; Menu = '&#x1F9A0;  Anti-malware'; DefaultName = 'Baseline anti-malware'
        Description = "Creates an anti-malware policy with the common attachments filter (messages with risky file types are rejected), zero-hour auto purge and admin-only quarantine."
        Options = @(
            @{ Id = 'AdminAddress'; Label = 'Notify admin (optional):'; Kind = 'Text'; Default = ''; Tip = 'Address that is told about undelivered messages with malware from internal senders. Leave empty for no notification (Microsoft has no recommendation).' }
        )
        Parts = @(@{ Id = 'Main'; Label = 'Anti-malware policy'; Noun = 'MalwareFilter'; RulePolicyParam = 'MalwareFilterPolicy'; Scope = 'RecipientDomainIs'; NeedsMdo = $false })
    }
    SafeAttach = @{
        Title = 'Safe Attachments'; Menu = '&#x1F4CE;  Safe Attachments'; DefaultName = 'Baseline Safe Attachments'
        Description = "Creates a Safe Attachments policy that opens attachments in a sandbox and blocks malicious ones (Block action, admin-only quarantine). Needs Defender for Office 365. Standard and Strict use the same values."
        Options = @(
            @{ Id = 'SpoTeams'; Label = 'SharePoint, OneDrive, Teams:'; Kind = 'Check'; Default = $true; Text = 'Also turn on Safe Attachments for SharePoint, OneDrive and Teams (one setting for the whole tenant)' }
        )
        Parts = @(
            @{ Id = 'Main'; Label = 'Safe Attachments policy'; Noun = 'SafeAttachment'; RulePolicyParam = 'SafeAttachmentPolicy'; Scope = 'RecipientDomainIs'; NeedsMdo = $true }
            @{ Id = 'Tenant'; Label = 'Safe Attachments for SharePoint, OneDrive and Teams'; Kind = 'Tenant'; SetCmdlet = 'Set-AtpPolicyForO365'; GetCmdlet = 'Get-AtpPolicyForO365'; NeedsMdo = $true; OnlyIf = 'SpoTeams' }
        )
    }
    SafeLinks = @{
        Title = 'Safe Links'; Menu = '&#x1F517;  Safe Links'; DefaultName = 'Baseline Safe Links'
        Description = "Creates a Safe Links policy that checks links in email, Teams and Office apps when they are clicked, scans them in real time and does not let users click through to a malicious site. Needs Defender for Office 365. Standard and Strict use the same values."
        Options = @(
            @{ Id = 'DoNotRewrite'; Label = 'Do not rewrite these URLs:'; Kind = 'Text'; Default = ''; Tip = 'Optional, separated by commas, for example https://intranet.contoso.com/*. Microsoft has no recommendation; prefer allow entries in the Tenant Allow/Block List.' }
        )
        Parts = @(@{ Id = 'Main'; Label = 'Safe Links policy'; Noun = 'SafeLinks'; RulePolicyParam = 'SafeLinksPolicy'; Scope = 'RecipientDomainIs'; NeedsMdo = $true })
    }
}

# The cmdlets whose parameters a page's own policy file uses (shown in the page text)
foreach ($mdoPage in $script:MdoPages.Values) { $mdoPage.CmdletList = (@($mdoPage.Parts | Where-Object { $_.Noun } | ForEach-Object { "New-$($_.Noun)Policy" }) -join ' or ') }

# Generates the XAML of one policy page; control names are <type>Mdo<Key><Field>
function New-MdoPageXaml {
    param([string]$Key, $Page)
    $esc = { param($t) [System.Security.SecurityElement]::Escape("$t") }
    $rows = New-Object System.Text.StringBuilder
    $row = 4
    foreach ($option in $Page.Options) {
        [void]$rows.Append("<Label Grid.Row=`"$row`" Grid.Column=`"0`" Content=`"$(& $esc $option.Label)`" Style=`"{StaticResource HeaderLabel}`"/>")
        if ($option.Kind -eq 'Check') {
            [void]$rows.Append("<CheckBox Grid.Row=`"$row`" Grid.Column=`"1`" Name=`"chkMdo$Key$($option.Id)`" IsChecked=`"$($option.Default)`" Margin=`"0,10,0,0`" FontFamily=`"Segoe UI`"><TextBlock TextWrapping=`"Wrap`" Text=`"$(& $esc $option.Text)`"/></CheckBox>")
        } else {
            [void]$rows.Append("<TextBox Grid.Row=`"$row`" Grid.Column=`"1`" Name=`"txtMdo$Key$($option.Id)`" Text=`"$(& $esc $option.Default)`" Margin=`"0,5,0,0`" Padding=`"4,3`" FontFamily=`"Segoe UI`" VerticalContentAlignment=`"Center`" ToolTip=`"$(& $esc $option.Tip)`"/>")
        }
        $row++
    }
    $rowDefinitions = ('<RowDefinition Height="Auto"/>' * $row)
    @"
                <ScrollViewer Name="panelMdo$Key" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnMdo$($Key)GoToSignIn" Content="Open Exchange Sign-in" Style="{StaticResource ActionButton}" Width="200"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Exchange Online connection" Style="{StaticResource SectionTitle}" Margin="0"/>
                                    <TextBlock Name="txtMdo$($Key)Connection" Text="Not connected. Sign in on the Exchange Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="$(& $esc $Page.Title) policy" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,12" Text="$(& $esc $Page.Description)"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="560"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions>$rowDefinitions</Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtMdo$($Key)Name" Text="$(& $esc $Page.DefaultName)" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Protection level:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbMdo$($Key)Profile" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Standard (Microsoft recommendation for most users)" Tag="Standard"/>
                                        <ComboBoxItem Content="Strict (for high-value targets and priority accounts)" Tag="Strict"/>
                                    </ComboBox>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Apply to domains:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="2" Grid.Column="1" Name="txtMdo$($Key)Domains" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="Accepted domains, separated by commas. Filled in with all accepted domains after you sign in."/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="State:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="3" Grid.Column="1" Name="chkMdo$($Key)Enable" IsChecked="False" Margin="0,10,0,0" FontFamily="Segoe UI"><TextBlock TextWrapping="Wrap" Text="Turn the policy on now (otherwise it is created turned off, so you can review it first)"/></CheckBox>
                                    $($rows.ToString())
                                </Grid>
                                <WrapPanel Margin="-5,15,0,0">
                                    <Button Name="btnMdo$($Key)Preview" Content="Preview" Style="{StaticResource ActionButton}" Width="140"/>
                                    <Button Name="btnMdo$($Key)Create" Content="Create Policy" Style="{StaticResource PrimaryButton}" Width="180"/>
                                    <Button Name="btnMdo$($Key)List" Content="Show Existing Policies" Style="{StaticResource ActionButton}" Width="210"/>
                                </WrapPanel>
                                <TextBlock Style="{StaticResource Note}" Margin="0,10,0,0" FontStyle="Italic" Foreground="#6B7280" Text="An existing policy is never changed. Preset security policies (Standard and Strict protection) and policies with a higher priority win over this policy for the same recipients."/>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Your own policy: import or export" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Instead of the Standard or Strict values, import $(& $esc $Page.Title.ToLower()) policies from your own file (JSON). Start from the example file or from an export of a tenant you configured by hand; each setting name is a parameter of $(& $esc $Page.CmdletList). Imported policies use the domains and the state chosen above, existing policies are never changed, and settings this tenant does not offer are left out and listed."/>
                                <WrapPanel Margin="-5,0,0,6">
                                    <Button Name="btnMdo$($Key)ImportBrowse" Content="Import from File..." Style="{StaticResource ActionButton}" Width="180"/>
                                    <Button Name="btnMdo$($Key)ImportExample" Content="Save Example File..." Style="{StaticResource ActionButton}" Width="190" ToolTip="A file with Microsoft's Standard values for this policy type, to edit and import"/>
                                    <Button Name="btnMdo$($Key)Export" Content="Export to File..." Style="{StaticResource ActionButton}" Width="170" ToolTip="Write the $(& $esc $Page.Title.ToLower()) policies of this tenant to a file in the same format"/>
                                    <CheckBox Name="chkMdo$($Key)ExportDefaults" VerticalAlignment="Center" Margin="8,0,0,0" FontFamily="Segoe UI" Content="Include the default policy in the export" ToolTip="Exported as a copy with a new name, because a default policy cannot be imported as a default"/>
                                </WrapPanel>
                                <TextBlock Name="txtMdo$($Key)ImportInfo" Margin="0,0,0,6" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="No file loaded."/>
                                <DataGrid Name="dgMdo$($Key)Import" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended" Height="170" CanUserSortColumns="True" Visibility="Collapsed">
                                    <DataGrid.RowStyle><Style TargetType="DataGridRow"><Setter Property="ToolTip" Value="{Binding Status}"/></Style></DataGrid.RowStyle>
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="170"/>
                                        <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Settings" Binding="{Binding Count}" Width="70"/>
                                        <DataGridTextColumn Header="Applies to" Binding="{Binding AppliesTo}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="2*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                                <WrapPanel Margin="-5,6,0,0">
                                    <Button Name="btnMdo$($Key)ImportCheck" Content="Check Against Tenant" Style="{StaticResource ActionButton}" Width="200" IsEnabled="False" ToolTip="Shows which policies already exist and which settings this tenant does not offer"/>
                                    <Button Name="btnMdo$($Key)Import" Content="Import Selected" Style="{StaticResource PrimaryButton}" Width="180" IsEnabled="False"/>
                                    <TextBlock VerticalAlignment="Center" Margin="10,0" FontFamily="Segoe UI" Foreground="#5B6472" Text="Select the rows to import (Ctrl or Shift for more than one)."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
"@
}
$script:MdoPagesXaml = (($script:MdoPages.Keys | ForEach-Object { New-MdoPageXaml $_ $script:MdoPages[$_] }) -join "`r`n")
$script:MdoMenuXaml = (($script:MdoPages.Keys | ForEach-Object { "                    <Button Name=`"btnMenuMdo$_`" Content=`"$($script:MdoPages[$_].Menu)`" Style=`"{StaticResource MenuButton}`"/>" }) -join "`r`n")
$script:MdoMenuXaml += "`r`n" + @'
                    <Button Name="btnMenuMdoReported" Content="&#x1F6A9;  User Reported Settings" Style="{StaticResource MenuButton}" ToolTip="Where messages that users report in Outlook and Teams go"/>
                    <Button Name="btnMenuMdoTeams" Content="&#x1F4AC;  Teams Protection" Style="{StaticResource MenuButton}" ToolTip="Zero-hour auto purge (ZAP) for Microsoft Teams"/>
                    <Button Name="btnMenuMdoPriority" Content="&#x2B50;  Priority Accounts" Style="{StaticResource MenuButton}" ToolTip="Priority account protection and the users tagged as priority account"/>
                    <Button Name="btnMenuMdoUserTags" Content="&#x1F3F7;  User Tags" Style="{StaticResource MenuButton}" ToolTip="The user tags of Defender for Office 365 (through the Defender Sign-in)"/>
                    <Button Name="btnMenuMdoAutomation" Content="&#x1F916;  MDO Automation" Style="{StaticResource MenuButton}" ToolTip="Automated remediation of similar email, URL and file clusters (through the Defender Sign-in)"/>
'@

# The four settings pages under Email and collaboration that change existing settings (not policy creation).
# Exchange-based pages: User Reported Settings, Teams Protection, Priority Accounts. Portal API: User Tags.
$script:MdoSettingsXaml = @'
                <!-- Page: user reported settings (Get-/Set-ReportSubmissionPolicy and the report submission rule) -->
                <ScrollViewer Name="panelMdoReported" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnMdoReportedGoToSignIn" Content="Open Exchange Sign-in" Style="{StaticResource ActionButton}" Width="200"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Exchange Online connection" Style="{StaticResource SectionTitle}" Margin="0"/>
                                    <TextBlock Name="txtMdoReportedConnection" Text="Not connected. Sign in on the Exchange Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Current settings" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Email &amp; collaboration > User reported settings: where messages go that users report with the built-in Report button in Outlook, and messages reported in Teams. Read from the report submission policy (DefaultReportSubmissionPolicy) and its rule."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnMdoReportedRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <DataGrid Name="dgMdoReported" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single" Height="250" CanUserSortColumns="False" HeadersVisibility="Column">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Setting" Binding="{Binding Setting}" Width="300"/>
                                        <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Change" Style="{StaticResource SectionTitle}"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="260"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Outlook: send reported messages to:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="0" Grid.Column="1" Name="cmbMdoReportedDestination" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0" IsEnabled="False">
                                        <ComboBoxItem Content="Leave as it is" Tag="Keep"/>
                                        <ComboBoxItem Content="Microsoft only" Tag="Microsoft"/>
                                        <ComboBoxItem Content="Microsoft and my reporting mailbox (recommended)" Tag="Both"/>
                                        <ComboBoxItem Content="My reporting mailbox only" Tag="Mailbox"/>
                                    </ComboBox>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Reporting mailbox:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtMdoReportedMailbox" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="An Exchange Online mailbox of this tenant (a user or shared mailbox, not a group or an external address), for example reportedmessages@contoso.com"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Teams:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="2" Grid.Column="1" Name="chkMdoReportedTeams" Margin="0,10,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Users can report messages and calls in Teams"/>
                                    <CheckBox Grid.Row="3" Grid.Column="1" Name="chkMdoReportedTeamsMailbox" Margin="0,8,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Also send Teams reports to the reporting mailbox"/>
                                </Grid>
                                <TextBlock Style="{StaticResource Note}" Margin="0,10,0,0" Text="The tool uses the parameter combinations Microsoft documents for Set-ReportSubmissionPolicy. With a reporting mailbox, the same address is set in the policy and in the rule (DefaultReportSubmissionRule, created when it does not exist). With Microsoft only, the rule is removed. A third-party tool or turning reporting off is done in the portal."/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnMdoReportedApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdoReportedInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Teams protection (Get-/Set-TeamsProtectionPolicy) -->
                <ScrollViewer Name="panelMdoTeams" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnMdoTeamsGoToSignIn" Content="Open Exchange Sign-in" Style="{StaticResource ActionButton}" Width="200"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Exchange Online connection" Style="{StaticResource SectionTitle}" Margin="0"/>
                                    <TextBlock Name="txtMdoTeamsConnection" Text="Not connected. Sign in on the Exchange Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Microsoft Teams protection" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Zero-hour auto purge (ZAP) for Teams removes chat messages that turn out to contain malware or high-confidence phishing, and quarantines them with the chosen quarantine policy. There is one Teams protection policy per tenant. Needs Defender for Office 365 Plan 2."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdoTeamsRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="260"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Zero-hour auto purge (ZAP):" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="0" Grid.Column="1" Name="chkMdoTeamsZap" Margin="0,10,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Turn on ZAP for Teams (recommended)"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Quarantine policy for malware:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbMdoTeamsMalware" Margin="0,5,0,0" FontFamily="Segoe UI" IsEnabled="False"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Quarantine policy for high-confidence phishing:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbMdoTeamsPhish" Margin="0,5,0,0" FontFamily="Segoe UI" IsEnabled="False"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Excluded from ZAP:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBlock Grid.Row="3" Grid.Column="1" Name="txtMdoTeamsExceptions" Margin="0,10,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="-"/>
                                </Grid>
                                <TextBlock Style="{StaticResource Note}" Margin="0,10,0,0" Text="Microsoft recommends AdminOnlyAccessPolicy for both. Exclusions (users, groups, domains) are shown for information and are changed in the portal."/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnMdoTeamsApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdoTeamsInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: priority accounts (Get-/Set-EmailTenantSettings, Get-User -IsVIP, Set-User -VIP) -->
                <Grid Name="panelMdoPriority" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="140"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Button DockPanel.Dock="Right" Name="btnMdoPriorityGoToSignIn" Content="Open Exchange Sign-in" Style="{StaticResource ActionButton}" Width="200"/>
                            <StackPanel VerticalAlignment="Center">
                                <Label Content="Exchange Online connection" Style="{StaticResource SectionTitle}" Margin="0"/>
                                <TextBlock Name="txtMdoPriorityConnection" Text="Not connected. Sign in on the Exchange Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                            </StackPanel>
                        </DockPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Priority account protection" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Extra protection for the users tagged as priority account (executives and other high-value targets), and their own views in alerts, reports and Threat Explorer. On by default; needs Defender for Office 365 Plan 2. At most 250 priority accounts; a new tag can take up to eight hours to apply everywhere."/>
                            <WrapPanel Margin="-5,0,0,6">
                                <Button Name="btnMdoPriorityRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                <CheckBox Name="chkMdoPriorityProtection" VerticalAlignment="Center" Margin="12,0,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Priority account protection is on"/>
                                <Button Name="btnMdoPriorityApply" Content="Apply" Style="{StaticResource ActionButton}" Width="100" IsEnabled="False"/>
                            </WrapPanel>
                            <TextBlock Name="txtMdoPriorityInfo" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Read the current settings first."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgMdoPriority" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Extended" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="2*"/>
                                <DataGridTextColumn Header="User principal name" Binding="{Binding Upn}" Width="2*"/>
                                <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="160"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="3" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Priority accounts" Style="{StaticResource SectionTitle}"/>
                            <Grid>
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                <Label Grid.Column="0" Content="Users to add:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Column="1" Name="txtMdoPriorityAdd" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="Email addresses or user principal names of users in this tenant, separated by commas"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnMdoPriorityAdd" Content="Add as Priority Account" Style="{StaticResource PrimaryButton}" Width="210" IsEnabled="False"/>
                                <Button Name="btnMdoPriorityRemove" Content="Remove Selected" Style="{StaticResource ActionButton}" Width="170" IsEnabled="False" ToolTip="Removes the priority account tag from the users selected in the list (Ctrl or Shift for more than one)"/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                </Grid>

                <!-- Page: MDO automation settings (portal API apiproxy/di/Find/AirConfiguration and Save/AirConfiguration, Defender Sign-in) -->
                <ScrollViewer Name="panelMdoAutomation" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="MDO automation settings" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Settings > Email &amp; collaboration > MDO automation settings: whether automated investigation and response (AIR) may remediate clusters of similar email messages, URLs and files without waiting for an approval. This page uses the Defender Sign-in and an undocumented portal API; the tool saves the settings the same way the portal does."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdoAutomationRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <TextBlock Style="{StaticResource Note}" FontWeight="SemiBold" Margin="0,0,0,4" Text="Remediate automatically, without approval:"/>
                                <CheckBox Name="chkMdoAirEmail" IsEnabled="False" Margin="4,4,0,0" FontFamily="Segoe UI" Content="Similar email message clusters"/>
                                <CheckBox Name="chkMdoAirUrl" IsEnabled="False" Margin="4,6,0,0" FontFamily="Segoe UI" Content="Similar URL clusters"/>
                                <CheckBox Name="chkMdoAirFile" IsEnabled="False" Margin="4,6,0,0" FontFamily="Segoe UI" Content="Similar file clusters"/>
                                <TextBlock Name="txtMdoAirOther" Style="{StaticResource Note}" Margin="0,12,0,0" Text="-"/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnMdoAutomationApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdoAutomationInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                                <TextBlock Style="{StaticResource Note}" Margin="0,8,0,0" FontStyle="Italic" Foreground="#6B7280" Text="Like the portal, saving records the signed-in account as the automation approver. The other values (attack disruption clusters, maximum number of messages, default remediation action) are shown for information and kept as they are."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: user tags (portal API apiproxy/di Find, Save and Delete CustomTag, users looked up through apiproxy/msgraph, Defender Sign-in) -->
                <ScrollViewer Name="panelMdoUserTags" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                  <StackPanel Margin="10">
                    <Border Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="User tags" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Email &amp; collaboration > User tags: tags that add context to users in investigations, reports and policies. This page uses the Defender Sign-in (not Exchange) and an undocumented portal API. The members of the built-in Priority account tag are managed on the Priority Accounts page."/>
                            <WrapPanel Margin="-5,0,0,6">
                                <Button Name="btnMdoUserTagsRead" Content="Read Tags" Style="{StaticResource PrimaryButton}" Width="160"/>
                            </WrapPanel>
                            <TextBlock Name="txtMdoUserTagsInfo" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant on the Defender Sign-in page, then read its tags."/>
                        </StackPanel>
                    </Border>
                    <Border Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgMdoUserTags" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True" Height="190">
                            <DataGrid.RowStyle><Style TargetType="DataGridRow"><Setter Property="ToolTip" Value="{Binding Tip}"/></Style></DataGrid.RowStyle>
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Tag" Binding="{Binding Tag}" Width="160"/>
                                <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="70"/>
                                <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="1.5*"/>
                                <DataGridTextColumn Header="Applied to" Binding="{Binding AppliedTo}" Width="2*"/>
                                <DataGridTextColumn Header="Created" Binding="{Binding Created}" Width="130"/>
                                <DataGridTextColumn Header="Created by" Binding="{Binding CreatedBy}" Width="1.2*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Name="lblMdoUserTagSelected" Content="Selected tag: none" Style="{StaticResource SectionTitle}"/>
                            <DataGrid Name="dgMdoUserTagMembers" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended" CanUserSortColumns="True" Height="120" IsEnabled="False">
                                <DataGrid.Columns>
                                    <DataGridTextColumn Header="User" Binding="{Binding DisplayName}" Width="*"/>
                                    <DataGridTextColumn Header="Address" Binding="{Binding Name}" Width="*"/>
                                    <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="80"/>
                                </DataGrid.Columns>
                            </DataGrid>
                            <Grid Margin="0,6,0,0">
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                <Label Grid.Row="0" Grid.Column="0" Content="Description:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="0" Grid.Column="1" Name="txtMdoUserTagEditDescription" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False"/>
                                <Label Grid.Row="1" Grid.Column="0" Content="Users to add:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="1" Grid.Column="1" Name="txtMdoUserTagAddUsers" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="User principal names or email addresses of users in this tenant, separated by commas"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnMdoUserTagSave" Content="Save Description and Add Users" Style="{StaticResource PrimaryButton}" Width="260" IsEnabled="False"/>
                                <Button Name="btnMdoUserTagRemoveUsers" Content="Remove Selected Users" Style="{StaticResource ActionButton}" Width="200" IsEnabled="False" ToolTip="Removes the users selected in the list above from the tag (Ctrl or Shift for more than one)"/>
                                <Button Name="btnMdoUserTagDelete" Content="Delete Tag" Style="{StaticResource ActionButton}" Width="130" IsEnabled="False"/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                    <Border Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Create a tag" Style="{StaticResource SectionTitle}"/>
                            <Grid>
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                <Label Grid.Row="0" Grid.Column="0" Content="Tag name:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="0" Grid.Column="1" Name="txtMdoUserTagName" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False"/>
                                <Label Grid.Row="1" Grid.Column="0" Content="Description (optional):" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="1" Grid.Column="1" Name="txtMdoUserTagDescription" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnMdoUserTagCreate" Content="Create Tag" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                <TextBlock VerticalAlignment="Center" Margin="10,0" FontFamily="Segoe UI" Foreground="#5B6472" Text="The tag is created without users; select it in the list to add users."/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                  </StackPanel>
                </ScrollViewer>
'@

[xml]$xaml = @"
<Window
    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
    Title="Defender Configurator v$ScriptVersion" Height="780" Width="1240" MinHeight="600" MinWidth="1000" WindowStartupLocation="CenterScreen" Background="#F3F4F6">
    <Window.Resources>
        <Style x:Key="MenuButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#D5DEEA"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="3,0,0,0"/>
            <Setter Property="Height" Value="42"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="Padding" Value="17,0,10,0"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="border" Property="Background" Value="#2A3F5F"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="MenuSectionButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#8FA0B8"/>
            <Setter Property="FontSize" Value="10"/>
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="Padding" Value="20,12,10,6"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="Center"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
            <Style.Triggers>
                <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="White"/></Trigger>
            </Style.Triggers>
        </Style>
        <Style x:Key="MenuButtonActive" TargetType="Button" BasedOn="{StaticResource MenuButton}">
            <Setter Property="Background" Value="#24385A"/>
            <Setter Property="BorderBrush" Value="#4CA3FF"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
        </Style>
        <Style x:Key="HeaderLabel" TargetType="Label">
            <Setter Property="Foreground" Value="#5B6472"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Margin" Value="0,5,0,0"/>
        </Style>
        <Style x:Key="ValueLabel" TargetType="Label">
            <Setter Property="Foreground" Value="#111827"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Padding" Value="8,2"/>
            <Setter Property="Margin" Value="0,5,0,0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Label">
                        <Border Background="{TemplateBinding Background}" CornerRadius="9" Padding="{TemplateBinding Padding}" HorizontalAlignment="Left" VerticalAlignment="Center">
                            <ContentPresenter RecognizesAccessKey="False"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="ActionButton" TargetType="Button">
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Background" Value="White"/>
            <Setter Property="Foreground" Value="#1F2937"/>
            <Setter Property="BorderBrush" Value="#C4CAD4"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="15,8"/>
            <Setter Property="Margin" Value="5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Grid x:Name="root" SnapsToDevicePixels="True">
                            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4"/>
                            <Border x:Name="shade" Background="Black" Opacity="0" CornerRadius="4"/>
                            <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="shade" Property="Opacity" Value="0.07"/></Trigger>
                            <Trigger Property="IsPressed" Value="True"><Setter TargetName="shade" Property="Opacity" Value="0.16"/></Trigger>
                            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="root" Property="Opacity" Value="0.45"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource ActionButton}">
            <Setter Property="Background" Value="#0F6CBD"/>
            <Setter Property="BorderBrush" Value="#0F6CBD"/>
            <Setter Property="Foreground" Value="White"/>
        </Style>
        <Style x:Key="SectionBorder" TargetType="Border">
            <Setter Property="BorderBrush" Value="#E1E4EA"/>
            <Setter Property="BorderThickness" Value="1,1,1,2"/>
            <Setter Property="CornerRadius" Value="8"/>
            <Setter Property="Padding" Value="16"/>
            <Setter Property="Margin" Value="10"/>
            <Setter Property="Background" Value="White"/>
        </Style>
        <Style x:Key="SectionTitle" TargetType="Label">
            <Setter Property="FontSize" Value="15"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Foreground" Value="#111827"/>
            <Setter Property="Margin" Value="0,0,0,8"/>
        </Style>
        <Style x:Key="Note" TargetType="TextBlock">
            <Setter Property="TextWrapping" Value="Wrap"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="Foreground" Value="#666"/>
        </Style>
        <Style TargetType="DataGrid">
            <Setter Property="Background" Value="White"/>
            <Setter Property="AlternatingRowBackground" Value="#F8FAFC"/>
            <Setter Property="GridLinesVisibility" Value="Horizontal"/>
            <Setter Property="HorizontalGridLinesBrush" Value="#E5E7EB"/>
            <Setter Property="HeadersVisibility" Value="Column"/>
            <Setter Property="BorderBrush" Value="#E1E4EA"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontFamily" Value="Segoe UI"/>
            <Setter Property="CanUserAddRows" Value="False"/>
            <Setter Property="CanUserDeleteRows" Value="False"/>
            <Setter Property="RowHeight" Value="28"/>
        </Style>
        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="#EEF2F7"/>
            <Setter Property="Foreground" Value="#1A1A1A"/>
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="Padding" Value="10,5"/>
        </Style>
    </Window.Resources>

    <Grid Name="rootGrid">
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="232"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- Sidebar -->
        <Border Grid.Column="0" Background="#1B2A41">
            <DockPanel>
                <Border DockPanel.Dock="Top" Background="#162236" Padding="20,20,15,18">
                    <StackPanel>
                        <TextBlock Text="Defender" FontSize="24" FontWeight="Bold" Foreground="White" FontFamily="Segoe UI"/>
                        <TextBlock Text="Configurator" FontSize="14" Foreground="#D5DEEA" FontFamily="Segoe UI"/>
                        <TextBlock Text="v$ScriptVersion  -  Made by Thomas Verheyden" FontSize="10" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="0,10,0,0"/>
                    </StackPanel>
                </Border>
                <ScrollViewer VerticalScrollBarVisibility="Auto">
                <StackPanel Name="navPanel" Margin="0,4,0,10">
                    <TextBlock Text="AUTHENTICATION" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuConnect" Content="&#x1F511;  Defender Sign-in" Style="{StaticResource MenuButtonActive}" ToolTip="Sign in to the Defender portal of the customer tenant (XDRInternals)"/>
                    <Button Name="btnMenuAuth" Content="&#x1F511;  Graph Sign-in" Style="{StaticResource MenuButton}" ToolTip="Sign in to Microsoft Graph for the Intune pages and the Defender RBAC page"/>
                    <Button Name="btnMenuExo" Content="&#x1F511;  Exchange Sign-in" Style="{StaticResource MenuButton}" ToolTip="Sign in to Exchange Online for the email protection pages"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="BLUEPRINTS" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuBaselines" Content="&#x1F4CB;  Apply Blueprints" Style="{StaticResource MenuButton}" ToolTip="Compare the tenant with the blueprint file of a menu and apply its settings"/>
                    <Button Name="btnMenuCustomer" Content="&#x1F465;  Customer Settings" Style="{StaticResource MenuButton}" ToolTip="Apply the settings of one customer from its customer file, and choose the customer whose blueprint overrides are used"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="DEFENDER PORTAL" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuTenant" Content="&#x1F3E2;  Tenant Overview" Style="{StaticResource MenuButton}"/>
                    <Button Name="btnMenuPreview" Content="&#x1F9EA;  Preview Features" Style="{StaticResource MenuButton}" ToolTip="Turn preview features on or off per workload"/>
                    <Button Name="btnMenuRbac" Content="&#x1F6E1;  Defender RBAC" Style="{StaticResource MenuButton}" ToolTip="Create Defender XDR unified RBAC roles and assign them to groups"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="ENDPOINTS" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuBaseline" Content="&#x1F4C4;  Advanced Settings" ToolTip="The blueprint file with the settings to compare with the tenant" Style="{StaticResource MenuButton}"/>
                    <Button Name="btnMenuCompare" Content="&#x2696;  Compare and Apply" Style="{StaticResource MenuButton}"/>
                    <Button Name="btnMenuGroups" Content="&#x1F5C2;  Device Groups" Style="{StaticResource MenuButton}" ToolTip="Change the Defender for Endpoint device groups"/>
                    <Button Name="btnMenuTags" Content="&#x1F3F7;  Device Tags" Style="{StaticResource MenuButton}" ToolTip="Add or remove tags on devices"/>
                    <Button Name="btnMenuMdeScope" Content="&#x1F3AF;  Enforcement Scope" Style="{StaticResource MenuButton}" ToolTip="Security settings management: use Defender for Endpoint to enforce Intune security settings, per platform"/>
                    <Button Name="btnMenuTagRules" Content="&#x1F516;  Device Tag Rules" Style="{StaticResource MenuButton}" ToolTip="Rule-based device tags (asset rule management): tags added automatically to devices that match conditions"/>
                    <TextBlock Tag="Sub" Text="Intune policies" FontSize="11" FontStyle="Italic" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="22,8,0,2"/>
                    <Button Name="btnMenuIntune" Content="&#x1F6E1;  Defender AV" Style="{StaticResource MenuButton}" ToolTip="Create a Defender Antivirus policy in Intune"/>
                    <Button Name="btnMenuIntuneForgotten" Content="&#x1F9E9;  Forgotten Settings" Style="{StaticResource MenuButton}" ToolTip="Create a settings catalog policy with Defender settings that are often forgotten"/>
                    <Button Name="btnMenuIntuneAsr" Content="&#x1F6A8;  Attack Surface Reduction" Style="{StaticResource MenuButton}" ToolTip="Create attack surface reduction policies in Intune"/>
                    <Button Name="btnMenuIntuneAiAgent" Content="&#x1F916;  AI Agent Protection" Style="{StaticResource MenuButton}" ToolTip="Create a Microsoft Defender AI agent runtime protection policy in Intune"/>
                    <Button Name="btnMenuIntuneDocs" Content="&#x1F4C4;  Intune Documentation" Style="{StaticResource MenuButton}" ToolTip="Document the endpoint security policies of the tenant"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="IDENTITIES" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuMdiSensors" Content="&#x1F4E1;  Sensors" Style="{StaticResource MenuButton}" ToolTip="Show the Defender for Identity sensors and their health issues (read-only)"/>
                    <Button Name="btnMenuMdiFeatures" Content="&#x2699;  Advanced Features" Style="{StaticResource MenuButton}" ToolTip="Defender for Identity: automatic Windows auditing configuration and automatic sensor v3.x activation"/>
                    <Button Name="btnMenuMdiDirectory" Content="&#x1F465;  Directory Accounts" Style="{StaticResource MenuButton}" ToolTip="The Defender for Identity directory services accounts (gMSA) the sensors use"/>
                    <Button Name="btnMenuMdi" Content="&#x1F464;  Action Account" Style="{StaticResource MenuButton}" ToolTip="Choose the account Defender for Identity uses for response actions"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="CLOUD APPS" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuMdaOverview" Content="&#x2601;  Overview" Style="{StaticResource MenuButton}" ToolTip="Defender for Cloud Apps: a check of the settings that are often missing"/>
                    <Button Name="btnMenuMdaConnectors" Content="&#x1F50C;  App Connectors" Style="{StaticResource MenuButton}" ToolTip="Defender for Cloud Apps: app connectors and the Microsoft 365 connector components"/>
                    <Button Name="btnMenuMdaMde" Content="&#x1F6E1;  Defender for Endpoint" Style="{StaticResource MenuButton}" ToolTip="Defender for Cloud Apps: Enforce app access through Defender for Endpoint"/>
                    <Button Name="btnMenuMdaOrg" Content="&#x1F3E2;  Organization and Files" Style="{StaticResource MenuButton}" ToolTip="Defender for Cloud Apps: managed domains and file monitoring"/>
                    <Button Name="btnMenuMdaRanges" Content="&#x1F310;  IP Address Ranges" Style="{StaticResource MenuButton}" ToolTip="Defender for Cloud Apps: corporate, VPN and other IP address ranges"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="EMAIL AND COLLABORATION" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
$($script:MdoMenuXaml)
                </StackPanel>
                </ScrollViewer>
            </DockPanel>
        </Border>

        <Grid Grid.Column="1">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Header: always shows which tenant the tool is working on -->
            <Border Grid.Row="0" Background="White" BorderBrush="#E1E4EA" BorderThickness="0,0,0,1" Padding="15,10">
                <DockPanel>
                    <Border DockPanel.Dock="Right" Name="tenantPill" Background="#EEF2F7" CornerRadius="12" Padding="12,4" VerticalAlignment="Center">
                        <TextBlock Name="txtTenantPill" Text="Defender portal: not connected" FontFamily="Segoe UI" FontSize="12" Foreground="#5B6472"/>
                    </Border>
                    <Label Name="lblPageTitle" Content="Defender Sign-in" FontSize="18" FontWeight="SemiBold" FontFamily="Segoe UI" Foreground="#111827"/>
                </DockPanel>
            </Border>

            <Grid Grid.Row="1" Name="pages">

                <!-- Page: Connect -->
                <ScrollViewer Name="panelConnect" VerticalScrollBarVisibility="Auto">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="XDRInternals module" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="This tool uses the community PowerShell module XDRInternals, which calls the internal APIs of the Defender portal. Microsoft does not document or support those APIs, so a portal update can break a setting. The tool therefore uses one fixed, tested module version."/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Required version:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblModuleRequired" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblModuleStatus" Content="-" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                                <WrapPanel Margin="-5,8,0,0">
                                    <Button Name="btnInstallModule" Content="Install Module" Style="{StaticResource ActionButton}" Width="170" Visibility="Collapsed"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Sign in to the customer tenant" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Sign in with an account that may change Defender settings in the customer tenant (Security Administrator or Global Administrator). The session is kept in memory only and is dropped when you disconnect or close the tool."/>
                                <StackPanel Margin="0,0,0,8">
                                    <RadioButton Name="rbSignInBrowser" GroupName="SignIn" IsChecked="True" Margin="0,3" FontFamily="Segoe UI" Content="Browser sign-in (recommended: you choose the account, works with MFA and passkeys)"/>
                                    <RadioButton Name="rbSignInSso" GroupName="SignIn" Margin="0,3" FontFamily="Segoe UI" Content="Single sign-on with the account you are signed in with on this computer"/>
                                </StackPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="460"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Name="lblSignInUser" Content="User name (optional):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtSignInUser" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="For example admin@customer.onmicrosoft.com"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Tenant ID (optional):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtSignInTenant" Margin="0,5,0,0" Padding="4,3" FontFamily="Consolas" VerticalContentAlignment="Center" ToolTip="Needed when the account is a guest or partner account in the customer tenant"/>
                                    <CheckBox Grid.Row="2" Grid.Column="1" Name="chkSignInPrivate" IsChecked="True" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Use a private browser session (no saved sign-in from another customer)"/>
                                </Grid>
                                <WrapPanel Margin="-5,12,0,0">
                                    <Button Name="btnConnect" Content="Connect" Style="{StaticResource PrimaryButton}" Width="150"/>
                                    <Button Name="btnDisconnect" Content="Disconnect" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Connection" Style="{StaticResource SectionTitle}"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblConnStatus" Content="Not connected" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Signed in as:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblConnUser" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Tenant ID:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="1" Name="lblConnTenant" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Blueprints per menu -->
                <Grid Name="panelBaselines" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Every menu has its own blueprint: a JSON file in the Blueprint folder next to the tool, with the value each setting should have and the reason for it. A blueprint holds only settings that fit any tenant; device groups, accounts, IP ranges and other things of one customer stay on their own pages. Choose a menu, read the tenant, tick the settings to change and apply them."/>
                            <DockPanel>
                                <Label DockPanel.Dock="Left" Content="Blueprint of the menu:" Style="{StaticResource HeaderLabel}" Width="170"/>
                                <ComboBox DockPanel.Dock="Left" Name="cmbBlMenu" Width="240" Margin="0,5,0,0" Padding="6,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                <WrapPanel Margin="6,0,0,0">
                                    <Button Name="btnBlBrowse" Content="Other File..." Style="{StaticResource ActionButton}" ToolTip="Use another blueprint file for this menu, for example a copy for one customer"/>
                                    <Button Name="btnBlReload" Content="Reload" Style="{StaticResource ActionButton}"/>
                                    <Button Name="btnBlEdit" Content="Open in Editor" Style="{StaticResource ActionButton}"/>
                                    <Button Name="btnBlFolder" Content="Open Folder" Style="{StaticResource ActionButton}"/>
                                </WrapPanel>
                            </DockPanel>
                            <TextBlock Name="txtBlFile" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                            <TextBlock Name="txtBlSessions" Margin="0,6,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472"/>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnBlRead" Content="Read Tenant and Compare" Style="{StaticResource PrimaryButton}" Width="220"/>
                                <Button Name="btnBlSelectDiff" Content="Select All Differences" Style="{StaticResource ActionButton}" Width="190" IsEnabled="False"/>
                                <Button Name="btnBlSelectNone" Content="Select None" Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                                <Button Name="btnBlWindow" Content="Open in Window" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False" ToolTip="Show the comparison in a large, resizable window; ticks are shared with this page"/>
                            </WrapPanel>
                            <TextBlock Name="txtBlSummary" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgBl" AutoGenerateColumns="False" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTemplateColumn Header="Apply" Width="60">
                                    <DataGridTemplateColumn.CellTemplate>
                                        <DataTemplate>
                                            <CheckBox IsChecked="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsEnabled="{Binding CanApply}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                                        </DataTemplate>
                                    </DataGridTemplateColumn.CellTemplate>
                                </DataGridTemplateColumn>
                                <DataGridTextColumn Header="Area" Binding="{Binding Area}" Width="150" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Setting" Binding="{Binding Setting}" Width="2*" MinWidth="230" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Blueprint" Binding="{Binding Baseline}" Width="155" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Tenant" Binding="{Binding Current}" Width="155" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="230" IsReadOnly="True">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock">
                                            <Setter Property="FontWeight" Value="SemiBold"/>
                                            <Setter Property="Foreground" Value="#5B6472"/>
                                            <Setter Property="ToolTip" Value="{Binding Status}"/>
                                            <Style.Triggers>
                                                <DataTrigger Binding="{Binding State}" Value="Match"><Setter Property="Foreground" Value="#0E700E"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Differs"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Manual"><Setter Property="Foreground" Value="#8A5A00"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Applied"><Setter Property="Foreground" Value="#0F6CBD"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Failed"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                            </Style.Triggers>
                                        </Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                                <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="3*" IsReadOnly="True"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Button DockPanel.Dock="Right" Name="btnBlReport" Content="Save Report..." Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                            <Button DockPanel.Dock="Left" Name="btnBlApply" Content="Apply Selected Settings" Style="{StaticResource PrimaryButton}" Width="210" IsEnabled="False"/>
                            <TextBlock Name="txtBlApplyInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Nothing is changed until you click Apply and confirm."/>
                        </DockPanel>
                    </Border>
                </Grid>

                <!-- Page: Customer settings -->
                <Grid Name="panelCustomer" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="A customer file holds what only this customer gets: device groups and tags, Defender for Identity accounts, Defender roles, managed domains, IP ranges and email settings, and the blueprint values this customer wants differently. Make one from the template per customer. Apply only adds what is missing: nothing in the tenant is removed. The chosen customer's overrides are also used on the Apply Blueprints page."/>
                            <DockPanel>
                                <Label DockPanel.Dock="Left" Content="Customer:" Style="{StaticResource HeaderLabel}" Width="170"/>
                                <ComboBox DockPanel.Dock="Left" Name="cmbCustomer" Width="240" Margin="0,5,0,0" Padding="6,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                <WrapPanel Margin="6,0,0,0">
                                    <Button Name="btnCuNew" Content="New from Template..." Style="{StaticResource ActionButton}"/>
                                    <Button Name="btnCuReload" Content="Reload" Style="{StaticResource ActionButton}"/>
                                    <Button Name="btnCuEdit" Content="Open in Editor" Style="{StaticResource ActionButton}"/>
                                    <Button Name="btnCuFolder" Content="Open Folder" Style="{StaticResource ActionButton}"/>
                                </WrapPanel>
                            </DockPanel>
                            <TextBlock Name="txtCuFile" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                            <TextBlock Name="txtCuSessions" Margin="0,6,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472"/>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnCuRead" Content="Read Tenant and Compare" Style="{StaticResource PrimaryButton}" Width="220" IsEnabled="False"/>
                                <Button Name="btnCuSelectDiff" Content="Select All Missing" Style="{StaticResource ActionButton}" Width="190" IsEnabled="False"/>
                                <Button Name="btnCuSelectNone" Content="Select None" Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                                <Button Name="btnCuWindow" Content="Open in Window" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False" ToolTip="Show the comparison in a large, resizable window; ticks are shared with this page"/>
                            </WrapPanel>
                            <TextBlock Name="txtCuSummary" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgCu" AutoGenerateColumns="False" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTemplateColumn Header="Apply" Width="60">
                                    <DataGridTemplateColumn.CellTemplate>
                                        <DataTemplate>
                                            <CheckBox IsChecked="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsEnabled="{Binding CanApply}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                                        </DataTemplate>
                                    </DataGridTemplateColumn.CellTemplate>
                                </DataGridTemplateColumn>
                                <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="170" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="2*" MinWidth="200" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Customer file" Binding="{Binding Wanted}" Width="180" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Tenant" Binding="{Binding Current}" Width="180" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="3*" IsReadOnly="True">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock">
                                            <Setter Property="FontWeight" Value="SemiBold"/>
                                            <Setter Property="Foreground" Value="#5B6472"/>
                                            <Setter Property="ToolTip" Value="{Binding Status}"/>
                                            <Style.Triggers>
                                                <DataTrigger Binding="{Binding State}" Value="Match"><Setter Property="Foreground" Value="#0E700E"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Differs"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Manual"><Setter Property="Foreground" Value="#8A5A00"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Extra"><Setter Property="FontWeight" Value="Normal"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Applied"><Setter Property="Foreground" Value="#0F6CBD"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Failed"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                            </Style.Triggers>
                                        </Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Button DockPanel.Dock="Right" Name="btnCuReport" Content="Save Report..." Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                            <Button DockPanel.Dock="Left" Name="btnCuApply" Content="Apply Selected Items" Style="{StaticResource PrimaryButton}" Width="210" IsEnabled="False"/>
                            <TextBlock Name="txtCuApplyInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Nothing is changed until you click Apply and confirm."/>
                        </DockPanel>
                    </Border>
                </Grid>

                <!-- Page: Blueprint -->
                <Grid Name="panelBaseline" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Blueprint file" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="The blueprint is a JSON file with the value each setting should have and the reason for it. Keep one file per customer type, or change a copy for a customer with special needs."/>
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnBaselineEdit" Content="Open in Editor" Style="{StaticResource ActionButton}" Margin="6,0,0,0"/>
                                <Button DockPanel.Dock="Right" Name="btnBaselineReload" Content="Reload" Style="{StaticResource ActionButton}" Margin="6,0,0,0"/>
                                <Button DockPanel.Dock="Right" Name="btnBaselineBrowse" Content="Browse..." Style="{StaticResource ActionButton}" Margin="6,0,0,0"/>
                                <TextBox Name="txtBaselinePath" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsReadOnly="True" Background="#F8FAFC"/>
                            </DockPanel>
                            <TextBlock Name="txtBaselineInfo" Margin="0,10,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgBaseline" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Area" Binding="{Binding Area}" Width="150"/>
                                <DataGridTextColumn Header="Setting" Binding="{Binding Setting}" Width="2*" MinWidth="250"/>
                                <DataGridTextColumn Header="Blueprint value" Binding="{Binding Value}" Width="110"/>
                                <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="3*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                </Grid>

                <!-- Page: Compare and Apply -->
                <Grid Name="panelCompare" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <WrapPanel Margin="-5,0,0,0">
                                <Button Name="btnCompare" Content="Read Tenant and Compare" Style="{StaticResource PrimaryButton}" Width="220"/>
                                <Button Name="btnSelectDiff" Content="Select All Differences" Style="{StaticResource ActionButton}" Width="190" IsEnabled="False"/>
                                <Button Name="btnSelectNone" Content="Select None" Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                            </WrapPanel>
                            <TextBlock Name="txtCompareSummary" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then read its settings to compare them with the blueprint."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgCompare" AutoGenerateColumns="False" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTemplateColumn Header="Apply" Width="60">
                                    <DataGridTemplateColumn.CellTemplate>
                                        <DataTemplate>
                                            <CheckBox IsChecked="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsEnabled="{Binding CanApply}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                                        </DataTemplate>
                                    </DataGridTemplateColumn.CellTemplate>
                                </DataGridTemplateColumn>
                                <DataGridTextColumn Header="Area" Binding="{Binding Area}" Width="130" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Setting" Binding="{Binding Setting}" Width="2*" MinWidth="250" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Blueprint" Binding="{Binding Baseline}" Width="80" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Tenant" Binding="{Binding Current}" Width="100" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="190" IsReadOnly="True">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock">
                                            <Setter Property="FontWeight" Value="SemiBold"/>
                                            <Setter Property="Foreground" Value="#5B6472"/>
                                            <Style.Triggers>
                                                <DataTrigger Binding="{Binding State}" Value="Match"><Setter Property="Foreground" Value="#0E700E"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Differs"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Applied"><Setter Property="Foreground" Value="#0F6CBD"/></DataTrigger>
                                                <DataTrigger Binding="{Binding State}" Value="Failed"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                                            </Style.Triggers>
                                        </Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                                <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="3*" IsReadOnly="True"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Button DockPanel.Dock="Right" Name="btnSaveAsBaseline" Content="Save Tenant as Blueprint..." Style="{StaticResource ActionButton}" Width="210" IsEnabled="False" ToolTip="Write the current settings of this tenant to a new blueprint file"/>
                            <Button DockPanel.Dock="Right" Name="btnReport" Content="Save Report..." Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                            <Button DockPanel.Dock="Left" Name="btnApply" Content="Apply Selected Settings" Style="{StaticResource PrimaryButton}" Width="210" IsEnabled="False"/>
                            <TextBlock Name="txtApplyInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Nothing is changed until you click Apply and confirm."/>
                        </DockPanel>
                    </Border>
                </Grid>

                <!-- Page: Tenant overview (read-only) -->
                <Grid Name="panelTenant" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <TextBlock Name="txtTenantInfo" Style="{StaticResource Note}" Text="Read the tenant on the Compare and Apply page to see its workloads and device groups here. This page only shows information; change device groups on the Device Groups page."/>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Label DockPanel.Dock="Top" Content="Defender workloads" Style="{StaticResource SectionTitle}"/>
                            <DataGrid Name="dgWorkloads" AutoGenerateColumns="True" IsReadOnly="True" BorderThickness="0"/>
                        </DockPanel>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Label DockPanel.Dock="Top" Content="Device groups" Style="{StaticResource SectionTitle}"/>
                            <DataGrid Name="dgDeviceGroups" AutoGenerateColumns="True" IsReadOnly="True" BorderThickness="0"/>
                        </DockPanel>
                    </Border>
                </Grid>

                <!-- ==================== DEFENDER PORTAL: SEPARATE SETTINGS PAGES ==================== -->
                <!-- Page: Preview features (Set-XdrConfigurationPreviewFeatures) -->
                <ScrollViewer Name="panelPreview" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Preview features" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Preview features give this tenant early access to new Defender capabilities. Read the current state, choose a change per workload and apply it. 'No change' leaves a workload as it is. The Endpoint setting is the same portal setting as 'Preview Features' in the blueprint."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnPreviewRead" Content="Read Current State" Style="{StaticResource PrimaryButton}" Width="190"/>
                                </WrapPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="300"/><ColumnDefinition Width="140"/><ColumnDefinition Width="*" MaxWidth="260"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Workload" FontWeight="SemiBold" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="0" Grid.Column="1" Content="Current" FontWeight="SemiBold" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="0" Grid.Column="2" Content="Change" FontWeight="SemiBold" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Defender XDR and Defender for Identity" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblPreviewXdrAndMdi" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="2" Name="cmbPreviewXdrAndMdi" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="No change" Tag=""/><ComboBoxItem Content="Turn on" Tag="true"/><ComboBoxItem Content="Turn off" Tag="false"/>
                                    </ComboBox>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Defender for Endpoint" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="1" Name="lblPreviewMde" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="2" Name="cmbPreviewMde" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="No change" Tag=""/><ComboBoxItem Content="Turn on" Tag="true"/><ComboBoxItem Content="Turn off" Tag="false"/>
                                    </ComboBox>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Defender for Cloud Apps" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="1" Name="lblPreviewMda" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <ComboBox Grid.Row="3" Grid.Column="2" Name="cmbPreviewMda" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="No change" Tag=""/><ComboBoxItem Content="Turn on" Tag="true"/><ComboBoxItem Content="Turn off" Tag="false"/>
                                    </ComboBox>
                                </Grid>
                                <WrapPanel Margin="-5,14,0,0">
                                    <Button Name="btnPreviewApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="170" IsEnabled="False"/>
                                    <TextBlock Name="txtPreviewInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current state first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Device groups (Set-XdrEndpointDeviceRbacGroup) -->
                <Grid Name="panelGroups" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Device groups" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Device groups decide which devices analysts can see and which automation level applies. The portal stores all groups as one list: read it, make your changes here, then save. Before saving, the tool checks that nobody changed the groups since you read them. 'Ungrouped devices' always stays last and cannot be changed here."/>
                            <WrapPanel Margin="-5,0,0,0">
                                <Button Name="btnGroupsRead" Content="Read Device Groups" Style="{StaticResource PrimaryButton}" Width="190"/>
                                <Button Name="btnGroupsExport" Content="Export to File..." Style="{StaticResource ActionButton}" Width="160" IsEnabled="False"/>
                                <Button Name="btnGroupsImport" Content="Import from File..." Style="{StaticResource ActionButton}" Width="170" IsEnabled="False" ToolTip="Add the groups of an exported file (for example from a reference tenant) that do not exist here yet"/>
                            </WrapPanel>
                            <TextBlock Name="txtGroupsInfo" Margin="0,6,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then read its device groups."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgGroups" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="False">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Priority" Binding="{Binding Priority}" Width="70"/>
                                <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="2*" MinWidth="180"/>
                                <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="2*"/>
                                <DataGridTextColumn Header="Remediation level" Binding="{Binding Remediation}" Width="120"/>
                                <DataGridTextColumn Header="Rules" Binding="{Binding Rules}" Width="70"/>
                                <DataGridTextColumn Header="Entra ID groups" Binding="{Binding Access}" Width="1.5*"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <Grid>
                            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                            <WrapPanel Grid.Row="0" Grid.Column="0" Margin="-5,0,0,0">
                                <Button Name="btnGroupsUp" Content="Move Up" Style="{StaticResource ActionButton}" Width="110" IsEnabled="False"/>
                                <Button Name="btnGroupsDown" Content="Move Down" Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                                <Button Name="btnGroupsEdit" Content="Edit..." Style="{StaticResource ActionButton}" Width="90" IsEnabled="False"/>
                                <Button Name="btnGroupsNew" Content="New Group..." Style="{StaticResource ActionButton}" Width="130" IsEnabled="False" ToolTip="Create a device group with a form: name, automation level and membership rules"/>
                                <Button Name="btnGroupsDuplicate" Content="Duplicate as New..." Style="{StaticResource ActionButton}" Width="170" IsEnabled="False"/>
                                <Button Name="btnGroupsDelete" Content="Delete" Style="{StaticResource ActionButton}" Width="90" IsEnabled="False"/>
                            </WrapPanel>
                            <StackPanel Grid.Row="0" Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Top">
                                <Button Name="btnGroupsDiscard" Content="Discard Changes" Style="{StaticResource ActionButton}" Width="160" IsEnabled="False"/>
                                <Button Name="btnGroupsSave" Content="Save to Tenant" Style="{StaticResource PrimaryButton}" Width="170" IsEnabled="False"/>
                            </StackPanel>
                            <TextBlock Grid.Row="1" Grid.ColumnSpan="2" Name="txtGroupsPending" Margin="0,4,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" FontWeight="SemiBold" Foreground="#8A5A00" Text=""/>
                        </Grid>
                    </Border>
                </Grid>

                <!-- Page: Device tags (Set-XdrEndpointDeviceTag) -->
                <Grid Name="panelTags" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Device tags" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Find devices by the start of their name (leave empty for the first 100 devices), select them in the list (Ctrl or Shift for more than one), then add or remove tags. Only manually added tags change; built-in tags and tags from dynamic rules are not touched."/>
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnTagsReadSelected" Content="Read Tags of Selected" Style="{StaticResource ActionButton}" Width="200" IsEnabled="False" Margin="6,0,0,0"/>
                                <Button DockPanel.Dock="Right" Name="btnTagsFind" Content="Find Devices" Style="{StaticResource PrimaryButton}" Width="150" Margin="6,0,0,0"/>
                                <Label DockPanel.Dock="Left" Content="Device name starts with:" Style="{StaticResource HeaderLabel}" Margin="0,0,6,0" VerticalAlignment="Center"/>
                                <TextBox Name="txtTagsSearch" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" MaxWidth="380" HorizontalAlignment="Left" MinWidth="220"/>
                            </DockPanel>
                            <TextBlock Name="txtTagsInfo" Margin="0,6,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then find devices."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgTags" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Extended" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Device" Binding="{Binding Name}" Width="2*" MinWidth="160"/>
                                <DataGridTextColumn Header="OS" Binding="{Binding OS}" Width="110"/>
                                <DataGridTextColumn Header="Last seen" Binding="{Binding LastSeen}" Width="140"/>
                                <DataGridTextColumn Header="Manual tags" Binding="{Binding Tags}" Width="2*"/>
                                <DataGridTextColumn Header="Other tags (not changed)" Binding="{Binding OtherTags}" Width="1.5*"/>
                                <DataGridTextColumn Header="Device ID" Binding="{Binding Id}" Width="1.2*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Grid>
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                <Label Grid.Row="0" Grid.Column="0" Content="Add tags:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="0" Grid.Column="1" Name="txtTagsAdd" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="Separate tags with a comma, for example: Production, VDI"/>
                                <Label Grid.Row="1" Grid.Column="0" Content="Remove tags:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="1" Grid.Column="1" Name="txtTagsRemove" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="Separate tags with a comma"/>
                                <Label Grid.Row="2" Grid.Column="0" Content="Tags in this tenant:" Style="{StaticResource HeaderLabel}"/>
                                <TextBlock Grid.Row="2" Grid.Column="1" Name="txtTagsTenant" Margin="4,10,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="-"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnTagsApply" Content="Apply to Selected Devices" Style="{StaticResource PrimaryButton}" Width="230" IsEnabled="False"/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                </Grid>

                <!-- Page: Defender for Identity action account (Set-XdrIdentityConfigurationRemediationActionAccount) -->
                <ScrollViewer Name="panelMdi" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Defender for Identity action account" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Defender for Identity uses an account to run response actions in Active Directory, such as disabling a user or forcing a password reset. By default the Local System account of the sensor is used. A dedicated account (preferably a gMSA) can be used instead; it must then be registered in the portal under Settings > Identities > Manage action accounts. This tool only switches between the two; it does not register accounts."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnMdiRead" Content="Read Current Setting" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Current setting:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblMdiMode" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Registered accounts:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblMdiAccounts" Content="-" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                                <DataGrid Name="dgMdiAccounts" AutoGenerateColumns="True" IsReadOnly="True" MaxHeight="160" Margin="0,8,0,0" Visibility="Collapsed"/>
                                <Label Content="Use for response actions:" Style="{StaticResource HeaderLabel}" Margin="0,12,0,0"/>
                                <StackPanel Margin="4,2,0,0">
                                    <RadioButton Name="rbMdiLocalSystem" GroupName="MdiAccount" Margin="0,3" FontFamily="Segoe UI" Content="Local System account of the sensor (default)" IsEnabled="False"/>
                                    <RadioButton Name="rbMdiDedicated" GroupName="MdiAccount" Margin="0,3" FontFamily="Segoe UI" Content="Dedicated account (register it in the portal after switching)" IsEnabled="False"/>
                                </StackPanel>
                                <WrapPanel Margin="-5,12,0,0">
                                    <Button Name="btnMdiApply" Content="Apply Setting" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdiInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current setting first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Identity sensors (read-only; portal API apiproxy/aatp through Invoke-XdrRestMethod) -->
                <Grid Name="panelMdiSensors" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="150"/><RowDefinition Height="*" MinHeight="170"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Defender for Identity sensors" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Shows the sensors and health issues of the Sensor Management page (Settings > Identities > Sensors). This page only reads; nothing is changed. The data comes from an undocumented portal API, so check the portal when something looks wrong."/>
                            <WrapPanel Margin="-5,0,0,6">
                                <Button Name="btnSensorsRead" Content="Read Sensors" Style="{StaticResource PrimaryButton}" Width="160"/>
                                <Button Name="btnSensorsExport" Content="Export to File" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                            </WrapPanel>
                            <TextBlock Name="txtSensorsSummary" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then read its sensors."/>
                            <TextBlock Name="txtSensorsWarnings" TextWrapping="Wrap" FontFamily="Segoe UI" FontWeight="SemiBold" Foreground="#B42318" Margin="0,4,0,0" Visibility="Collapsed"/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgSensors" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Sensor" Binding="{Binding Name}" Width="130"/>
                                <DataGridTextColumn Header="Domain" Binding="{Binding Domain}" Width="150"/>
                                <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="190"/>
                                <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="90"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
                                <DataGridTextColumn Header="Health" Binding="{Binding Health}" Width="150"/>
                                <DataGridTextColumn Header="Open issues" Binding="{Binding OpenIssues}" Width="85"/>
                                <DataGridTextColumn Header="Connection time" Binding="{Binding ConnectionTime}" Width="130"/>
                                <DataGridTextColumn Header="Operating system" Binding="{Binding OS}" Width="230"/>
                                <DataGridTextColumn Header="Delayed update" Binding="{Binding DelayedUpdate}" Width="110"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <DockPanel>
                            <Label DockPanel.Dock="Top" Content="Health issues" Style="{StaticResource SectionTitle}"/>
                            <Border DockPanel.Dock="Right" Width="300" Margin="10,0,0,0" Padding="10,6" Background="#F7F8FA" CornerRadius="4">
                                <ScrollViewer VerticalScrollBarVisibility="Auto">
                                    <TextBlock Name="txtSensorHealthDetail" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Select a health issue to see its description and Microsoft's recommendations."/>
                                </ScrollViewer>
                            </Border>
                            <DataGrid Name="dgSensorHealth" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                                <DataGrid.Columns>
                                    <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="75" MinWidth="75"/>
                                    <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="70" MinWidth="70"/>
                                    <DataGridTextColumn Header="Issue" Binding="{Binding Title}" Width="2*" MinWidth="150"/>
                                    <DataGridTextColumn Header="Sensors / domains" Binding="{Binding Targets}" Width="1.5*" MinWidth="110"/>
                                    <DataGridTextColumn Header="Created" Binding="{Binding Created}" Width="115" MinWidth="115"/>
                                </DataGrid.Columns>
                            </DataGrid>
                        </DockPanel>
                    </Border>
                </Grid>

                <!-- Page: rule-based device tags (portal API apiproxy/mtp/ndr/rulesengine/rules, Defender Sign-in) -->
                <ScrollViewer Name="panelTagRules" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Device tag rules" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Microsoft Defender XDR > Asset rule management. A rule adds its tag automatically to every device that matches its conditions, also to devices onboarded later. The data comes from an undocumented portal API; every change is confirmed first and read back afterwards."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnTagRulesRead" Content="Read Rules" Style="{StaticResource PrimaryButton}" Width="200"/>
                                    <TextBlock Name="txtTagRulesInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the rules first."/>
                                </WrapPanel>
                                <DataGrid Name="dgTagRules" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single" Height="200" CanUserSortColumns="True">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Rule" Binding="{Binding Name}" Width="1.2*"/>
                                        <DataGridTextColumn Header="Tag" Binding="{Binding Tag}" Width="*"/>
                                        <DataGridTextColumn Header="Conditions" Binding="{Binding Conditions}" Width="2*"/>
                                        <DataGridTextColumn Header="State" Binding="{Binding State}" Width="60"/>
                                        <DataGridTextColumn Header="Devices" Binding="{Binding Devices}" Width="65"/>
                                        <DataGridTextColumn Header="Last run" Binding="{Binding LastRun}" Width="120"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                                <WrapPanel Margin="-5,6,0,0">
                                    <Button Name="btnTagRulesRename" Content="Rename..." Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                                    <Button Name="btnTagRulesTag" Content="Change Tag..." Style="{StaticResource ActionButton}" Width="130" IsEnabled="False"/>
                                    <Button Name="btnTagRulesToggle" Content="Turn Off" Style="{StaticResource ActionButton}" Width="110" IsEnabled="False"/>
                                    <Button Name="btnTagRulesDelete" Content="Delete Rule" Style="{StaticResource ActionButton}" Width="120" IsEnabled="False"/>
                                </WrapPanel>
                                <TextBlock Style="{StaticResource Note}" Margin="0,4,0,0" Text="The conditions of an existing rule are changed in the portal, or by deleting the rule and creating it again here."/>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="New rule" Style="{StaticResource SectionTitle}"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="130"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Content="Rule name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtTagRuleName" Margin="0,4" Padding="4,3" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="1" Content="Tag to add:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtTagRuleTag" Margin="0,4" Padding="4,3" FontFamily="Segoe UI" ToolTip="The tag the rule adds to every matching device"/>
                                    <Label Grid.Row="2" Content="Match:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbTagRuleLogic" Margin="0,4" Width="260" HorizontalAlignment="Left">
                                        <ComboBoxItem Content="All conditions (AND)" Tag="AND" IsSelected="True"/>
                                        <ComboBoxItem Content="Any condition (OR)" Tag="OR"/>
                                    </ComboBox>
                                </Grid>
                                <Grid Name="gridTagRuleConditions" Margin="0,6,0,0">
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="130"/><ColumnDefinition Width="190"/><ColumnDefinition Width="130"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Content="Condition 1:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="0" Grid.Column="1" Name="cmbTagRuleProp1" Margin="0,4,6,4"/>
                                    <ComboBox Grid.Row="0" Grid.Column="2" Name="cmbTagRuleOp1" Margin="0,4,6,4"/>
                                    <TextBox Grid.Row="0" Grid.Column="3" Name="txtTagRuleValue1" Margin="0,4" Padding="4,3" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="1" Content="Condition 2:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbTagRuleProp2" Margin="0,4,6,4"/>
                                    <ComboBox Grid.Row="1" Grid.Column="2" Name="cmbTagRuleOp2" Margin="0,4,6,4"/>
                                    <TextBox Grid.Row="1" Grid.Column="3" Name="txtTagRuleValue2" Margin="0,4" Padding="4,3" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="2" Content="Condition 3:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbTagRuleProp3" Margin="0,4,6,4"/>
                                    <ComboBox Grid.Row="2" Grid.Column="2" Name="cmbTagRuleOp3" Margin="0,4,6,4"/>
                                    <TextBox Grid.Row="2" Grid.Column="3" Name="txtTagRuleValue3" Margin="0,4" Padding="4,3" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="3" Content="Condition 4:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="3" Grid.Column="1" Name="cmbTagRuleProp4" Margin="0,4,6,4"/>
                                    <ComboBox Grid.Row="3" Grid.Column="2" Name="cmbTagRuleOp4" Margin="0,4,6,4"/>
                                    <TextBox Grid.Row="3" Grid.Column="3" Name="txtTagRuleValue4" Margin="0,4" Padding="4,3" FontFamily="Segoe UI"/>
                                </Grid>
                                <TextBlock Name="txtTagRuleHelp" Style="{StaticResource Note}" Margin="0,4,0,0" Text="Values: for 'is one of', separate several values with commas. Onboarding status: Onboarded, NotOnboarded, Unsupported, InsufficientInfo. OS platform: the portal's names, for example WindowsServer2025. Internet facing: true or false."/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnTagRulePreview" Content="Preview Devices" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                                    <Button Name="btnTagRuleCreate" Content="Create Rule" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtTagRulePreview" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the rules first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Endpoints enforcement scope (portal API apiproxy/mtp/siamApi/mdestatus, Defender Sign-in) -->
                <ScrollViewer Name="panelMdeScope" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Enforcement scope (security settings management)" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Settings > Endpoints > Configuration management > Enforcement scope. Defender for Endpoint applies the endpoint security policies from Intune to devices that are not enrolled in Intune. It also needs the integration in Intune (Microsoft Defender for Endpoint connector). 'On tagged devices' means only devices with the tag MDE-Management. The data comes from an undocumented portal API; every change is confirmed first and read back afterwards."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdeScopeRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <CheckBox Name="chkMdeScopeEnabled" IsEnabled="False" Margin="4,4,0,0" FontFamily="Segoe UI" FontWeight="SemiBold" Content="Use MDE to enforce security configuration settings from Intune"/>
                                <Label Name="lblMdeScopeEnabled" Content="-" Style="{StaticResource ValueLabel}" Margin="22,0,0,8"/>
                                <Grid Name="gridMdeScope" Margin="22,0,0,0">
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="300"/><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Windows Client devices" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="0" Grid.Column="1" Name="cmbMdeScopeWindowsClient" IsEnabled="False" Margin="0,4"/>
                                    <Label Grid.Row="0" Grid.Column="2" Name="lblMdeScopeWindowsClient" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Windows Server devices" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbMdeScopeWindowsServer" IsEnabled="False" Margin="0,4"/>
                                    <Label Grid.Row="1" Grid.Column="2" Name="lblMdeScopeWindowsServer" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Windows Server Domain Controller devices" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbMdeScopeDomainControllers" IsEnabled="False" Margin="0,4"/>
                                    <Label Grid.Row="2" Grid.Column="2" Name="lblMdeScopeDomainControllers" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Linux devices" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="3" Grid.Column="1" Name="cmbMdeScopeLinux" IsEnabled="False" Margin="0,4"/>
                                    <Label Grid.Row="3" Grid.Column="2" Name="lblMdeScopeLinux" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="0" Content="macOS devices" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="4" Grid.Column="1" Name="cmbMdeScopeMacOS" IsEnabled="False" Margin="0,4"/>
                                    <Label Grid.Row="4" Grid.Column="2" Name="lblMdeScopeMacOS" Content="-" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                                <TextBlock Name="txtMdeScopeSccm" Style="{StaticResource Note}" Margin="22,8,0,0" Text="Configuration Manager setting: -"/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnMdeScopeApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdeScopeInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Identity advanced features (portal API apiproxy/aatp/api/defensor/defensorConfiguration) -->
                <ScrollViewer Name="panelMdiFeatures" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Defender for Identity advanced features" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="The two switches of Settings > Identities > Advanced features. They apply to the identity sensor v3.x. The data comes from an undocumented portal API; every change is confirmed first and read back afterwards."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdiFeaturesRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <CheckBox Name="chkMdiAutoAuditing" IsEnabled="False" Margin="4,4,0,0" FontFamily="Segoe UI" FontWeight="SemiBold" Content="Automatic Windows auditing configuration"/>
                                <TextBlock Style="{StaticResource Note}" Margin="26,2,0,0" Text="Defender configures Windows event collection on your domain controllers to improve detections. Applies only to domain controllers with the sensor v3.x and the latest cumulative update."/>
                                <Label Name="lblMdiAutoAuditing" Content="-" Style="{StaticResource ValueLabel}" Margin="22,0,0,6"/>
                                <CheckBox Name="chkMdiAutoActivation" IsEnabled="False" Margin="4,8,0,0" FontFamily="Segoe UI" FontWeight="SemiBold" Content="Automatic sensor v3.x activation"/>
                                <TextBlock Style="{StaticResource Note}" Margin="26,2,0,0" Text="All eligible servers in the device inventory (onboarded to Defender for Endpoint) are activated with the sensor v3.x automatically, starting within about an hour. Only for servers onboarded to Defender for Endpoint and eligible for the sensor v3.x."/>
                                <Label Name="lblMdiAutoActivation" Content="-" Style="{StaticResource ValueLabel}" Margin="22,0,0,6"/>
                                <WrapPanel Margin="-5,10,0,0">
                                    <Button Name="btnMdiFeaturesApply" Content="Apply Changes" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                    <TextBlock Name="txtMdiFeaturesInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Identity directory services accounts (portal API apiproxy/aatp/odata/directoryServices) -->
                <Grid Name="panelMdiDirectory" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="140"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Directory services accounts" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="The accounts the sensors use to query Active Directory (Settings > Identities > Directory services accounts). Microsoft recommends a group managed service account (gMSA); this tool only adds gMSAs, so it never handles passwords. Removing accounts is done in the portal."/>
                            <WrapPanel Margin="-5,0,0,6">
                                <Button Name="btnMdiDirectoryRead" Content="Read Accounts" Style="{StaticResource PrimaryButton}" Width="160"/>
                            </WrapPanel>
                            <TextBlock Name="txtMdiDirectoryInfo" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then read its accounts."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgMdiDirectory" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Account" Binding="{Binding Account}" Width="2*"/>
                                <DataGridTextColumn Header="Domain" Binding="{Binding Domain}" Width="2*"/>
                                <DataGridTextColumn Header="gMSA" Binding="{Binding Gmsa}" Width="80"/>
                                <DataGridTextColumn Header="Single-label domain" Binding="{Binding SingleLabel}" Width="140"/>
                                <DataGridTextColumn Header="ID" Binding="{Binding Id}" Width="2*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Add a gMSA" Style="{StaticResource SectionTitle}"/>
                            <Grid>
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="420"/></Grid.ColumnDefinitions>
                                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                <Label Grid.Row="0" Grid.Column="0" Content="Account name:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="0" Grid.Column="1" Name="txtMdiDirectoryAccount" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="The name of the gMSA, as in Active Directory, for example gmsa_MDI"/>
                                <Label Grid.Row="1" Grid.Column="0" Content="Domain (DNS name):" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="1" Grid.Column="1" Name="txtMdiDirectoryDomain" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="For example contoso.local"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnMdiDirectoryAdd" Content="Add gMSA" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                </Grid>

                <!-- Page: Defender for Cloud Apps overview (portal API apiproxy/mcas/cas/api, Defender Sign-in) -->
                <ScrollViewer Name="panelMdaOverview" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Defender for Cloud Apps" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="A check of the settings that are most often missing in a new tenant (Settings > Cloud apps). The details and changes are on the pages App Connectors, Defender for Endpoint, Organization and Files, and IP Address Ranges. The data comes from the undocumented portal API behind those pages, through the Defender Sign-in."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnMdaRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <TextBlock Name="txtMdaSummary" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant on the Defender Sign-in page, then read its settings."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Cloud Apps app connectors (portal API v1/app_connectors and oauth/config) -->
                <ScrollViewer Name="panelMdaConnectors" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="App connectors" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > App connectors. Without a connected Microsoft 365 connector, most detections, activity and file policies do nothing."/>
                                <WrapPanel Margin="-5,0,0,8">
                                    <Button Name="btnMdaConnectorsRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                    <TextBlock Name="txtMdaConnectorsInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                                <DataGrid Name="dgMdaConnectors" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single" Height="120" CanUserSortColumns="True">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="App" Binding="{Binding Name}" Width="2*"/>
                                        <DataGridTextColumn Header="Connected" Binding="{Binding Connected}" Width="90"/>
                                        <DataGridTextColumn Header="Enabled" Binding="{Binding Enabled}" Width="80"/>
                                        <DataGridTextColumn Header="Last connected" Binding="{Binding LastConnected}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Accounts" Binding="{Binding Users}" Width="80"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                                <WrapPanel Margin="-5,6,0,0">
                                    <Button Name="btnMdaConnectorEnable" Content="Enable Selected Connector" Style="{StaticResource PrimaryButton}" Width="220" IsEnabled="False"/>
                                    <TextBlock VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Select a connector that is not enabled. The tool only enables connectors; disabling is done in the portal."/>
                                </WrapPanel>
                                <Label Content="Microsoft 365 connector components" Style="{StaticResource SectionTitle}" Margin="0,10,0,0"/>
                                <DataGrid Name="dgMdaComponents" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single" Height="205" CanUserSortColumns="False" VerticalScrollBarVisibility="Auto">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Component" Binding="{Binding Component}" Width="2*"/>
                                        <DataGridTextColumn Header="State" Binding="{Binding State}" Width="*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                                <WrapPanel Margin="-5,6,0,0">
                                    <Button Name="btnMdaComponentsOn" Content="Turn On All Components" Style="{StaticResource PrimaryButton}" Width="220" IsEnabled="False"/>
                                    <TextBlock VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Turns on the components that are off, as Edit settings in the portal does. The tool never turns a component off; do that in the portal."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Cloud Apps and Defender for Endpoint (portal API v1/settings, multipart form) -->
                <ScrollViewer Name="panelMdaMde" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Microsoft Defender for Endpoint integration" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > Microsoft Defender for Endpoint. With Enforce app access, apps you mark Unsanctioned in Defender for Cloud Apps are blocked on devices onboarded to Defender for Endpoint. The devices need network protection in block mode."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdaMdeRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                </WrapPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Defender for Endpoint:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblMdaMdeLicense" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Enforce app access:" Style="{StaticResource HeaderLabel}"/>
                                    <WrapPanel Grid.Row="1" Grid.Column="1" Margin="0,4,0,0">
                                        <CheckBox Name="chkMdaEnforce" VerticalAlignment="Center" Margin="5,0,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Block apps marked Unsanctioned on devices onboarded to Defender for Endpoint"/>
                                        <Button Name="btnMdaEnforceApply" Content="Apply" Style="{StaticResource ActionButton}" Width="100" IsEnabled="False"/>
                                    </WrapPanel>
                                </Grid>
                                <TextBlock Name="txtMdaMdeInfo" Style="{StaticResource Note}" Margin="0,10,0,0" Text="Read the current settings first."/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,6,0,0" FontStyle="Italic" Foreground="#6B7280" Text="Check which apps are marked Unsanctioned before turning this on: users lose access to them. When it is turned off, the portal also removes the blocked app domains it gave to Defender for Endpoint; the tool does the same."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Cloud Apps organization (managed domains) and file monitoring (portal API v1/settings) -->
                <ScrollViewer Name="panelMdaOrg" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Organization details" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > Organization details. The managed domains decide which users and files count as internal; a wrong list gives false alerts about external sharing and external users."/>
                                <WrapPanel Margin="-5,0,0,10">
                                    <Button Name="btnMdaOrgRead" Content="Read Current Settings" Style="{StaticResource PrimaryButton}" Width="200"/>
                                    <TextBlock Name="txtMdaOrgInfo" VerticalAlignment="Center" Margin="10,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#5B6472" Text="Read the current settings first."/>
                                </WrapPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Organization:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblMdaOrg" Content="-" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Managed domains:" Style="{StaticResource HeaderLabel}"/>
                                    <DockPanel Grid.Row="1" Grid.Column="1" Margin="0,5,0,0">
                                        <Button DockPanel.Dock="Right" Name="btnMdaDomainsSave" Content="Save Domains" Style="{StaticResource ActionButton}" Width="140" IsEnabled="False"/>
                                        <TextBox Name="txtMdaDomains" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" Text="" ToolTip="The domains of the organization, separated by commas, for example contoso.com, contoso.onmicrosoft.com"/>
                                    </DockPanel>
                                </Grid>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Files" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > Files. File monitoring is needed for file policies and for malware detection in the files of connected apps."/>
                                <WrapPanel Margin="-5,0,0,0">
                                    <CheckBox Name="chkMdaFileMonitoring" VerticalAlignment="Center" Margin="5,0,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Enable file monitoring"/>
                                    <Button Name="btnMdaFileMonitoringApply" Content="Apply" Style="{StaticResource ActionButton}" Width="100" IsEnabled="False"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="User enrichment" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > Cloud Discovery > User enrichment. Matches the user identifiers in Cloud Discovery logs (from firewalls, proxies and Defender for Endpoint) to Microsoft Entra ID user names, so discovered apps show real users. Turning it on after logs were uploaded can show some users twice."/>
                                <WrapPanel Margin="-5,0,0,0">
                                    <CheckBox Name="chkMdaUserEnrichment" VerticalAlignment="Center" Margin="5,0,0,0" FontFamily="Segoe UI" IsEnabled="False" Content="Enrich discovered user identifiers with Microsoft Entra ID user names"/>
                                    <Button Name="btnMdaUserEnrichmentApply" Content="Apply" Style="{StaticResource ActionButton}" Width="100" IsEnabled="False"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Page: Defender for Cloud Apps IP address ranges (portal API apiproxy/mcas/cas/api/v1/subnet, Defender Sign-in) -->
                <Grid Name="panelMdaRanges" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="140"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="IP address ranges" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Settings > Cloud apps > IP address ranges. Tag the public egress addresses of offices and VPNs (category Corporate or VPN), so activity from them is recognized and does not raise location alerts. Built-in ranges (cloud providers) are maintained by Microsoft."/>
                            <WrapPanel Margin="-5,0,0,6">
                                <Button Name="btnMdaRangesRead" Content="Read Ranges" Style="{StaticResource PrimaryButton}" Width="160"/>
                                <CheckBox Name="chkMdaRangesBuiltIn" VerticalAlignment="Center" Margin="12,0,0,0" FontFamily="Segoe UI" Content="Also show the built-in ranges"/>
                            </WrapPanel>
                            <TextBlock Name="txtMdaRangesInfo" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant on the Defender Sign-in page, then read its ranges."/>
                        </StackPanel>
                    </Border>
                    <Border Grid.Row="1" Style="{StaticResource SectionBorder}">
                        <DataGrid Name="dgMdaRanges" AutoGenerateColumns="False" IsReadOnly="True" BorderThickness="0" SelectionMode="Extended" CanUserSortColumns="True">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="1.5*"/>
                                <DataGridTextColumn Header="IP address ranges" Binding="{Binding Ranges}" Width="2*"/>
                                <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="120"/>
                                <DataGridTextColumn Header="Tags" Binding="{Binding Tags}" Width="1.2*"/>
                                <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="80"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Border>
                    <Border Grid.Row="2" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Add a range" Style="{StaticResource SectionTitle}"/>
                            <Grid>
                                <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                <Label Grid.Row="0" Grid.Column="0" Content="Name:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="0" Grid.Column="1" Name="txtMdaRangeName" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="For example: Head office Brussels"/>
                                <Label Grid.Row="1" Grid.Column="0" Content="IP address ranges:" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="1" Grid.Column="1" Name="txtMdaRangeSubnets" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="Public addresses in CIDR notation, separated by commas, for example 203.0.113.0/24, 198.51.100.7/32"/>
                                <Label Grid.Row="2" Grid.Column="0" Content="Category:" Style="{StaticResource HeaderLabel}"/>
                                <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbMdaRangeCategory" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0" IsEnabled="False">
                                    <ComboBoxItem Content="Corporate" Tag="1"/>
                                    <ComboBoxItem Content="VPN" Tag="4"/>
                                    <ComboBoxItem Content="Administrative" Tag="2"/>
                                    <ComboBoxItem Content="Risky" Tag="3"/>
                                    <ComboBoxItem Content="Cloud provider" Tag="5"/>
                                    <ComboBoxItem Content="Other" Tag="6"/>
                                </ComboBox>
                                <Label Grid.Row="3" Grid.Column="0" Content="Tags (optional):" Style="{StaticResource HeaderLabel}"/>
                                <TextBox Grid.Row="3" Grid.Column="1" Name="txtMdaRangeTags" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False" ToolTip="Tag names separated by commas; a tag that does not exist yet is created"/>
                            </Grid>
                            <WrapPanel Margin="-5,10,0,0">
                                <Button Name="btnMdaRangeAdd" Content="Add Range" Style="{StaticResource PrimaryButton}" Width="160" IsEnabled="False"/>
                                <Button Name="btnMdaRangeDelete" Content="Delete Selected" Style="{StaticResource ActionButton}" Width="170" IsEnabled="False" ToolTip="Deletes the custom ranges selected in the list (Ctrl or Shift for more than one); built-in ranges cannot be deleted"/>
                            </WrapPanel>
                        </StackPanel>
                    </Border>
                </Grid>

                <!-- Page: Defender XDR unified RBAC roles (Microsoft Graph beta, roleManagement/defender) -->
                <ScrollViewer Name="panelRbac" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnRbacGoToSignIn" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" Style="{StaticResource SectionTitle}" Margin="0"/>
                                    <TextBlock Name="txtRbacConnection" Text="Not connected. Sign in on the Graph Sign-in page with the Defender RBAC option ticked." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Unified RBAC per workload" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,8" Text="Defender roles only apply to workloads where unified RBAC is active; for the other workloads the old (per product) permissions still apply. The status is read through the Defender portal session (Defender Sign-in page). Turn unified RBAC on per workload in the Defender portal under System > Permissions."/>
                                <WrapPanel Margin="-5,0,0,6">
                                    <Button Name="btnRbacWorkloads" Content="Read Workload Status" Style="{StaticResource ActionButton}" Width="200"/>
                                </WrapPanel>
                                <DataGrid Name="dgRbacWorkloads" AutoGenerateColumns="False" IsReadOnly="True" MaxHeight="220" Visibility="Collapsed">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Workload" Binding="{Binding Workload}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Available" Binding="{Binding Eligible}" Width="90"/>
                                        <DataGridTextColumn Header="Provisioned" Binding="{Binding Provisioned}" Width="100"/>
                                        <DataGridTextColumn Header="Unified RBAC" Binding="{Binding Urbac}" Width="110"/>
                                        <DataGridTextColumn Header="Meaning" Binding="{Binding Meaning}" Width="3*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Roles in this tenant" Style="{StaticResource SectionTitle}"/>
                                <WrapPanel Margin="-5,0,0,6">
                                    <Button Name="btnRbacRead" Content="Read Roles" Style="{StaticResource PrimaryButton}" Width="150"/>
                                    <Button Name="btnRbacShowPermissions" Content="Show Permissions" Style="{StaticResource ActionButton}" Width="170" IsEnabled="False"/>
                                    <Button Name="btnRbacExport" Content="Export to File..." Style="{StaticResource ActionButton}" Width="170" IsEnabled="False" ToolTip="Write the selected roles (or all custom roles when nothing is selected) to a role file"/>
                                </WrapPanel>
                                <TextBlock Name="txtRbacInfo" Margin="0,0,0,6" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Read the roles to see the custom Defender roles and who they are assigned to."/>
                                <DataGrid Name="dgRbacRoles" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended" Height="190" Visibility="Collapsed">
                                    <DataGrid.RowStyle><Style TargetType="DataGridRow"><Setter Property="ToolTip" Value="{Binding Tip}"/></Style></DataGrid.RowStyle>
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Role" Binding="{Binding Name}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="2*"/>
                                        <DataGridTextColumn Header="Permissions" Binding="{Binding Count}" Width="90"/>
                                        <DataGridTextColumn Header="Assigned to" Binding="{Binding AssignedTo}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Scope" Binding="{Binding Scope}" Width="1.2*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Create a role" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Choose a template or start empty and tick the permissions. The role can be assigned to Entra ID groups right away, for all workloads or for chosen ones. An existing role is never changed: when a role with the same name exists, nothing is created. When the assignment fails, the role is removed again."/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="600"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Template:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="0" Grid.Column="1" Name="cmbRbacTemplate" Margin="0,5,0,0" FontFamily="Segoe UI"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Role name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtRbacName" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Description:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="2" Grid.Column="1" Name="txtRbacDescription" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Permissions:" Style="{StaticResource HeaderLabel}"/>
                                    <StackPanel Grid.Row="3" Grid.Column="1" Margin="0,5,0,0">
                                        <Border BorderBrush="#E1E4EA" BorderThickness="1" CornerRadius="4" Padding="6">
                                            <ScrollViewer MaxHeight="210" VerticalScrollBarVisibility="Auto"><StackPanel Name="pnlRbacPermissions"/></ScrollViewer>
                                        </Border>
                                        <TextBlock Name="txtRbacPermissionSource" Margin="0,4,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" FontSize="11" Foreground="#6B7280"/>
                                    </StackPanel>
                                    <Label Grid.Row="4" Grid.Column="0" Content="Assign to groups (optional):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="4" Grid.Column="1" Name="txtRbacGroups" Margin="0,5,0,0" Padding="4,3" FontFamily="Consolas" VerticalContentAlignment="Center" ToolTip="Object IDs of Entra ID groups (or users), separated by commas. Leave empty to create the role without an assignment."/>
                                    <Label Grid.Row="5" Grid.Column="0" Content="Assignment scope:" Style="{StaticResource HeaderLabel}"/>
                                    <StackPanel Grid.Row="5" Grid.Column="1" Margin="0,8,0,0">
                                        <CheckBox Name="chkRbacScopeAll" IsChecked="True" FontFamily="Segoe UI" Content="All workloads, also the ones that are added later"/>
                                        <WrapPanel Name="pnlRbacScopes" Margin="20,4,0,0" IsEnabled="False">
                                            <CheckBox Name="chkRbacScopeMde" Tag="Mde" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Endpoint"/>
                                            <CheckBox Name="chkRbacScopeMdo" Tag="Mdo" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Office 365"/>
                                            <CheckBox Name="chkRbacScopeMdi" Tag="Mdi" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Identity"/>
                                            <CheckBox Name="chkRbacScopeMda" Tag="Mda" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Cloud Apps"/>
                                            <CheckBox Name="chkRbacScopeMdc" Tag="Mdc" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Cloud"/>
                                            <CheckBox Name="chkRbacScopeSecureScore" Tag="SecureScoreExternal" Margin="0,2,14,2" FontFamily="Segoe UI" Content="Secure Score (external)"/>
                                        </WrapPanel>
                                    </StackPanel>
                                </Grid>
                                <WrapPanel Margin="-5,14,0,0">
                                    <Button Name="btnRbacPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="140"/>
                                    <Button Name="btnRbacCreate" Content="Create Role" Style="{StaticResource PrimaryButton}" Width="170"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Your own roles: import from a file" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Import roles from your own file (JSON) or from an export of another tenant. Imported roles use the groups and the scope chosen above; groups in the file belong to the tenant it came from and are not used. Roles whose name already exists are not imported."/>
                                <WrapPanel Margin="-5,0,0,6">
                                    <Button Name="btnRbacImportBrowse" Content="Import from File..." Style="{StaticResource ActionButton}" Width="180"/>
                                    <Button Name="btnRbacImportExample" Content="Save Example File..." Style="{StaticResource ActionButton}" Width="190" ToolTip="A file with the templates of this page, to edit and import"/>
                                </WrapPanel>
                                <TextBlock Name="txtRbacImportInfo" Margin="0,0,0,6" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="No file loaded."/>
                                <DataGrid Name="dgRbacImport" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended" Height="150" Visibility="Collapsed">
                                    <DataGrid.RowStyle><Style TargetType="DataGridRow"><Setter Property="ToolTip" Value="{Binding Status}"/></Style></DataGrid.RowStyle>
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Role" Binding="{Binding Name}" Width="1.5*"/>
                                        <DataGridTextColumn Header="Permissions" Binding="{Binding Count}" Width="90"/>
                                        <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="3*"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                                <WrapPanel Margin="-5,6,0,0">
                                    <Button Name="btnRbacImport" Content="Import Selected" Style="{StaticResource PrimaryButton}" Width="180" IsEnabled="False"/>
                                    <TextBlock VerticalAlignment="Center" Margin="10,0" FontFamily="Segoe UI" Foreground="#5B6472" Text="Select the rows to import (Ctrl or Shift for more than one)."/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ==================== INTUNE POLICY PAGES ==================== -->
                <!-- Panel: Intune (create a Defender Antivirus policy under Endpoint security) -->
                <ScrollViewer Name="panelIntune" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnIntuneGoToAuth" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtIntuneConnection" Text="Not connected. Sign in on the Graph Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#C50F1F"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Defender Antivirus policy: best-practice baseline" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates a new 'Microsoft Defender Antivirus' policy in Intune (Endpoint security > Antivirus, platform Windows). The baseline turns on real-time, behaviour, script, email, archive and cloud-delivered protection. The options below are the ones that usually differ per organisation; use 'Preview Baseline' to see every setting." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="460"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions>
                                        <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
                                        <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
                                    </Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtIntunePolicyName" Text="Defender Antivirus - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Description:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtIntunePolicyDescription" Text="Defender Antivirus best-practice baseline, created with Defender Configurator." Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Network protection:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbIntuneNetworkProtection" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Block" Tag="_1"/>
                                        <ComboBoxItem Content="Audit (log only, recommended for a first roll-out)" Tag="_2"/>
                                    </ComboBox>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Potentially unwanted apps:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="3" Grid.Column="1" Name="cmbIntunePua" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Block" Tag="_1"/>
                                        <ComboBoxItem Content="Audit (log only)" Tag="_2"/>
                                    </ComboBox>
                                    <Label Grid.Row="4" Grid.Column="0" Content="Cloud block level:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="4" Grid.Column="1" Name="cmbIntuneCloudBlockLevel" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="High" Tag="_2"/>
                                        <ComboBoxItem Content="High plus (more false positives possible)" Tag="_4"/>
                                        <ComboBoxItem Content="Zero tolerance (blocks all unknown executables)" Tag="_6"/>
                                    </ComboBox>
                                    <Label Grid.Row="5" Grid.Column="0" Content="Sample submission:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="5" Grid.Column="1" Name="cmbIntuneSamples" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Send all samples automatically (Microsoft recommendation)" Tag="_3"/>
                                        <ComboBoxItem Content="Send safe samples automatically" Tag="_1"/>
                                    </ComboBox>
                                    <Label Grid.Row="6" Grid.Column="0" Content="Daily quick scan at (HH:mm):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="6" Grid.Column="1" Name="txtIntuneQuickScanTime" Text="12:00" Width="70" HorizontalAlignment="Left" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="7" Grid.Column="0" Content="CPU limit during scans (%):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="7" Grid.Column="1" Name="txtIntuneCpuLimit" Text="50" Width="70" HorizontalAlignment="Left" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="8" Grid.Column="0" Content="Local admin merge:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="8" Grid.Column="1" Name="chkIntuneDisableLocalAdminMerge" IsChecked="True" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Ignore exclusions and settings added by local administrators"/>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnIntunePreview" Content="Preview Baseline" Style="{StaticResource ActionButton}" Width="190"/>
                                    <Button Name="btnIntuneCreatePolicy" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                </WrapPanel>
                                <TextBlock Text="Note: the policy is created without an assignment, so no device receives it until you assign it to a group in the Intune admin center. An existing policy is never changed or overwritten." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Existing antivirus policies" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="List the Endpoint security antivirus policies that already exist in the tenant, compare their settings with the baseline above (read only, with the choices made above), or open the Antivirus blade in the Intune admin center." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <WrapPanel>
                                    <Button Name="btnIntuneListPolicies" Content="Show Antivirus Policies" Style="{StaticResource ActionButton}" Width="210"/>
                                    <Button Name="btnIntuneCompare" Content="Compare with Baseline" Style="{StaticResource ActionButton}" Width="210"/>
                                    <Button Name="btnIntuneOpenPortal" Content="Open Intune Admin Center" Style="{StaticResource ActionButton}" Width="220"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Panel: Intune 'forgotten' Defender settings (settings catalog, Defender CSP) -->
                <ScrollViewer Name="panelIntuneForgotten" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnForgottenGoToAuth" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtForgottenConnection" Text="Not connected. Sign in on the Graph Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Forgotten Defender settings" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates a settings catalog policy (Devices > Configuration, platform Windows, category Defender) with Defender settings that the Endpoint security antivirus profile does not show, and that are therefore often forgotten. Tick the settings to include and choose their value; settings that are not ticked stay 'Not configured'." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtForgottenName" Text="Defender - Forgotten Settings" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Description:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtForgottenDescription" Text="Forgotten Defender settings (Defender CSP), created with Defender Configurator." Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                </Grid>
                                <WrapPanel Margin="-5,15,0,4">
                                    <Button Name="btnForgottenSelectAll" Content="Select All" Style="{StaticResource ActionButton}" Width="120"/>
                                    <Button Name="btnForgottenSelectNone" Content="Select None" Style="{StaticResource ActionButton}" Width="120"/>
                                    <TextBlock Name="txtForgottenCount" Text="" VerticalAlignment="Center" Margin="10,0,0,0" FontFamily="Segoe UI" Foreground="#6B7280"/>
                                </WrapPanel>
                                <!-- one row per setting, filled from $script:ForgottenSettings -->
                                <Grid Name="gridForgottenSettings" Margin="0,6,0,0">
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="260"/><ColumnDefinition Width="*" MaxWidth="460"/></Grid.ColumnDefinitions>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnForgottenPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnForgottenCreate" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                </WrapPanel>
                                <TextBlock Text="Note: the policy is created without an assignment, so no device receives it until you assign it to a group. Find it under Devices > Configuration in the Intune admin center. It appears on the Documentation page as 'Forgotten settings' as long as its description contains 'Forgotten Defender settings'." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Panel: Intune 'Microsoft Defender AI agent runtime protection' (endpoint security, identifiers read from the Intune template) -->
                <ScrollViewer Name="panelIntuneAiAgent" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnAiAgentGoToAuth" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtAiAgentConnection" Text="Not connected. Sign in on the Graph Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Microsoft Defender AI agent runtime protection" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates a 'Microsoft Defender AI agent runtime protection' policy (Endpoint security, platform Windows). Defender inspects the activity of supported local AI agents to detect prompt injection and high-risk actions. The baseline puts every protection method in audit mode: detections are reported, nothing is blocked. The settings and their options are read from the Intune template when you preview or create, so the policy always matches what Intune offers; use 'Preview' to see every setting first." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtAiAgentName" Text="AI Agent Runtime Protection - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Description:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtAiAgentDescription" Text="AI agent runtime protection in audit mode, created with Defender Configurator." Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Protection methods:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbAiAgentMode" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Audit (report detections, block nothing; recommended start)" Tag="Audit"/>
                                        <ComboBoxItem Content="Block (block high-risk actions before they run; after you reviewed the audit events)" Tag="Block"/>
                                    </ComboBox>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnAiAgentPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnAiAgentCreate" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                    <Button Name="btnAiAgentList" Content="Show Existing Policies" Style="{StaticResource ActionButton}" Width="200"/>
                                </WrapPanel>
                                <TextBlock Text="Note: the policy is created without an assignment, so no device receives it until you assign it to a group in the Intune admin center. A setting whose options have no audit (or block) choice stays 'Not configured' and is listed in the preview. An existing policy is never changed." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Panel: Intune attack surface reduction policies -->
                <ScrollViewer Name="panelIntuneAsr" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnAsrGoToAuth" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <Button DockPanel.Dock="Right" Name="btnAsrListPolicies" Content="Show Existing Policies" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtAsrConnection" Text="Not connected. Sign in on the Graph Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>

                        <!-- Attack surface reduction rules -->
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Attack Surface Reduction Rules" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates an 'Attack Surface Reduction Rules' policy with all 18 client rules. Microsoft's guidance: turn on the three standard protection rules in block mode straight away, run the other rules in audit mode first, review the audit events, then switch them to block." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtAsrRulesName" Text="ASR Rules - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Rule mode:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbAsrRulesMode" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Standard protection rules in Block, all other rules in Audit (recommended start)" Tag="Standard"/>
                                        <ComboBoxItem Content="All rules in Block (after you reviewed the audit events)" Tag="Block"/>
                                        <ComboBoxItem Content="All rules in Audit" Tag="Audit"/>
                                    </ComboBox>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Controlled folder access:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="2" Grid.Column="1" Name="cmbAsrCfa" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Audit mode" Tag="_2"/>
                                        <ComboBoxItem Content="Enabled (block)" Tag="_1"/>
                                        <ComboBoxItem Content="Not configured" Tag=""/>
                                    </ComboBox>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnAsrRulesPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnAsrRulesCreate" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <!-- Exploit protection -->
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Exploit Protection" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates an 'Exploit Protection' policy from an exploit protection XML. Microsoft's guidance: configure and test the mitigations on a reference device (in audit mode where possible), export that configuration, and deploy the exported XML. There is no generic XML that fits every organisation." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtExploitName" Text="Exploit Protection - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="XML source:" Style="{StaticResource HeaderLabel}"/>
                                    <StackPanel Grid.Row="1" Grid.Column="1" Margin="0,9,0,0">
                                        <RadioButton Name="rbExploitLocal" GroupName="ExploitSource" IsChecked="True" Margin="0,2" FontFamily="Segoe UI" Content="Export the current configuration of this device (reference device)"/>
                                        <RadioButton Name="rbExploitFile" GroupName="ExploitSource" Margin="0,2" FontFamily="Segoe UI" Content="Use an XML file"/>
                                    </StackPanel>
                                    <Label Grid.Row="2" Grid.Column="0" Content="XML file:" Style="{StaticResource HeaderLabel}"/>
                                    <DockPanel Grid.Row="2" Grid.Column="1" Margin="0,5,0,0">
                                        <Button DockPanel.Dock="Right" Name="btnExploitBrowse" Content="Browse..." Padding="12,3" Margin="6,0,0,0" FontFamily="Segoe UI" IsEnabled="False"/>
                                        <TextBox Name="txtExploitFile" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" IsEnabled="False"/>
                                    </DockPanel>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Windows Security app:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="3" Grid.Column="1" Name="chkExploitBlockOverride" IsChecked="True" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Block users from changing the exploit protection settings"/>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnExploitPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnExploitCreate" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <!-- Application control -->
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Application Control" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Creates an 'Application control' policy: application control for Windows components and Store apps, plus SmartScreen. Application control is 'Not configured' by default: when it is set, devices ask for a restart (and can restart unexpectedly). If you do set it, Microsoft's guidance is to start in audit mode, review the events, then enforce." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtAppCtlName" Text="Application Control - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Application control:" Style="{StaticResource HeaderLabel}"/>
                                    <ComboBox Grid.Row="1" Grid.Column="1" Name="cmbAppCtlMode" Margin="0,5,0,0" FontFamily="Segoe UI" SelectedIndex="0">
                                        <ComboBoxItem Content="Not configured (no restart, SmartScreen only)" Tag=""/>
                                        <ComboBoxItem Content="Audit Components, Store Apps, and Smartlocker (restart required)" Tag="auditComponentsStoreAppsAndSmartlocker"/>
                                        <ComboBoxItem Content="Audit Components and Store Apps" Tag="auditComponentsAndStoreApps"/>
                                        <ComboBoxItem Content="Enforce Components, Store Apps, and Smartlocker" Tag="enforceComponentsStoreAppsAndSmartlocker"/>
                                        <ComboBoxItem Content="Enforce Components and Store Apps" Tag="enforceComponentsAndStoreApps"/>
                                    </ComboBox>
                                    <Label Grid.Row="2" Grid.Column="0" Content="SmartScreen:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="2" Grid.Column="1" Name="chkAppCtlSmartScreen" IsChecked="True" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Turn on Windows SmartScreen"/>
                                    <CheckBox Grid.Row="3" Grid.Column="1" Name="chkAppCtlBlockOverride" IsChecked="True" Margin="0,8,0,0" FontFamily="Segoe UI" Content="Block users from ignoring SmartScreen warnings"/>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnAppCtlPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnAppCtlCreate" Content="Create Policy in Intune" Style="{StaticResource PrimaryButton}" Width="210"/>
                                </WrapPanel>
                                <TextBlock Text="Note: this is the Application control profile under Attack surface reduction. For full allow-listing, Microsoft's current product is App Control for Business, which has its own blade in Endpoint security." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>

                        <!-- App and browser isolation -->
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="App and Browser Isolation" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <Border Background="#FFF4CE" CornerRadius="6" Padding="10,8" Margin="0,0,0,12">
                                    <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#6B4500" Text="Microsoft has deprecated Application Guard, the feature behind this profile. It is no longer available on Windows 11 version 24H2 and later, and Microsoft does not recommend new deployments. Create this policy only for older Windows versions that still use it."/>
                                </Border>
                                <TextBlock Text="Creates an 'App and Browser Isolation' policy that turns on Application Guard for Microsoft Edge with the restrictive defaults: no clipboard, no downloads to the host, no saved browser data, no camera or microphone, external content blocked, and auditing on." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="520"/></Grid.ColumnDefinitions>
                                    <Label Grid.Column="0" Content="Policy name:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Column="1" Name="txtAppIsoName" Text="App and Browser Isolation - Baseline" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                </Grid>
                                <WrapPanel Margin="0,15,0,0">
                                    <Button Name="btnAppIsoPreview" Content="Preview" Style="{StaticResource ActionButton}" Width="150"/>
                                    <Button Name="btnAppIsoCreate" Content="Create Policy in Intune" Style="{StaticResource ActionButton}" Width="210"/>
                                </WrapPanel>
                                <TextBlock Text="Note: Application Guard for Edge only works when a Windows network isolation policy defines which sites and networks are trusted. That part is specific to your organisation and is not included." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>

                        <TextBlock Text="Every policy is created without an assignment, so no device receives it until you assign it to a group in the Intune admin center. Existing policies are never changed." TextWrapping="Wrap" Margin="12,0,12,10" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                    </StackPanel>
                </ScrollViewer>

                <!-- Panel: documentation of the endpoint security policies in the tenant -->
                <ScrollViewer Name="panelIntuneDocs" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnDocsGoToAuth" Content="Open Graph Sign-in" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtDocsConnection" Text="Not connected. Sign in on the Graph Sign-in page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Document endpoint security policies" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Load the endpoint security policies of the tenant (plus the policies made on the Forgotten Settings page), select the ones you want, and create one HTML document with an overview, the assignments and every configured setting of each policy. The policies are only read; nothing in Intune is changed." TextWrapping="Wrap" Margin="0,0,0,12" FontFamily="Segoe UI" Foreground="#666"/>
                                <WrapPanel Margin="-5,0,0,6">
                                    <Button Name="btnDocsLoad" Content="Load Policies" Style="{StaticResource PrimaryButton}" Width="160"/>
                                    <Button Name="btnDocsSelectAll" Content="Select All" Style="{StaticResource ActionButton}" Width="120"/>
                                    <Button Name="btnDocsSelectNone" Content="Select None" Style="{StaticResource ActionButton}" Width="120"/>
                                    <TextBlock Name="txtDocsCount" Text="No policies loaded yet." VerticalAlignment="Center" Margin="10,0,0,0" FontFamily="Segoe UI" Foreground="#6B7280"/>
                                </WrapPanel>
                                <DataGrid Name="dgDocsPolicies" Height="300" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended" SelectionUnit="FullRow"
                                          Background="White" AlternatingRowBackground="#F8FAFC" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#E5E7EB" HeadersVisibility="Column"
                                          BorderBrush="#E1E4EA" BorderThickness="1" FontFamily="Segoe UI" CanUserSortColumns="True" CanUserResizeColumns="True">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Policy" Binding="{Binding Name}" Width="2*"/>
                                        <DataGridTextColumn Header="Area" Binding="{Binding Area}" Width="*"/>
                                        <DataGridTextColumn Header="Profile" Binding="{Binding Profile}" Width="*"/>
                                        <DataGridTextColumn Header="Assigned" Binding="{Binding Assigned}" Width="80"/>
                                        <DataGridTextColumn Header="Last modified" Binding="{Binding Modified}" Width="130"/>
                                    </DataGrid.Columns>
                                    <DataGrid.ColumnHeaderStyle>
                                        <Style TargetType="DataGridColumnHeader">
                                            <Setter Property="Background" Value="#EEF2F7"/>
                                            <Setter Property="Foreground" Value="#1A1A1A"/>
                                            <Setter Property="FontWeight" Value="Bold"/>
                                            <Setter Property="Padding" Value="10,5"/>
                                        </Style>
                                    </DataGrid.ColumnHeaderStyle>
                                    <DataGrid.RowStyle>
                                        <Style TargetType="DataGridRow"><Setter Property="Height" Value="28"/></Style>
                                    </DataGrid.RowStyle>
                                    <!-- Selected policies stay clearly blue, also when the list does not have the focus -->
                                    <DataGrid.CellStyle>
                                        <Style TargetType="DataGridCell">
                                            <Setter Property="BorderThickness" Value="0"/>
                                            <Style.Triggers>
                                                <Trigger Property="IsSelected" Value="True">
                                                    <Setter Property="Background" Value="#CFE4FA"/>
                                                    <Setter Property="Foreground" Value="#111827"/>
                                                </Trigger>
                                            </Style.Triggers>
                                        </Style>
                                    </DataGrid.CellStyle>
                                </DataGrid>
                                <TextBlock Text="Click a policy to select it. Hold Ctrl or Shift to select several." Margin="0,6,0,12" FontFamily="Segoe UI" FontSize="11" Foreground="#6B7280"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="620"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Document title:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtDocsTitle" Text="Endpoint Security Policy Documentation" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Save in folder:" Style="{StaticResource HeaderLabel}"/>
                                    <DockPanel Grid.Row="1" Grid.Column="1" Margin="0,5,0,0">
                                        <Button DockPanel.Dock="Right" Name="btnDocsBrowse" Content="Browse..." Padding="12,3" Margin="6,0,0,0" FontFamily="Segoe UI"/>
                                        <TextBox Name="txtDocsFolder" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center"/>
                                    </DockPanel>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Options:" Style="{StaticResource HeaderLabel}"/>
                                    <CheckBox Grid.Row="2" Grid.Column="1" Name="chkDocsDescriptions" IsChecked="True" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Include Microsoft's description of each setting"/>
                                    <CheckBox Grid.Row="3" Grid.Column="1" Name="chkDocsOpen" IsChecked="True" Margin="0,8,0,0" FontFamily="Segoe UI" Content="Open the document when it is ready"/>
                                </Grid>
                                <WrapPanel Margin="-5,15,0,0">
                                    <Button Name="btnDocsGenerate" Content="Create Documentation" Style="{StaticResource PrimaryButton}" Width="210" IsEnabled="False"/>
                                </WrapPanel>
                                <TextBlock Name="txtDocsResult" Text="" TextWrapping="Wrap" Margin="0,8,0,0" FontFamily="Segoe UI" Foreground="#0E700E"/>
                                <TextBlock Text="Note: the result is a single HTML file that opens in any browser, can be searched, and prints cleanly to PDF. Groups are shown by name when the signed-in account may read groups, otherwise by ID." TextWrapping="Wrap" Margin="0,10,0,0" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- Panel: Authentication (Microsoft Graph sign-in used by the Intune page) -->
                <ScrollViewer Name="panelAuth" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Sign in to Microsoft Graph" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock Text="Needed for the Intune policy pages and the Defender RBAC page. Tokens and secrets are kept in memory while this tool is open and are never written to disk." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <StackPanel Margin="0,0,0,10">
                                    <RadioButton Name="rbAuthUser" GroupName="AuthMethod" IsChecked="True" Margin="0,3" FontFamily="Segoe UI" Content="User sign-in (opens your browser; supports MFA and Conditional Access)"/>
                                    <RadioButton Name="rbAuthSecret" GroupName="AuthMethod" Margin="0,3" FontFamily="Segoe UI" Content="Service principal with a client secret"/>
                                    <RadioButton Name="rbAuthCert" GroupName="AuthMethod" Margin="0,3" FontFamily="Segoe UI" Content="Service principal with a certificate"/>
                                </StackPanel>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*" MaxWidth="460"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Name="lblAuthTenant" Content="Tenant ID or domain (optional):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtAuthTenant" Margin="0,5,0,0" Padding="4,3" FontFamily="Consolas" VerticalContentAlignment="Center" ToolTip="For example contoso.onmicrosoft.com or the tenant GUID"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Application (client) ID:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtAuthClientId" Margin="0,5,0,0" Padding="4,3" FontFamily="Consolas" VerticalContentAlignment="Center"/>
                                    <Label Grid.Row="2" Grid.Column="0" Name="lblAuthSecret" Content="Client secret:" Style="{StaticResource HeaderLabel}" Visibility="Collapsed"/>
                                    <PasswordBox Grid.Row="2" Grid.Column="1" Name="pwdAuthSecret" Margin="0,5,0,0" Padding="4,3" VerticalContentAlignment="Center" Visibility="Collapsed"/>
                                    <Label Grid.Row="3" Grid.Column="0" Name="lblAuthThumbprint" Content="Certificate thumbprint:" Style="{StaticResource HeaderLabel}" Visibility="Collapsed"/>
                                    <TextBox Grid.Row="3" Grid.Column="1" Name="txtAuthThumbprint" Margin="0,5,0,0" Padding="4,3" FontFamily="Consolas" VerticalContentAlignment="Center" Visibility="Collapsed" ToolTip="Certificate with private key in the Personal store of the current user or the local machine"/>
                                </Grid>
                                <CheckBox Name="chkGraphRbac" Margin="0,12,0,0" FontFamily="Segoe UI" ToolTip="Needed for the Defender RBAC page. Requires admin consent; leave it off when you only use the Intune pages."><TextBlock TextWrapping="Wrap" Text="Also request the Defender RBAC permission (RoleManagement.ReadWrite.Defender), for creating Defender XDR roles"/></CheckBox>
                                <TextBlock Name="txtAuthMethodHelp" TextWrapping="Wrap" Margin="0,12,0,0" FontFamily="Segoe UI" Foreground="#666"/>
                                <WrapPanel Margin="0,12,0,0">
                                    <Button Name="btnGraphConnect" Content="Connect" Style="{StaticResource PrimaryButton}" Width="150"/>
                                    <Button Name="btnGraphCancel" Content="Cancel Sign-in" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                                    <Button Name="btnGraphDisconnect" Content="Disconnect" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="230"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblGraphStatus" Content="Not connected" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Signed in as:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblGraphAccount" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Tenant ID:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="1" Name="lblGraphTenant" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Intune permission:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="1" Name="lblGraphPermission" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="0" Content="Defender RBAC permission:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="1" Name="lblGraphRbacPermission" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="5" Grid.Column="0" Content="Token valid until:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="5" Grid.Column="1" Name="lblGraphExpires" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Required permissions" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#444" Margin="0,0,0,8"><Run FontWeight="SemiBold" Text="User sign-in: "/><Run Text="the delegated Graph permission DeviceManagementConfiguration.ReadWrite.All (consent is asked at the first sign-in), plus an Intune role that may create endpoint security policies, such as Endpoint Security Manager or Intune Administrator."/></TextBlock>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#444" Margin="0,0,0,8"><Run FontWeight="SemiBold" Text="Service principal: "/><Run Text="an app registration with the Microsoft Graph application permission DeviceManagementConfiguration.ReadWrite.All and admin consent granted. No Intune role is needed."/></TextBlock>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#444" Margin="0,0,0,8"><Run FontWeight="SemiBold" Text="Defender RBAC page: "/><Run Text="also RoleManagement.ReadWrite.Defender (delegated with the option above, or as an application permission), which needs admin consent. For a user sign-in, Microsoft documents Privileged Role Administrator as the least privileged Entra role for creating roles."/></TextBlock>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic" Text="Certificates are preferred over client secrets. Give the app registration no more than the permissions you use."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ==================== EMAIL AND COLLABORATION PAGES ==================== -->
                <!-- Page: Exchange Online sign-in -->
                <ScrollViewer Name="panelExo" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Exchange Online PowerShell module" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="The email protection pages use Microsoft's ExchangeOnlineManagement module. It is installed for your user account if it is missing."/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Label Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Column="1" Name="lblExoModule" Content="-" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                                <WrapPanel Margin="-5,8,0,0">
                                    <Button Name="btnExoInstall" Content="Install Module" Style="{StaticResource ActionButton}" Width="170" Visibility="Collapsed"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Sign in to Exchange Online" Style="{StaticResource SectionTitle}"/>
                                <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="Sign in with an account that may manage threat policies, such as Security Administrator. This sign-in is separate from the Defender portal and Intune sign-ins. The session is kept in memory only."/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*" MaxWidth="460"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="User name (optional):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="0" Grid.Column="1" Name="txtExoUser" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="For example admin@customer.onmicrosoft.com"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Customer tenant (partners):" Style="{StaticResource HeaderLabel}"/>
                                    <TextBox Grid.Row="1" Grid.Column="1" Name="txtExoDelegated" Margin="0,5,0,0" Padding="4,3" FontFamily="Segoe UI" VerticalContentAlignment="Center" ToolTip="Only for CSP partners with delegated admin rights: the customer's .onmicrosoft.com domain or tenant ID. Leave empty otherwise."/>
                                    <CheckBox Grid.Row="2" Grid.Column="1" Name="chkExoNoWam" Margin="0,10,0,0" FontFamily="Segoe UI" Content="Sign in through the browser instead of the Windows sign-in window"/>
                                </Grid>
                                <WrapPanel Margin="-5,12,0,0">
                                    <Button Name="btnExoConnect" Content="Connect" Style="{StaticResource PrimaryButton}" Width="150"/>
                                    <Button Name="btnExoDisconnect" Content="Disconnect" Style="{StaticResource ActionButton}" Width="150" IsEnabled="False"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Connection" Style="{StaticResource SectionTitle}"/>
                                <Grid>
                                    <Grid.ColumnDefinitions><ColumnDefinition Width="200"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblExoStatus" Content="Not connected" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Signed in as:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblExoUser" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Tenant ID:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="1" Name="lblExoTenant" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Defender for Office 365:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="1" Name="lblExoMdo" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="0" Content="Accepted domains:" Style="{StaticResource HeaderLabel}"/>
                                    <TextBlock Grid.Row="4" Grid.Column="1" Name="txtExoDomains" Text="N/A" Margin="8,10,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827"/>
                                </Grid>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

$($script:MdoPagesXaml)
$($script:MdoSettingsXaml)
            </Grid>

            <!-- Status bar -->
            <Border Grid.Row="2" Background="#1B2A41" Padding="15,5">
                <DockPanel>
                    <Button DockPanel.Dock="Right" Name="btnCancel" Content="Cancel" Padding="14,2" FontFamily="Segoe UI" FontSize="11" Visibility="Collapsed"/>
                    <Ellipse Name="statusDot" DockPanel.Dock="Left" Width="8" Height="8" Fill="#6CCB5F" Margin="0,1,8,0" VerticalAlignment="Center"/>
                    <TextBlock Name="txtStatus" Text="Ready" FontFamily="Segoe UI" FontSize="11" Foreground="#D5DEEA" TextTrimming="CharacterEllipsis" VerticalAlignment="Center"/>
                </DockPanel>
            </Border>
        </Grid>
    </Grid>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$Form = [Windows.Markup.XamlReader]::Load($reader)
$xaml.SelectNodes("//*[@Name]") | ForEach-Object { Set-Variable -Name ($_.Name) -Value $Form.FindName($_.Name) }

# ==================== SETTINGS THE TOOL KNOWS ====================
# Names as XDRInternals uses them. A blueprint may only contain these, so a typing error is caught when the file is loaded.
$script:KnownSettings = @{
    AdvancedFeatures = @(
        'EnableEDRInBlockMode', 'EnableMicrosoftDefenderAntivirusInAuditMode', 'DeviceDiscovery', 'HidePotentialDuplicateDeviceRecords',
        'AllowOrBlockFile', 'SkypeForBusinessIntegration', 'ShowUserDetails', 'MicrosoftDefenderForIdentityIntegration',
        'AutomaticallyResolveAlerts', 'MicrosoftDefenderForCloudApps', 'AzureInformationProtection', 'TamperProtection',
        'CustomNetworkIndicators', 'WebContentFiltering', 'MicrosoftEndpointDLP', 'DownloadQuarantinedFiles',
        'RestrictCorrelationToWithinScopedDeviceGroups', 'ExcludeDevices', 'ActiveIncidentResponse', 'AggregatedReporting',
        'LowFidelityEnrichmentEnabled', 'IsolationExclusionRules', 'DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal',
        'ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud', 'PreviewFeatures', 'PurviewSharing',
        'MicrosoftIntuneConnection', 'AuthenticatedTelemetry', 'LiveResponse', 'LiveResponseForServers', 'LiveResponseUnsignedScriptExecution'
    )
    PreviewFeatures  = @('XdrAndMdi', 'Mde', 'Mda')
}
$script:AreaNames = @{ AdvancedFeatures = 'Advanced features'; PreviewFeatures = 'Preview features' }
$script:PreviewNames = @{ XdrAndMdi = 'Defender XDR and Defender for Identity'; Mde = 'Defender for Endpoint'; Mda = 'Defender for Cloud Apps' }

$script:Baseline   = $null     # the loaded blueprint
$script:Connection = $null     # @{ UserName; TenantId } while connected
$script:State      = $null     # what was last read from the tenant
$script:LastApply  = $null     # what the last Apply did (for the report)
$script:CompareTable = $null

# 'EnableEDRInBlockMode' -> 'Enable EDR In Block Mode'
function Get-SettingDisplayName {
    param([string]$Area, [string]$Name)
    if ($Area -eq 'PreviewFeatures' -and $script:PreviewNames.ContainsKey($Name)) { return $script:PreviewNames[$Name] }
    return ([regex]::Replace($Name, '(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', ' '))
}

function Format-SettingValue {
    param($Value)
    if ($Value -is [bool]) { if ($Value) { return 'On' } else { return 'Off' } }
    if ($null -eq $Value -or "$Value" -eq '') { return 'Unknown' }
    return "$Value"
}

# ==================== BASELINE FILE ====================
# Reads and checks a blueprint file. Throws with a message that names every problem found.
function Import-Baseline {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The blueprint file '$Path' does not exist." }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The blueprint file is not valid JSON: $($_.Exception.Message)" }

    $problems = @()
    $settings = @()
    $seen = @{}
    $number = 0
    foreach ($item in @($json.settings)) {
        $number++
        $area = "$($item.area)"; $name = "$($item.name)"
        if (-not $script:KnownSettings.ContainsKey($area)) {
            if ($script:BaselineAreas -and $script:BaselineAreas.Contains($area)) { $number--; continue }    # a blueprint area this older page does not handle (for example MdeScope): left to the Apply Blueprints page
            $problems += "Setting $number`: unknown area '$area' (use AdvancedFeatures or PreviewFeatures)."; continue
        }
        $known = @($script:KnownSettings[$area] | Where-Object { $_ -eq $name })    # -eq is case-insensitive; take the exact spelling of the module
        if ($known.Count -eq 0) { $problems += "Setting $number`: '$name' is not a known setting in $area."; continue }
        if ($item.value -isnot [bool]) { $problems += "Setting $number ($name): the value must be true or false."; continue }
        $key = "$area|$($known[0])"
        if ($seen.ContainsKey($key)) { $problems += "Setting $number ($name): listed more than once."; continue }
        $seen[$key] = $true
        $settings += [PSCustomObject]@{ Area = $area; Name = $known[0]; Value = [bool]$item.value; Reason = "$($item.reason)" }
    }
    if ($number -eq 0) { $problems += 'The file contains no settings.' }
    # Two names for one portal setting (Defender for Endpoint preview features); allowing both could ask for two values
    if ($seen.ContainsKey('AdvancedFeatures|PreviewFeatures') -and $seen.ContainsKey('PreviewFeatures|Mde')) {
        $problems += "'PreviewFeatures' (AdvancedFeatures) and 'Mde' (PreviewFeatures) are the same portal setting. Keep only one of them."
    }
    if ($problems.Count) { throw "The blueprint file has $($problems.Count) problem(s):`n - " + ($problems -join "`n - ") }
    return [PSCustomObject]@{
        Name = $(if ($json.name) { "$($json.name)" } else { [IO.Path]::GetFileNameWithoutExtension($Path) })
        Version = "$($json.version)"; Description = "$($json.description)"; Path = (Resolve-Path -LiteralPath $Path).Path; Settings = $settings
    }
}

# ==================== COMPARE ====================
# $State.Values: hashtable 'Area|Name' -> the value read from the tenant ($true / $false / text such as 'Unlicensed'); a missing key = not offered by this tenant
function Compare-Baseline {
    param($Baseline, $State)
    foreach ($setting in $Baseline.Settings) {
        $key = "$($setting.Area)|$($setting.Name)"
        $row = [ordered]@{
            Area = $setting.Area; Name = $setting.Name; Baseline = $setting.Value; Current = $null; Reason = $setting.Reason
            State = ''; Status = ''
        }
        if (-not $State.Values.ContainsKey($key)) { $row.State = 'Unavailable'; $row.Status = 'Not available in this tenant' }
        else {
            $row.Current = $State.Values[$key]
            if ($row.Current -isnot [bool])            { $row.State = 'Unavailable'; $row.Status = "Cannot be set ($(Format-SettingValue $row.Current))" }
            elseif ($row.Current -eq $setting.Value)   { $row.State = 'Match';   $row.Status = 'Matches the blueprint' }
            else                                       { $row.State = 'Differs'; $row.Status = 'Differs from the blueprint' }
        }
        [PSCustomObject]$row
    }
}

# ==================== WORKER ====================
# XDRInternals runs in its own runspace, so the window stays responsive during the browser sign-in and the portal calls.
$script:Worker = $null
$script:WorkerReady = $false
$script:CancelRequested = $false
$script:Closing = $false
$script:Busy = $false

function Get-ModuleManifestPath {
    if ($ModulePath) {
        if (-not (Test-Path -LiteralPath $ModulePath)) { throw "The module path '$ModulePath' does not exist." }
        return (Resolve-Path -LiteralPath $ModulePath).Path
    }
    $module = Get-Module -ListAvailable -Name XDRInternals | Where-Object { $_.Version -eq [version]$PinnedModuleVersion } | Select-Object -First 1
    if ($module) { return $module.Path }
    return $null
}

# The fixed browser profile XDRInternals 1.0.29 uses for a browser sign-in without a private session (Windows)
$script:XdrBrowserProfile = Join-Path $env:LOCALAPPDATA 'XdrInternals\BrowserProfile'

# Browser processes (Edge, Chrome, Brave) started with that profile. Normal browser windows are never included.
function Get-XdrSignInBrowserProcess {
    $marker = "--user-data-dir=$($script:XdrBrowserProfile)".ToLowerInvariant()
    try {
        @(Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe' OR Name='brave.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and ($_.CommandLine.ToLowerInvariant().Replace('"', '')).Contains($marker) })
    } catch { @() }
}

# ---------- running as administrator breaks the browser sign-in ----------
# Edge started from an elevated process restarts itself without administrator rights (it adds --do-not-de-elevate) and
# the process XDRInternals started exits. XDRInternals then reports "the browser window was closed" although the
# restarted window completes the sign-in. The tool needs no administrator rights, so it offers to restart without them.
function Test-IsElevated {
    $principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Starts this script again through Explorer, which runs it with the normal (not elevated) rights of the signed-in user.
# Returns $true when the new copy was started.
function Restart-WithoutElevation {
    if (-not $PSCommandPath) { throw 'The tool was not started from its .ps1 file, so it cannot restart itself. Start it from a PowerShell window that does not run as administrator.' }
    $hostExe = (Get-Process -Id $PID).Path
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"")
    if ($BlueprintPath) { $arguments += @('-BlueprintPath', "`"$BlueprintPath`"") }
    if ($ModulePath)   { $arguments += @('-ModulePath', "`"$ModulePath`"") }
    if ($ExoModulePath) { $arguments += @('-ExoModulePath', "`"$ExoModulePath`"") }
    $launcher = Join-Path ([IO.Path]::GetTempPath()) "DefenderConfigurator-restart-$PID.cmd"
    [IO.File]::WriteAllText($launcher, "@echo off`r`nstart `"`" `"$hostExe`" $($arguments -join ' ')`r`ndel `"%~f0`"`r`n", (New-Object Text.UTF8Encoding($false)))
    Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList "`"$launcher`""
    return $true
}

function Reset-Worker {
    if ($script:Worker) { try { $script:Worker.Dispose() } catch { } }
    $script:Worker = $null
    $script:WorkerReady = $false
}

# ---------- Exchange Online session ----------
$script:ExoWorker = $null
$script:ExoWorkerReady = $false
$script:ExoConnection = $null    # @{ UserName; TenantId; Mdo; Domains } while connected

# The newest installed ExchangeOnlineManagement module (or -ExoModulePath)
function Get-ExoModuleManifestPath {
    if ($ExoModulePath) {
        if (-not (Test-Path -LiteralPath $ExoModulePath)) { throw "The module path '$ExoModulePath' does not exist." }
        return (Resolve-Path -LiteralPath $ExoModulePath).Path
    }
    $module = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Where-Object { $_.Version -ge [version]$MinimumExoVersion } | Sort-Object Version -Descending | Select-Object -First 1
    if ($module) { return $module.Path }
    return $null
}

# Ends the Exchange Online session: disconnects (which also removes the temporary module files) and disposes the runspace
function Reset-ExoWorker {
    $runspace = $script:ExoWorker
    $script:ExoWorker = $null; $script:ExoWorkerReady = $false; $script:ExoConnection = $null
    if (-not $runspace) { return }
    try {
        $shell = [powershell]::Create(); $shell.Runspace = $runspace
        [void]$shell.AddScript('if (Get-Command Disconnect-ExchangeOnline -ErrorAction SilentlyContinue) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }')
        $handle = $shell.BeginInvoke()
        if ($handle.AsyncWaitHandle.WaitOne(8000)) { $shell.Dispose(); $runspace.Dispose() }
        else { [void]$shell.BeginStop($null, $null); [void]$script:Orphans.Add(@{ Shell = $shell; Runspace = $runspace; Handle = $handle }) }
    } catch { try { $runspace.Dispose() } catch { } }
}

# Cancelled workers that are still stopping; disposed as soon as they have finished
$script:Orphans = New-Object System.Collections.ArrayList
function Remove-FinishedOrphans {
    foreach ($orphan in @($script:Orphans)) {
        if ($orphan.Handle.IsCompleted) {
            try { $orphan.Shell.Dispose() } catch { }
            try { $orphan.Runspace.Dispose() } catch { }
            [void]$script:Orphans.Remove($orphan)
        }
    }
}
$script:OrphanTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:OrphanTimer.Interval = [TimeSpan]::FromSeconds(2)
$script:OrphanTimer.Add_Tick({ Remove-FinishedOrphans })
$script:OrphanTimer.Start()

function Set-Busy {
    param([bool]$Busy, [string]$Status = 'Working...', [bool]$AllowCancel = $false)
    $script:Busy = $Busy
    $navPanel.IsEnabled = -not $Busy
    $pages.IsEnabled = -not $Busy
    $btnCancel.Visibility = if ($Busy -and $AllowCancel) { 'Visible' } else { 'Collapsed' }
    $statusDot.Fill = if ($Busy) { '#F7B955' } else { '#6CCB5F' }
    if ($Busy) { $txtStatus.Text = $Status } elseif ($txtStatus.Text -eq $script:BusyText) { $txtStatus.Text = 'Ready' }
    $script:BusyText = $Status
    $Form.Cursor = if ($Busy) { [System.Windows.Input.Cursors]::AppStarting } else { $null }
    try { $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Render) } catch { }
}

# Runs a script in the worker and waits for it without freezing the window.
# Returns @{ Output; Errors }. Throws when the script fails or the user cancels.
function Invoke-Worker {
    # Session 'Xdr' (default): the Defender portal session with XDRInternals. Session 'Exo': the Exchange Online session,
    # a separate runspace with the ExchangeOnlineManagement module (its cmdlets exist only in the runspace that connected).
    param([string]$Status, [string]$Script, [object[]]$Arguments = @(), [switch]$AllowCancel, [ValidateSet('Xdr', 'Exo')][string]$Session = 'Xdr')
    if ($script:Busy) { throw 'Another action is still running.' }
    $isExo = $Session -eq 'Exo'
    if ($isExo -and -not $script:ExoWorker) {
        $script:ExoWorker = [runspacefactory]::CreateRunspace()
        $script:ExoWorker.ApartmentState = 'STA'    # the Windows sign-in window (WAM) prefers an STA thread
        $script:ExoWorker.Open()
    }
    if (-not $isExo -and -not $script:Worker) {
        $script:Worker = [runspacefactory]::CreateRunspace()
        $script:Worker.Open()
    }
    $runspace = if ($isExo) { $script:ExoWorker } else { $script:Worker }
    $ready = if ($isExo) { $script:ExoWorkerReady } else { $script:WorkerReady }
    $script:CancelRequested = $false
    $orphaned = $false
    Set-Busy $true $Status ([bool]$AllowCancel)
    $shell = [powershell]::Create()
    $shell.Runspace = $runspace
    try {
        if (-not $ready) {
            if ($isExo) {
                $manifest = Get-ExoModuleManifestPath
                if (-not $manifest) { throw "The ExchangeOnlineManagement module (version $MinimumExoVersion or later) is not installed. Install it on the Exchange Sign-in page first." }
            } else {
                $manifest = Get-ModuleManifestPath
                if (-not $manifest) { throw "XDRInternals $PinnedModuleVersion is not installed. Install it on the Defender Sign-in page first." }
            }
            [void]$shell.AddScript('param($m) Import-Module $m -Force -ErrorAction Stop').AddArgument($manifest)
            [void]$shell.AddStatement()
        }
        [void]$shell.AddScript($Script)
        foreach ($argument in $Arguments) { [void]$shell.AddArgument($argument) }
        $handle = $shell.BeginInvoke()
        while (-not $handle.IsCompleted) {
            if ($script:CancelRequested -or $script:Closing) {
                # Disposing a runspace while it still runs crashes the process, so the worker is set aside and
                # disposed once it has really stopped. The next action starts with a clean worker.
                [void]$shell.BeginStop($null, $null)
                [void]$script:Orphans.Add(@{ Shell = $shell; Runspace = $runspace; Handle = $handle })
                if ($isExo) { $script:ExoWorker = $null; $script:ExoWorkerReady = $false; $script:ExoConnection = $null }
                else { $script:Worker = $null; $script:WorkerReady = $false }
                $orphaned = $true
                throw 'Cancelled.'
            }
            $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
            Start-Sleep -Milliseconds 30
        }
        $output = @($shell.EndInvoke($handle))
        if ($isExo) { $script:ExoWorkerReady = $true } else { $script:WorkerReady = $true }
        return [PSCustomObject]@{ Output = $output; Errors = @($shell.Streams.Error | ForEach-Object { "$_" }) }
    }
    catch {
        $message = $_.Exception.Message
        if ($_.Exception.InnerException) { $message = $_.Exception.InnerException.Message }
        throw $message
    }
    finally {
        if (-not $orphaned) { try { $shell.Dispose() } catch { } }
        if (-not $script:Closing) { Set-Busy $false }
    }
}

# --- scripts that run inside the worker ---
$script:WorkerConnect = @'
param($Method, $Username, $TenantId, $Private)
$p = @{}
if ($TenantId) { $p.TenantId = $TenantId }
if ($Method -eq 'SSO') { $null = Connect-XdrBySSO @p -ErrorAction Stop }
else {
    if ($Username) { $p.Username = $Username }
    if ($Private)  { $p.PrivateSession = $true }
    $null = Connect-XdrByBrowser @p -ErrorAction Stop
}
# The tenant comes from the TenantContext answer; when that has no AuthInfo, from what the module itself stored
# at sign-in (the x-tid header it sends with every call, or its tenant cache). Read only.
$context = $null; $contextError = ''
try { $context = Get-XdrTenantContext -Force -ErrorAction Stop } catch { $contextError = $_.Exception.Message }
$auth = @($context | Where-Object { $_ -and $_ -isnot [string] -and $_.PSObject.Properties['AuthInfo'] } | ForEach-Object { $_.AuthInfo })[0]
$module = (Get-Command Get-XdrTenantContext -ErrorAction SilentlyContinue).Module    # the loaded XDRInternals module
$moduleTenant = ''
if ($module) {
    try {
        $moduleTenant = & $module {
            if ($script:headers -and $script:headers['x-tid']) { return "$($script:headers['x-tid'])" }
            try { $cached = Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction Stop; if ($cached.Value) { return "$($cached.Value)" } } catch { }
            return ''
        }
    } catch { }
}
$tenantId = if ($auth -and $auth.TenantId) { "$($auth.TenantId)" } else { "$moduleTenant" }
$userName = if ($auth -and $auth.UserName) { "$($auth.UserName)" } else { '' }
# what came back, so a failed sign-in can be explained
$shape = if ($contextError) { "error: $contextError" }
         elseif ($null -eq $context) { 'no answer' }
         elseif ($context -is [string]) { "text instead of JSON: $(($context -replace '\s+', ' ').Substring(0, [Math]::Min(160, $context.Length)))" }
         else { "object with properties: $((@($context)[0].PSObject.Properties.Name | Select-Object -First 15) -join ', ')" }
[PSCustomObject]@{ Kind = 'ConnectResult'; UserName = $userName; TenantId = $tenantId; Source = $(if ($auth -and $auth.TenantId) { 'TenantContext' } elseif ($tenantId) { 'module session' } else { '' }); Shape = $shape }
'@

# Always reads fresh: the module's cache is not per tenant, so cached values could belong to the previous customer
$script:WorkerRead = @'
$warnings = @()
# a failed portal request (the PUA one answers 404 in some tenants) leaves out only its own features
$sources = [ordered]@{
    'Get-XdrEndpointConfigurationAdvancedFeatures'                = @()
    'Get-XdrEndpointConfigurationIntuneConnection'                = @('MicrosoftIntuneConnection')
    'Get-XdrEndpointConfigurationLiveResponse'                    = @('LiveResponse', 'LiveResponseForServers', 'LiveResponseUnsignedScriptExecution')
    'Get-XdrEndpointConfigurationPotentiallyUnwantedApplications' = @('AlwaysRemediatePUA', 'EnableAutomaticAttackDisruption')
    'Get-XdrEndpointConfigurationPreviewFeature'                  = @('PreviewFeatures')
    'Get-XdrEndpointConfigurationPurviewSharing'                  = @('PurviewSharing')
    'Get-XdrEndpointConfigurationAuthenticatedTelemetry'          = @('AuthenticatedTelemetry')
}
$unread = @()
foreach ($getter in $sources.Keys) {
    try { $null = & $getter -Force -ErrorAction Stop }
    catch {
        $unread += $sources[$getter]
        $message = "$($_.Exception.Message)" -replace '\s+', ' '
        $reason = if ($message -match '\b([45]\d\d) ([A-Z][a-z]+( [A-Z][a-z]+)*)') { "the portal answered $($Matches[1]) $($Matches[2])" } else { $message.Substring(0, [Math]::Min(160, $message.Length)) }
        $warnings += "$(($getter -replace '^Get-XdrEndpointConfiguration', '') -creplace '([a-z])([A-Z])', '$1 $2') not read: $reason"
    }
}
$context  = Get-XdrTenantContext -Force -ErrorAction Stop
$auth     = @($context | Where-Object { $_ -and $_ -isnot [string] -and $_.PSObject.Properties['AuthInfo'] } | ForEach-Object { $_.AuthInfo })[0]
$tenantId = if ($auth -and $auth.TenantId) { "$($auth.TenantId)" } else {
    $module = (Get-Command Get-XdrTenantContext -ErrorAction SilentlyContinue).Module    # the loaded XDRInternals module
    try { & $module { if ($script:headers -and $script:headers['x-tid']) { "$($script:headers['x-tid'])" } else { try { "$((Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction Stop).Value)" } catch { '' } } } } catch { '' }
}
$userName = if ($auth -and $auth.UserName) { "$($auth.UserName)" } else { '' }
$advanced = @(Get-XdrEndpointAdvancedFeatures -ErrorAction SilentlyContinue | Where-Object { $unread -notcontains "$($_.Name)" } | ForEach-Object { [PSCustomObject]@{ Name = "$($_.Name)"; Value = $_.Value; Description = "$($_.Description)" } })
if (-not $advanced.Count) { throw 'The advanced features could not be read.' }
$preview  = $null
try { $preview = Get-XdrConfigurationPreviewFeatures -Force -ErrorAction Stop } catch { $warnings += "Preview features: $($_.Exception.Message)" }
$groups = @()
try { $groups = @(Get-XdrEndpointDeviceRbacGroup -Force -ErrorAction Stop | Where-Object { $null -ne $_ }) } catch { $warnings += "Device groups: $($_.Exception.Message)" }
$workloads = @()
try { $workloads = @(Get-XdrTenantWorkloadStatus -ErrorAction Stop) } catch { $warnings += "Workloads: $($_.Exception.Message)" }
[PSCustomObject]@{
    UserName = $userName; TenantId = $tenantId
    Advanced = $advanced; Preview = $preview; Groups = $groups; Workloads = $workloads; Warnings = $warnings
}
'@

$script:WorkerApply = @'
param($Advanced, $Preview)
$problems = @()
if ($Advanced.Count) {
    $e = @()
    try { $null = Set-XdrEndpointAdvancedFeatures @Advanced -Confirm:$false -ErrorAction Continue -ErrorVariable +e } catch { $problems += "$($_.Exception.Message)" }
    $problems += @($e | ForEach-Object { "$_" })
}
if ($Preview.Count) {
    $map = @{ XdrAndMdi = 'EnableXdrAndMdi'; Mde = 'EnableMde'; Mda = 'EnableMda' }
    $p = @{}
    foreach ($key in $Preview.Keys) { $p[$map[$key]] = [bool]$Preview[$key] }
    $e = @()
    try { $null = Set-XdrConfigurationPreviewFeatures @p -Confirm:$false -ErrorAction Continue -ErrorVariable +e } catch { $problems += "$($_.Exception.Message)" }
    $problems += @($e | ForEach-Object { "$_" })
}
$problems | Where-Object { $_ } | Select-Object -Unique
'@

# Turns what the worker read into the state the compare uses
function ConvertTo-TenantState {
    param($Read)
    $values = @{}
    $descriptions = @{}
    foreach ($item in @($Read.Advanced)) {
        if ($script:KnownSettings.AdvancedFeatures -contains $item.Name) { $values["AdvancedFeatures|$($item.Name)"] = $item.Value }
        $descriptions["AdvancedFeatures|$($item.Name)"] = $item.Description
    }
    if ($Read.Preview) {
        foreach ($pair in @{ XdrAndMdi = 'XDR+MDI'; Mde = 'MDE'; Mda = 'MDA' }.GetEnumerator()) {
            $text = "$($Read.Preview[$pair.Value])"
            $values["PreviewFeatures|$($pair.Key)"] = switch ($text) { 'Enabled' { $true } 'Disabled' { $false } default { 'Unknown' } }
        }
    }
    return [PSCustomObject]@{
        ReadAt = Get-Date; UserName = $Read.UserName; TenantId = $Read.TenantId; Values = $values; Descriptions = $descriptions
        Groups = @($Read.Groups); Workloads = @($Read.Workloads); Warnings = @($Read.Warnings)
    }
}

# Objects of unknown shape -> rows with only the simple properties, so a grid can show them
function ConvertTo-FlatRows {
    param($Items)
    foreach ($item in @($Items | Where-Object { $null -ne $_ })) {
        $row = [ordered]@{}
        foreach ($property in $item.PSObject.Properties) {
            $value = $property.Value
            if ($null -eq $value -or $value -is [string] -or $value -is [ValueType]) { $row[$property.Name] = $value }
            elseif ($value -is [System.Collections.IEnumerable]) { $row[$property.Name] = "$(@($value).Count) item(s)" }
        }
        if ($row.Count) { [PSCustomObject]$row }
    }
}

# ==================== UI HELPERS ====================
$script:StateColor = @{ Good = '#0E700E'; Bad = '#B10E1C'; Warn = '#8A5A00'; Neutral = '#111827'; Muted = '#6B7280' }
$script:StateTint  = @{ Good = '#DFF6DD'; Bad = '#FDE7E9'; Warn = '#FFF4CE' }
function Set-Value {
    param($Label, $Value, [string]$State = 'Neutral')
    $Label.Content = if ($null -eq $Value -or "$Value" -eq '') { 'N/A' } else { $Value }
    $Label.Foreground = $script:StateColor[$State]
    $Label.Background = if ($script:StateTint.ContainsKey($State)) { $script:StateTint[$State] } else { 'Transparent' }
}

function Show-Message {
    param([string]$Text, [string]$Title = 'Defender Configurator', [string]$Icon = 'Information', [string]$Buttons = 'OK')
    return [System.Windows.MessageBox]::Show($Form, $Text, $Title, $Buttons, $Icon)
}

$menuButtons = [ordered]@{ Connect = $btnMenuConnect; Baseline = $btnMenuBaseline; Compare = $btnMenuCompare; Tenant = $btnMenuTenant; Preview = $btnMenuPreview; Groups = $btnMenuGroups; Tags = $btnMenuTags; Mdi = $btnMenuMdi; MdiSensors = $btnMenuMdiSensors; MdiFeatures = $btnMenuMdiFeatures; MdiDirectory = $btnMenuMdiDirectory; Rbac = $btnMenuRbac; Auth = $btnMenuAuth; Intune = $btnMenuIntune; IntuneForgotten = $btnMenuIntuneForgotten; IntuneAsr = $btnMenuIntuneAsr; IntuneDocs = $btnMenuIntuneDocs; Exo = $btnMenuExo }
$panels      = @{ Connect = $panelConnect; Baseline = $panelBaseline; Compare = $panelCompare; Tenant = $panelTenant; Preview = $panelPreview; Groups = $panelGroups; Tags = $panelTags; Mdi = $panelMdi; MdiSensors = $panelMdiSensors; MdiFeatures = $panelMdiFeatures; MdiDirectory = $panelMdiDirectory; Rbac = $panelRbac; Auth = $panelAuth; Intune = $panelIntune; IntuneForgotten = $panelIntuneForgotten; IntuneAsr = $panelIntuneAsr; IntuneDocs = $panelIntuneDocs; Exo = $panelExo }
$pageTitles  = @{ Connect = 'Defender Sign-in'; Baseline = 'Advanced Settings'; Compare = 'Compare and Apply'; Tenant = 'Tenant Overview'; Preview = 'Preview Features'; Groups = 'Device Groups'; Tags = 'Device Tags'; Mdi = 'Defender for Identity Action Account'; MdiSensors = 'Defender for Identity Sensors'; MdiFeatures = 'Defender for Identity Advanced Features'; MdiDirectory = 'Defender for Identity Directory Services Accounts'; Rbac = 'Defender XDR Unified RBAC'; Auth = 'Graph Sign-in (Intune and Defender RBAC)'; Intune = 'Intune: Defender Antivirus'; IntuneForgotten = 'Intune: Forgotten Defender Settings'; IntuneAsr = 'Intune: Attack Surface Reduction'; IntuneDocs = 'Intune: Policy Documentation'; Exo = 'Exchange Online Sign-in' }
function Switch-Panel {
    param([Alias('PanelName')][string]$Name)
    foreach ($key in $panels.Keys) { $panels[$key].Visibility = 'Collapsed'; $menuButtons[$key].Style = $Form.FindResource('MenuButton') }
    $panels[$Name].Visibility = 'Visible'
    $menuButtons[$Name].Style = $Form.FindResource('MenuButtonActive')
    $lblPageTitle.Content = $pageTitles[$Name]
    Open-MenuSectionOf $menuButtons[$Name]    # the section of the page shown is always open
}

# ---------- expandable menu sections ----------
# Every section title in the menu becomes a header that opens or closes its pages. The XAML keeps the flat list
# (title, buttons, separator); here each title and the buttons after it are moved into a header and a panel.
$script:MenuSections = [System.Collections.Generic.List[object]]::new()
function Set-MenuSection {
    param($Section, [bool]$Open)
    $Section.Open = $Open
    $Section.Body.Visibility = if ($Open) { 'Visible' } else { 'Collapsed' }
    $Section.Header.Content = "$(if ($Open) { [char]0x25BE } else { [char]0x25B8 })  $($Section.Title)"
}
function Open-MenuSectionOf($Button) {
    foreach ($section in $script:MenuSections) { if ($section.Body.Children.Contains($Button) -and -not $section.Open) { Set-MenuSection $section $true } }
}
function Initialize-MenuSections {
    $items = @($navPanel.Children)
    $navPanel.Children.Clear()
    $section = $null
    foreach ($child in $items) {
        if ($section -and $child -is [System.Windows.Controls.TextBlock] -and "$($child.Tag)" -eq 'Sub') { [void]$section.Body.Children.Add($child) }    # a sub-heading inside a section
        elseif ($child -is [System.Windows.Controls.TextBlock]) {
            $header = New-Object System.Windows.Controls.Button
            $header.Style = $Form.FindResource('MenuSectionButton')
            $header.ToolTip = 'Open or close this section'
            $body = New-Object System.Windows.Controls.StackPanel
            $section = @{ Title = "$($child.Text)"; Header = $header; Body = $body; Open = $true }
            $header.Tag = $section
            $header.Add_Click({ param($src, $e) Set-MenuSection $src.Tag (-not $src.Tag.Open) })
            [void]$navPanel.Children.Add($header); [void]$navPanel.Children.Add($body)
            $script:MenuSections.Add($section)
        }
        elseif ($section -and $child -is [System.Windows.Controls.Button]) { [void]$section.Body.Children.Add($child) }
        else { [void]$navPanel.Children.Add($child); $section = $null }    # separators stay between the sections
    }
    # start with only the section of the first page open; a section opens by itself when one of its pages is shown
    foreach ($s in $script:MenuSections) { Set-MenuSection $s ($s.Body.Children.Contains($btnMenuConnect)) }
}
$btnMenuConnect.Add_Click({ Switch-Panel 'Connect' })
$btnMenuBaseline.Add_Click({ Switch-Panel 'Baseline' })
$btnMenuCompare.Add_Click({ Switch-Panel 'Compare' })
$btnMenuTenant.Add_Click({ Switch-Panel 'Tenant' })
$btnMenuPreview.Add_Click({ Switch-Panel 'Preview' })
$btnMenuGroups.Add_Click({ Switch-Panel 'Groups' })
$btnMenuTags.Add_Click({ Switch-Panel 'Tags' })
$btnMenuMdi.Add_Click({ Switch-Panel 'Mdi' })
$btnMenuMdiSensors.Add_Click({ Switch-Panel 'MdiSensors' })
$btnMenuMdiFeatures.Add_Click({ Switch-Panel 'MdiFeatures' })
$btnMenuMdiDirectory.Add_Click({ Switch-Panel 'MdiDirectory' })
$btnMenuRbac.Add_Click({ Switch-Panel 'Rbac' })
$btnMenuAuth.Add_Click({ Switch-Panel 'Auth' })
$btnMenuIntune.Add_Click({ Switch-Panel 'Intune' })
$btnMenuIntuneForgotten.Add_Click({ Switch-Panel 'IntuneForgotten' })
$btnMenuIntuneAsr.Add_Click({ Switch-Panel 'IntuneAsr' })
$menuButtons['IntuneAiAgent'] = $btnMenuIntuneAiAgent; $panels['IntuneAiAgent'] = $panelIntuneAiAgent; $pageTitles['IntuneAiAgent'] = 'Intune: AI Agent Runtime Protection'
$btnMenuIntuneAiAgent.Add_Click({ Switch-Panel 'IntuneAiAgent' })
$btnMenuIntuneDocs.Add_Click({ Switch-Panel 'IntuneDocs' })
$btnMenuExo.Add_Click({ Switch-Panel 'Exo' })
# the five email protection pages
foreach ($mdoKey in $script:MdoPages.Keys) {
    $menuButtons["Mdo$mdoKey"] = Get-Variable -Name "btnMenuMdo$mdoKey" -ValueOnly
    $panels["Mdo$mdoKey"] = Get-Variable -Name "panelMdo$mdoKey" -ValueOnly
    $pageTitles["Mdo$mdoKey"] = "Email: $($script:MdoPages[$mdoKey].Title)"
    $menuButtons["Mdo$mdoKey"].Tag = "Mdo$mdoKey"
    $menuButtons["Mdo$mdoKey"].Add_Click({ param($src, $e) Switch-Panel $src.Tag })
}
# the four email settings pages
foreach ($page in @(@('MdoReported', 'Email: User Reported Settings'), @('MdoTeams', 'Email: Microsoft Teams Protection'), @('MdoPriority', 'Email: Priority Accounts'), @('MdoUserTags', 'Email: User Tags'), @('MdoAutomation', 'Email: MDO Automation Settings'),
                       @('MdaOverview', 'Cloud Apps: Overview'), @('MdaConnectors', 'Cloud Apps: App Connectors'), @('MdaMde', 'Cloud Apps: Defender for Endpoint Integration'),
                       @('MdeScope', 'Endpoints: Enforcement Scope'), @('TagRules', 'Endpoints: Device Tag Rules'), @('MdaOrg', 'Cloud Apps: Organization and Files'), @('MdaRanges', 'Cloud Apps: IP Address Ranges'), @('Baselines', 'Blueprints per Menu'), @('Customer', 'Customer Settings'))) {
    $menuButtons[$page[0]] = Get-Variable -Name "btnMenu$($page[0])" -ValueOnly
    $panels[$page[0]] = Get-Variable -Name "panel$($page[0])" -ValueOnly
    $pageTitles[$page[0]] = $page[1]
    $menuButtons[$page[0]].Tag = $page[0]
    $menuButtons[$page[0]].Add_Click({ param($src, $e) Switch-Panel $src.Tag })
}
$btnCancel.Add_Click({ $script:CancelRequested = $true })
Initialize-MenuSections

function Update-ModuleStatus {
    $lblModuleRequired.Content = "XDRInternals $PinnedModuleVersion"
    $btnInstallModule.Visibility = 'Collapsed'
    if ($ModulePath) { Set-Value $lblModuleStatus "Using the module at $ModulePath" 'Warn'; return }
    $installed = @(Get-Module -ListAvailable -Name XDRInternals | ForEach-Object { "$($_.Version)" } | Sort-Object -Unique)
    if ($installed -contains $PinnedModuleVersion) { Set-Value $lblModuleStatus 'Installed' 'Good' }
    else {
        $found = if ($installed.Count) { "Installed versions: $($installed -join ', ')" } else { 'Not installed' }
        Set-Value $lblModuleStatus "$found. Version $PinnedModuleVersion is needed." 'Bad'
        $btnInstallModule.Content = "Install Version $PinnedModuleVersion"
        $btnInstallModule.Visibility = 'Visible'
    }
}

function Update-ConnectionStatus {
    $connected = [bool]$script:Connection
    $btnDisconnect.IsEnabled = $connected
    if ($connected) {
        Set-Value $lblConnStatus 'Connected' 'Good'
        if ($script:Connection.UserName) { Set-Value $lblConnUser $script:Connection.UserName } else { Set-Value $lblConnUser '(not reported by the portal)' 'Muted' }
        Set-Value $lblConnTenant $script:Connection.TenantId
        $txtTenantPill.Text = if ($script:Connection.UserName) { "Defender portal: $($script:Connection.UserName)  |  tenant $($script:Connection.TenantId)" } else { "Defender portal: tenant $($script:Connection.TenantId)" }
        $txtTenantPill.Foreground = '#0E700E'; $tenantPill.Background = '#DFF6DD'
    } else {
        Set-Value $lblConnStatus 'Not connected' 'Muted'
        Set-Value $lblConnUser 'N/A' 'Muted'; Set-Value $lblConnTenant 'N/A' 'Muted'
        $txtTenantPill.Text = 'Defender portal: not connected'
        $txtTenantPill.Foreground = '#5B6472'; $tenantPill.Background = '#EEF2F7'
    }
}

# Forgets everything that belongs to a tenant (used when connecting to another one and when disconnecting)
function Clear-TenantData {
    $script:State = $null
    $script:LastApply = $null
    $script:CompareTable = $null
    $dgCompare.ItemsSource = $null
    $dgWorkloads.ItemsSource = $null
    $dgDeviceGroups.ItemsSource = $null
    foreach ($button in $btnSelectDiff, $btnSelectNone, $btnApply, $btnReport, $btnSaveAsBaseline) { $button.IsEnabled = $false }
    $txtCompareSummary.Text = 'Connect to a tenant, then read its settings to compare them with the blueprint.'
    $txtApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
    Clear-SettingsPages    # Preview Features, Device Groups, Device Tags, MDI Action Account
}

function Show-Baseline {
    $baseline = $script:Baseline
    if (-not $baseline) { $dgBaseline.ItemsSource = $null; $txtBaselineInfo.Text = 'No blueprint is loaded.'; return }
    $txtBaselinePath.Text = $baseline.Path
    $txtBaselineInfo.Foreground = '#111827'
    $version =if ($baseline.Version) { "  (version $($baseline.Version))" } else { '' }
    $txtBaselineInfo.Text = "$($baseline.Name)$version  -  $($baseline.Settings.Count) settings.  $($baseline.Description)"
    $dgBaseline.ItemsSource = @($baseline.Settings | ForEach-Object {
        [PSCustomObject]@{ Area = $script:AreaNames[$_.Area]; Setting = (Get-SettingDisplayName $_.Area $_.Name); Value = (Format-SettingValue $_.Value); Reason = $_.Reason }
    })
}

function Set-BaselineFile {
    param([string]$Path)
    $script:Baseline = Import-Baseline $Path    # throws when the file is not usable; the previous blueprint then stays loaded
    Show-Baseline
    if ($script:State) { Show-Comparison }      # the comparison on screen must match the loaded blueprint
}

# Fills the Compare grid from the loaded blueprint and the last tenant read. $Results: optional 'Area|Name' -> outcome of the last Apply
function Show-Comparison {
    param([hashtable]$Results = @{})
    $rows = @(Compare-Baseline $script:Baseline $script:State)
    $table = New-Object System.Data.DataTable
    foreach ($column in 'Area', 'Setting', 'Baseline', 'Current', 'Status', 'State', 'Reason', 'Key') { [void]$table.Columns.Add($column, [string]) }
    [void]$table.Columns.Add('Selected', [bool]); [void]$table.Columns.Add('CanApply', [bool])
    foreach ($row in $rows) {
        $key = "$($row.Area)|$($row.Name)"
        $state = $row.State; $status = $row.Status
        if ($Results.ContainsKey($key)) {
            if ($row.State -eq 'Match') { $state = 'Applied'; $status = 'Applied' }
            else { $state = 'Failed'; $status = 'Not applied (still differs)' }
        }
        $new = $table.NewRow()
        $new.Area = $script:AreaNames[$row.Area]; $new.Setting = Get-SettingDisplayName $row.Area $row.Name
        $new.Baseline = Format-SettingValue $row.Baseline
        $new.Current = if ($row.State -eq 'Unavailable' -and $null -eq $row.Current) { '-' } else { Format-SettingValue $row.Current }
        $new.Status = $status; $new.State = $state; $new.Reason = $row.Reason; $new.Key = $key
        $new.CanApply = ($row.State -eq 'Differs'); $new.Selected = $false
        $table.Rows.Add($new)
    }
    $script:CompareTable = $table
    $dgCompare.ItemsSource = $table.DefaultView

    $differs = @($rows | Where-Object { $_.State -eq 'Differs' }).Count
    $unavailable = @($rows | Where-Object { $_.State -eq 'Unavailable' }).Count
    $summary = "$(@($rows | Where-Object { $_.State -eq 'Match' }).Count) of $($rows.Count) settings match the blueprint '$($script:Baseline.Name)', $differs differ"
    if ($unavailable) { $summary += ", $unavailable cannot be set in this tenant" }
    $summary += ".  Read at $($script:State.ReadAt.ToString('HH:mm:ss'))."
    if ($script:State.Warnings.Count) { $summary += "  Some information could not be read: $($script:State.Warnings -join '; ')" }
    $txtCompareSummary.Text = $summary
    $btnSelectDiff.IsEnabled = ($differs -gt 0); $btnSelectNone.IsEnabled = ($differs -gt 0)
    $btnApply.IsEnabled = ($differs -gt 0)
    $btnReport.IsEnabled = $true; $btnSaveAsBaseline.IsEnabled = $true

    $dgWorkloads.ItemsSource = @(ConvertTo-FlatRows $script:State.Workloads)
    $dgDeviceGroups.ItemsSource = @(ConvertTo-FlatRows $script:State.Groups)
    $txtTenantInfo.Text = "Tenant $($script:State.TenantId), read at $($script:State.ReadAt.ToString('yyyy-MM-dd HH:mm')).  $(@($script:State.Groups).Count) device group(s).  This page only shows information; change device groups on the Device Groups page."
}

# Reads the tenant and refuses to continue when it is not the tenant the user connected to
function Read-Tenant {
    param([string]$Status = 'Reading the tenant settings...')
    $result = Invoke-Worker -Status $Status -Script $script:WorkerRead
    $read = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Advanced'] })[-1]
    if (-not $read) { throw 'Reading the tenant returned no data. Nothing was changed. Try again.' }
    if ($script:Connection -and $read.TenantId -and $script:Connection.TenantId -and $read.TenantId -ne $script:Connection.TenantId) {
        $expected = $script:Connection.TenantId
        # never keep working on a session that is not the tenant shown on screen
        Reset-Worker
        $script:Connection = $null
        Clear-TenantData
        Update-ConnectionStatus
        throw "The session now belongs to tenant $($read.TenantId), not $expected. Nothing was changed and the connection was dropped. Connect again."
    }
    $script:State = ConvertTo-TenantState $read
}

# ==================== REPORT ====================
function ConvertTo-HtmlText { param($Text) return [System.Net.WebUtility]::HtmlEncode("$Text") }

function New-ReportHtml {
    param($Baseline, $State, $LastApply)
    $h = { param($t) ConvertTo-HtmlText $t }
    $rows = @(Compare-Baseline $Baseline $State)
    $body = New-Object System.Text.StringBuilder
    $pill = { param($state, $text) "<span class=`"pill $state`">$(& $h $text)</span>" }

    [void]$body.Append('<section class="card"><h2>Summary</h2><table class="meta"><tbody>')
    $facts = [ordered]@{
        'Tenant ID' = $State.TenantId; 'Signed in as' = $State.UserName; 'Tenant read at' = $State.ReadAt.ToString('yyyy-MM-dd HH:mm')
        'Blueprint' = "$($Baseline.Name)$(if ($Baseline.Version) { " (version $($Baseline.Version))" })"; 'Blueprint file' = $Baseline.Path
        'Settings in the blueprint' = $rows.Count
        'Match the blueprint' = @($rows | Where-Object { $_.State -eq 'Match' }).Count
        'Differ from the blueprint' = @($rows | Where-Object { $_.State -eq 'Differs' }).Count
        'Cannot be set in this tenant' = @($rows | Where-Object { $_.State -eq 'Unavailable' }).Count
    }
    foreach ($key in $facts.Keys) { [void]$body.Append("<tr><td>$(& $h $key)</td><td>$(& $h $facts[$key])</td></tr>") }
    [void]$body.Append('</tbody></table></section>')

    if ($LastApply) {
        [void]$body.Append("<section class=`"card`"><h2>Changes made</h2><p class=`"sub`">Applied on $(& $h $LastApply.At.ToString('yyyy-MM-dd HH:mm')) by $(& $h $LastApply.UserName)</p>")
        [void]$body.Append('<table><thead><tr><th>Area</th><th>Setting</th><th>Before</th><th>After</th><th>Result</th></tr></thead><tbody>')
        foreach ($change in $LastApply.Changes) {
            $result = if ($change.Succeeded) { & $pill 'good' 'Applied' } else { & $pill 'bad' 'Not applied' }
            [void]$body.Append("<tr><td>$(& $h $script:AreaNames[$change.Area])</td><td>$(& $h (Get-SettingDisplayName $change.Area $change.Name))</td><td>$(& $h (Format-SettingValue $change.Before))</td><td>$(& $h (Format-SettingValue $change.After))</td><td>$result</td></tr>")
        }
        [void]$body.Append('</tbody></table>')
        if (@($LastApply.Errors).Count) { [void]$body.Append('<p class="error">Messages from the portal:<br>' + ((@($LastApply.Errors) | ForEach-Object { & $h $_ }) -join '<br>') + '</p>') }
        [void]$body.Append('</section>')
    }

    [void]$body.Append('<section class="card"><h2>Blueprint compared with the tenant</h2><table><thead><tr><th>Area</th><th>Setting</th><th>Blueprint</th><th>Tenant</th><th>Status</th><th style="width:36%">Reason</th></tr></thead><tbody>')
    foreach ($row in $rows) {
        $status = switch ($row.State) { 'Match' { & $pill 'good' 'Matches' } 'Differs' { & $pill 'bad' 'Differs' } default { & $pill 'warn' $row.Status } }
        $current = if ($null -eq $row.Current) { '-' } else { Format-SettingValue $row.Current }
        [void]$body.Append("<tr><td>$(& $h $script:AreaNames[$row.Area])</td><td>$(& $h (Get-SettingDisplayName $row.Area $row.Name))</td><td>$(& $h (Format-SettingValue $row.Baseline))</td><td>$(& $h $current)</td><td>$status</td><td class=`"desc`">$(& $h $row.Reason)</td></tr>")
    }
    [void]$body.Append('</tbody></table></section>')

    # settings of the tenant that the blueprint does not mention, so the report is a complete record
    $inBaseline = @($Baseline.Settings | ForEach-Object { "$($_.Area)|$($_.Name)" })
    $others = @($State.Values.Keys | Where-Object { $inBaseline -notcontains $_ } | Sort-Object)
    if ($others.Count) {
        [void]$body.Append('<section class="card"><h2>Other tenant settings</h2><p class="sub">Not part of the blueprint; shown for the record.</p><table><thead><tr><th>Area</th><th>Setting</th><th>Tenant</th></tr></thead><tbody>')
        foreach ($key in $others) { $area, $name = $key -split '\|', 2; [void]$body.Append("<tr><td>$(& $h $script:AreaNames[$area])</td><td>$(& $h (Get-SettingDisplayName $area $name))</td><td>$(& $h (Format-SettingValue $State.Values[$key]))</td></tr>") }
        [void]$body.Append('</tbody></table></section>')
    }

    foreach ($extra in @(@{ Title = 'Defender workloads'; Items = $State.Workloads }, @{ Title = 'Device groups'; Items = $State.Groups })) {
        $flat = @(ConvertTo-FlatRows $extra.Items)
        [void]$body.Append("<section class=`"card`"><h2>$($extra.Title)</h2>")
        if ($flat.Count) {
            $columns = @($flat[0].PSObject.Properties.Name)
            [void]$body.Append('<table><thead><tr>' + (($columns | ForEach-Object { "<th>$(& $h $_)</th>" }) -join '') + '</tr></thead><tbody>')
            foreach ($item in $flat) { [void]$body.Append('<tr>' + (($columns | ForEach-Object { "<td>$(& $h $item.$_)</td>" }) -join '') + '</tr>') }
            [void]$body.Append('</tbody></table>')
        } else { [void]$body.Append('<p class="sub">None, or not readable.</p>') }
        [void]$body.Append('</section>')
    }

    $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
    return @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Defender blueprint report - $(& $h $State.TenantId)</title>
<style>
  body { margin:0; font-family:"Segoe UI",Arial,sans-serif; font-size:14px; line-height:1.45; color:#111827; background:#F3F4F6; }
  header { background:#1B2A41; color:#fff; padding:28px 40px; } header h1 { margin:0 0 6px; font-size:26px; font-weight:600; } header p { margin:0; color:#C9D4E3; }
  main { max-width:1180px; margin:0 auto; padding:24px 40px 60px; }
  .card { background:#fff; border:1px solid #E1E4EA; border-bottom-width:2px; border-radius:8px; padding:20px 24px; margin-bottom:22px; }
  h2 { margin:0 0 10px; font-size:19px; font-weight:600; } .sub { color:#5B6472; margin:0 0 10px; }
  table { width:100%; border-collapse:collapse; } th { text-align:left; background:#EEF2F7; padding:7px 10px; font-size:12.5px; }
  td { padding:7px 10px; border-bottom:1px solid #EEF0F3; vertical-align:top; overflow-wrap:anywhere; } tr:last-child td { border-bottom:none; }
  table.meta { width:auto; } table.meta td { border:none; padding:2px 18px 2px 0; } table.meta td:first-child { color:#5B6472; white-space:nowrap; }
  td.desc { color:#5B6472; font-size:12.5px; }
  .pill { display:inline-block; padding:1px 10px; border-radius:10px; font-size:12px; white-space:nowrap; }
  .pill.good { background:#DFF6DD; color:#0E700E; } .pill.bad { background:#FDE7E9; color:#B10E1C; } .pill.warn { background:#FFF4CE; color:#8A5A00; }
  .error { background:#FDE7E9; color:#B10E1C; padding:10px 12px; border-radius:6px; margin:12px 0 0; }
  footer { color:#5B6472; font-size:12px; text-align:center; padding:0 0 30px; }
  @media print { body { background:#fff; font-size:11px; } header { background:#fff; color:#000; padding:0 0 12px; border-bottom:2px solid #000; } header p { color:#333; } main { padding:12px 0; max-width:none; } .card { border:none; padding:0; } tr { page-break-inside:avoid; } }
</style></head>
<body>
<header><h1>Defender XDR blueprint report</h1><p>Tenant $(& $h $State.TenantId)  |  created $now</p></header>
<main>
$($body.ToString())
</main>
<footer>Created with Defender Configurator v$ScriptVersion (XDRInternals $PinnedModuleVersion). The settings are read through the Defender portal and show the configuration at that moment.</footer>
</body></html>
"@
}

# ==================== EVENT HANDLERS ====================
$rbSignInBrowser.Add_Checked({ $txtSignInUser.IsEnabled = $true; $chkSignInPrivate.IsEnabled = $true })
$rbSignInSso.Add_Checked({ $txtSignInUser.IsEnabled = $false; $chkSignInPrivate.IsEnabled = $false })

$btnInstallModule.Add_Click({
    $answer = Show-Message "Install XDRInternals $PinnedModuleVersion from the PowerShell Gallery for your user account?`n`nThis is an unofficial community module that is not signed. It is installed next to any other version you already have." 'Install Module' 'Question' 'YesNo'
    if ($answer -ne 'Yes') { return }
    try {
        Set-Busy $true "Installing XDRInternals $PinnedModuleVersion..."
        $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Render)
        Install-Module -Name XDRInternals -RequiredVersion $PinnedModuleVersion -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
        Set-Busy $false
        $txtStatus.Text = "XDRInternals $PinnedModuleVersion installed."
    }
    catch { Set-Busy $false; Show-Message "The module could not be installed:`n`n$($_.Exception.Message)" 'Install Module' 'Error' | Out-Null }
    Update-ModuleStatus
})

$btnConnect.Add_Click({
    try {
        $tenant = $txtSignInTenant.Text.Trim()
        $user = $txtSignInUser.Text.Trim()
        if ($tenant -and $tenant -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { throw 'Enter the tenant ID as a GUID, or leave it empty.' }
        if ($user -and $user -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw 'Enter the user name as an address such as admin@customer.com, or leave it empty.' }
        if (-not (Get-ModuleManifestPath)) { throw "XDRInternals $PinnedModuleVersion is not installed. Use the Install button above first." }
        if ($script:Connection) {
            $answer = Show-Message "You are connected to tenant $($script:Connection.TenantId).`n`nDisconnect from it and sign in again?" 'Defender Sign-in' 'Question' 'YesNo'
            if ($answer -ne 'Yes') { return }
        }
        # a new connection always starts from a clean worker, so nothing of the previous tenant is left in memory
        Reset-Worker
        $script:Connection = $null
        Clear-TenantData
        Update-ConnectionStatus

        $method = if ($rbSignInSso.IsChecked) { 'SSO' } else { 'Browser' }
        $private = [bool]$chkSignInPrivate.IsChecked
        if ($method -eq 'Browser' -and (Test-IsElevated)) {
            $answer = Show-Message ("Defender Configurator runs as administrator. A browser started from it restarts itself without administrator rights, " +
                "and XDRInternals then loses track of the sign-in window (it reports that the window was closed).`n`n" +
                "The tool does not need administrator rights. Restart it now without administrator rights?`n`n" +
                "  Yes = restart (this window closes; nothing has been changed yet)`n  No  = try the sign-in anyway") 'Defender Sign-in' 'Warning' 'YesNo'
            if ($answer -eq 'Yes') {
                if (Restart-WithoutElevation) { $script:Closing = $true; $Form.Close(); return }
            }
        }
        # Without a private session XDRInternals always uses the same browser profile. When a window with that profile is
        # still open (an earlier sign-in), the browser hands the new sign-in to that window and the started process exits,
        # which XDRInternals reports as "the browser window was closed". So such a window is closed first, after asking.
        if ($method -eq 'Browser' -and -not $private) {
            $leftover = @(Get-XdrSignInBrowserProcess)
            if ($leftover.Count) {
                $answer = Show-Message ("A browser window from an earlier sign-in is still open. It uses the separate XDRInternals sign-in profile " +
                    "($script:XdrBrowserProfile), not your normal browser profile.`n`nThe sign-in only works when that window is closed first. Close it now?") 'Defender Sign-in' 'Question' 'YesNo'
                if ($answer -ne 'Yes') { throw 'Close the browser window of the earlier sign-in, or tick "Use a private browser session", and connect again.' }
                foreach ($process in $leftover) { Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue }
                Start-Sleep -Milliseconds 800
                if (@(Get-XdrSignInBrowserProcess).Count) { throw 'The browser window of the earlier sign-in could not be closed. Close it yourself, or tick "Use a private browser session", and connect again.' }
            }
        }
        $status = if ($method -eq 'SSO') { 'Signing in with single sign-on...' } else { 'Waiting for the sign-in in the browser window...' }
        $result = Invoke-Worker -Status $status -Script $script:WorkerConnect -Arguments @($method, $user, $tenant, $private) -AllowCancel
        $info = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'ConnectResult' })[-1]
        if (-not $info) {
            Reset-Worker    # drop the half-made session
            $messages = @($result.Errors | Select-Object -First 5)
            $text = 'The sign-in did not complete.'
            if ($messages.Count) { $text += "`n`nMessage from XDRInternals:`n - " + ($messages -join "`n - ") }
            throw $text    # the catch below adds advice for a 'browser window was closed' message
        }
        if (-not $info.TenantId) {
            Reset-Worker
            $details = "Portal answer: $($info.Shape)"
            if (@($result.Errors).Count) { $details += "`n`nMessages from XDRInternals:`n - " + ((@($result.Errors) | Select-Object -First 5) -join "`n - ") }
            throw "The sign-in finished, but the tool could not find out which tenant it is connected to, so it stopped.`n`n$details`n`nTry again. If you use a guest or partner account, fill in the Tenant ID of the customer."
        }
        if ($tenant -and $info.TenantId -ne $tenant) { Reset-Worker; throw "You asked for tenant $tenant, but the sign-in ended in tenant $($info.TenantId). The connection was dropped." }
        $script:Connection = @{ UserName = $info.UserName; TenantId = $info.TenantId }
        Update-ConnectionStatus
        $Form.Activate() | Out-Null
        $txtStatus.Text = "Connected to tenant $($info.TenantId)."
    }
    catch {
        $script:Connection = $null
        Update-ConnectionStatus
        $txtStatus.Text = 'Not connected.'
        $message = "$($_.Exception.Message)"
        # XDRInternals stops watching when the browser process it started exits. That also happens when the browser hands
        # the sign-in to another window, or restarts itself, while the sign-in window stays open.
        if ($message -match 'browser window was closed') {
            $message += "`n`nIf the browser was still open: the browser handed the sign-in to another window or restarted itself, so XDRInternals lost track of it. " +
                $(if ($chkSignInPrivate.IsChecked) { 'Close the sign-in window and connect again.' } else { 'Close the sign-in window and connect again. Ticking "Use a private browser session" avoids this in most cases.' })
        }
        if ($message -match 'browser window was closed' -and (Test-IsElevated)) {
            $message += "`n`nMost likely cause: Defender Configurator runs as administrator, so the browser restarted itself without administrator rights. Start the tool from a PowerShell window that does not run as administrator."
        }
        if ($message -match 'browser window was closed' -and @(Get-XdrSignInBrowserProcess).Count) {
            $message += "`n`nA sign-in window with the XDRInternals profile is still running. The next Connect offers to close it."
        }
        if (-not $script:Closing) { Show-Message $message 'Defender Sign-in' 'Error' | Out-Null }
    }
})

$btnDisconnect.Add_Click({
    Reset-Worker
    $script:Connection = $null
    Clear-TenantData
    Update-ConnectionStatus
    $txtStatus.Text = 'Disconnected. The session was removed from memory.'
})

$btnBaselineBrowse.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Filter = 'Blueprint files (*.json)|*.json|All files (*.*)|*.*'
    if ($script:Baseline) { $dialog.InitialDirectory = Split-Path -Parent $script:Baseline.Path }
    if ($dialog.ShowDialog($Form)) {
        try { Set-BaselineFile $dialog.FileName; $txtStatus.Text = "Blueprint '$($script:Baseline.Name)' loaded." }
        catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
    }
})

$btnBaselineReload.Add_Click({
    try {
        if (-not $txtBaselinePath.Text) { throw 'No blueprint file is chosen yet.' }
        Set-BaselineFile $txtBaselinePath.Text
        $txtStatus.Text = "Blueprint '$($script:Baseline.Name)' reloaded."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
})

$btnBaselineEdit.Add_Click({
    try {
        if (-not $txtBaselinePath.Text) { throw 'No blueprint file is chosen yet.' }
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$($txtBaselinePath.Text)`""
        $txtStatus.Text = "After saving the file, click Reload."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
})

$btnCompare.Add_Click({
    try {
        if (-not $script:Connection) { throw 'Connect to a tenant on the Defender Sign-in page first.' }
        if (-not $script:Baseline) { throw 'Load a blueprint on the Advanced Settings page first.' }
        Read-Tenant
        $script:LastApply = $null
        Show-Comparison
        $txtApplyInfo.Text = 'Tick the settings to change, then click Apply. Nothing is changed until you confirm.'
        $txtStatus.Text = 'Tenant settings read.'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Compare' 'Error' | Out-Null } }
})

$btnSelectDiff.Add_Click({ if ($script:CompareTable) { foreach ($row in $script:CompareTable.Rows) { $row.Selected = [bool]$row.CanApply } } })
$btnSelectNone.Add_Click({ if ($script:CompareTable) { foreach ($row in $script:CompareTable.Rows) { $row.Selected = $false } } })

$btnApply.Add_Click({
    try {
        if (-not $script:Connection -or -not $script:State -or -not $script:CompareTable) { throw 'Read the tenant first.' }
        $dgCompare.CommitEdit() | Out-Null
        $selectedKeys = @($script:CompareTable.Rows | Where-Object { $_.Selected -and $_.CanApply } | ForEach-Object { "$($_.Key)" })
        if ($selectedKeys.Count -eq 0) { throw 'Tick at least one setting that differs from the blueprint.' }

        # the values come from the blueprint, never from the grid
        $wanted = @($script:Baseline.Settings | Where-Object { $selectedKeys -contains "$($_.Area)|$($_.Name)" })
        $lines = @($wanted | Select-Object -First 14 | ForEach-Object { " - $(Get-SettingDisplayName $_.Area $_.Name): $(Format-SettingValue $script:State.Values["$($_.Area)|$($_.Name)"]) -> $(Format-SettingValue $_.Value)" })
        if ($wanted.Count -gt 14) { $lines += " - ... and $($wanted.Count - 14) more" }
        $question = "Change $($wanted.Count) setting(s) in this tenant?`n`nTenant: $($script:Connection.TenantId)`nSigned in as: $($script:Connection.UserName)`n`n" + ($lines -join "`n") + "`n`nThe changes take effect immediately for the whole tenant."
        if ((Show-Message $question 'Apply Blueprint' 'Warning' 'YesNo') -ne 'Yes') { return }

        # read again right before writing: the tenant may have changed, and this proves the session is still on the same tenant
        Read-Tenant 'Checking the tenant before the change...'
        $before = @{}
        $advanced = @{}; $preview = @{}
        foreach ($setting in $wanted) {
            $key = "$($setting.Area)|$($setting.Name)"
            $current = $script:State.Values[$key]
            if ($current -isnot [bool] -or $current -eq $setting.Value) { continue }    # already as wanted, or no longer settable
            $before[$key] = $current
            if ($setting.Area -eq 'AdvancedFeatures') { $advanced[$setting.Name] = [bool]$setting.Value } else { $preview[$setting.Name] = [bool]$setting.Value }
        }
        if ($before.Count -eq 0) { Show-Comparison; Show-Message 'The selected settings already match the blueprint; nothing was changed.' 'Apply Blueprint' | Out-Null; return }

        $result = Invoke-Worker -Status "Applying $($before.Count) setting(s)..." -Script $script:WorkerApply -Arguments @($advanced, $preview)
        $problems = @($result.Output | Where-Object { $_ }) + @($result.Errors)
        Read-Tenant 'Reading the tenant again to verify the change...'

        $changes = foreach ($setting in $wanted) {
            $key = "$($setting.Area)|$($setting.Name)"
            if (-not $before.ContainsKey($key)) { continue }
            $after = $script:State.Values[$key]
            [PSCustomObject]@{ Area = $setting.Area; Name = $setting.Name; Before = $before[$key]; Wanted = $setting.Value; After = $after; Succeeded = ($after -is [bool] -and $after -eq $setting.Value) }
        }
        $script:LastApply = [PSCustomObject]@{ At = Get-Date; UserName = $script:Connection.UserName; Changes = @($changes); Errors = @($problems | Select-Object -Unique) }
        $results = @{}; foreach ($change in $changes) { $results["$($change.Area)|$($change.Name)"] = $change.Succeeded }
        Show-Comparison -Results $results

        $ok = @($changes | Where-Object Succeeded).Count; $failed = @($changes).Count - $ok
        $txtApplyInfo.Text = "$ok setting(s) applied" + $(if ($failed) { ", $failed not applied" } else { '' }) + ". Save the report for the customer file."
        $txtStatus.Text = "$ok setting(s) applied."
        if ($failed -or $problems.Count) {
            $text = "$ok setting(s) were applied, $failed were not.`n`nThe grid shows which ones still differ."
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n" + ((@($problems | Select-Object -Unique -First 6)) -join "`n") }
            Show-Message $text 'Apply Blueprint' 'Warning' | Out-Null
        } else { Show-Message "All $ok setting(s) were applied and verified." 'Apply Blueprint' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Apply Blueprint' 'Error' | Out-Null } }
})

$btnReport.Add_Click({
    try {
        if (-not $script:State -or -not $script:Baseline) { throw 'Read the tenant first.' }
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'HTML report (*.html)|*.html'
        $dialog.FileName = "Defender-Baseline-Report_$($script:State.TenantId)_$(Get-Date -Format 'yyyyMMdd_HHmm').html"
        if (-not $dialog.ShowDialog($Form)) { return }
        [IO.File]::WriteAllText($dialog.FileName, (New-ReportHtml $script:Baseline $script:State $script:LastApply), (New-Object Text.UTF8Encoding($true)))
        $txtStatus.Text = "Report saved: $($dialog.FileName)"
        Start-Process $dialog.FileName
    }
    catch { Show-Message "$($_.Exception.Message)" 'Report' 'Error' | Out-Null }
})

# The settable settings of a tenant as blueprint JSON (used to turn a well-configured tenant into a blueprint)
function ConvertTo-BaselineJson {
    param($State, [string]$Name)
    $settings = foreach ($area in 'AdvancedFeatures', 'PreviewFeatures') {
        foreach ($settingName in $script:KnownSettings[$area]) {
            if ($area -eq 'PreviewFeatures' -and $settingName -eq 'Mde') { continue }    # same setting as AdvancedFeatures|PreviewFeatures
            $value = $State.Values["$area|$settingName"]
            if ($value -is [bool]) { [ordered]@{ area = $area; name = $settingName; value = $value; reason = '' } }
        }
    }
    return ([ordered]@{ name = $Name; version = '1.0'; description = "Read from tenant $($State.TenantId) on $($State.ReadAt.ToString('yyyy-MM-dd')). Review every value and add the reasons."; settings = @($settings) } | ConvertTo-Json -Depth 5)
}

$btnSaveAsBaseline.Add_Click({
    try {
        if (-not $script:State) { throw 'Read the tenant first.' }
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'Blueprint files (*.json)|*.json'
        $dialog.FileName = "blueprint-from-$($script:State.TenantId).json"
        if ($script:Baseline) { $dialog.InitialDirectory = Split-Path -Parent $script:Baseline.Path }
        if (-not $dialog.ShowDialog($Form)) { return }
        [IO.File]::WriteAllText($dialog.FileName, (ConvertTo-BaselineJson $script:State ([IO.Path]::GetFileNameWithoutExtension($dialog.FileName))), (New-Object Text.UTF8Encoding($false)))
        $txtStatus.Text = "Blueprint saved: $($dialog.FileName)"
    }
    catch { Show-Message "$($_.Exception.Message)" 'Save Tenant as Blueprint' 'Error' | Out-Null }
})

# ==================== DEFENDER PORTAL: SEPARATE SETTINGS PAGES ====================
# Preview Features, Device Groups, Device Tags and MDI Action Account. Every worker script starts with a tenant check
# in the same call as the read or write, so nothing is written when the session no longer belongs to the tenant on screen.
$script:WorkerTenantGuard = @'
function Assert-ToolTenant([string]$Expected) {
    $context = Get-XdrTenantContext -Force -ErrorAction Stop
    $auth = @($context | Where-Object { $_ -and $_ -isnot [string] -and $_.PSObject.Properties['AuthInfo'] } | ForEach-Object { $_.AuthInfo })[0]
    $tid = if ($auth -and $auth.TenantId) { "$($auth.TenantId)" } else {
        $module = (Get-Command Get-XdrTenantContext -ErrorAction SilentlyContinue).Module
        try { & $module { if ($script:headers -and $script:headers['x-tid']) { "$($script:headers['x-tid'])" } else { '' } } } catch { '' }
    }
    if ($Expected -and $tid -and $tid -ne $Expected) { throw "TENANT-MISMATCH|$tid" }
}
'@

# Runs a portal action in the worker. $Params are the script's own parameters (after the expected tenant).
# Returns the worker result; drops the connection when the session turned out to belong to another tenant.
function Invoke-PortalAction {
    param([string]$Status, [string]$Params = '', [string]$Body, [object[]]$Arguments = @())
    if (-not $script:Connection) { throw 'Connect to a tenant on the Defender Sign-in page first.' }
    $paramList = if ($Params) { "`$ExpectedTenant, $Params" } else { '$ExpectedTenant' }
    $workerScript = "param($paramList)`n$($script:WorkerTenantGuard)`nAssert-ToolTenant `$ExpectedTenant`n$Body"
    $result = $null; $failure = ''
    try { $result = Invoke-Worker -Status $Status -Script $workerScript -Arguments (@($script:Connection.TenantId) + $Arguments) }
    catch { $failure = "$($_.Exception.Message)" }
    $mismatch = [regex]::Match("$failure $(if ($result) { @($result.Errors) -join ' ' })", 'TENANT-MISMATCH\|(\S+)')
    if ($mismatch.Success) {
        $expected = $script:Connection.TenantId
        Reset-Worker; $script:Connection = $null; Clear-TenantData; Update-ConnectionStatus
        throw "The session now belongs to tenant $($mismatch.Groups[1].Value), not $expected. Nothing was changed and the connection was dropped. Connect again."
    }
    if ($failure) { throw $failure }
    return $result
}

# The output item of a given kind; when it is missing, the worker failed and its messages explain why
function Get-WorkerItem {
    param($Result, [string]$Kind, [string]$What)
    $item = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq $Kind })[-1]
    if (-not $item) {
        $messages = @($Result.Errors | Select-Object -First 4)
        throw "$What failed." + $(if ($messages.Count) { "`n`nMessage from the portal:`n - " + ($messages -join "`n - ") } else { '' })
    }
    return $item
}

# The value of the first property that exists on an object of unknown shape
function Get-FirstProperty {
    param($Object, [string[]]$Names)
    foreach ($name in $Names) { $property = $Object.PSObject.Properties[$name]; if ($property -and $null -ne $property.Value -and "$($property.Value)" -ne '') { return $property.Value } }
    return $null
}

function ConvertFrom-JsonArray { param([string]$Json) if (-not $Json) { return @() }; return @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ }) }

# Forgets what these pages read (another tenant, or disconnected)
function Clear-SettingsPages {
    foreach ($label in $lblPreviewXdrAndMdi, $lblPreviewMde, $lblPreviewMda, $lblMdiMode, $lblMdiAccounts) { if ($label) { Set-Value $label '-' 'Muted' } }
    foreach ($combo in $cmbPreviewXdrAndMdi, $cmbPreviewMde, $cmbPreviewMda) { if ($combo) { $combo.SelectedIndex = 0 } }
    if ($btnPreviewApply) { $btnPreviewApply.IsEnabled = $false; $txtPreviewInfo.Text = 'Read the current state first.' }
    $script:PreviewState = $null
    $script:GroupsWork = $null
    if ($dgGroups) { $dgGroups.ItemsSource = $null; $txtGroupsInfo.Text = 'Connect to a tenant, then read its device groups.'; Update-GroupsButtons }
    $script:TagDevices = @()
    if ($dgTags) { $dgTags.ItemsSource = $null; $txtTagsInfo.Text = 'Connect to a tenant, then find devices.'; $txtTagsTenant.Text = '-'; $btnTagsApply.IsEnabled = $false; $btnTagsReadSelected.IsEnabled = $false }
    $script:MdiState = $null
    if ($dgMdiAccounts) {
        $dgMdiAccounts.ItemsSource = $null; $dgMdiAccounts.Visibility = 'Collapsed'
        foreach ($radio in $rbMdiLocalSystem, $rbMdiDedicated) { $radio.IsChecked = $false; $radio.IsEnabled = $false }
        $btnMdiApply.IsEnabled = $false; $txtMdiInfo.Text = 'Read the current setting first.'
    }
    foreach ($clear in 'Clear-MdeScopePage', 'Clear-TagRulesPage', 'Clear-MdiSensorsPage', 'Clear-MdiFeaturesPage', 'Clear-MdiDirectoryPage', 'Clear-MdoUserTagsPage', 'Clear-MdoAutomationPage', 'Clear-MdaOverviewPage', 'Clear-MdaRangesPage', 'Clear-BaselinesPage', 'Clear-CustomerPage') { if (Get-Command $clear -ErrorAction SilentlyContinue) { & $clear } }
}

# ---------- Preview features ----------
$script:PreviewState = $null
$script:PreviewRows = [ordered]@{
    XdrAndMdi = @{ Label = 'lblPreviewXdrAndMdi'; Combo = 'cmbPreviewXdrAndMdi'; Name = 'Defender XDR and Defender for Identity' }
    Mde       = @{ Label = 'lblPreviewMde';       Combo = 'cmbPreviewMde';       Name = 'Defender for Endpoint' }
    Mda       = @{ Label = 'lblPreviewMda';       Combo = 'cmbPreviewMda';       Name = 'Defender for Cloud Apps' }
}
function ConvertTo-PreviewValue { param($Text) switch ("$Text") { 'Enabled' { $true } 'Disabled' { $false } default { $null } } }

function Read-PreviewFeatures {
    $result = Invoke-PortalAction -Status 'Reading the preview features...' -Body @'
$p = Get-XdrConfigurationPreviewFeatures -Force -ErrorAction Stop
[PSCustomObject]@{ Kind = 'Preview'; XdrAndMdi = "$($p['XDR+MDI'])"; Mde = "$($p['MDE'])"; Mda = "$($p['MDA'])" }
'@
    $item = Get-WorkerItem $result 'Preview' 'Reading the preview features'
    $script:PreviewState = @{ XdrAndMdi = ConvertTo-PreviewValue $item.XdrAndMdi; Mde = ConvertTo-PreviewValue $item.Mde; Mda = ConvertTo-PreviewValue $item.Mda; Raw = $item }
    foreach ($key in $script:PreviewRows.Keys) {
        $label = Get-Variable -Name $script:PreviewRows[$key].Label -ValueOnly
        $value = $script:PreviewState[$key]
        if ($null -eq $value) { Set-Value $label "Unknown ($($item.$key))" 'Warn' } elseif ($value) { Set-Value $label 'On' 'Good' } else { Set-Value $label 'Off' 'Neutral' }
        (Get-Variable -Name $script:PreviewRows[$key].Combo -ValueOnly).SelectedIndex = 0
    }
    $btnPreviewApply.IsEnabled = $true
    $txtPreviewInfo.Text = "Read at $((Get-Date).ToString('HH:mm:ss')). Choose a change, then apply."
}

$btnPreviewRead.Add_Click({
    try { Read-PreviewFeatures }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Preview Features' 'Error' | Out-Null } }
})

$btnPreviewApply.Add_Click({
    try {
        if (-not $script:PreviewState) { throw 'Read the current state first.' }
        $wanted = [ordered]@{}
        foreach ($key in $script:PreviewRows.Keys) {
            $tag = "$((Get-Variable -Name $script:PreviewRows[$key].Combo -ValueOnly).SelectedItem.Tag)"
            if ($tag) { $wanted[$key] = ($tag -eq 'true') }
        }
        if ($wanted.Count -eq 0) { throw 'Choose Turn on or Turn off for at least one workload.' }
        $changes = [ordered]@{}
        foreach ($key in $wanted.Keys) { if ($script:PreviewState[$key] -ne $wanted[$key]) { $changes[$key] = $wanted[$key] } }
        if ($changes.Count -eq 0) { Show-Message 'The chosen values are already set; nothing was changed.' 'Preview Features' | Out-Null; return }
        $lines = @($changes.Keys | ForEach-Object { " - $($script:PreviewRows[$_].Name): $(if ($changes[$_]) { 'turn on' } else { 'turn off' })" })
        $question = "Change the preview features of this tenant?`n`nTenant: $($script:Connection.TenantId)`n`n" + ($lines -join "`n") + "`n`nThe change applies to every user of the tenant."
        if ((Show-Message $question 'Preview Features' 'Warning' 'YesNo') -ne 'Yes') { return }

        $result = Invoke-PortalAction -Status 'Changing the preview features...' -Params '$Changes' -Arguments @(, $changes) -Body @'
$map = @{ XdrAndMdi = 'EnableXdrAndMdi'; Mde = 'EnableMde'; Mda = 'EnableMda' }
$p = @{}; foreach ($key in $Changes.Keys) { $p[$map[$key]] = [bool]$Changes[$key] }
$e = @()
$null = Set-XdrConfigurationPreviewFeatures @p -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'PreviewSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
        $problems = @(@($result.Errors) + @(@($result.Output | Where-Object { $_.Kind -eq 'PreviewSet' }).Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-PreviewFeatures
        $failed = @($changes.Keys | Where-Object { $script:PreviewState[$_] -ne $changes[$_] })
        if ($failed.Count -or $problems.Count) {
            $text = "$($changes.Count - $failed.Count) of $($changes.Count) change(s) applied."
            if ($failed.Count) { $text += "`n`nNot applied: " + (($failed | ForEach-Object { $script:PreviewRows[$_].Name }) -join ', ') }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'Preview Features' 'Warning' | Out-Null
        } else {
            $txtPreviewInfo.Text = "$($changes.Count) change(s) applied and verified at $((Get-Date).ToString('HH:mm:ss'))."
            Show-Message "$($changes.Count) change(s) applied and verified." 'Preview Features' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Preview Features' 'Error' | Out-Null } }
})

# ---------- Device groups ----------
# The portal keeps all groups in one list and Set-XdrEndpointDeviceRbacGroup replaces that whole list. So the groups are
# read as JSON, changed in a working copy that keeps every field the portal returned, and only saved when the tenant
# still has exactly the list that was read.
$script:GroupsWork = $null    # @{ OriginalJson; Items = ArrayList of @{ Obj; State }; Deleted; HasUngroupedFlag }

function Test-UngroupedGroup {
    param($Item)
    if ($script:GroupsWork.HasUngroupedFlag) { return [bool](Get-FirstProperty $Item.Obj @('IsUnassignedMachineGroup')) }
    return ($Item -eq $script:GroupsWork.Items[$script:GroupsWork.Items.Count - 1])
}

function Get-GroupRow {
    param($Item)
    $obj = $Item.Obj
    $rules = $obj.PSObject.Properties['GroupRules']
    $assignments = @(Get-FirstProperty $obj @('MachineGroupAssignments', 'AadGroups', 'Assignments'))
    $assignmentNames = @($assignments | Where-Object { $_ } | ForEach-Object { $name = Get-FirstProperty $_ @('AadGroupName', 'DisplayName', 'Name', 'GroupName'); if ($name) { $name } else { Get-FirstProperty $_ @('AadGroupId', 'GroupId', 'Id') } })
    $level = Get-FirstProperty $obj @('AutoRemediationLevel', 'RemediationLevel')
    [PSCustomObject]@{
        Priority    = $(if (Test-UngroupedGroup $Item) { 'Last' } else { "$(Get-FirstProperty $obj @('Priority'))" })
        Name        = "$(Get-FirstProperty $obj @('Name', 'name'))"
        Description = "$(Get-FirstProperty $obj @('Description', 'description'))"
        Remediation = $(if ($null -eq $level) { '-' } elseif ($script:GroupLevels -and $script:GroupLevels.ContainsKey([int]$level)) { $script:GroupLevels[[int]$level] } else { "Level $level" })
        Rules       = $(if ($rules) { "$(@($rules.Value | Where-Object { $_ -and "$(Get-FirstProperty $_ @('PropertyValue'))" -notin '', '[]' }).Count)" } else { '-' })    # the portal also stores empty rules
        Access      = $(if ($assignmentNames.Count) { $assignmentNames -join ', ' } else { '-' })
        Status      = $(if (Test-UngroupedGroup $Item) { 'Default (fixed)' } else { $Item.State })
        Item        = $Item
    }
}

function Update-GroupsButtons {
    $work = $script:GroupsWork
    $has = [bool]$work
    $selected = if ($has -and $dgGroups.SelectedItem) { $dgGroups.SelectedItem.Item } else { $null }
    $custom = if ($has) { @($work.Items | Where-Object { -not (Test-UngroupedGroup $_) }) } else { @() }
    $editable = $selected -and -not (Test-UngroupedGroup $selected)
    $index = if ($editable) { [array]::IndexOf(@($custom), $selected) } else { -1 }
    $hasPriority = $editable -and $selected.Obj.PSObject.Properties['Priority']
    $btnGroupsEdit.IsEnabled = [bool]$editable
    $btnGroupsDuplicate.IsEnabled = [bool]$editable
    $btnGroupsDelete.IsEnabled = [bool]$editable
    $btnGroupsUp.IsEnabled = [bool]($hasPriority -and $index -gt 0)
    $btnGroupsDown.IsEnabled = [bool]($hasPriority -and $index -ge 0 -and $index -lt $custom.Count - 1)
    $btnGroupsExport.IsEnabled = $has
    $btnGroupsImport.IsEnabled = $has
    $btnGroupsNew.IsEnabled = $has
    $pending = if ($has) { @($work.Items | Where-Object { $_.State -ne 'Unchanged' }).Count + $work.Deleted } else { 0 }
    $btnGroupsSave.IsEnabled = ($pending -gt 0)
    $btnGroupsDiscard.IsEnabled = ($pending -gt 0)
    $txtGroupsPending.Text = if ($pending) { "$pending change(s) not saved yet." } else { '' }
}

function Show-Groups {
    param($Select)
    $rows = @($script:GroupsWork.Items | ForEach-Object { Get-GroupRow $_ })
    $dgGroups.ItemsSource = $rows
    if ($Select) { $dgGroups.SelectedItem = @($rows | Where-Object { $_.Item -eq $Select })[0] }
    Update-GroupsButtons
}

function Read-DeviceGroups {
    $result = Invoke-PortalAction -Status 'Reading the device groups...' -Body @'
$groups = @(Get-XdrEndpointDeviceRbacGroup -Force -ErrorAction Stop | Where-Object { $null -ne $_ })
[PSCustomObject]@{ Kind = 'Groups'; Json = (ConvertTo-Json -InputObject @($groups) -Depth 20 -Compress) }
'@
    $item = Get-WorkerItem $result 'Groups' 'Reading the device groups'
    $objects = @(ConvertFrom-JsonArray $item.Json)
    $hasFlag = [bool](@($objects | Where-Object { $_.PSObject.Properties['IsUnassignedMachineGroup'] }).Count)
    $sorted = @($objects | Sort-Object @{ Expression = { if ($hasFlag -and $_.IsUnassignedMachineGroup) { 1 } else { 0 } } }, @{ Expression = { [double](Get-FirstProperty $_ @('Priority')) } })
    $items = New-Object System.Collections.ArrayList
    foreach ($obj in $sorted) { [void]$items.Add(@{ Obj = $obj; State = 'Unchanged' }) }
    $script:GroupsWork = @{ OriginalJson = $item.Json; Items = $items; Deleted = 0; HasUngroupedFlag = $hasFlag; ReadAt = Get-Date }
    $txtGroupsInfo.Text = "$($items.Count) device group(s) in tenant $($script:Connection.TenantId), read at $((Get-Date).ToString('HH:mm:ss'))."
    Show-Groups
}

function Test-GroupsPending { return ($script:GroupsWork -and ((@($script:GroupsWork.Items | Where-Object { $_.State -ne 'Unchanged' }).Count + $script:GroupsWork.Deleted) -gt 0)) }

# A deep copy that keeps every field (JSON round trip)
function Copy-GroupObject { param($Obj) return (ConvertTo-Json -InputObject $Obj -Depth 20 | ConvertFrom-Json) }

# Opens a JSON editor for one group. Returns the edited object, or $null when cancelled.
function Show-JsonEditor {
    param([string]$Title, $Obj, [string]$Hint)
    $window = New-Object System.Windows.Window -Property @{ Title = $Title; Width = 760; Height = 600; WindowStartupLocation = 'CenterOwner'; Owner = $Form; Background = '#F3F4F6' }
    $dock = New-Object System.Windows.Controls.DockPanel -Property @{ Margin = (New-Object System.Windows.Thickness(12)) }
    $note = New-Object System.Windows.Controls.TextBlock -Property @{ Text = $Hint; TextWrapping = 'Wrap'; Margin = (New-Object System.Windows.Thickness(0, 0, 0, 8)); FontFamily = 'Segoe UI'; Foreground = '#5B6472' }
    [System.Windows.Controls.DockPanel]::SetDock($note, 'Top')
    $buttons = New-Object System.Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; HorizontalAlignment = 'Right'; Margin = (New-Object System.Windows.Thickness(0, 8, 0, 0)) }
    [System.Windows.Controls.DockPanel]::SetDock($buttons, 'Bottom')
    $ok = New-Object System.Windows.Controls.Button -Property @{ Content = 'OK'; Width = 110; Margin = (New-Object System.Windows.Thickness(0, 0, 8, 0)); Padding = (New-Object System.Windows.Thickness(10, 5, 10, 5)); IsDefault = $false }
    $cancel = New-Object System.Windows.Controls.Button -Property @{ Content = 'Cancel'; Width = 110; Padding = (New-Object System.Windows.Thickness(10, 5, 10, 5)); IsCancel = $true }
    [void]$buttons.Children.Add($ok); [void]$buttons.Children.Add($cancel)
    $box = New-Object System.Windows.Controls.TextBox -Property @{ Text = (ConvertTo-Json -InputObject $Obj -Depth 20); AcceptsReturn = $true; AcceptsTab = $true; FontFamily = 'Consolas'; FontSize = 12; VerticalScrollBarVisibility = 'Auto'; HorizontalScrollBarVisibility = 'Auto'; TextWrapping = 'NoWrap' }
    foreach ($element in $note, $buttons, $box) { [void]$dock.Children.Add($element) }
    $window.Content = $dock
    $window.Tag = @{ Result = $null; Box = $box }
    $ok.Add_Click({
        param($src, $e)
        $win = [System.Windows.Window]::GetWindow($src)
        try {
            $parsed = ConvertFrom-Json -InputObject $win.Tag.Box.Text -ErrorAction Stop
            if ($parsed -is [array] -or $parsed -isnot [System.Management.Automation.PSCustomObject]) { throw 'The text must be one JSON object: { ... }.' }
            $win.Tag.Result = $parsed; $win.DialogResult = $true
        } catch { [System.Windows.MessageBox]::Show($win, "The JSON is not valid:`n`n$($_.Exception.Message)", 'Device Groups', 'OK', 'Error') | Out-Null }
    })
    [void]$window.ShowDialog()
    return $window.Tag.Result
}

# Makes a group new, so the portal creates it: the identifiers of the old group are removed and, as the portal sends a new
# group (recorded), MachineGroupId is -1
function Remove-GroupIdentity {
    param($Obj)
    foreach ($name in @($Obj.PSObject.Properties.Name)) { if ($name -in 'MachineGroupId', 'Id', 'id', 'LastUpdated', 'LastUpdatedBy') { $Obj.PSObject.Properties.Remove($name) } }
    $Obj | Add-Member -NotePropertyName MachineGroupId -NotePropertyValue -1 -Force
    if ($Obj.PSObject.Properties['IsUnassignedMachineGroup']) { $Obj.IsUnassignedMachineGroup = $false }
}

function Get-NextGroupPriority {
    $values = @($script:GroupsWork.Items | Where-Object { -not (Test-UngroupedGroup $_) } | ForEach-Object { Get-FirstProperty $_.Obj @('Priority') } | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
    # Measure-Object returns a double: the portal refuses a Priority of 3.0, so it is made a whole number
    if ($values.Count) { return [int](($values | Measure-Object -Maximum).Maximum + 1) } else { return 0 }
}

# Adds a group before the ungrouped one
function Add-GroupItem {
    param($Obj)
    if ($Obj.PSObject.Properties['Priority']) { $Obj.Priority = Get-NextGroupPriority } else { $Obj | Add-Member -NotePropertyName Priority -NotePropertyValue (Get-NextGroupPriority) }
    $item = @{ Obj = $Obj; State = 'New' }
    $last = $script:GroupsWork.Items.Count - 1
    $ungroupedAtEnd = $last -ge 0 -and (Test-UngroupedGroup $script:GroupsWork.Items[$last])
    if ($ungroupedAtEnd) { $script:GroupsWork.Items.Insert($last, $item) } else { [void]$script:GroupsWork.Items.Add($item) }
    return $item
}

$dgGroups.Add_SelectionChanged({ Update-GroupsButtons })

$btnGroupsRead.Add_Click({
    try {
        if ((Test-GroupsPending) -and (Show-Message 'You have changes that are not saved. Read the groups again and discard them?' 'Device Groups' 'Question' 'YesNo') -ne 'Yes') { return }
        Read-DeviceGroups
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null } }
})

$btnGroupsDiscard.Add_Click({
    try { if ((Show-Message 'Discard all changes that are not saved?' 'Device Groups' 'Question' 'YesNo') -eq 'Yes') { Read-DeviceGroups } }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null } }
})

# Moves the selected group one place up or down by swapping priorities with its neighbour
function Move-SelectedGroup {
    param([int]$Direction)
    $selected = $dgGroups.SelectedItem.Item
    $custom = @($script:GroupsWork.Items | Where-Object { -not (Test-UngroupedGroup $_) })
    $index = [array]::IndexOf($custom, $selected); $other = $custom[$index + $Direction]
    $priority = $selected.Obj.Priority; $selected.Obj.Priority = $other.Obj.Priority; $other.Obj.Priority = $priority
    $a = $script:GroupsWork.Items.IndexOf($selected); $b = $script:GroupsWork.Items.IndexOf($other)
    $script:GroupsWork.Items[$a] = $other; $script:GroupsWork.Items[$b] = $selected
    foreach ($item in $selected, $other) { if ($item.State -eq 'Unchanged') { $item.State = 'Changed' } }
    Show-Groups -Select $selected
}
$btnGroupsUp.Add_Click({ Move-SelectedGroup -1 })
$btnGroupsDown.Add_Click({ Move-SelectedGroup 1 })

$btnGroupsEdit.Add_Click({
    try {
        $item = $dgGroups.SelectedItem.Item
        $edited = Show-JsonEditor -Title "Edit device group" -Obj $item.Obj -Hint 'Change the fields you need and click OK. Every field is sent back to the portal as it is here, so only change what you understand. The priority is set with Move Up and Move Down, and the group identifier cannot be changed.'
        if (-not $edited) { return }
        foreach ($name in 'MachineGroupId', 'Priority') {
            $original = $item.Obj.PSObject.Properties[$name]
            if ($original) { if ($edited.PSObject.Properties[$name]) { $edited.$name = $original.Value } else { $edited | Add-Member -NotePropertyName $name -NotePropertyValue $original.Value } }
        }
        if ($item.Obj.PSObject.Properties['Name'] -and -not "$($edited.Name)".Trim()) { throw 'The group needs a name.' }
        if ((ConvertTo-Json -InputObject $edited -Depth 20 -Compress) -eq (ConvertTo-Json -InputObject $item.Obj -Depth 20 -Compress)) { return }
        $item.Obj = $edited
        if ($item.State -eq 'Unchanged') { $item.State = 'Changed' }
        Show-Groups -Select $item
    }
    catch { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
})

# ---------- New group (form) ----------
# Recorded from the portal (Settings > Endpoints > Device groups > Add device group): the whole list is sent with PUT
# rbacManagementApi/rbac/machine_groups (the same request as Set-XdrEndpointDeviceRbacGroup); a new group has
# MachineGroupId -1 and always all four rules, unused ones empty. Property: 0 Name, 1 Domain, 2 Tag, 3 OS.
# OperatorType: 0 contains, 1 starts with, 2 ends with, 4 is one of (OS, value = a JSON list as text).
# AutoRemediationLevel, in the order of the portal's list: 1 No automated response, 2 Semi - any remediation,
# 6 Semi - core folders, 7 Semi - non-temp folders, 3 Full - remediate threats automatically.
# plain hashtables: an [ordered] dictionary with number keys looks [n] up by position, not by key
$script:GroupLevels = @{
    3 = 'Full - remediate threats automatically'
    7 = 'Semi - require approval for non-temp folders remediation'
    6 = 'Semi - require approval for core folders remediation'
    2 = 'Semi - require approval for any remediation'
    1 = 'No automated response'
}
$script:GroupLevelOrder = @(3, 7, 6, 2, 1)
$script:GroupTextOps = @{ 0 = 'contains'; 1 = 'starts with'; 2 = 'ends with' }

# The group object as the portal sends a new group
function New-DeviceGroupObject {
    param([string]$Name, [string]$Description, [int]$Level, [hashtable]$Rules, [string[]]$OS)
    $ruleList = @(foreach ($p in 0, 1, 2) { $r = $Rules[$p]; [PSCustomObject][ordered]@{ OperatorType = $(if ($r) { [int]$r.Op } else { 0 }); Property = $p; PropertyValue = $(if ($r) { "$($r.Value)" } else { '' }) } })
    $ruleList += [PSCustomObject][ordered]@{ OperatorType = 4; Property = 3; PropertyValue = (ConvertTo-Json -InputObject @($OS) -Compress) }
    # built directly (not through JSON), so LastUpdated stays the text the portal sends
    return [PSCustomObject][ordered]@{ MachineGroupId = -1; Name = $Name; Description = $Description; AutoRemediationLevel = $Level; Priority = 0; IsUnassignedMachineGroup = $false; MachineCount = 0
        LastUpdated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); GroupRules = @($ruleList); MachineGroupAssignments = @(); OldMachineGroupId = $null }
}

# The form; returns @{ Name; Description; Level; Rules; OS } or $null when cancelled
function Show-NewGroupDialog {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="New device group" Width="640" SizeToContent="Height" WindowStartupLocation="CenterOwner" ResizeMode="NoResize" Background="#F3F4F6" FontFamily="Segoe UI">
  <StackPanel Margin="14">
    <TextBlock TextWrapping="Wrap" Foreground="#5B6472" Margin="0,0,0,10" Text="The group is added just above Ungrouped devices (use Move Up to rank it higher) and only saved with Save to Tenant. A device joins the first group, by rank, whose rules it matches; all filled-in rules must match. User access (Entra ID groups) is added in the portal afterwards."/>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="130"/><ColumnDefinition Width="140"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/></Grid.RowDefinitions>
      <Label Grid.Row="0" Content="Name:"/><TextBox Grid.Row="0" Grid.Column="1" Grid.ColumnSpan="2" Name="txtName" Margin="0,3" Padding="4,3"/>
      <Label Grid.Row="1" Content="Description:"/><TextBox Grid.Row="1" Grid.Column="1" Grid.ColumnSpan="2" Name="txtDescription" Margin="0,3" Padding="4,3"/>
      <Label Grid.Row="2" Content="Automation level:"/><ComboBox Grid.Row="2" Grid.Column="1" Grid.ColumnSpan="2" Name="cmbLevel" Margin="0,3"/>
      <Label Grid.Row="3" Grid.ColumnSpan="3" Content="Devices: fill in one or more rules" FontWeight="SemiBold" Margin="0,8,0,0"/>
      <Label Grid.Row="4" Content="Name"/><ComboBox Grid.Row="4" Grid.Column="1" Name="cmbOp0" Margin="0,3,6,3"/><TextBox Grid.Row="4" Grid.Column="2" Name="txtValue0" Margin="0,3" Padding="4,3"/>
      <Label Grid.Row="5" Content="Domain"/><ComboBox Grid.Row="5" Grid.Column="1" Name="cmbOp1" Margin="0,3,6,3"/><TextBox Grid.Row="5" Grid.Column="2" Name="txtValue1" Margin="0,3" Padding="4,3"/>
      <Label Grid.Row="6" Content="Tag"/><ComboBox Grid.Row="6" Grid.Column="1" Name="cmbOp2" Margin="0,3,6,3"/><TextBox Grid.Row="6" Grid.Column="2" Name="txtValue2" Margin="0,3" Padding="4,3"/>
      <Label Grid.Row="7" Content="OS"/><Label Grid.Row="7" Grid.Column="1" Content="is one of"/><TextBox Grid.Row="7" Grid.Column="2" Name="txtOs" Margin="0,3" Padding="4,3" ToolTip="The portal's OS names, separated by commas, for example Windows11, WindowsServer2022"/>
    </Grid>
    <TextBlock TextWrapping="Wrap" Foreground="#5B6472" Margin="0,4,0,0" Text="OS: the names the portal uses, separated by commas (for example Windows11, WindowsServer2022). Leave a rule empty to not use it."/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
      <Button Name="btnOk" Content="Add Group" Width="110" Margin="0,0,8,0" Padding="8,4" IsDefault="True"/>
      <Button Content="Cancel" Width="110" Padding="8,4" IsCancel="True"/>
    </StackPanel>
  </StackPanel>
</Window>
'@
    $window = [Windows.Markup.XamlReader]::Parse($xaml)
    $window.Owner = $Form
    $find = { param($n) $window.FindName($n) }
    foreach ($code in $script:GroupLevelOrder) { $i = New-Object System.Windows.Controls.ComboBoxItem; $i.Content = $script:GroupLevels[$code]; $i.Tag = $code; [void](& $find 'cmbLevel').Items.Add($i) }
    (& $find 'cmbLevel').SelectedIndex = 0
    foreach ($p in 0, 1, 2) { $combo = & $find "cmbOp$p"; foreach ($code in 0, 1, 2) { $i = New-Object System.Windows.Controls.ComboBoxItem; $i.Content = $script:GroupTextOps[$code]; $i.Tag = $code; [void]$combo.Items.Add($i) }; $combo.SelectedIndex = 0 }
    $window.Tag = @{ Result = $null }
    (& $find 'btnOk').Add_Click({
        param($src, $e)
        $win = [System.Windows.Window]::GetWindow($src)
        try {
            $name = $win.FindName('txtName').Text.Trim()
            if (-not $name) { throw 'Enter a name for the group.' }
            if ($name.Length -gt 100) { throw 'The name can have at most 100 characters.' }
            if (@($script:GroupsWork.Items | Where-Object { "$($_.Obj.Name)" -ieq $name }).Count) { throw "A group named '$name' already exists." }
            $rules = @{}
            foreach ($p in 0, 1, 2) { $value = $win.FindName("txtValue$p").Text.Trim(); if ($value) { $rules[$p] = @{ Op = [int]$win.FindName("cmbOp$p").SelectedItem.Tag; Value = $value } } }
            $os = @($win.FindName('txtOs').Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
            $bad = @($os | Where-Object { $_ -notmatch '^[A-Za-z0-9]+$' })
            if ($bad.Count) { throw "Not an OS name as the portal writes it (letters and digits only): $($bad -join ', ')" }
            if (-not $rules.Count -and -not $os.Count) { throw 'Fill in at least one rule. A group without rules would take every device that no higher group has.' }
            $win.Tag.Result = @{ Name = $name; Description = $win.FindName('txtDescription').Text.Trim(); Level = [int]$win.FindName('cmbLevel').SelectedItem.Tag; Rules = $rules; OS = [string[]]$os }
            $win.DialogResult = $true
        } catch { [System.Windows.MessageBox]::Show($win, "$($_.Exception.Message)", 'New device group', 'OK', 'Warning') | Out-Null }
    })
    [void]$window.ShowDialog()
    return $window.Tag.Result
}

$btnGroupsNew.Add_Click({
    try {
        if (-not $script:GroupsWork) { throw 'Read the device groups first.' }
        $form = Show-NewGroupDialog
        if (-not $form) { return }
        $obj = New-DeviceGroupObject -Name $form.Name -Description $form.Description -Level $form.Level -Rules $form.Rules -OS $form.OS
        Show-Groups -Select (Add-GroupItem $obj)
        $txtStatus.Text = "Group '$($form.Name)' added to the list. Click Save to Tenant to create it."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
})

$btnGroupsDuplicate.Add_Click({
    try {
        $copy = Copy-GroupObject $dgGroups.SelectedItem.Item.Obj
        Remove-GroupIdentity $copy
        if ($copy.PSObject.Properties['Name']) { $copy.Name = "Copy of $($copy.Name)" }
        $edited = Show-JsonEditor -Title 'New device group' -Obj $copy -Hint 'This is a copy of the selected group. Give it a new name and change the rules or access as needed, then click OK. The group is added just above Ungrouped devices; use Move Up to change its priority.'
        if (-not $edited) { return }
        if ($edited.PSObject.Properties['Name']) {
            if (-not "$($edited.Name)".Trim()) { throw 'The group needs a name.' }
            if (@($script:GroupsWork.Items | Where-Object { "$($_.Obj.Name)" -eq "$($edited.Name)" }).Count) { throw "A group named '$($edited.Name)' already exists." }
        }
        Remove-GroupIdentity $edited
        Show-Groups -Select (Add-GroupItem $edited)
    }
    catch { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
})

$btnGroupsDelete.Add_Click({
    $item = $dgGroups.SelectedItem.Item
    if ($script:GroupsWork.Items.Count -le 2) { Show-Message 'The tenant must keep at least one group besides Ungrouped devices, so this group cannot be deleted here.' 'Device Groups' 'Warning' | Out-Null; return }
    if ((Show-Message "Delete the group '$($item.Obj.Name)'?`n`nIts devices move to the next matching group or to Ungrouped devices once you save. Nothing changes in the tenant until you click Save to Tenant." 'Device Groups' 'Question' 'YesNo') -ne 'Yes') { return }
    $script:GroupsWork.Items.Remove($item)
    if ($item.State -ne 'New') { $script:GroupsWork.Deleted++ }
    Show-Groups
})

$btnGroupsExport.Add_Click({
    try {
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'Device group files (*.json)|*.json'
        $dialog.FileName = "device-groups-$($script:Connection.TenantId).json"
        if (-not $dialog.ShowDialog($Form)) { return }
        $objects = @($script:GroupsWork.Items | ForEach-Object { $_.Obj })
        [IO.File]::WriteAllText($dialog.FileName, (ConvertTo-Json -InputObject $objects -Depth 20), (New-Object Text.UTF8Encoding($false)))
        $txtStatus.Text = "Device groups exported: $($dialog.FileName)"
    }
    catch { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
})

$btnGroupsImport.Add_Click({
    try {
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Filter = 'Device group files (*.json)|*.json|All files (*.*)|*.*'
        if (-not $dialog.ShowDialog($Form)) { return }
        $objects = @(ConvertFrom-JsonArray ([IO.File]::ReadAllText($dialog.FileName)))
        if ($objects.Count -eq 1 -and $objects[0].PSObject.Properties['groups']) { $objects = @($objects[0].groups) }
        $candidates = @($objects | Where-Object { $_ -and -not (Get-FirstProperty $_ @('IsUnassignedMachineGroup')) -and "$($_.Name)".Trim() })
        $existing = @($script:GroupsWork.Items | ForEach-Object { "$($_.Obj.Name)" })
        $new = @($candidates | Where-Object { $existing -notcontains "$($_.Name)" })
        $skipped = @($candidates | Where-Object { $existing -contains "$($_.Name)" } | ForEach-Object { "$($_.Name)" })
        if ($new.Count -eq 0) { Show-Message ("The file has no groups that do not exist here yet." + $(if ($skipped.Count) { "`n`nAlready present: $($skipped -join ', ')" } else { '' })) 'Device Groups' | Out-Null; return }
        # Entra ID groups are identified per tenant, so references from another tenant do not work here
        $withAccess = @($new | Where-Object { $obj = $_; @($obj.PSObject.Properties | Where-Object { $_.Name -match 'Aad|Assignment' -and @($_.Value | Where-Object { $_ }).Count }).Count })
        $clearAccess = $false
        if ($withAccess.Count) {
            $clearAccess = (Show-Message "$($withAccess.Count) of the groups refer to Entra ID groups. Those references belong to the tenant the file came from and do not work in this tenant.`n`nRemove them from the imported groups (recommended)? You can then set the access per group with Edit." 'Device Groups' 'Question' 'YesNo') -eq 'Yes'
        }
        foreach ($group in $new) {
            $copy = Copy-GroupObject $group
            Remove-GroupIdentity $copy
            if ($clearAccess) { foreach ($property in @($copy.PSObject.Properties | Where-Object { $_.Name -match 'Aad|Assignment' })) { $copy.($property.Name) = @() } }
            [void](Add-GroupItem $copy)
        }
        Show-Groups
        Show-Message ("$($new.Count) group(s) added to the list: $((@($new | ForEach-Object { $_.Name })) -join ', ')." + $(if ($skipped.Count) { "`n`nSkipped, a group with that name already exists: $($skipped -join ', ')" } else { '' }) + "`n`nNothing changes in the tenant until you click Save to Tenant.") 'Device Groups' | Out-Null
    }
    catch { Show-Message "The file could not be imported:`n`n$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
})

$btnGroupsSave.Add_Click({
    try {
        $work = $script:GroupsWork
        if (-not (Test-GroupsPending)) { return }
        $objects = @($work.Items | ForEach-Object { $_.Obj })
        if ($objects.Count -lt 2) { throw 'The tenant must keep at least one group besides Ungrouped devices.' }
        $new = @($work.Items | Where-Object { $_.State -eq 'New' } | ForEach-Object { $_.Obj.Name })
        $changed = @($work.Items | Where-Object { $_.State -eq 'Changed' } | ForEach-Object { $_.Obj.Name })
        $lines = @()
        if ($new.Count) { $lines += " - New: $($new -join ', ')" }
        if ($changed.Count) { $lines += " - Changed or moved: $($changed -join ', ')" }
        if ($work.Deleted) { $lines += " - Deleted: $($work.Deleted) group(s)" }
        $question = "Save the device groups to this tenant?`n`nTenant: $($script:Connection.TenantId)`n`n" + ($lines -join "`n") + "`n`nThe whole list of $($objects.Count) groups is sent. Device membership and analyst access are recalculated, which can take a while."
        if ((Show-Message $question 'Device Groups' 'Warning' 'YesNo') -ne 'Yes') { return }

        # the portal only accepts whole numbers as Priority ("Input string '3.0' is not a valid integer")
        foreach ($obj in $objects) { if ($obj.PSObject.Properties['Priority'] -and $null -ne $obj.Priority) { $obj.Priority = [int][math]::Round([double]$obj.Priority) } }
        $newJson = ConvertTo-Json -InputObject $objects -Depth 20 -Compress
        $result = Invoke-PortalAction -Status 'Saving the device groups...' -Params '$OriginalJson, $NewJson' -Arguments @($work.OriginalJson, $newJson) -Body @'
$current = ConvertTo-Json -InputObject @(Get-XdrEndpointDeviceRbacGroup -Force -ErrorAction Stop | Where-Object { $null -ne $_ }) -Depth 20 -Compress
if ($current -ne $OriginalJson) { throw 'GROUPS-CHANGED' }
$list = @(ConvertFrom-Json -InputObject $NewJson -NoEnumerate | ForEach-Object { $_ })
$e = @()
$null = Set-XdrEndpointDeviceRbacGroup -GroupObject $list -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'GroupsSaved'; Errors = @($e | ForEach-Object { "$_" }) }
'@
        if ("$(@($result.Errors) -join ' ')" -match 'GROUPS-CHANGED') { throw 'GROUPS-CHANGED' }
        $saved = Get-WorkerItem $result 'GroupsSaved' 'Saving the device groups'
        $problems = @(@($saved.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        $wantedNames = @($objects | ForEach-Object { "$($_.Name)" })
        Read-DeviceGroups
        $nowNames = @($script:GroupsWork.Items | ForEach-Object { "$($_.Obj.Name)" })
        $missing = @($wantedNames | Where-Object { $nowNames -notcontains $_ })
        if ($problems.Count -or $missing.Count) {
            $text = 'The portal did not accept all changes. The list now shows what the tenant has.'
            if ($missing.Count) { $text += "`n`nNot in the tenant: $($missing -join ', ')" }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'Device Groups' 'Warning' | Out-Null
        } else { Show-Message "The device groups were saved and read back: $($nowNames.Count) group(s)." 'Device Groups' | Out-Null }
    }
    catch {
        if ($script:Closing) { return }
        if ("$($_.Exception.Message)" -match 'GROUPS-CHANGED') {
            Show-Message 'Someone changed the device groups in the tenant after you read them, so nothing was saved. Read the groups again and redo your changes.' 'Device Groups' 'Warning' | Out-Null
        } else { Show-Message "$($_.Exception.Message)" 'Device Groups' 'Error' | Out-Null }
    }
})

# ---------- Device tags ----------
$script:TagDevices = @()    # rows shown in the grid

function Split-TagList { param([string]$Text) return @("$Text" -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) }

function Update-TagRows {
    param([object[]]$TagResults)
    foreach ($tags in @($TagResults)) {
        $row = @($script:TagDevices | Where-Object { $_.Id -eq $tags.Id })[0]
        if (-not $row) { continue }
        if ($tags.Error) { $row.Tags = "(could not be read: $($tags.Error))"; continue }
        $row.Tags = (@($tags.User) -join ', ')
        $row.OtherTags = (@(@($tags.BuiltIn) + @($tags.Dynamic) | Where-Object { $_ } | Select-Object -Unique) -join ', ')
    }
    $dgTags.Items.Refresh()
}

# Reads the tags of devices (and the list of all tags in the tenant)
function Read-DeviceTags {
    param([string[]]$Ids)
    $result = Invoke-PortalAction -Status "Reading the tags of $($Ids.Count) device(s)..." -Params '$Ids' -Arguments @(, [string[]]$Ids) -Body @'
foreach ($id in $Ids) {
    try { $t = Get-XdrEndpointDeviceTag -DeviceId $id -Force -ErrorAction Stop; [PSCustomObject]@{ Kind = 'Tags'; Id = $id; User = @($t.UserDefinedTags | Where-Object { $_ }); BuiltIn = @($t.BuiltInTags | Where-Object { $_ }); Dynamic = @($t.DynamicRulesTags | Where-Object { $_ }); Error = '' } }
    catch { [PSCustomObject]@{ Kind = 'Tags'; Id = $id; User = @(); BuiltIn = @(); Dynamic = @(); Error = "$($_.Exception.Message)" } }
}
try { [PSCustomObject]@{ Kind = 'AllTags'; Tags = @(Get-XdrEndpointDeviceTag -Force -ErrorAction Stop | Where-Object { $_ } | ForEach-Object { "$_" }) } } catch { }
'@
    $tags = @($result.Output | Where-Object { $_.Kind -eq 'Tags' })
    if ($tags.Count -eq 0) { [void](Get-WorkerItem $result 'Tags' 'Reading the device tags') }
    Update-TagRows $tags
    $all = @($result.Output | Where-Object { $_.Kind -eq 'AllTags' })[-1]
    if ($all) { $txtTagsTenant.Text = if (@($all.Tags).Count) { (@($all.Tags | Sort-Object -Unique) -join ', ') } else { '(no tags yet)' } }
    return $tags
}

$dgTags.Add_SelectionChanged({
    $count = @($dgTags.SelectedItems).Count
    $btnTagsApply.IsEnabled = ($count -gt 0); $btnTagsReadSelected.IsEnabled = ($count -gt 0)
})

$btnTagsFind.Add_Click({
    try {
        $prefix = $txtTagsSearch.Text.Trim()
        $result = Invoke-PortalAction -Status 'Finding devices...' -Params '$Prefix' -Arguments @($prefix) -Body @'
$p = @{ PageSize = 100; ErrorAction = 'Stop' }
if ($Prefix) { $p.MachineSearchPrefix = $Prefix }
$devices = @(Get-XdrEndpointDevice @p | Where-Object { $null -ne $_ })
[PSCustomObject]@{ Kind = 'Devices'; Json = (ConvertTo-Json -InputObject @($devices) -Depth 6 -Compress) }
'@
        $item = Get-WorkerItem $result 'Devices' 'Finding devices'
        $rows = foreach ($device in @(ConvertFrom-JsonArray $item.Json)) {
            $id = "$(Get-FirstProperty $device @('SenseMachineId', 'MachineId', 'DeviceId', 'Id'))"
            if ($id -notmatch '^[0-9a-fA-F]{40}$') { continue }    # tags can only be set on Defender for Endpoint devices
            $listTags = Get-FirstProperty $device @('MachineTags', 'Tags')
            [PSCustomObject]@{
                Name = "$(Get-FirstProperty $device @('ComputerDnsName', 'ComputerName', 'MachineName', 'DeviceName', 'Name'))"; Id = $id
                OS = "$(Get-FirstProperty $device @('OsPlatformFriendlyName', 'OsPlatform', 'OSPlatform', 'Os'))"
                LastSeen = "$(Get-FirstProperty $device @('LastSeen', 'LastSeenTime', 'LastSeenDateTime'))"
                Tags = $(if ($listTags) { "$(@($listTags) -join ', ')  (from the device list)" } else { '(not read yet)' }); OtherTags = ''
            }
        }
        $script:TagDevices = @($rows)
        $dgTags.ItemsSource = $script:TagDevices
        $txtTagsInfo.Text = "$($script:TagDevices.Count) device(s) found$(if ($prefix) { " starting with '$prefix'" })$(if ($script:TagDevices.Count -ge 100) { '; only the first 100 are shown, type more of the name to narrow the list' }). Select devices, then read their tags or change them."
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tags' 'Error' | Out-Null } }
})

$btnTagsReadSelected.Add_Click({
    try { [void](Read-DeviceTags -Ids @($dgTags.SelectedItems | ForEach-Object { $_.Id })) }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tags' 'Error' | Out-Null } }
})

$btnTagsApply.Add_Click({
    try {
        $devices = @($dgTags.SelectedItems)
        if ($devices.Count -eq 0) { throw 'Select at least one device.' }
        $add = @(Split-TagList $txtTagsAdd.Text); $remove = @(Split-TagList $txtTagsRemove.Text)
        if ($add.Count -eq 0 -and $remove.Count -eq 0) { throw 'Type at least one tag to add or remove.' }
        $both = @($add | Where-Object { $remove -contains $_ })
        if ($both.Count) { throw "A tag cannot be added and removed at the same time: $($both -join ', ')" }
        $names = @($devices | Select-Object -First 12 | ForEach-Object { " - $($_.Name)" }); if ($devices.Count -gt 12) { $names += " - ... and $($devices.Count - 12) more" }
        $question = "Change the tags of $($devices.Count) device(s)?`n`nTenant: $($script:Connection.TenantId)`n" +
            $(if ($add.Count) { "Add: $($add -join ', ')`n" } else { '' }) + $(if ($remove.Count) { "Remove: $($remove -join ', ')`n" } else { '' }) +
            "`n" + ($names -join "`n") + "`n`nTags can change device group membership and therefore who sees these devices."
        if ((Show-Message $question 'Device Tags' 'Warning' 'YesNo') -ne 'Yes') { return }

        $ids = [string[]]@($devices | ForEach-Object { $_.Id })
        $result = Invoke-PortalAction -Status "Changing the tags of $($ids.Count) device(s)..." -Params '$Ids, $Add, $Remove' -Arguments @($ids, [string[]]$add, [string[]]$remove) -Body @'
$p = @{ DeviceId = $Ids }
if (@($Add).Count) { $p.Add = $Add }
if (@($Remove).Count) { $p.Remove = $Remove }
$e = @()
$null = Set-XdrEndpointDeviceTag @p -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'TagsSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
        $problems = @(@(@($result.Output | Where-Object { $_.Kind -eq 'TagsSet' }).Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        $after = @(Read-DeviceTags -Ids $ids)
        $notOk = @($after | Where-Object { $tags = @($_.User); $_.Error -or @($add | Where-Object { $tags -notcontains $_ }).Count -or @($remove | Where-Object { $tags -contains $_ }).Count })
        if ($notOk.Count -or $problems.Count) {
            $text = "$($ids.Count - $notOk.Count) of $($ids.Count) device(s) have the wanted tags."
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'Device Tags' 'Warning' | Out-Null
        } else {
            $txtTagsAdd.Text = ''; $txtTagsRemove.Text = ''
            $txtStatus.Text = "Tags changed and verified on $($ids.Count) device(s)."
            Show-Message "The tags of $($ids.Count) device(s) were changed and read back." 'Device Tags' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tags' 'Error' | Out-Null } }
})

# ---------- Enforcement scope (security settings management) ----------
# Recorded from the portal (Settings > Endpoints > Configuration management > Enforcement scope):
#   GET apiproxy/mtp/siamApi/mdestatus -> {"ascEnabled":true,"mdeEnabledWithSccm":true,"osFamilies":[{"osFamily":"Windows Client devices","mdeEnabled":2}, ...]}
#   PUT the same URL with the whole object (answer 200, empty). ascEnabled = the main switch; mdeEnabled: 0 = off, 1 = all devices,
#   2 = devices tagged MDE-Management. Turning the switch off, the portal sends every platform 0 and mdeEnabledWithSccm false;
#   turning it back on, it resets the platforms to all devices (domain controllers: tagged) and mdeEnabledWithSccm to false.
$script:MdeScopeUri = 'https://security.microsoft.com/apiproxy/mtp/siamApi/mdestatus'
$script:MdeScopePlatforms = [ordered]@{ WindowsClient = 'Windows Client devices'; WindowsServer = 'Windows Server devices'; DomainControllers = 'Windows Server Domain Controller devices'; Linux = 'Linux devices'; MacOS = 'macOS devices' }
$script:MdeScopeNames = @{ 0 = 'Off'; 1 = 'AllDevices'; 2 = 'TaggedDevices' }
$script:MdeScopeCodes = @{ Off = 0; AllDevices = 1; TaggedDevices = 2 }
$script:MdeScopeText = @{ Off = 'Off'; AllDevices = 'On all devices'; TaggedDevices = 'On tagged devices' }
$script:MdeScopeState = $null

function Clear-MdeScopePage {
    $script:MdeScopeState = $null
    if (-not $chkMdeScopeEnabled) { return }
    $chkMdeScopeEnabled.IsChecked = $false; $chkMdeScopeEnabled.IsEnabled = $false; Set-Value $lblMdeScopeEnabled '-' 'Muted'
    foreach ($key in $script:MdeScopePlatforms.Keys) { $combo = Get-Variable -Name "cmbMdeScope$key" -ValueOnly; $combo.IsEnabled = $false; $combo.SelectedIndex = -1; Set-Value (Get-Variable -Name "lblMdeScope$key" -ValueOnly) '-' 'Muted' }
    $txtMdeScopeSccm.Text = 'Configuration Manager setting: -'
    $btnMdeScopeApply.IsEnabled = $false
    $txtMdeScopeInfo.Text = if ($script:Connection) { 'Read the current settings first.' } else { 'Connect to a tenant on the Defender Sign-in page first.' }
}

# the choices of each platform; the portal offers domain controllers only on tagged devices
foreach ($key in $script:MdeScopePlatforms.Keys) {
    $combo = Get-Variable -Name "cmbMdeScope$key" -ValueOnly
    foreach ($name in @('Off') + @(if ($key -ne 'DomainControllers') { 'AllDevices' }) + @('TaggedDevices')) {
        $item = New-Object System.Windows.Controls.ComboBoxItem; $item.Content = $script:MdeScopeText[$name]; $item.Tag = $name; [void]$combo.Items.Add($item)
    }
}
function Set-MdeScopeCombo($Combo, [string]$Name) { $Combo.SelectedIndex = -1; for ($i = 0; $i -lt $Combo.Items.Count; $i++) { if ("$($Combo.Items[$i].Tag)" -eq $Name) { $Combo.SelectedIndex = $i } } }
function Get-MdeScopeCombo($Combo) { if ($Combo.SelectedItem) { return "$($Combo.SelectedItem.Tag)" }; return '' }

# Turns the portal object into the page state; throws when the answer has another shape
function ConvertFrom-MdeScope($Object) {
    if (-not $Object -or $Object -is [string] -or $Object.ascEnabled -isnot [bool] -or $null -eq $Object.PSObject.Properties['osFamilies']) { throw 'The portal did not return the enforcement scope in the expected form. The portal API may have changed; use the portal for now.' }
    $platforms = @{}
    foreach ($family in @($Object.osFamilies | Where-Object { $_ })) {
        $key = @($script:MdeScopePlatforms.Keys | Where-Object { $script:MdeScopePlatforms[$_] -eq "$($family.osFamily)" })[0]
        if ($key) { $platforms[$key] = $script:MdeScopeNames[[int]$family.mdeEnabled] }
    }
    return @{ Enabled = [bool]$Object.ascEnabled; Sccm = [bool]$Object.mdeEnabledWithSccm; Platforms = $platforms; Families = @($Object.osFamilies | Where-Object { $_ }); Json = (ConvertTo-Json -InputObject $Object -Depth 5 -Compress) }
}

function Read-MdeScope {
    $result = Invoke-PortalAction -Status 'Reading the enforcement scope...' -Body @"
`$s = @(Invoke-XdrRestMethod -Uri '$($script:MdeScopeUri)' -ErrorAction Stop)[0]
[PSCustomObject]@{ Kind = 'MdeScope'; Json = (ConvertTo-Json -InputObject `$s -Depth 5 -Compress) }
"@
    $item = Get-WorkerItem $result 'MdeScope' 'Reading the enforcement scope'
    $state = ConvertFrom-MdeScope (ConvertFrom-Json -InputObject $item.Json)
    $state.Json = $item.Json
    $script:MdeScopeState = $state
    $chkMdeScopeEnabled.IsChecked = $state.Enabled; $chkMdeScopeEnabled.IsEnabled = $true
    Set-Value $lblMdeScopeEnabled $(if ($state.Enabled) { 'Now: on' } else { 'Now: off' }) $(if ($state.Enabled) { 'Good' } else { 'Bad' })
    foreach ($key in $script:MdeScopePlatforms.Keys) {
        $combo = Get-Variable -Name "cmbMdeScope$key" -ValueOnly; $label = Get-Variable -Name "lblMdeScope$key" -ValueOnly
        $now = $state.Platforms[$key]
        if ($now) { Set-MdeScopeCombo $combo $now; $combo.IsEnabled = $state.Enabled; Set-Value $label "Now: $($script:MdeScopeText[$now])" $(if ($now -eq 'Off') { 'Warn' } else { 'Neutral' }) }
        else { $combo.SelectedIndex = -1; $combo.IsEnabled = $false; Set-Value $label 'Not reported by this tenant' 'Muted' }
    }
    $txtMdeScopeSccm.Text = "Configuration Manager setting (mdeEnabledWithSccm): $(if ($state.Sccm) { 'on' } else { 'off' }). The tool keeps it as it is; turning the main switch off also turns it off, as in the portal."
    $btnMdeScopeApply.IsEnabled = $true
    $txtMdeScopeInfo.Text = "Read at $((Get-Date).ToString('HH:mm:ss'))."
}

# ticking the main switch opens the platforms; when they were all off, they start as 'On tagged devices' (not the portal's 'all devices')
$chkMdeScopeEnabled.Add_Click({
    $on = [bool]$chkMdeScopeEnabled.IsChecked
    foreach ($key in $script:MdeScopePlatforms.Keys) {
        $combo = Get-Variable -Name "cmbMdeScope$key" -ValueOnly
        if (-not $script:MdeScopeState -or -not $script:MdeScopeState.Platforms.ContainsKey($key)) { continue }
        $combo.IsEnabled = $on
        if ($on -and (Get-MdeScopeCombo $combo) -in '', 'Off') { Set-MdeScopeCombo $combo 'TaggedDevices' }
    }
})

$btnMdeScopeRead.Add_Click({
    try { Read-MdeScope }
    catch { if (-not $script:Closing) { Clear-MdeScopePage; Show-Message "$($_.Exception.Message)" 'Enforcement Scope' 'Error' | Out-Null } }
})

# The whole object to send, from the state read: the main switch and the chosen platform values; platforms the tool
# does not know keep their value. Off: every platform 0 and mdeEnabledWithSccm false, as the portal sends it.
function New-MdeScopeBody {
    param($State, [bool]$Enabled, [hashtable]$Platforms)
    $families = @(foreach ($family in $State.Families) {
        $key = @($script:MdeScopePlatforms.Keys | Where-Object { $script:MdeScopePlatforms[$_] -eq "$($family.osFamily)" })[0]
        $code = if (-not $Enabled) { 0 } elseif ($key -and $Platforms.ContainsKey($key)) { $script:MdeScopeCodes[$Platforms[$key]] } else { [int]$family.mdeEnabled }
        [ordered]@{ osFamily = "$($family.osFamily)"; mdeEnabled = [int]$code }
    })
    return (ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ ascEnabled = $Enabled; mdeEnabledWithSccm = $(if ($Enabled) { [bool]$State.Sccm } else { $false }); osFamilies = @($families) }))
}

$btnMdeScopeApply.Add_Click({
    try {
        $state = $script:MdeScopeState
        if (-not $state) { throw 'Read the current settings first.' }
        $enabled = [bool]$chkMdeScopeEnabled.IsChecked
        $wanted = @{}
        foreach ($key in $state.Platforms.Keys) { $value = Get-MdeScopeCombo (Get-Variable -Name "cmbMdeScope$key" -ValueOnly); $wanted[$key] = if ($enabled -and $value) { $value } elseif ($enabled) { $state.Platforms[$key] } else { 'Off' } }
        $lines = @()
        if ($enabled -ne $state.Enabled) { $lines += " - Use MDE to enforce security configuration settings from Intune: $(if ($enabled) { 'On' } else { 'OFF' })" }
        foreach ($key in $script:MdeScopePlatforms.Keys) { if ($state.Platforms.ContainsKey($key) -and $wanted[$key] -ne $state.Platforms[$key]) { $lines += " - $($script:MdeScopePlatforms[$key]): $($script:MdeScopeText[$state.Platforms[$key]]) -> $($script:MdeScopeText[$wanted[$key]])" } }
        if (-not $lines.Count) { Show-Message 'This is already the current setting; nothing was changed.' 'Enforcement Scope' | Out-Null; return }
        $warn = @()
        if (-not $enabled) { $warn += 'Turning the switch off stops security settings management for every device, and the portal also turns off the Configuration Manager setting.' }
        if (@($wanted.Values | Where-Object { $_ -eq 'AllDevices' }).Count -and $enabled) { $warn += "'On all devices' applies the Intune endpoint security policies to every device of that platform, not only to devices tagged MDE-Management." }
        $question = "Change the enforcement scope?`n`nTenant: $($script:Connection.TenantId)`n`n$($lines -join "`n")$(if ($warn.Count) { "`n`n" + ($warn -join "`n`n") })"
        if ((Show-Message $question 'Enforcement Scope' $(if ($warn.Count) { 'Warning' } else { 'Question' }) 'YesNo') -ne 'Yes') { return }
        $body = New-MdeScopeBody $state $enabled $wanted
        $result = Invoke-PortalAction -Status 'Saving the enforcement scope...' -Params '$Expected, $Body' -Arguments @($state.Json, $body) -Body @"
# read again in the same call: a change made meanwhile in the portal is not overwritten
`$now = @(Invoke-XdrRestMethod -Uri '$($script:MdeScopeUri)' -ErrorAction Stop)[0]
if ((ConvertTo-Json -InputObject `$now -Depth 5 -Compress) -ne `$Expected) { [PSCustomObject]@{ Kind = 'MdeScopeSet'; Status = 'Changed'; Errors = @() }; return }
`$errors = @()
try { [void](Invoke-XdrRestMethod -Uri '$($script:MdeScopeUri)' -Method PUT -Body `$Body -ContentType 'application/json' -ErrorAction Stop) } catch { `$errors += "`$(`$_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdeScopeSet'; Status = `$(if (`$errors.Count) { 'Failed' } else { 'Sent' }); Errors = @(`$errors) }
"@
        $outcome = Get-WorkerItem $result 'MdeScopeSet' 'Saving the enforcement scope'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdeScope
        $after = $script:MdeScopeState
        if ($outcome.Status -eq 'Changed') { Show-Message 'The enforcement scope was changed in the tenant since it was read; nothing was saved. Check the settings shown now and try again.' 'Enforcement Scope' 'Warning' | Out-Null; return }
        $wrong = @()
        if ($after.Enabled -ne $enabled) { $wrong += 'the main switch' }
        foreach ($key in $wanted.Keys) { if ($after.Platforms[$key] -ne $wanted[$key]) { $wrong += $script:MdeScopePlatforms[$key] } }
        if ($wrong.Count -or $problems.Count) {
            $text = if ($wrong.Count) { "Not applied: $($wrong -join ', ')." } else { 'The settings were read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Enforcement Scope' 'Warning' | Out-Null
        } else { Show-Message "The enforcement scope was saved and read back:`n$($lines -join "`n")" 'Enforcement Scope' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Enforcement Scope' 'Error' | Out-Null } }
})
Clear-MdeScopePage

# ---------- Device tag rules (asset rule management) ----------
# XDRInternals only reads these (Get-XdrConfigurationAssetRuleManagement). Recorded from the portal:
#   GET    apiproxy/mtp/ndr/rulesengine/rules                        -> {"rules":[...]}
#   POST   apiproxy/mtp/ndr/rulesengine/rules/preview/devices/count  {"Condition":<ruleDefinition>} -> {"totalCount":n}
#   POST   apiproxy/mtp/ndr/rulesengine/rules                        {"ruleId":"","ruleName":...,"ruleDefinition":...,"isDisabled":false,"actions":[{"actionType":"TaggingAction","value":"<tag>"}],"ruleType":"Other"} -> {"ruleId":"..."}
#   PATCH  apiproxy/mtp/ndr/rulesengine/rules/<ruleId>               the whole rule (rename, change the tag, isDisabled) -> 204
#   DELETE apiproxy/mtp/ndr/rulesengine/rules/<ruleId>               -> 204
#   GET    apiproxy/mtp/ndr/machines/allMachinesTags                 -> {"BuiltInTags":[...],"UserDefinedTags":[...],"DynamicRulesTags":[...]}
# Conditions seen: DeviceName Equals, Domain StartsWith, OSPlatform In [...], InternetFacing Equals true/false,
# OnboardingStatus In [...], Tags In [...]; a group is {"logicalOperator":"OR","conditions":[...],"conditionType":"Operational"}.
$script:TagRulesBase = 'https://security.microsoft.com/apiproxy/mtp/ndr/rulesengine/rules'
$script:TagRuleProps = [ordered]@{
    DeviceName       = @{ Text = 'Device name';       Kind = 'Text'; Ops = @('Equals', 'StartsWith') }
    Domain           = @{ Text = 'Domain';            Kind = 'Text'; Ops = @('StartsWith', 'Equals') }
    OSPlatform       = @{ Text = 'OS platform';       Kind = 'List'; Ops = @('In') }
    InternetFacing   = @{ Text = 'Internet facing';   Kind = 'Bool'; Ops = @('Equals') }
    OnboardingStatus = @{ Text = 'Onboarding status'; Kind = 'List'; Ops = @('In'); Values = @('Onboarded', 'NotOnboarded', 'Unsupported', 'InsufficientInfo') }
    Tags             = @{ Text = 'Device tag';        Kind = 'List'; Ops = @('In') }
}
$script:TagRuleOpText = @{ Equals = 'equals'; StartsWith = 'starts with'; In = 'is one of' }
$script:TagRules = $null

function Format-TagRuleCondition($Node, [switch]$Inner) {
    if ($null -eq $Node) { return '' }
    if ($Node.PSObject.Properties['predicate'] -and $Node.predicate) {
        $p = $Node.predicate
        $prop = if ($script:TagRuleProps.Contains("$($p.property)")) { $script:TagRuleProps["$($p.property)"].Text } else { "$($p.property)" }
        $op = if ($script:TagRuleOpText.ContainsKey("$($p.operator)")) { $script:TagRuleOpText["$($p.operator)"] } else { "$($p.operator)" }
        $value = if ($p.value -is [array]) { (@($p.value) -join ', ') } else { "$($p.value)" }
        return "$prop $op $value"
    }
    $parts = @($Node.conditions | Where-Object { $_ } | ForEach-Object { Format-TagRuleCondition $_ -Inner })
    $text = $parts -join " $($Node.logicalOperator) "
    if ($Inner -and $parts.Count -gt 1) { return "($text)" }
    return $text
}

function Clear-TagRulesPage {
    $script:TagRules = $null
    if (-not $dgTagRules) { return }
    $dgTagRules.ItemsSource = $null
    foreach ($b in $btnTagRulesRename, $btnTagRulesTag, $btnTagRulesToggle, $btnTagRulesDelete, $btnTagRulePreview, $btnTagRuleCreate) { $b.IsEnabled = $false }
    $txtTagRulesInfo.Text = if ($script:Connection) { 'Read the rules first.' } else { 'Connect to a tenant on the Defender Sign-in page first.' }
    $txtTagRulePreview.Text = 'Read the rules first.'
}

# the property and operator lists of the four condition rows
for ($i = 1; $i -le 4; $i++) {
    $prop = Get-Variable -Name "cmbTagRuleProp$i" -ValueOnly
    $none = New-Object System.Windows.Controls.ComboBoxItem; $none.Content = '(not used)'; $none.Tag = ''; [void]$prop.Items.Add($none)
    foreach ($key in $script:TagRuleProps.Keys) { $item = New-Object System.Windows.Controls.ComboBoxItem; $item.Content = $script:TagRuleProps[$key].Text; $item.Tag = $key; [void]$prop.Items.Add($item) }
    $prop.Tag = $i
    $prop.Add_SelectionChanged({
        param($src, $e)
        $op = Get-Variable -Name "cmbTagRuleOp$($src.Tag)" -ValueOnly
        $op.Items.Clear()
        $key = if ($src.SelectedItem) { "$($src.SelectedItem.Tag)" } else { '' }
        if ($key) { foreach ($o in $script:TagRuleProps[$key].Ops) { $item = New-Object System.Windows.Controls.ComboBoxItem; $item.Content = $script:TagRuleOpText[$o]; $item.Tag = $o; [void]$op.Items.Add($item) }; $op.SelectedIndex = 0 }
    })
    $prop.SelectedIndex = 0
}

# The rule definition from the form; throws with every problem found
function Get-TagRuleDefinition {
    $problems = @(); $conditions = @()
    for ($i = 1; $i -le 4; $i++) {
        $prop = Get-Variable -Name "cmbTagRuleProp$i" -ValueOnly; $op = Get-Variable -Name "cmbTagRuleOp$i" -ValueOnly; $box = Get-Variable -Name "txtTagRuleValue$i" -ValueOnly
        $key = if ($prop.SelectedItem) { "$($prop.SelectedItem.Tag)" } else { '' }
        if (-not $key) { continue }
        $def = $script:TagRuleProps[$key]; $operator = "$($op.SelectedItem.Tag)"; $text = $box.Text.Trim()
        $value = $null
        switch ($def.Kind) {
            'Text' { if ($text) { $value = $text } else { $problems += "Condition $i ($($def.Text)): enter a value." } }
            'Bool' { if ($text -in 'true', 'false') { $value = ($text -eq 'true') } else { $problems += "Condition $i ($($def.Text)): enter true or false." } }
            'List' {
                $values = @($text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
                if (-not $values.Count) { $problems += "Condition $i ($($def.Text)): enter one or more values, separated by commas." }
                elseif ($def.ContainsKey('Values')) {    # $def.Values would be the hashtable's own values
                    $allowed = @($def['Values'])
                    $wrong = @($values | Where-Object { $allowed -notcontains $_ })
                    if ($wrong.Count) { $problems += "Condition $i ($($def.Text)): use $($allowed -join ', ') (not: $($wrong -join ', '))." } else { $value = @($values | ForEach-Object { $v = $_; @($allowed | Where-Object { $_ -eq $v })[0] }) }
                } else { $value = $values }
            }
        }
        if ($null -ne $value) { $conditions += [ordered]@{ conditionType = 'Simple'; predicate = [ordered]@{ property = $key; operator = $operator; value = $value } } }
    }
    if (-not $conditions.Count -and -not $problems.Count) { $problems += 'Add at least one condition.' }
    if ($problems.Count) { throw "The rule has $($problems.Count) problem(s):`n - $($problems -join "`n - ")" }
    return [ordered]@{ logicalOperator = "$($cmbTagRuleLogic.SelectedItem.Tag)"; conditions = @($conditions); conditionType = 'Operational' }
}

function Read-TagRules {
    $result = Invoke-PortalAction -Status 'Reading the device tag rules...' -Body @"
`$r = @(Invoke-XdrRestMethod -Uri '$($script:TagRulesBase)' -ErrorAction Stop)[0]
`$tags = `$null; try { `$tags = @(Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mtp/ndr/machines/allMachinesTags' -ErrorAction Stop)[0] } catch { }
[PSCustomObject]@{ Kind = 'TagRules'; Json = (ConvertTo-Json -InputObject `$r -Depth 20 -Compress); Tags = (ConvertTo-Json -InputObject `$tags -Depth 5 -Compress) }
"@
    $item = Get-WorkerItem $result 'TagRules' 'Reading the device tag rules'
    $answer = ConvertFrom-Json -InputObject $item.Json
    if (-not $answer -or $answer -is [string] -or $null -eq $answer.PSObject.Properties['rules']) { Clear-TagRulesPage; throw 'The portal did not return the device tag rules in the expected form. The portal API may have changed; use the portal for now.' }
    $script:TagRules = @($answer.rules | Where-Object { $_ })
    $dgTagRules.ItemsSource = @($script:TagRules | ForEach-Object {
        [PSCustomObject]@{
            Name = "$($_.ruleName)"; Tag = (@($_.actions | Where-Object { "$($_.actionType)" -eq 'TaggingAction' -and -not $_.isDeleted } | ForEach-Object { "$($_.value)" }) -join ', ')
            Conditions = (Format-TagRuleCondition $_.ruleDefinition); State = $(if ($_.isDisabled) { 'Off' } else { 'On' }); Devices = $(if ($null -ne $_.affectedDevicesCount) { "$($_.affectedDevicesCount)" } else { '-' })
            LastRun = $(if ($_.lastExecutionTime) { try { ([datetime]$_.lastExecutionTime).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { "$($_.lastExecutionTime)" } } else { '-' }); Rule = $_
        }
    })
    $tagText = ''
    if ($item.Tags -and $item.Tags -ne 'null') { $t = ConvertFrom-Json -InputObject $item.Tags; $all = @(@($t.BuiltInTags) + @($t.UserDefinedTags) + @($t.DynamicRulesTags) | Where-Object { $_ } | Sort-Object -Unique); if ($all.Count) { $tagText = " Tags in this tenant: $($all -join ', ')." } }
    $txtTagRulesInfo.Text = "$($script:TagRules.Count) rule(s). Read at $((Get-Date).ToString('HH:mm:ss')).$tagText"
    foreach ($b in $btnTagRulePreview, $btnTagRuleCreate) { $b.IsEnabled = $true }
    $txtTagRulePreview.Text = 'Fill in the rule; Preview Devices shows how many devices match now.'
    Update-TagRuleButtons
}

function Update-TagRuleButtons {
    $row = $dgTagRules.SelectedItem
    foreach ($b in $btnTagRulesRename, $btnTagRulesTag, $btnTagRulesToggle, $btnTagRulesDelete) { $b.IsEnabled = [bool]$row }
    $btnTagRulesToggle.Content = if ($row -and $row.Rule.isDisabled) { 'Turn On' } else { 'Turn Off' }
}
$dgTagRules.Add_SelectionChanged({ Update-TagRuleButtons })

# The rule as the portal sends it in a PATCH: the fields it reads, the tagging actions without their read-only fields
function New-TagRuleBody {
    param($Rule, [string]$Name, [string]$Tag, $Disabled)
    $actions = @($Rule.actions | Where-Object { $_ -and -not $_.isDeleted } | ForEach-Object { [ordered]@{ actionType = "$($_.actionType)"; value = $(if ($Tag -and "$($_.actionType)" -eq 'TaggingAction') { $Tag } else { "$($_.value)" }) } })
    return (ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{
        ruleId = "$($Rule.ruleId)"; ruleName = $(if ($Name) { $Name } else { "$($Rule.ruleName)" }); ruleDescription = "$($Rule.ruleDescription)"
        ruleDefinition = $Rule.ruleDefinition; isDisabled = $(if ($null -ne $Disabled) { [bool]$Disabled } else { [bool]$Rule.isDisabled }); actions = @($actions); ruleType = $(if ("$($Rule.ruleType)") { "$($Rule.ruleType)" } else { 'Other' })
    }))
}

# Sends one change; reads the rules again in the same call first (the rule must still be as read, a new name must be free)
function Invoke-TagRuleChange {
    param([string]$Method, [string]$RuleId, [string]$Body, [string]$Expected, [string]$NewName, [string]$Status)
    $result = Invoke-PortalAction -Status $Status -Params '$Method, $RuleId, $Body, $Expected, $NewName' -Arguments @($Method, $RuleId, $Body, $Expected, $NewName) -Body @"
`$base = '$($script:TagRulesBase)'
`$rules = @(@(Invoke-XdrRestMethod -Uri `$base -ErrorAction Stop)[0].rules | Where-Object { `$_ })
if (`$NewName -and @(`$rules | Where-Object { "`$(`$_.ruleName)" -ieq `$NewName -and "`$(`$_.ruleId)" -ne `$RuleId }).Count) { [PSCustomObject]@{ Kind = 'TagRuleSet'; Status = 'NameTaken'; Id = ''; Errors = @() }; return }
if (`$Method -ne 'POST') {
    `$rule = @(`$rules | Where-Object { "`$(`$_.ruleId)" -eq `$RuleId })[0]
    if (-not `$rule) { [PSCustomObject]@{ Kind = 'TagRuleSet'; Status = 'Gone'; Id = ''; Errors = @() }; return }
    `$fingerprint = { $($script:TagRuleFingerprint) }
    if ((& `$fingerprint `$rule) -ne `$Expected) { [PSCustomObject]@{ Kind = 'TagRuleSet'; Status = 'Changed'; Id = ''; Errors = @() }; return }
}
`$errors = @(); `$id = `$RuleId
try {
    switch (`$Method) {
        'POST'   { `$answer = Invoke-XdrRestMethod -Uri `$base -Method POST -Body `$Body -ContentType 'application/json' -ErrorAction Stop; `$id = "`$(`$answer.ruleId)" }
        'PATCH'  { [void](Invoke-XdrRestMethod -Uri "`$base/`$RuleId" -Method PATCH -Body `$Body -ContentType 'application/json' -ErrorAction Stop) }
        'DELETE' { [void](Invoke-XdrRestMethod -Uri "`$base/`$RuleId" -Method DELETE -ErrorAction Stop) }
    }
} catch { `$errors += "`$(`$_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'TagRuleSet'; Status = `$(if (`$errors.Count) { 'Failed' } else { 'Sent' }); Id = `$id; Errors = @(`$errors) }
"@
    $outcome = Get-WorkerItem $result 'TagRuleSet' $Status
    $outcome | Add-Member -NotePropertyName Problems -NotePropertyValue @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique) -Force
    return $outcome
}

function Show-TagRuleOutcome {
    param($Outcome, [bool]$Verified, [string]$Done, [string]$NotDone)
    switch ($Outcome.Status) {
        'NameTaken' { Show-Message 'Another rule already has this name; nothing was changed.' 'Device Tag Rules' 'Warning' | Out-Null; return }
        'Gone'      { Show-Message 'The rule no longer exists in the tenant; nothing was changed.' 'Device Tag Rules' 'Warning' | Out-Null; return }
        'Changed'   { Show-Message 'The rule was changed in the tenant since it was read; nothing was changed. Check the rule shown now and try again.' 'Device Tag Rules' 'Warning' | Out-Null; return }
    }
    if ($Verified -and -not $Outcome.Problems.Count) { Show-Message $Done 'Device Tag Rules' | Out-Null; return }
    $text = if ($Verified) { 'The change was read back as requested, but the portal reported a problem.' } else { $NotDone }
    if ($Outcome.Problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($Outcome.Problems | Select-Object -First 3) -join "`n - ") }
    Show-Message $text 'Device Tag Rules' 'Warning' | Out-Null
}
function Get-TagRuleById([string]$Id) { return @($script:TagRules | Where-Object { "$($_.ruleId)" -eq $Id })[0] }
# What a rule looks like for the "unchanged since read" check: name, state, tags and conditions (no timestamps, which
# are converted differently on each side). The worker uses the same script.
$script:TagRuleFingerprint = 'param($r) ConvertTo-Json -Compress -Depth 20 -InputObject @("$($r.ruleName)", [bool]$r.isDisabled, ((@($r.actions | Where-Object { $_ -and -not $_.isDeleted } | ForEach-Object { "$($_.actionType)=$($_.value)" })) -join "|"), $r.ruleDefinition)'
function Get-TagRuleFingerprint($Rule) { return (& ([scriptblock]::Create($script:TagRuleFingerprint)) $Rule) }
function Test-TagText([string]$Tag) { return ($Tag -and $Tag.Length -le 200 -and $Tag -notmatch '[,;]') }

$btnTagRulesRead.Add_Click({
    try { Read-TagRules }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRulePreview.Add_Click({
    try {
        $definition = Get-TagRuleDefinition
        $result = Invoke-PortalAction -Status 'Counting the matching devices...' -Params '$Body' -Arguments @((ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ Condition = $definition }))) -Body @"
`$a = Invoke-XdrRestMethod -Uri '$($script:TagRulesBase)/preview/devices/count' -Method POST -Body `$Body -ContentType 'application/json' -ErrorAction Stop
[PSCustomObject]@{ Kind = 'TagRulePreview'; Count = `$a.totalCount }
"@
        $item = Get-WorkerItem $result 'TagRulePreview' 'Counting the matching devices'
        $txtTagRulePreview.Text = "$($item.Count) device(s) match these conditions now ($((Get-Date).ToString('HH:mm:ss')))."
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRuleCreate.Add_Click({
    try {
        $name = $txtTagRuleName.Text.Trim(); $tag = $txtTagRuleTag.Text.Trim()
        if (-not $name -or $name.Length -gt 100) { throw 'Enter a rule name of at most 100 characters.' }
        if (-not (Test-TagText $tag)) { throw 'Enter the tag to add: 1 to 200 characters, no comma or semicolon.' }
        $definition = Get-TagRuleDefinition
        # the device count first, as the portal shows it; a condition the portal does not accept stops here
        $previewResult = Invoke-PortalAction -Status 'Counting the matching devices...' -Params '$Body' -Arguments @((ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ Condition = $definition }))) -Body @"
`$a = Invoke-XdrRestMethod -Uri '$($script:TagRulesBase)/preview/devices/count' -Method POST -Body `$Body -ContentType 'application/json' -ErrorAction Stop
[PSCustomObject]@{ Kind = 'TagRulePreview'; Count = `$a.totalCount }
"@
        $count = (Get-WorkerItem $previewResult 'TagRulePreview' 'Counting the matching devices').Count
        $question = "Create the device tag rule?`n`nTenant: $($script:Connection.TenantId)`n`nRule: $name`nTag: $tag`nConditions: $(Format-TagRuleCondition ([PSCustomObject]@{ logicalOperator = $definition.logicalOperator; conditions = @($definition.conditions | ForEach-Object { [PSCustomObject]@{ predicate = [PSCustomObject]$_.predicate } }) }))`n`n$count device(s) match now and get the tag; devices that match later get it too."
        if ((Show-Message $question 'Device Tag Rules' 'Question' 'YesNo') -ne 'Yes') { return }
        $body = ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ ruleId = ''; ruleName = $name; ruleDescription = ''; ruleDefinition = $definition; isDisabled = $false; actions = @([ordered]@{ actionType = 'TaggingAction'; value = $tag }); ruleType = 'Other' })
        $outcome = Invoke-TagRuleChange -Method 'POST' -Body $body -NewName $name -Status 'Creating the device tag rule...'
        Read-TagRules
        $created = @($script:TagRules | Where-Object { "$($_.ruleName)" -eq $name -and @($_.actions | Where-Object { "$($_.value)" -eq $tag }).Count })[0]
        Show-TagRuleOutcome $outcome ([bool]$created) "The rule '$name' was created and read back. $count device(s) match now." "Not applied: the rule '$name' was not found after reading back."
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRulesRename.Add_Click({
    try {
        $rule = $dgTagRules.SelectedItem.Rule; if (-not $rule) { throw 'Select a rule first.' }
        $name = Read-TextInput 'Rename Rule' "New name for the rule '$($rule.ruleName)':" "$($rule.ruleName)"
        if (-not $name -or $name -ceq "$($rule.ruleName)") { return }
        if ($name.Length -gt 100) { throw 'The name can have at most 100 characters.' }
        if ((Show-Message "Rename the rule '$($rule.ruleName)' to '$name'?`n`nTenant: $($script:Connection.TenantId)" 'Device Tag Rules' 'Question' 'YesNo') -ne 'Yes') { return }
        $outcome = Invoke-TagRuleChange -Method 'PATCH' -RuleId "$($rule.ruleId)" -Body (New-TagRuleBody $rule -Name $name) -Expected (Get-TagRuleFingerprint $rule) -NewName $name -Status 'Renaming the rule...'
        Read-TagRules
        $now = Get-TagRuleById "$($rule.ruleId)"
        Show-TagRuleOutcome $outcome ($now -and "$($now.ruleName)" -eq $name) "The rule was renamed to '$name' (read back)." 'Not applied: the rule still has its old name after reading back.'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRulesTag.Add_Click({
    try {
        $rule = $dgTagRules.SelectedItem.Rule; if (-not $rule) { throw 'Select a rule first.' }
        $old = @($rule.actions | Where-Object { "$($_.actionType)" -eq 'TaggingAction' -and -not $_.isDeleted } | ForEach-Object { "$($_.value)" })
        if ($old.Count -ne 1) { throw 'This rule does not have exactly one tag; change it in the portal.' }
        $tag = Read-TextInput 'Change Tag' "New tag for the rule '$($rule.ruleName)' (now: $($old[0])):" $old[0]
        if (-not $tag -or $tag -ceq $old[0]) { return }
        if (-not (Test-TagText $tag)) { throw 'The tag must have 1 to 200 characters, without comma or semicolon.' }
        if ((Show-Message "Change the tag of the rule '$($rule.ruleName)' from '$($old[0])' to '$tag'?`n`nTenant: $($script:Connection.TenantId)`n`nThe $($rule.affectedDevicesCount) matching device(s) get the new tag." 'Device Tag Rules' 'Question' 'YesNo') -ne 'Yes') { return }
        $outcome = Invoke-TagRuleChange -Method 'PATCH' -RuleId "$($rule.ruleId)" -Body (New-TagRuleBody $rule -Tag $tag) -Expected (Get-TagRuleFingerprint $rule) -Status 'Changing the tag of the rule...'
        Read-TagRules
        $now = Get-TagRuleById "$($rule.ruleId)"
        Show-TagRuleOutcome $outcome ($now -and @($now.actions | Where-Object { "$($_.value)" -eq $tag -and -not $_.isDeleted }).Count) "The rule now adds the tag '$tag' (read back)." 'Not applied: the rule still has its old tag after reading back.'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRulesToggle.Add_Click({
    try {
        $rule = $dgTagRules.SelectedItem.Rule; if (-not $rule) { throw 'Select a rule first.' }
        $disable = -not $rule.isDisabled
        if ((Show-Message "Turn the rule '$($rule.ruleName)' $(if ($disable) { 'OFF' } else { 'on' })?`n`nTenant: $($script:Connection.TenantId)$(if ($disable) { "`n`nNew devices no longer get its tag." })" 'Device Tag Rules' 'Question' 'YesNo') -ne 'Yes') { return }
        $outcome = Invoke-TagRuleChange -Method 'PATCH' -RuleId "$($rule.ruleId)" -Body (New-TagRuleBody $rule -Disabled $disable) -Expected (Get-TagRuleFingerprint $rule) -Status 'Saving the rule...'
        Read-TagRules
        $now = Get-TagRuleById "$($rule.ruleId)"
        Show-TagRuleOutcome $outcome ($now -and [bool]$now.isDisabled -eq $disable) "The rule '$($rule.ruleName)' is now $(if ($disable) { 'off' } else { 'on' }) (read back)." "Not applied: the rule is still $(if ($disable) { 'on' } else { 'off' }) after reading back."
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})

$btnTagRulesDelete.Add_Click({
    try {
        $rule = $dgTagRules.SelectedItem.Rule; if (-not $rule) { throw 'Select a rule first.' }
        if ((Show-Message "DELETE the rule '$($rule.ruleName)'?`n`nTenant: $($script:Connection.TenantId)`n`nDevices no longer get its tag automatically. This cannot be undone." 'Device Tag Rules' 'Warning' 'YesNo') -ne 'Yes') { return }
        $outcome = Invoke-TagRuleChange -Method 'DELETE' -RuleId "$($rule.ruleId)" -Expected (Get-TagRuleFingerprint $rule) -Status 'Deleting the rule...'
        Read-TagRules
        Show-TagRuleOutcome $outcome (-not (Get-TagRuleById "$($rule.ruleId)")) "The rule '$($rule.ruleName)' was deleted (read back)." 'Not applied: the rule still exists after reading back.'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Device Tag Rules' 'Error' | Out-Null } }
})
Clear-TagRulesPage

# ---------- Defender for Identity action account ----------
$script:MdiState = $null

function Read-MdiAccount {
    try {
        $result = Invoke-PortalAction -Status 'Reading the Defender for Identity action account...' -Body @'
$c = Get-XdrIdentityConfigurationRemediationActionAccount -Force -ErrorAction Stop
[PSCustomObject]@{ Kind = 'Mdi'; LocalSystem = $c.IsRemediationWithLocalSystemEnabled; Accounts = (ConvertTo-Json -InputObject @($c.RemediationAccounts | Where-Object { $_ }) -Depth 5 -Compress) }
'@
        $item = Get-WorkerItem $result 'Mdi' 'Reading the Defender for Identity action account'
    }
    catch {
        $message = "$($_.Exception.Message)"
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The Defender for Identity setting could not be read. Is Defender for Identity active in this tenant, and does your account have access to it?`n`nMessage: $message"
    }
    if ($item.LocalSystem -isnot [bool]) { throw "The portal did not say which account is used (answer: '$($item.LocalSystem)'). Is Defender for Identity active in this tenant?" }
    # never show anything that looks like a secret
    $accounts = @(ConvertFrom-JsonArray $item.Accounts | ForEach-Object { $a = $_; foreach ($name in @($a.PSObject.Properties.Name)) { if ($name -match 'password|secret|credential') { $a.PSObject.Properties.Remove($name) } }; $a })
    $script:MdiState = @{ LocalSystem = [bool]$item.LocalSystem; Accounts = $accounts }
    if ($item.LocalSystem) { Set-Value $lblMdiMode 'Local System account of the sensor' 'Neutral' } else { Set-Value $lblMdiMode 'Dedicated account' 'Neutral' }
    if ($item.LocalSystem) { Set-Value $lblMdiAccounts 'Not used (Local System)' 'Muted' }
    elseif ($accounts.Count) { Set-Value $lblMdiAccounts "$($accounts.Count) account(s)" 'Good' }
    else { Set-Value $lblMdiAccounts 'None registered: response actions will fail' 'Bad' }
    $rows = @(ConvertTo-FlatRows $accounts)
    $dgMdiAccounts.ItemsSource = $rows
    $dgMdiAccounts.Visibility = if ($rows.Count) { 'Visible' } else { 'Collapsed' }
    $rbMdiLocalSystem.IsEnabled = $true; $rbMdiDedicated.IsEnabled = $true
    $rbMdiLocalSystem.IsChecked = [bool]$item.LocalSystem; $rbMdiDedicated.IsChecked = -not [bool]$item.LocalSystem
    $btnMdiApply.IsEnabled = $true
    $txtMdiInfo.Text = "Read at $((Get-Date).ToString('HH:mm:ss'))."
}

$btnMdiRead.Add_Click({
    try { Read-MdiAccount }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Action Account' 'Error' | Out-Null } }
})

$btnMdiApply.Add_Click({
    try {
        if (-not $script:MdiState) { throw 'Read the current setting first.' }
        $useLocal = [bool]$rbMdiLocalSystem.IsChecked
        if ($useLocal -eq $script:MdiState.LocalSystem) { Show-Message 'This is already the current setting; nothing was changed.' 'MDI Action Account' | Out-Null; return }
        $question = if ($useLocal) {
            "Use the Local System account of the sensor for Defender for Identity response actions?`n`nTenant: $($script:Connection.TenantId)"
        } else {
            "Use a dedicated account for Defender for Identity response actions?`n`nTenant: $($script:Connection.TenantId)`n`nRegister the account (preferably a gMSA) in the portal under Settings > Identities > Manage action accounts. Until it is registered, response actions such as disabling a user will fail."
        }
        if ((Show-Message $question 'MDI Action Account' 'Warning' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Changing the Defender for Identity action account...' -Params '$UseLocal' -Arguments @($useLocal) -Body @'
$e = @()
$null = Set-XdrIdentityConfigurationRemediationActionAccount -UseLocalSystem ([bool]$UseLocal) -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'MdiSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
        $problems = @(@(@($result.Output | Where-Object { $_.Kind -eq 'MdiSet' }).Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdiAccount
        if ($script:MdiState.LocalSystem -ne $useLocal -or $problems.Count) {
            $text = 'The setting was not changed.'
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'MDI Action Account' 'Warning' | Out-Null
        } else { Show-Message 'The setting was changed and read back.' 'MDI Action Account' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Action Account' 'Error' | Out-Null } }
})

# ---------- Defender for Identity sensors (read-only) ----------
# XDRInternals has no cmdlet for the sensor list, so this uses the portal API of the Sensor Management page through
# Invoke-XdrRestMethod (GET only): apiproxy/aatp/odata/sensors, odata/healthIssues and api/sensors/domainControllerCoverage.
$script:MdiSensorState = $null
$script:MdiSensorsWorker = @'
$base = 'https://security.microsoft.com/apiproxy/aatp'
function Get-MdiPaged([string]$Collection) {
    $all = @(); $skip = 0; $total = $null
    do {
        # the portal can return the same page twice in one answer: take the first copy
        $page = @(Invoke-XdrRestMethod -Uri "$base/odata/$Collection`?`$count=true&`$top=100&`$skip=$skip" -ErrorAction Stop)[0]
        $items = @($page.value | Where-Object { $_ })
        $all += $items; $skip += 100
        if ($page.PSObject.Properties['@odata.count']) { $total = [int]$page.'@odata.count' }
    } while ($items.Count -eq 100 -and ($null -eq $total -or $all.Count -lt $total) -and $skip -lt 5000)
    return ,$all
}
$sensors = Get-MdiPaged 'sensors'
$health = @(); $healthError = ''
try { $health = Get-MdiPaged 'healthIssues' } catch { $healthError = "$($_.Exception.Message)" }
$coverage = $null; $coverageError = ''
# sensorsCoverage (what the portal itself reads) also covers AD CS, AD FS and Entra Connect; domainControllerCoverage is the fallback
try { $coverage = @(Invoke-XdrRestMethod -Uri "$base/api/sensors/sensorsCoverage" -ErrorAction Stop)[0] } catch { $coverageError = "$($_.Exception.Message)" }
if (-not $coverage -or $null -eq $coverage.PSObject.Properties['DomainControllerCount']) {
    try { $coverage = @(Invoke-XdrRestMethod -Uri "$base/api/sensors/domainControllerCoverage" -ErrorAction Stop)[0]; $coverageError = '' } catch { $coverageError = "$($_.Exception.Message)" }
}
[PSCustomObject]@{
    Kind = 'MdiSensors'
    Sensors = (ConvertTo-Json -InputObject @($sensors) -Depth 10 -Compress)
    Health = (ConvertTo-Json -InputObject @($health) -Depth 10 -Compress)
    Coverage = $(if ($coverage) { ConvertTo-Json -InputObject $coverage -Depth 5 -Compress } else { '' })
    HealthError = $healthError; CoverageError = $coverageError
}
'@

# 'NotHealthyMedium' -> 'Not healthy (medium)', 'DomainControllerIntegrated' -> 'Domain Controller Integrated'
function Format-MdiValue {
    param($Value)
    $text = "$Value"
    if (-not $text) { return '' }
    if ($text -match '^NotHealthy(\w+)$') { return "Not healthy ($($Matches[1].ToLower()))" }
    return ($text -creplace '(?<=[a-z0-9])(?=[A-Z])', ' ')
}

# A portal time (DateTime or ISO text) as local time, or '' when there is none
function Format-MdiTime {
    param($Value, [switch]$WithAge)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    $time = if ($Value -is [datetime]) { $Value } else {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { return "$Value" }
        $parsed
    }
    if ($time.Kind -eq 'Utc') { $time = $time.ToLocalTime() }
    $text = $time.ToString('yyyy-MM-dd HH:mm')
    if ($WithAge) {
        $age = (Get-Date) - $time
        $text += if ($age.TotalDays -ge 2) { ", $([int][math]::Floor($age.TotalDays)) days ago" } elseif ($age.TotalHours -ge 2) { ", $([int][math]::Floor($age.TotalHours)) hours ago" } else { '' }
    }
    return $text
}

function Clear-MdiSensorsPage {
    $script:MdiSensorState = $null
    if (-not $dgSensors) { return }
    $dgSensors.ItemsSource = $null; $dgSensorHealth.ItemsSource = $null
    $txtSensorsSummary.Text = if ($script:Connection) { 'Click Read Sensors to read the sensors of this tenant.' } else { 'Connect to a tenant, then read its sensors.' }
    $txtSensorsWarnings.Text = ''; $txtSensorsWarnings.Visibility = 'Collapsed'
    $txtSensorHealthDetail.Text = "Select a health issue to see its description and Microsoft's recommendations."
    $btnSensorsExport.IsEnabled = $false
}

function Read-MdiSensors {
    try {
        $result = Invoke-PortalAction -Status 'Reading the Defender for Identity sensors...' -Body $script:MdiSensorsWorker
        $item = Get-WorkerItem $result 'MdiSensors' 'Reading the Defender for Identity sensors'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdiSensorsPage    # never leave an earlier read on screen as if it were current
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The Defender for Identity sensors could not be read. Is Defender for Identity active in this tenant, and does your account have access to it?`n`nMessage: $message"
    }
    # remove duplicates (the portal can send a page twice)
    $seen = @{}
    $sensors = @(ConvertFrom-JsonArray $item.Sensors | Where-Object { $key = "$($_.Id)"; if (-not $key) { $true } elseif ($seen.ContainsKey($key)) { $false } else { $seen[$key] = $true; $true } })
    $seen = @{}
    $health = @(ConvertFrom-JsonArray $item.Health | Where-Object { $key = "$($_.Id)"; if (-not $key) { $true } elseif ($seen.ContainsKey($key)) { $false } else { $seen[$key] = $true; $true } })
    $coverage = if ($item.Coverage) { ConvertFrom-Json -InputObject $item.Coverage } else { $null }
    $script:MdiSensorState = @{ TenantId = $script:Connection.TenantId; ReadAt = Get-Date; Sensors = $sensors; Health = $health; Coverage = $coverage }

    $dgSensors.ItemsSource = @($sensors | Sort-Object { "$($_.DomainName)" }, { "$($_.Name)" } | ForEach-Object {
        $settings = $_.PSObject.Properties['Settings']
        $delayed = if ($settings -and $settings.Value -and $null -ne $settings.Value.PSObject.Properties['IsDelayedDeploymentEnabled']) { if ($settings.Value.IsDelayedDeploymentEnabled) { 'Yes' } else { 'No' } } else { '' }
        [PSCustomObject]@{
            Name = "$($_.Name)"; Domain = "$($_.DomainName)"; Type = Format-MdiValue $_.SensorType; Version = "$($_.Version)"
            Status = Format-MdiValue $_.DeploymentStatus; Health = Format-MdiValue $_.SensorHealthStatus; OpenIssues = "$($_.OpenHealthIssuesCount)"
            ConnectionTime = Format-MdiTime $_.ConnectionTime; OS = "$($_.OperatingSystem)"; DelayedUpdate = $delayed
        }
    })
    $severityOrder = @{ High = 0; Medium = 1; Low = 2 }
    $dgSensorHealth.ItemsSource = @($health | Sort-Object { if ("$($_.Status)" -eq 'Open') { 0 } else { 1 } }, { $o = $severityOrder["$($_.Severity)"]; if ($null -eq $o) { 9 } else { $o } } | ForEach-Object {
        $targets = @(@($_.SensorDNSNames) + @($_.DomainNames) | Where-Object { $_ })
        [PSCustomObject]@{
            Severity = "$($_.Severity)"; Status = "$($_.Status)"; Title = "$($_.DisplayName)"; Targets = ($targets -join ', ')
            Created = Format-MdiTime $_.CreatedDateTime; Modified = Format-MdiTime $_.LastModifiedDateTime
            Description = "$($_.Description)"; Recommendations = @($_.Recommendations | Where-Object { $_ })
        }
    })
    $txtSensorHealthDetail.Text = "Select a health issue to see its description and Microsoft's recommendations."

    # summary and warnings
    $open = @($health | Where-Object { "$($_.Status)" -eq 'Open' })
    $parts = @("$($sensors.Count) sensor(s).")
    # coverage per server role: sensorsCoverage reports Uncovered...Count, domainControllerCoverage MonitoredDomainControllerCount
    $roles = @()
    if ($coverage -and $null -ne $coverage.PSObject.Properties['DomainControllerCount']) {
        foreach ($role in @(@('DomainController', 'domain controller(s)'), @('Adcs', 'AD CS server(s)'), @('Adfs', 'AD FS server(s)'), @('EntraConnect', 'Entra Connect server(s)'))) {
            $total = $coverage.PSObject.Properties["$($role[0])Count"]
            if (-not $total) { continue }
            $uncovered = $coverage.PSObject.Properties["Uncovered$($role[0])Count"]
            $monitored = if ($uncovered) { [int]$total.Value - [int]$uncovered.Value } elseif ($role[0] -eq 'DomainController' -and $coverage.PSObject.Properties['MonitoredDomainControllerCount']) { [int]$coverage.MonitoredDomainControllerCount } else { continue }
            if ($role[0] -ne 'DomainController' -and [int]$total.Value -eq 0) { continue }
            $roles += @{ Name = $role[1]; Total = [int]$total.Value; Monitored = $monitored }
        }
        $parts += (($roles | ForEach-Object { "$($_.Monitored) of $($_.Total) $($_.Name) have a sensor" }) -join ', ') + '.'
    } elseif ($item.CoverageError) { $parts += 'The domain controller coverage could not be read.' }
    $parts += if ($item.HealthError) { 'The health issues could not be read.' } else { "$($open.Count) open health issue(s)." }
    $parts += "Read at $((Get-Date).ToString('HH:mm:ss'))."
    $txtSensorsSummary.Text = $parts -join ' '
    $warnings = @()
    foreach ($role in $roles) { if ($role.Monitored -lt $role.Total) { $warnings += "$($role.Total - $role.Monitored) $($role.Name) have no sensor." } }
    $disconnected = @($sensors | Where-Object { "$($_.DeploymentStatus)" -eq 'Disconnected' })
    if ($disconnected.Count) { $warnings += "Disconnected: " + (($disconnected | ForEach-Object { "$($_.Name) (no contact since $(Format-MdiTime $_.ConnectionTime -WithAge))" }) -join ', ') + '.' }
    $unhealthy = @($sensors | Where-Object { "$($_.SensorHealthStatus)" -and "$($_.SensorHealthStatus)" -ne 'Healthy' -and "$($_.DeploymentStatus)" -ne 'Disconnected' })
    if ($unhealthy.Count) { $warnings += "Not healthy: " + (($unhealthy | ForEach-Object { "$($_.Name) ($((Format-MdiValue $_.SensorHealthStatus) -replace '^Not healthy \((.+)\)$', '$1'))" }) -join ', ') + '.' }
    if (-not $sensors.Count) { $warnings += 'No sensors are installed in this tenant.' }
    $txtSensorsWarnings.Text = $warnings -join "`n"
    $txtSensorsWarnings.Visibility = if ($warnings.Count) { 'Visible' } else { 'Collapsed' }
    $btnSensorsExport.IsEnabled = $true
}

$btnSensorsRead.Add_Click({
    try { Read-MdiSensors }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Sensors' 'Error' | Out-Null } }
})

$dgSensorHealth.Add_SelectionChanged({
    $row = $dgSensorHealth.SelectedItem
    if (-not $row) { return }
    $text = "$($row.Title)" + $(if ($row.Description) { "`n$($row.Description)" } else { '' })
    $text += "`n`nSeverity: $($row.Severity), status: $($row.Status). Created $($row.Created)" + $(if ($row.Modified -and $row.Modified -ne $row.Created) { ", last change $($row.Modified)." } else { '.' })
    if (@($row.Recommendations).Count) { $text += "`n`nRecommendations:`n - " + (@($row.Recommendations) -join "`n - ") }
    $txtSensorHealthDetail.Text = $text
})

$btnSensorsExport.Add_Click({
    try {
        $state = $script:MdiSensorState
        if (-not $state) { throw 'Read the sensors first.' }
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'JSON, everything (*.json)|*.json|CSV, sensor list for Excel (*.csv)|*.csv'
        $dialog.FileName = "mdi-sensors-$($state.TenantId)-$($state.ReadAt.ToString('yyyyMMdd-HHmm'))"
        if (-not $dialog.ShowDialog($Form)) { return }
        if ($dialog.FileName -like '*.csv') {
            $separator = (Get-Culture).TextInfo.ListSeparator
            $csv = @($dgSensors.ItemsSource) | ConvertTo-Csv -NoTypeInformation -Delimiter $separator
            [IO.File]::WriteAllText($dialog.FileName, (($csv -join "`r`n") + "`r`n"), (New-Object Text.UTF8Encoding($true)))
        } else {
            $export = [ordered]@{
                type = 'DefenderConfigurator.MdiSensors'; version = 1; tenantId = $state.TenantId; readAt = $state.ReadAt.ToString('o')
                domainControllerCoverage = $state.Coverage; sensors = @($state.Sensors); healthIssues = @($state.Health)
            }
            [IO.File]::WriteAllText($dialog.FileName, ($export | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
        }
        $txtStatus.Text = "Sensors exported: $($dialog.FileName)"
    }
    catch { Show-Message "$($_.Exception.Message)" 'MDI Sensors' 'Error' | Out-Null }
})

# ---------- Defender for Identity advanced features ----------
# The portal reads GET api/defensor/defensorConfiguration and saves each switch with a POST of only that field,
# for example {"IsAutoWindowsAuditingEnabled":false} (answer 204). Recorded from the portal; not documented.
$script:MdiFeatureNames = [ordered]@{ IsAutoWindowsAuditingEnabled = 'Automatic Windows auditing configuration'; IsAutoActivationEnabled = 'Automatic sensor v3.x activation' }
$script:MdiFeaturesState = $null
$script:MdiDefensorUri = 'https://security.microsoft.com/apiproxy/aatp/api/defensor/defensorConfiguration'

function Clear-MdiFeaturesPage {
    $script:MdiFeaturesState = $null
    if (-not $chkMdiAutoAuditing) { return }
    foreach ($box in $chkMdiAutoAuditing, $chkMdiAutoActivation) { $box.IsChecked = $false; $box.IsEnabled = $false }
    foreach ($label in $lblMdiAutoAuditing, $lblMdiAutoActivation) { Set-Value $label '-' 'Muted' }
    $btnMdiFeaturesApply.IsEnabled = $false; $txtMdiFeaturesInfo.Text = 'Read the current settings first.'
}

function Read-MdiFeatures {
    try {
        $result = Invoke-PortalAction -Status 'Reading the Defender for Identity advanced features...' -Body @"
`$c = @(Invoke-XdrRestMethod -Uri '$($script:MdiDefensorUri)' -ErrorAction Stop)[0]
[PSCustomObject]@{ Kind = 'MdiFeatures'; Json = (ConvertTo-Json -InputObject `$c -Depth 5 -Compress) }
"@
        $item = Get-WorkerItem $result 'MdiFeatures' 'Reading the Defender for Identity advanced features'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdiFeaturesPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The Defender for Identity advanced features could not be read. Is Defender for Identity active in this tenant, and does your account have access to it?`n`nMessage: $message"
    }
    $config = if ($item.Json) { ConvertFrom-Json -InputObject $item.Json } else { $null }
    $state = @{}
    foreach ($name in $script:MdiFeatureNames.Keys) {
        $value = if ($config -and $config.PSObject.Properties[$name]) { $config.$name } else { $null }
        $state[$name] = if ($value -is [bool]) { $value } else { $null }
    }
    if ($null -eq $state.IsAutoWindowsAuditingEnabled -and $null -eq $state.IsAutoActivationEnabled) {
        Clear-MdiFeaturesPage
        throw "The portal did not return the advanced features in the expected form (answer: $($item.Json)). The portal API may have changed; use the portal for now."
    }
    $script:MdiFeaturesState = $state
    foreach ($pair in @(@('IsAutoWindowsAuditingEnabled', $chkMdiAutoAuditing, $lblMdiAutoAuditing), @('IsAutoActivationEnabled', $chkMdiAutoActivation, $lblMdiAutoActivation))) {
        $value = $state[$pair[0]]
        if ($null -eq $value) { $pair[1].IsEnabled = $false; $pair[1].IsChecked = $false; Set-Value $pair[2] 'Not reported by this tenant' 'Muted' }
        else { $pair[1].IsEnabled = $true; $pair[1].IsChecked = $value; Set-Value $pair[2] "Currently: $(if ($value) { 'On' } else { 'Off' })" $(if ($value) { 'Good' } else { 'Neutral' }) }
    }
    $btnMdiFeaturesApply.IsEnabled = $true
    $txtMdiFeaturesInfo.Text = "Read at $((Get-Date).ToString('HH:mm:ss'))."
}

$btnMdiFeaturesRead.Add_Click({
    try { Read-MdiFeatures }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Advanced Features' 'Error' | Out-Null } }
})

$btnMdiFeaturesApply.Add_Click({
    try {
        $state = $script:MdiFeaturesState
        if (-not $state) { throw 'Read the current settings first.' }
        $wanted = @{ IsAutoWindowsAuditingEnabled = [bool]$chkMdiAutoAuditing.IsChecked; IsAutoActivationEnabled = [bool]$chkMdiAutoActivation.IsChecked }
        $changes = @($script:MdiFeatureNames.Keys | Where-Object { $null -ne $state[$_] -and $wanted[$_] -ne $state[$_] })
        if (-not $changes.Count) { Show-Message 'These are already the current settings; nothing was changed.' 'MDI Advanced Features' | Out-Null; return }
        $lines = @($changes | ForEach-Object { " - $($script:MdiFeatureNames[$_]): $(if ($state[$_]) { 'On' } else { 'Off' }) -> $(if ($wanted[$_]) { 'On' } else { 'Off' })" })
        $activating = $changes -contains 'IsAutoActivationEnabled' -and $wanted.IsAutoActivationEnabled
        $question = "Change these Defender for Identity settings?`n`nTenant: $($script:Connection.TenantId)`n`n$($lines -join "`n")"
        if ($activating) { $question += "`n`nWARNING: with automatic activation, every eligible server onboarded to Defender for Endpoint is activated with the sensor v3.x, starting within about an hour. Make sure that is what the customer wants." }
        if ((Show-Message $question 'MDI Advanced Features' $(if ($activating) { 'Warning' } else { 'Question' }) 'YesNo') -ne 'Yes') { return }
        # one POST per switch, with only that field, as the portal does
        $bodies = ConvertTo-Json -InputObject @($changes | ForEach-Object { @{ $_ = $wanted[$_] } }) -Compress
        $result = Invoke-PortalAction -Status 'Saving the Defender for Identity advanced features...' -Params '$BodiesJson' -Arguments @($bodies) -Body @"
`$errors = @()
foreach (`$change in @(ConvertFrom-Json -InputObject `$BodiesJson)) {
    try { [void](Invoke-XdrRestMethod -Uri '$($script:MdiDefensorUri)' -Method POST -Body (ConvertTo-Json -InputObject `$change -Compress) -ContentType 'application/json' -ErrorAction Stop) }
    catch { `$errors += "`$(`$_.Exception.Message)"; break }
}
[PSCustomObject]@{ Kind = 'MdiFeaturesSet'; Errors = @(`$errors) }
"@
        $problems = @(@(@($result.Output | Where-Object { $_.Kind -eq 'MdiFeaturesSet' }).Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdiFeatures
        $notApplied = @($changes | Where-Object { $script:MdiFeaturesState[$_] -ne $wanted[$_] })
        if ($notApplied.Count -or $problems.Count) {
            $text = if ($notApplied.Count) { "Not applied: $(($notApplied | ForEach-Object { $script:MdiFeatureNames[$_] }) -join ', ')." } else { 'The settings were read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'MDI Advanced Features' 'Warning' | Out-Null
        } else { Show-Message "The change was saved and read back:`n$($lines -join "`n")" 'MDI Advanced Features' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Advanced Features' 'Error' | Out-Null } }
})

# ---------- Defender for Identity directory services accounts ----------
# Read: GET odata/directoryServices (paged). Add: POST odata/directoryServices with the same body the portal sends for a
# gMSA (answer 201). Removing was not recorded from the portal, so this page does not remove accounts.
$script:MdiDirectoryUri = 'https://security.microsoft.com/apiproxy/aatp/odata/directoryServices'
$script:MdiDirectoryAccounts = $null
$script:MdiDirectoryReadWorker = @'
$all = @(); $skip = 0
do {
    $page = @(Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/aatp/odata/directoryServices?`$count=true&`$top=100&`$skip=$skip" -ErrorAction Stop)[0]
    $items = @($page.value | Where-Object { $_ }); $all += $items; $skip += 100
} while ($items.Count -eq 100 -and $skip -lt 5000)
'@

function Clear-MdiDirectoryPage {
    $script:MdiDirectoryAccounts = $null
    if (-not $dgMdiDirectory) { return }
    $dgMdiDirectory.ItemsSource = $null; $btnMdiDirectoryAdd.IsEnabled = $false
    $txtMdiDirectoryInfo.Text = if ($script:Connection) { 'Click Read Accounts to read the accounts of this tenant.' } else { 'Connect to a tenant, then read its accounts.' }
}

# never keep or show anything that looks like a secret
function Remove-SecretProperty { param($Items) return @($Items | ForEach-Object { $a = $_; foreach ($name in @($a.PSObject.Properties.Name)) { if ($name -match 'password|secret|credential') { $a.PSObject.Properties.Remove($name) } }; $a }) }

function Show-MdiDirectory {
    param($Accounts)
    $script:MdiDirectoryAccounts = @($Accounts)
    $dgMdiDirectory.ItemsSource = @($Accounts | Sort-Object { "$($_.DomainDnsName)" }, { "$($_.AccountName)" } | ForEach-Object {
        [PSCustomObject]@{ Account = "$($_.AccountName)"; Domain = "$($_.DomainDnsName)"; Gmsa = $(if ($_.IsGroupManagedServiceAccount) { 'Yes' } else { 'No' }); SingleLabel = $(if ($_.IsSingleLabelAccountDomainName) { 'Yes' } else { 'No' }); Id = "$($_.Id)" }
    })
    $notGmsa = @($Accounts | Where-Object { -not $_.IsGroupManagedServiceAccount })
    $txtMdiDirectoryInfo.Text = "$(@($Accounts).Count) account(s)" + $(if ($notGmsa.Count) { ", of which $($notGmsa.Count) with a password (not a gMSA). Microsoft recommends a gMSA." } else { '.' }) + " Read at $((Get-Date).ToString('HH:mm:ss'))."
    if (-not $txtMdiDirectoryDomain.Text.Trim()) { $txtMdiDirectoryDomain.Text = "$(@($Accounts | Where-Object { $_.DomainDnsName })[0].DomainDnsName)" }
    $btnMdiDirectoryAdd.IsEnabled = $true
}

function Read-MdiDirectory {
    try {
        $result = Invoke-PortalAction -Status 'Reading the directory services accounts...' -Body ($script:MdiDirectoryReadWorker + "`n[PSCustomObject]@{ Kind = 'MdiDirectory'; Json = (ConvertTo-Json -InputObject @(`$all) -Depth 5 -Compress) }")
        $item = Get-WorkerItem $result 'MdiDirectory' 'Reading the directory services accounts'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdiDirectoryPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The directory services accounts could not be read. Is Defender for Identity active in this tenant, and does your account have access to it?`n`nMessage: $message"
    }
    Show-MdiDirectory (Remove-SecretProperty (ConvertFrom-JsonArray $item.Json))
}

$btnMdiDirectoryRead.Add_Click({
    try { Read-MdiDirectory }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Directory Accounts' 'Error' | Out-Null } }
})

$btnMdiDirectoryAdd.Add_Click({
    try {
        if ($null -eq $script:MdiDirectoryAccounts) { throw 'Read the accounts first.' }
        $account = $txtMdiDirectoryAccount.Text.Trim(); $domain = $txtMdiDirectoryDomain.Text.Trim().TrimEnd('.')
        if (-not $account) { throw 'Enter the name of the gMSA.' }
        if ($account -match '[\\@/\s]') { throw 'Enter only the account name, without a domain (for example gmsa_MDI, not CONTOSO\gmsa_MDI or gmsa_MDI@contoso.local).' }
        if ($account.EndsWith('$')) { throw 'Enter the name without the $ at the end, as the portal does (for example gmsa_MDI).' }
        if ($account -notmatch '^[A-Za-z0-9_.\-]{1,64}$') { throw 'The account name may only contain letters, digits, _ . and -.' }
        if ($domain -notmatch '^[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*$') { throw 'Enter the DNS name of the Active Directory domain, for example contoso.local.' }
        $id = "$account@$domain".ToLowerInvariant()
        if (@($script:MdiDirectoryAccounts | Where-Object { "$($_.Id)".ToLowerInvariant() -eq $id }).Count) {
            Show-Message "The account $account in $domain is already registered; nothing was added." 'MDI Directory Accounts' | Out-Null; return
        }
        $singleLabel = -not $domain.Contains('.')
        $question = "Add this gMSA as a directory services account?`n`nTenant: $($script:Connection.TenantId)`nAccount: $account`nDomain: $domain$(if ($singleLabel) { ' (single-label domain)' })`n`nThe gMSA must exist in Active Directory, and the servers with a sensor must be allowed to retrieve its password."
        if ((Show-Message $question 'MDI Directory Accounts' 'Question' 'YesNo') -ne 'Yes') { return }
        # the exact body the portal sends for a gMSA
        $body = [ordered]@{ Id = ''; AccountName = $account; DomainDnsName = $domain; AccountPassword = $null; IsGroupManagedServiceAccount = $true; IsSingleLabelAccountDomainName = $singleLabel } | ConvertTo-Json -Compress
        $result = Invoke-PortalAction -Status 'Adding the directory services account...' -Params '$BodyJson, $ExpectedId' -Arguments @($body, $id) -Body ($script:MdiDirectoryReadWorker + @'

# checked again in the same call: never add an account that exists already
if (@($all | Where-Object { "$($_.Id)".ToLowerInvariant() -eq $ExpectedId }).Count) { [PSCustomObject]@{ Kind = 'MdiDirectoryAdd'; Status = 'Exists'; Errors = @() }; return }
$errors = @()
try { [void](Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/aatp/odata/directoryServices' -Method POST -Body $BodyJson -ContentType 'application/json' -ErrorAction Stop) }
catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdiDirectoryAdd'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdiDirectoryAdd' 'Adding the directory services account'
        Read-MdiDirectory
        if ($outcome.Status -eq 'Exists') { Show-Message "The account $account in $domain already exists in the tenant; nothing was added." 'MDI Directory Accounts' | Out-Null; return }
        $found = @($script:MdiDirectoryAccounts | Where-Object { "$($_.Id)".ToLowerInvariant() -eq $id }).Count -gt 0
        if ($found -and -not @($outcome.Errors).Count) {
            $txtMdiDirectoryAccount.Text = ''
            Show-Message "The gMSA $account was added and read back.`n`nCheck the sensor health issues in a while: a sensor that cannot retrieve the password reports it there." 'MDI Directory Accounts' | Out-Null
        } else {
            $text = if ($found) { 'The account is in the list now, but the portal reported a problem.' } else { 'The account was not added.' }
            if (@($outcome.Errors).Count) { $text += "`n`nMessage from the portal:`n - " + ((@($outcome.Errors) | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'MDI Directory Accounts' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDI Directory Accounts' 'Error' | Out-Null } }
})

# ==================== CLOUD APPS (Defender for Cloud Apps, portal API) ====================
# Through the Defender portal session, under https://security.microsoft.com/apiproxy/mcas/cas/api. Requests recorded from
# the portal: settings (GET v1/settings/), app connectors (POST v1/app_connectors/), Microsoft 365 connector components
# (GET oauth/config/?appId=11161), file monitoring (POST v1/settings/file_monitoring/, multipart form), IP address ranges
# (POST v1/subnet/ paged list, POST v1/subnet/create_rule/, DELETE v1/subnet/<id>/).
$script:MdaBase = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
$script:MdaM365AppId = 11161
$script:MdaComponentNames = [ordered]@{
    'workloadSelectionStatus.Entities' = 'Microsoft Entra users and groups'; 'workloadSelectionStatus.AADEvents' = 'Microsoft Entra management events'
    'workloadSelectionStatus.AADLoginsEvents' = 'Microsoft Entra sign-in events'; 'workloadSelectionStatus.Apps' = 'Microsoft Entra apps'
    'workloadSelectionStatus.Events' = 'Microsoft 365 activities'; 'workloadSelectionStatus.Files' = 'Microsoft 365 files'
}
$script:MdaCategories = @{ 1 = 'Corporate'; 2 = 'Administrative'; 3 = 'Risky'; 4 = 'VPN'; 5 = 'Cloud provider'; 6 = 'Other' }
$script:MdaState = $null
$script:MdaRanges = $null

function Format-MdaTime { param($Milliseconds) if (-not $Milliseconds) { return '-' }; try { return [DateTimeOffset]::FromUnixTimeMilliseconds([long][double]$Milliseconds).LocalDateTime.ToString('yyyy-MM-dd HH:mm') } catch { return "$Milliseconds" } }

# ---------- Overview ----------
$script:MdaOverviewWorker = @'
$base = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
$settings = Invoke-XdrRestMethod -Uri "$base/v1/settings/" -ErrorAction Stop
$connectors = @(); $connectorError = ''
try { $answer = Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/" -Method POST -Body '{"limit":500}' -ContentType 'application/json' -ErrorAction Stop; $connectors = @($answer.data | Where-Object { $_ }) }
catch { $connectorError = "$($_.Exception.Message)" }
$m365 = $null; $m365Error = ''
if (@($connectors | Where-Object { "$($_.appId)" -eq '11161' }).Count) {
    try { $m365 = Invoke-XdrRestMethod -Uri "$base/oauth/config/?appId=11161" -ErrorAction Stop } catch { $m365Error = "$($_.Exception.Message)" }
}
$mdeLicense = $null
try { $mdeLicense = [bool](Invoke-XdrRestMethod -Uri "$base/v1/MDATP/is_mdatp_license_enabled/" -ErrorAction Stop).isEnabled } catch { }
$enrichment = $null; $enrichmentError = ''
try { $e = Invoke-XdrRestMethod -Uri "$base/v1/tenant_config/resolveDiscoveryUserWithAAD/" -ErrorAction Stop; if ($e -and $e -isnot [string] -and $e.value -is [bool]) { $enrichment = $e.value } else { $enrichmentError = 'unexpected answer' } } catch { $enrichmentError = "$($_.Exception.Message)" }
$rows = @($connectors | ForEach-Object { [PSCustomObject]@{ AppId = "$($_.appId)"; AppName = "$($_.name)"; Instance = "$($_.instanceName)"; Name = $(if ("$($_.instanceName)") { "$($_.name) ($($_.instanceName))" } else { "$($_.name)" }); Connected = $_.api.isConnected; Enabled = $_.api.isEnabled; LastConnected = $_.api.lastConnected; Users = $_.api.usersCount } })
[PSCustomObject]@{ Kind = 'MdaOverview'; Settings = (ConvertTo-Json -InputObject $settings -Depth 6 -Compress); Connectors = (ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress); ConnectorError = $connectorError
    M365 = $(if ($m365) { ConvertTo-Json -InputObject $m365 -Depth 3 -Compress } else { '' }); M365Error = $m365Error; MdeLicense = $mdeLicense; Enrichment = $enrichment; EnrichmentError = $enrichmentError }
'@

# Settings > Cloud apps saves its settings as a multipart form to v1/settings/ (the answer is the full settings object).
# The worker reads the settings fresh in the same call and sends the fields the portal sends, with only one value changed.
$script:MdaFormHelper = @'
function Read-MdaSettings {
    $s = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/settings/' -ErrorAction Stop
    if ($s -is [string] -or -not $s.PSObject.Properties['domains']) { throw 'The portal did not return the settings in the expected form.' }
    return $s
}
function Send-MdaSettingsForm($Fields) {
    $boundary = '----DefenderConfigurator' + [guid]::NewGuid().ToString('N')
    $text = [System.Text.StringBuilder]::new()
    foreach ($key in $Fields.Keys) { [void]$text.Append("--$boundary`r`nContent-Disposition: form-data; name=`"$key`"`r`n`r`n$($Fields[$key])`r`n") }
    [void]$text.Append("--$boundary--`r`n")
    return Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/settings/' -Method POST -Body $text.ToString() -ContentType "multipart/form-data; boundary=$boundary" -ErrorAction Stop
}
function ConvertTo-FormBool($Value) { if ($Value) { 'true' } else { 'false' } }
'@

function Clear-MdaOverviewPage {
    $script:MdaState = $null
    if (-not $dgMdaConnectors) { return }
    $dgMdaConnectors.ItemsSource = $null; $dgMdaComponents.ItemsSource = $null
    $btnMdaConnectorEnable.IsEnabled = $false; $btnMdaComponentsOn.IsEnabled = $false
    $chkMdaUserEnrichment.IsChecked = $false; $chkMdaUserEnrichment.IsEnabled = $false; $btnMdaUserEnrichmentApply.IsEnabled = $false
    Set-Value $lblMdaOrg '-' 'Muted'; $txtMdaDomains.Text = ''
    $chkMdaFileMonitoring.IsChecked = $false; $chkMdaEnforce.IsChecked = $false
    foreach ($control in $chkMdaFileMonitoring, $btnMdaFileMonitoringApply, $chkMdaEnforce, $btnMdaEnforceApply, $txtMdaDomains, $btnMdaDomainsSave) { $control.IsEnabled = $false }
    Set-Value $lblMdaMdeLicense '-' 'Muted'
    $txtMdaSummary.Foreground = '#111827'
    $txtMdaSummary.Text = if ($script:Connection) { 'Click Read Current Settings to read the settings of this tenant.' } else { 'Connect to a tenant on the Defender Sign-in page, then read its settings.' }
    foreach ($info in $txtMdaConnectorsInfo, $txtMdaMdeInfo, $txtMdaOrgInfo) { $info.Text = if ($script:Connection) { 'Read the current settings first.' } else { 'Connect to a tenant on the Defender Sign-in page first.' } }
}

function Read-MdaOverview {
    try {
        $result = Invoke-PortalAction -Status 'Reading the Defender for Cloud Apps settings...' -Body $script:MdaOverviewWorker
        $item = Get-WorkerItem $result 'MdaOverview' 'Reading the Defender for Cloud Apps settings'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdaOverviewPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The Defender for Cloud Apps settings could not be read. Does the tenant have Defender for Cloud Apps, and does your account have access to its settings?`n`nMessage: $message"
    }
    $settings = if ($item.Settings) { ConvertFrom-Json -InputObject $item.Settings } else { $null }
    if (-not $settings -or $settings -is [string] -or $settings.fileMonitoringEnabled -isnot [bool]) {
        Clear-MdaOverviewPage
        throw 'The portal did not return the Defender for Cloud Apps settings in the expected form. The portal API may have changed; use the portal for now.'
    }
    $connectors = @(ConvertFrom-JsonArray $item.Connectors)
    $m365Row = @($connectors | Where-Object { $_.AppId -eq "$($script:MdaM365AppId)" })[0]
    $m365 = if ($item.M365) { ConvertFrom-Json -InputObject $item.M365 } else { $null }
    $dgMdaConnectors.ItemsSource = @($connectors | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Connected = (Format-YesNo $_.Connected); Enabled = (Format-YesNo $_.Enabled); LastConnected = (Format-MdaTime $_.LastConnected); Users = $(if ($null -ne $_.Users) { $_.Users } else { '-' }); AppId = "$($_.AppId)"; AppName = "$($_.AppName)"; Instance = "$($_.Instance)"; IsEnabled = [bool]$_.Enabled } })
    $btnMdaConnectorEnable.IsEnabled = $false
    $components = @()
    if ($m365) {
        $components = @($m365.PSObject.Properties | Where-Object { $_.Name -like 'workloadSelectionStatus.*' } | ForEach-Object {
            $on = "$($_.Value)" -eq 'True'
            [PSCustomObject]@{ Component = $(if ($script:MdaComponentNames.Contains($_.Name)) { $script:MdaComponentNames[$_.Name] } else { $_.Name }); State = $(if ($on) { 'On' } else { 'OFF' }); On = $on }
        })
    }
    $dgMdaComponents.ItemsSource = $components
    $btnMdaComponentsOn.IsEnabled = [bool](@($components | Where-Object { -not $_.On }).Count)
    Set-Value $lblMdaOrg $(if ("$($settings.orgDisplayName)") { "$($settings.orgDisplayName)$(if ("$($settings.environmentName)") { " ($($settings.environmentName))" })" } else { '-' }) 'Neutral'
    $domains = @($settings.domains | Where-Object { $_ } | ForEach-Object { "$_" })
    $txtMdaDomains.Text = $domains -join ', '
    $chkMdaFileMonitoring.IsChecked = [bool]$settings.fileMonitoringEnabled
    $chkMdaEnforce.IsChecked = [bool]$settings.appControlEnabled
    foreach ($control in $chkMdaFileMonitoring, $btnMdaFileMonitoringApply, $txtMdaDomains, $btnMdaDomainsSave) { $control.IsEnabled = $true }
    # enforcement needs the Defender for Endpoint licence; without it the switch is shown but cannot be turned on
    $canEnforce = ($item.MdeLicense -ne $false) -or [bool]$settings.appControlEnabled
    $chkMdaEnforce.IsEnabled = $canEnforce; $btnMdaEnforceApply.IsEnabled = $canEnforce
    $script:MdaState = @{ FileMonitoring = [bool]$settings.fileMonitoringEnabled; Enforce = [bool]$settings.appControlEnabled; Domains = $domains; MdeLicense = $item.MdeLicense; Enrichment = $item.Enrichment }
    $hasEnrichment = $item.Enrichment -is [bool]
    $chkMdaUserEnrichment.IsChecked = $hasEnrichment -and $item.Enrichment
    $chkMdaUserEnrichment.IsEnabled = $hasEnrichment; $btnMdaUserEnrichmentApply.IsEnabled = $hasEnrichment
    # what a new tenant often misses
    $warnings = @()
    if ($item.ConnectorError) { $warnings += "The app connectors could not be read: $($item.ConnectorError)" }
    elseif (-not $m365Row) { $warnings += 'There is no Microsoft 365 app connector: most detections, activity and file policies need it.' }
    elseif (-not $m365Row.Connected) { $warnings += 'The Microsoft 365 app connector is not connected.' }
    if ($item.M365Error) { $warnings += "The Microsoft 365 connector components could not be read: $($item.M365Error)" }
    $off = @($components | Where-Object { -not $_.On } | ForEach-Object { $_.Component })
    if ($off.Count) { $warnings += "Microsoft 365 connector components turned off: $($off -join ', ')." }
    if (-not $settings.fileMonitoringEnabled) { $warnings += 'File monitoring is off: file policies and malware detection on files do not work.' }
    if (-not $domains.Count) { $warnings += 'No managed domains: users and files cannot be told apart as internal or external.' }
    if ($item.Enrichment -eq $false) { $warnings += 'User enrichment is off: Cloud Discovery shows the user identifiers from the logs instead of Microsoft Entra ID user names.' }
    if ($item.MdeLicense -eq $false) { $warnings += 'Defender for Endpoint is not licensed or not connected: Enforce app access cannot be used.' }
    elseif (-not $settings.appControlEnabled) { $warnings += 'Enforce app access is off: apps marked Unsanctioned are not blocked on devices.' }
    $readAt = "Read at $((Get-Date).ToString('HH:mm:ss'))."
    $txtMdaSummary.Text = $(if ($warnings.Count) { "Check:`n - $($warnings -join "`n - ")" } else { 'No problems found in these settings.' }) + "`n$readAt"
    $txtMdaSummary.Foreground = if ($warnings.Count) { '#8A5A00' } else { '#0E700E' }
    # the status line of each detail page
    $txtMdaConnectorsInfo.Text = $(if ($item.ConnectorError) { "The app connectors could not be read: $($item.ConnectorError)" } elseif (-not $m365Row) { "$($connectors.Count) connector(s), no Microsoft 365 connector." } elseif ($off.Count) { "$($connectors.Count) connector(s); Microsoft 365 components off: $($off -join ', ')." } else { "$($connectors.Count) connector(s)." }) + " $readAt"
    if ($item.MdeLicense -eq $true) { Set-Value $lblMdaMdeLicense 'Licensed and connected' 'Good' } elseif ($item.MdeLicense -eq $false) { Set-Value $lblMdaMdeLicense 'Not licensed or not connected' 'Bad' } else { Set-Value $lblMdaMdeLicense 'Could not be checked' 'Warn' }
    $txtMdaMdeInfo.Text = "Enforce app access is $(if ($settings.appControlEnabled) { 'on' } else { 'off' })$(if ($item.MdeLicense -eq $false -and -not $settings.appControlEnabled) { '; it cannot be turned on without Defender for Endpoint' }). $readAt"
    $enrichmentText = if ($hasEnrichment) { "user enrichment is $(if ($item.Enrichment) { 'on' } else { 'off' })" } else { "user enrichment could not be read$(if ($item.EnrichmentError) { " ($($item.EnrichmentError))" })" }
    $txtMdaOrgInfo.Text = "$($domains.Count) managed domain(s); file monitoring is $(if ($settings.fileMonitoringEnabled) { 'on' } else { 'off' }); $enrichmentText. $readAt"
}

foreach ($button in $btnMdaRead, $btnMdaConnectorsRead, $btnMdaMdeRead, $btnMdaOrgRead) {
    $button.Add_Click({
        try { Read-MdaOverview }
        catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
    })
}

# ---------- App connectors: enable a connector, turn on the Microsoft 365 components ----------
# Recorded from the portal (App connectors > ... > Enable, and Microsoft 365 > Edit settings):
#   POST v1/app_connectors/<appId>/enable_app_connector/  {"saasId":<appId>,"appName":"<name>","appInstanceName":null}  (answer 204)
#   POST app_connectors/set_app_settings/  {"appId":11161,"workloadSelectionStatus.<component>":"true", ...}  (all six, answer {})
# Only switching ON was recorded and is offered; disabling a connector or turning a component off stays in the portal.
$script:MdaComponentKeys = @('workloadSelectionStatus.Entities', 'workloadSelectionStatus.AADEvents', 'workloadSelectionStatus.AADLoginsEvents', 'workloadSelectionStatus.Apps', 'workloadSelectionStatus.Events', 'workloadSelectionStatus.Files')

$dgMdaConnectors.Add_SelectionChanged({
    $row = $dgMdaConnectors.SelectedItem
    $btnMdaConnectorEnable.IsEnabled = [bool]($row -and -not $row.IsEnabled -and "$($row.AppId)" -match '^\d+$')
})

$btnMdaConnectorEnable.Add_Click({
    try {
        $row = $dgMdaConnectors.SelectedItem
        if (-not $row -or "$($row.AppId)" -notmatch '^\d+$') { throw 'Select a connector first.' }
        if ($row.IsEnabled) { Show-Message "$($row.Name) is already enabled; nothing was changed." 'Cloud Apps' | Out-Null; return }
        $question = "Enable the app connector $($row.Name)?`n`nTenant: $($script:Connection.TenantId)`n`nDefender for Cloud Apps starts collecting data from this app again with the connection that was set up before. If that connection no longer works, the connector stays disconnected: connect it again in the portal."
        if ((Show-Message $question 'Cloud Apps' 'Question' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status "Enabling the app connector $($row.Name)..." -Params '$AppId, $AppName, $Instance' -Arguments @([int]$row.AppId, "$($row.AppName)", "$($row.Instance)") -Body @'
$base = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
# read again in the same call: only a connector that exists and is still disabled is enabled
$answer = Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/" -Method POST -Body '{"limit":500}' -ContentType 'application/json' -ErrorAction Stop
$current = @($answer.data | Where-Object { $_ -and "$($_.appId)" -eq "$AppId" -and "$($_.instanceName)" -eq "$Instance" })
if ($current.Count -ne 1) { [PSCustomObject]@{ Kind = 'MdaConnectorEnable'; Status = 'NotFound'; Errors = @() }; return }
if ($current[0].api.isEnabled) { [PSCustomObject]@{ Kind = 'MdaConnectorEnable'; Status = 'AlreadyOn'; Errors = @() }; return }
$body = ConvertTo-Json -Compress -InputObject ([ordered]@{ saasId = [int]$AppId; appName = "$($current[0].name)"; appInstanceName = $(if ($Instance) { $Instance } else { $null }) })
$errors = @()
try { [void](Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/$AppId/enable_app_connector/" -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop) } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaConnectorEnable'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@
        $outcome = Get-WorkerItem $result 'MdaConnectorEnable' 'Enabling the app connector'
        Read-MdaOverview
        $now = @($dgMdaConnectors.ItemsSource | Where-Object { "$($_.AppId)" -eq "$($row.AppId)" -and "$($_.Instance)" -eq "$($row.Instance)" })[0]
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        if ($outcome.Status -eq 'NotFound') { Show-Message "The connector $($row.Name) was not found when reading again; nothing was changed." 'Cloud Apps' 'Warning' | Out-Null }
        elseif ($outcome.Status -eq 'AlreadyOn') { Show-Message "$($row.Name) was already enabled when reading again; nothing was changed." 'Cloud Apps' | Out-Null }
        elseif ($now -and $now.IsEnabled -and -not $problems.Count) { Show-Message "$($row.Name) is now enabled (read back). Connected: $($now.Connected)." 'Cloud Apps' | Out-Null }
        else {
            $text = if ($now -and $now.IsEnabled) { 'The connector was read back as enabled, but the portal reported a problem.' } else { "Not applied: $($row.Name) is not enabled after reading back." }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Cloud Apps' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

$btnMdaComponentsOn.Add_Click({
    try {
        $off = @($dgMdaComponents.ItemsSource | Where-Object { -not $_.On } | ForEach-Object { $_.Component })
        if (-not $off.Count) { Show-Message 'All Microsoft 365 connector components are already on; nothing was changed.' 'Cloud Apps' | Out-Null; return }
        $question = "Turn on these Microsoft 365 connector components?`n`nTenant: $($script:Connection.TenantId)`n`n - $($off -join "`n - ")`n`nDefender for Cloud Apps then collects this data from Microsoft 365. The tool sends what Edit settings in the portal sends, with every component on."
        if ((Show-Message $question 'Cloud Apps' 'Question' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Turning on the Microsoft 365 connector components...' -Params '$Keys' -Arguments @(, [string[]]$script:MdaComponentKeys) -Body @'
$base = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
# read again in the same call; only the six known components are sent, so stop when the portal shows other ones
$config = Invoke-XdrRestMethod -Uri "$base/oauth/config/?appId=11161" -ErrorAction Stop
$present = @($config.PSObject.Properties | Where-Object { $_.Name -like 'workloadSelectionStatus.*' })
$unknown = @($present | Where-Object { $Keys -notcontains $_.Name } | ForEach-Object { $_.Name })
if (-not $present.Count -or $unknown.Count) { [PSCustomObject]@{ Kind = 'MdaComponentsOn'; Status = 'Unexpected'; Errors = @("Components the tool does not know: $($unknown -join ', ')") }; return }
if (-not @($present | Where-Object { "$($_.Value)" -ne 'True' }).Count) { [PSCustomObject]@{ Kind = 'MdaComponentsOn'; Status = 'AlreadyOn'; Errors = @() }; return }
$fields = [ordered]@{ appId = 11161 }
foreach ($key in $Keys) { $fields[$key] = 'true' }
$errors = @()
try { [void](Invoke-XdrRestMethod -Uri "$base/app_connectors/set_app_settings/" -Method POST -Body (ConvertTo-Json -InputObject $fields -Compress) -ContentType 'application/json' -ErrorAction Stop) } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaComponentsOn'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@
        $outcome = Get-WorkerItem $result 'MdaComponentsOn' 'Turning on the Microsoft 365 connector components'
        Read-MdaOverview
        $stillOff = @($dgMdaComponents.ItemsSource | Where-Object { -not $_.On } | ForEach-Object { $_.Component })
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        if ($outcome.Status -eq 'Unexpected') { Show-Message "Nothing was changed: the portal shows other components than the tool knows, so the tool does not send this request.`n`n$($problems -join "`n")`n`nUse Edit settings in the portal." 'Cloud Apps' 'Warning' | Out-Null }
        elseif ($outcome.Status -eq 'AlreadyOn') { Show-Message 'All components were already on when reading again; nothing was changed.' 'Cloud Apps' | Out-Null }
        elseif (-not $stillOff.Count -and @($dgMdaComponents.ItemsSource).Count -and -not $problems.Count) { Show-Message "All Microsoft 365 connector components are now on (read back):`n - $($off -join "`n - ")" 'Cloud Apps' | Out-Null }
        else {
            $text = if ($stillOff.Count) { "Not applied, still off after reading back: $($stillOff -join ', ')." } else { 'The components were read back as on, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Cloud Apps' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

$btnMdaFileMonitoringApply.Add_Click({
    try {
        if (-not $script:MdaState) { throw 'Read the current settings first.' }
        $wanted = [bool]$chkMdaFileMonitoring.IsChecked
        if ($wanted -eq $script:MdaState.FileMonitoring) { Show-Message 'This is already the current setting; nothing was changed.' 'Cloud Apps' | Out-Null; return }
        $question = "Turn file monitoring $(if ($wanted) { 'on' } else { 'OFF' })?`n`nTenant: $($script:Connection.TenantId)$(if (-not $wanted) { "`n`nFile policies and malware detection on files stop working." } else { "`n`nDefender for Cloud Apps starts scanning the files of the connected apps." })"
        if ((Show-Message $question 'Cloud Apps' $(if ($wanted) { 'Question' } else { 'Warning' }) 'YesNo') -ne 'Yes') { return }
        # the portal sends this setting as a multipart form with one field
        $result = Invoke-PortalAction -Status 'Saving file monitoring...' -Params '$Enable' -Arguments @($wanted) -Body @'
$boundary = '----DefenderConfigurator' + [guid]::NewGuid().ToString('N')
$body = "--$boundary`r`nContent-Disposition: form-data; name=`"fileMonitoringEnabled`"`r`n`r`n$(if ($Enable) { 'true' } else { 'false' })`r`n--$boundary--`r`n"
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/settings/file_monitoring/' -Method POST -Body $body -ContentType "multipart/form-data; boundary=$boundary" -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['status'] -and "$($answer.status)" -ne 'success') { $errors += "The portal answered: $($answer | ConvertTo-Json -Compress)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaFileMonitoringSet'; Errors = @($errors) }
'@
        $outcome = Get-WorkerItem $result 'MdaFileMonitoringSet' 'Saving file monitoring'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdaOverview
        if ($script:MdaState.FileMonitoring -ne $wanted -or $problems.Count) {
            $text = if ($script:MdaState.FileMonitoring -ne $wanted) { 'Not applied: file monitoring.' } else { 'The setting was read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Cloud Apps' 'Warning' | Out-Null
        } else { Show-Message "File monitoring is now $(if ($wanted) { 'on' } else { 'off' }) (read back)." 'Cloud Apps' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

# User enrichment (Cloud Discovery), recorded from the portal in both directions:
#   GET  v1/tenant_config/resolveDiscoveryUserWithAAD/  ->  {"key":"resolveDiscoveryUserWithAAD","value":true}
#   POST v1/tenant_config/set_config/  {"pk":"resolveDiscoveryUserWithAAD","value":false}  ->  {"success":true,"value":false}
$btnMdaUserEnrichmentApply.Add_Click({
    try {
        if (-not $script:MdaState -or $script:MdaState.Enrichment -isnot [bool]) { throw 'Read the current settings first.' }
        $wanted = [bool]$chkMdaUserEnrichment.IsChecked
        if ($wanted -eq $script:MdaState.Enrichment) { Show-Message 'This is already the current setting; nothing was changed.' 'Cloud Apps' | Out-Null; return }
        $question = "Turn user enrichment $(if ($wanted) { 'on' } else { 'OFF' })?`n`nTenant: $($script:Connection.TenantId)`n`n" + $(if ($wanted) { 'Cloud Discovery then replaces the user identifiers from the logs with Microsoft Entra ID user names. Users from logs that were uploaded before can show up twice.' } else { 'Cloud Discovery then shows the user identifiers from the logs instead of Microsoft Entra ID user names.' })
        if ((Show-Message $question 'Cloud Apps' $(if ($wanted) { 'Question' } else { 'Warning' }) 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Saving user enrichment...' -Params '$Enable, $Expected' -Arguments @($wanted, [bool]$script:MdaState.Enrichment) -Body @'
$base = 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/tenant_config'
# read again in the same call: a change made meanwhile in the portal is not overwritten
$current = Invoke-XdrRestMethod -Uri "$base/resolveDiscoveryUserWithAAD/" -ErrorAction Stop
if (-not $current -or $current -is [string] -or $current.value -isnot [bool]) { throw 'The portal did not return the user enrichment setting in the expected form.' }
if ($current.value -ne $Expected) { [PSCustomObject]@{ Kind = 'MdaEnrichmentSet'; Status = 'Changed'; Errors = @() }; return }
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri "$base/set_config/" -Method POST -Body (ConvertTo-Json -Compress -InputObject ([ordered]@{ pk = 'resolveDiscoveryUserWithAAD'; value = [bool]$Enable })) -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['success'] -and -not $answer.success) { $errors += "The portal answered: $($answer | ConvertTo-Json -Compress)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaEnrichmentSet'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@
        $outcome = Get-WorkerItem $result 'MdaEnrichmentSet' 'Saving user enrichment'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdaOverview
        if ($outcome.Status -eq 'Changed') { Show-Message 'User enrichment was changed in the tenant since it was read; nothing was saved. Check the setting shown now and try again.' 'Cloud Apps' 'Warning' | Out-Null }
        elseif ($script:MdaState.Enrichment -ne $wanted -or $problems.Count) {
            $text = if ($script:MdaState.Enrichment -ne $wanted) { 'Not applied: user enrichment.' } else { 'The setting was read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Cloud Apps' 'Warning' | Out-Null
        } else { Show-Message "User enrichment is now $(if ($wanted) { 'on' } else { 'off' }) (read back)." 'Cloud Apps' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

$btnMdaEnforceApply.Add_Click({
    try {
        if (-not $script:MdaState) { throw 'Read the current settings first.' }
        $wanted = [bool]$chkMdaEnforce.IsChecked
        if ($wanted -eq $script:MdaState.Enforce) { Show-Message 'This is already the current setting; nothing was changed.' 'Cloud Apps' | Out-Null; return }
        $question = "Turn Enforce app access $(if ($wanted) { 'on' } else { 'OFF' })?`n`nTenant: $($script:Connection.TenantId)`n`n" + $(if ($wanted) { "Apps marked Unsanctioned are then blocked on devices onboarded to Defender for Endpoint (network protection in block mode needed). Check which apps are marked Unsanctioned first: users lose access to them." } else { "Apps marked Unsanctioned are no longer blocked on devices, and the portal removes the blocked app domains it gave to Defender for Endpoint." })
        if ((Show-Message $question 'Cloud Apps' 'Warning' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Saving Enforce app access...' -Params '$Enable' -Arguments @($wanted) -Body ($script:MdaFormHelper + @'

# the fields of the Defender for Endpoint page as the portal sends them, with the current values; only appControlEnabled changes
$s = Read-MdaSettings
$fields = [ordered]@{ blockAppsURL = "$($s.blockAppsURL)"; customWarnURL = "$($s.customWarnURL)" }
if ($null -ne $s.mdatpGlobalSeverityLevel) { $fields.mdatpGlobalSeverityLevel = "$($s.mdatpGlobalSeverityLevel)" }
$fields.generatingAlertsForUnsanctionedApps = ConvertTo-FormBool $s.generatingAlertsForUnsanctionedApps
$fields.appControlEnabled = ConvertTo-FormBool $Enable
if (-not $Enable) { $fields.deleteConfiguredDomains = 'true' }    # the portal adds this when enforcement is turned off
$errors = @()
try { [void](Send-MdaSettingsForm $fields) } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaEnforceSet'; Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdaEnforceSet' 'Saving Enforce app access'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdaOverview
        if ($script:MdaState.Enforce -ne $wanted -or $problems.Count) {
            $text = if ($script:MdaState.Enforce -ne $wanted) { 'Not applied: Enforce app access.' } else { 'The setting was read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'Cloud Apps' 'Warning' | Out-Null
        } else { Show-Message "Enforce app access is now $(if ($wanted) { 'on' } else { 'off' }) (read back)." 'Cloud Apps' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

$btnMdaDomainsSave.Add_Click({
    try {
        if (-not $script:MdaState) { throw 'Read the current settings first.' }
        $domains = @(Split-InputList $txtMdaDomains.Text | ForEach-Object { $_.ToLowerInvariant().TrimEnd('.') } | Select-Object -Unique)
        $wrong = @($domains | Where-Object { $_ -notmatch '^(?=.{1,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}$' })
        if ($wrong.Count) { throw "Not a domain name: $($wrong -join ', ')" }
        $old = @($script:MdaState.Domains | ForEach-Object { "$_".ToLowerInvariant() })
        $added = @($domains | Where-Object { $old -notcontains $_ }); $removed = @($old | Where-Object { $domains -notcontains $_ })
        if (-not $added.Count -and -not $removed.Count) { Show-Message 'These are already the managed domains; nothing was changed.' 'Cloud Apps' | Out-Null; return }
        $lines = @(); if ($added.Count) { $lines += " - Add: $($added -join ', ')" }; if ($removed.Count) { $lines += " - Remove: $($removed -join ', ')" }
        $question = "Change the managed domains?`n`nTenant: $($script:Connection.TenantId)`n`n$($lines -join "`n")`n`nUsers and files of these domains count as internal; removing a domain makes its users and files external in alerts and policies."
        if (-not $domains.Count) { $question += "`n`nWARNING: no managed domains are left." }
        if ((Show-Message $question 'Cloud Apps' $(if ($removed.Count) { 'Warning' } else { 'Question' }) 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Saving the managed domains...' -Params '$Domains, $ExpectedDomains' -Arguments (@(, [string[]]$domains) + @(($old -join ','))) -Body ($script:MdaFormHelper + @'

# the fields of the Organization details page as the portal sends them; only the domains change.
# The list is checked again in the same call, so a change made meanwhile in the portal is not overwritten.
$s = Read-MdaSettings
if ((@($s.domains | ForEach-Object { "$_".ToLowerInvariant() }) -join ',') -ne $ExpectedDomains) { [PSCustomObject]@{ Kind = 'MdaDomainsSet'; Status = 'Changed'; Errors = @() }; return }
$fields = [ordered]@{ environmentName = "$($s.environmentName)"; orgDisplayName = "$($s.orgDisplayName)"; domains = (@($Domains) -join ',') }
$errors = @()
try { [void](Send-MdaSettingsForm $fields) } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaDomainsSet'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdaDomainsSet' 'Saving the managed domains'
        Read-MdaOverview
        if ($outcome.Status -eq 'Changed') { Show-Message 'The managed domains in the tenant are not the ones read before; nothing was saved. Check the list shown now and try again.' 'Cloud Apps' 'Warning' | Out-Null; return }
        $now = @($script:MdaState.Domains | ForEach-Object { "$_".ToLowerInvariant() })
        $missing = @($added | Where-Object { $now -notcontains $_ }); $still = @($removed | Where-Object { $now -contains $_ })
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        if ($missing.Count -or $still.Count -or $problems.Count) {
            $text = @(); if ($missing.Count) { $text += "Not added: $($missing -join ', ')." }; if ($still.Count) { $text += "Not removed: $($still -join ', ')." }
            if (-not $text.Count) { $text += 'The domains were read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
            Show-Message ($text -join "`n") 'Cloud Apps' 'Warning' | Out-Null
        } else { Show-Message "The managed domains were saved and read back:`n$($lines -join "`n")" 'Cloud Apps' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Cloud Apps' 'Error' | Out-Null } }
})

# ---------- IP address ranges ----------
$script:MdaRangesReadWorker = @'
function Read-Ranges {
    $all = @(); $skip = 0
    do {
        $request = [ordered]@{ skip = $skip; limit = 20; filters = @{}; performAsyncTotal = $false; sortDirection = 'asc'; sortField = 'name' } | ConvertTo-Json -Compress
        $page = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/subnet/' -Method POST -Body $request -ContentType 'application/json' -ErrorAction Stop
        if ($page -is [string] -or -not $page.PSObject.Properties['data']) { throw "The portal did not answer in the expected form: $("$page".Substring(0, [Math]::Min(200, "$page".Length)))" }
        $items = @($page.data | Where-Object { $_ }); $all += $items; $skip += 20
    } while ($page.hasNext -and $items.Count -and $skip -lt 5000)
    # pages can overlap while the list changes; keep each range once
    $seen = @{}; return @($all | Where-Object { $id = "$($_._id)"; if ($seen.ContainsKey($id)) { $false } else { $seen[$id] = $true; $true } })
}
'@

function Clear-MdaRangesPage {
    $script:MdaRanges = $null
    if (-not $dgMdaRanges) { return }
    $dgMdaRanges.ItemsSource = $null
    foreach ($control in $txtMdaRangeName, $txtMdaRangeSubnets, $cmbMdaRangeCategory, $txtMdaRangeTags, $btnMdaRangeAdd, $btnMdaRangeDelete) { $control.IsEnabled = $false }
    $txtMdaRangesInfo.Text = if ($script:Connection) { 'Click Read Ranges to read the ranges of this tenant.' } else { 'Connect to a tenant on the Defender Sign-in page, then read its ranges.' }
}

function Show-MdaRanges {
    $ranges = @($script:MdaRanges)
    $custom = @($ranges | Where-Object { -not $_.builtIn })
    $shown = if ($chkMdaRangesBuiltIn.IsChecked) { $ranges } else { $custom }
    $dgMdaRanges.ItemsSource = @($shown | Sort-Object { [bool]$_.builtIn }, { "$($_.name)" } | ForEach-Object {
        $subnets = if ($_.builtIn) { $(if (@($_.sourceIsps).Count) { "Provider: $(@($_.sourceIsps | Select-Object -First 2) -join ', ')" } else { '(maintained by Microsoft)' }) } else { @($_.subnets | ForEach-Object { if ("$($_.originalString)") { "$($_.originalString)" } else { "$($_.address)/$($_.mask)" } }) -join ', ' }
        $category = if ($null -ne $_.category -and $script:MdaCategories.ContainsKey([int]$_.category)) { $script:MdaCategories[[int]$_.category] } else { "$($_.category)" }
        [PSCustomObject]@{ Name = "$($_.name)"; Ranges = $subnets; Category = $category; Tags = (@($_.tags | ForEach-Object { "$($_.name)" } | Where-Object { $_ }) -join ', '); Type = $(if ($_.builtIn) { 'Built-in' } else { 'Custom' }); Id = "$($_._id)"; BuiltIn = [bool]$_.builtIn }
    })
    $corporate = @($custom | Where-Object { [int]$_.category -in 1, 4 }).Count
    $txtMdaRangesInfo.Text = "$($custom.Count) custom range(s), of which $corporate Corporate or VPN; $($ranges.Count - $custom.Count) built-in.$(if (-not $corporate) { ' No office or VPN addresses are tagged yet.' }) Read at $((Get-Date).ToString('HH:mm:ss'))."
}

function Read-MdaRanges {
    try {
        $result = Invoke-PortalAction -Status 'Reading the IP address ranges...' -Body ($script:MdaRangesReadWorker + "`n[PSCustomObject]@{ Kind = 'MdaRanges'; Json = (ConvertTo-Json -InputObject @(Read-Ranges) -Depth 6 -Compress) }")
        $item = Get-WorkerItem $result 'MdaRanges' 'Reading the IP address ranges'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdaRangesPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The IP address ranges could not be read. Does the tenant have Defender for Cloud Apps, and does your account have access to its settings?`n`nMessage: $message"
    }
    $script:MdaRanges = @(ConvertFrom-JsonArray $item.Json)
    Show-MdaRanges
    foreach ($control in $txtMdaRangeName, $txtMdaRangeSubnets, $cmbMdaRangeCategory, $txtMdaRangeTags, $btnMdaRangeAdd, $btnMdaRangeDelete) { $control.IsEnabled = $true }
}

# '203.0.113.0/24' or a single address; returns the normalized text or $null
function ConvertTo-MdaSubnet {
    param([string]$Text)
    $parts = $Text.Trim().Split('/')
    if ($parts.Count -gt 2) { return $null }
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$address)) { return $null }
    $max = if ($address.AddressFamily -eq 'InterNetworkV6') { 128 } else { 32 }
    if ($address.AddressFamily -eq 'InterNetwork' -and $parts[0].Split('.').Count -ne 4) { return $null }
    $prefix = $max
    if ($parts.Count -eq 2) { if (-not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 1 -or $prefix -gt $max) { return $null } }
    return "$address/$prefix"
}

$btnMdaRangesRead.Add_Click({
    try { Read-MdaRanges }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'IP Address Ranges' 'Error' | Out-Null } }
})
$chkMdaRangesBuiltIn.Add_Click({ if ($null -ne $script:MdaRanges) { Show-MdaRanges } })

$btnMdaRangeAdd.Add_Click({
    try {
        if ($null -eq $script:MdaRanges) { throw 'Read the ranges first.' }
        $name = $txtMdaRangeName.Text.Trim()
        if (-not $name) { throw 'Enter a name for the range, for example Head office Brussels.' }
        if ($name.Length -gt 100 -or $name -match '[<>"\\]') { throw 'Use a name of at most 100 characters, without < > " or \.' }
        $inputs = @(Split-InputList $txtMdaRangeSubnets.Text)
        if (-not $inputs.Count) { throw 'Enter one or more IP address ranges, for example 203.0.113.0/24.' }
        $subnets = @(); $wrong = @()
        foreach ($text in $inputs) { $subnet = ConvertTo-MdaSubnet $text; if ($subnet) { $subnets += $subnet } else { $wrong += $text } }
        if ($wrong.Count) { throw "Not an IP address or range in CIDR notation: $($wrong -join ', ')" }
        $private = @($subnets | Where-Object { $_ -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fc|fd|fe80)' })
        $tags = @(Split-InputList $txtMdaRangeTags.Text)
        $category = [int]$cmbMdaRangeCategory.SelectedItem.Tag
        if (@($script:MdaRanges | Where-Object { -not $_.builtIn -and "$($_.name)" -ieq $name }).Count) { Show-Message "A range named '$name' already exists; nothing was added." 'IP Address Ranges' | Out-Null; return }
        $question = "Add this IP address range?`n`nTenant: $($script:Connection.TenantId)`nName: $name`nRanges: $($subnets -join ', ')`nCategory: $($script:MdaCategories[$category])`nTags: $(if ($tags.Count) { $tags -join ', ' } else { '(none)' })"
        if ($private.Count) { $question += "`n`nWARNING: $($private -join ', ') $(if ($private.Count -gt 1) { 'are private addresses' } else { 'is a private address' }). Defender for Cloud Apps sees the public addresses your users connect from; private addresses normally never appear." }
        if ((Show-Message $question 'IP Address Ranges' $(if ($private.Count) { 'Warning' } else { 'Question' }) 'YesNo') -ne 'Yes') { return }
        # the body the portal sends
        $body = [ordered]@{ tags = @($tags); subnets = @($subnets); overrideOrganization = $false; overrideLocation = $false; name = $name; category = $category } | ConvertTo-Json -Compress
        $result = Invoke-PortalAction -Status 'Adding the IP address range...' -Params '$BodyJson, $RangeName' -Arguments @($body, $name) -Body ($script:MdaRangesReadWorker + @'

# checked again in the same call: never add a second custom range with the same name
if (@(Read-Ranges | Where-Object { -not $_.builtIn -and "$($_.name)" -ieq $RangeName }).Count) { [PSCustomObject]@{ Kind = 'MdaRangeAdd'; Status = 'Exists'; Errors = @(); Id = '' }; return }
$errors = @(); $id = ''
try { $answer = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/subnet/create_rule/' -Method POST -Body $BodyJson -ContentType 'application/json' -ErrorAction Stop; $id = "$answer".Trim('"') }
catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdaRangeAdd'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors); Id = $id }
'@)
        $outcome = Get-WorkerItem $result 'MdaRangeAdd' 'Adding the IP address range'
        Read-MdaRanges
        if ($outcome.Status -eq 'Exists') { Show-Message "A range named '$name' already exists in the tenant; nothing was added." 'IP Address Ranges' | Out-Null; return }
        $found = @($script:MdaRanges | Where-Object { -not $_.builtIn -and "$($_.name)" -ieq $name })[0]
        $missing = if ($found) { @($subnets | Where-Object { $s = $_; -not @($found.subnets | Where-Object { (ConvertTo-MdaSubnet "$($_.originalString)") -eq $s }).Count }) } else { @() }
        if ($found -and -not $missing.Count -and -not @($outcome.Errors).Count) {
            $txtMdaRangeName.Text = ''; $txtMdaRangeSubnets.Text = ''; $txtMdaRangeTags.Text = ''
            Show-Message "The range '$name' was added and read back." 'IP Address Ranges' | Out-Null
        } else {
            $text = if (-not $found) { 'The range was not added.' } elseif ($missing.Count) { "The range was added, but without: $($missing -join ', ')." } else { 'The range is in the list now, but the portal reported a problem.' }
            if (@($outcome.Errors).Count) { $text += "`n`nMessage from the portal:`n - " + ((@($outcome.Errors) | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'IP Address Ranges' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'IP Address Ranges' 'Error' | Out-Null } }
})

$btnMdaRangeDelete.Add_Click({
    try {
        $selected = @($dgMdaRanges.SelectedItems | Where-Object { $_.Id })
        if (-not $selected.Count) { throw 'Select the ranges to delete in the list first (Ctrl or Shift for more than one).' }
        $builtIn = @($selected | Where-Object { $_.BuiltIn })
        if ($builtIn.Count) { throw "Built-in ranges cannot be deleted: $(($builtIn | ForEach-Object { $_.Name }) -join ', ')" }
        $question = "Delete these IP address ranges?`n`nTenant: $($script:Connection.TenantId)`n`n - $(($selected | ForEach-Object { "$($_.Name) ($($_.Ranges), $($_.Category))" }) -join "`n - ")`n`nActivity from these addresses is no longer recognized as $(if (@($selected | Where-Object { $_.Category -in 'Corporate', 'VPN' }).Count) { 'corporate or VPN traffic' } else { 'belonging to these ranges' })."
        if ((Show-Message $question 'IP Address Ranges' 'Warning' 'YesNo') -ne 'Yes') { return }
        $ids = [string[]]@($selected | ForEach-Object { $_.Id })
        $result = Invoke-PortalAction -Status 'Deleting the IP address ranges...' -Params '$Ids' -Arguments @(, $ids) -Body ($script:MdaRangesReadWorker + @'

# checked again in the same call: only existing custom ranges are deleted
$current = @(Read-Ranges)
$results = foreach ($id in @($Ids)) {
    $range = @($current | Where-Object { "$($_._id)" -eq $id })[0]
    if (-not $range) { [PSCustomObject]@{ Id = $id; Status = 'Already gone'; Message = '' }; continue }
    if ($range.builtIn) { [PSCustomObject]@{ Id = $id; Status = 'Built-in, not deleted'; Message = '' }; continue }
    if ($id -notmatch '^[0-9a-fA-F]{24}$') { [PSCustomObject]@{ Id = $id; Status = 'Not deleted'; Message = 'unexpected ID' }; continue }
    try { [void](Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/mcas/cas/api/v1/subnet/$id/" -Method DELETE -ErrorAction Stop); [PSCustomObject]@{ Id = $id; Status = 'Sent'; Message = '' } }
    catch { [PSCustomObject]@{ Id = $id; Status = 'Failed'; Message = "$($_.Exception.Message)" } }
}
[PSCustomObject]@{ Kind = 'MdaRangeDelete'; Results = (ConvertTo-Json -InputObject @($results) -Compress) }
'@)
        $outcome = Get-WorkerItem $result 'MdaRangeDelete' 'Deleting the IP address ranges'
        $results = @(ConvertFrom-JsonArray $outcome.Results)
        Read-MdaRanges
        $left = @($script:MdaRanges | ForEach-Object { "$($_._id)" })
        $lines = @($selected | ForEach-Object {
            $row = $_; $r = @($results | Where-Object { $_.Id -eq $row.Id })[0]
            $status = if ($left -notcontains $row.Id) { $(if ($r -and $r.Status -eq 'Already gone') { 'already gone' } else { 'deleted' }) } else { "NOT deleted$(if ($r -and $r.Message) { " ($($r.Message))" })" }
            " - $($row.Name): $status"
        })
        Show-Message "Result (read back):`n$($lines -join "`n")" 'IP Address Ranges' $(if (@($lines | Where-Object { $_ -match 'NOT deleted' }).Count) { 'Warning' } else { 'Information' }) | Out-Null
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'IP Address Ranges' 'Error' | Out-Null } }
})

# ==================== EMAIL AND COLLABORATION (Exchange Online) ====================
# Creates anti-phishing, anti-spam, anti-malware, Safe Attachments and Safe Links policies with the ExchangeOnlineManagement
# module, in its own runspace. Every action first checks that the Exchange session still belongs to the tenant on screen.
$script:ExoCommands = @('Get-AcceptedDomain', 'Get-AtpPolicyForO365', 'Set-AtpPolicyForO365') + @(
    foreach ($noun in 'AntiPhish', 'HostedContentFilter', 'HostedOutboundSpamFilter', 'MalwareFilter', 'SafeAttachment', 'SafeLinks') {
        foreach ($verb in 'Get', 'New', 'Remove') { "$verb-$($noun)Policy"; "$verb-$($noun)Rule" }
    }) + @(
    # User Reported Settings, Teams Protection and Priority Accounts pages
    'Get-ReportSubmissionPolicy', 'Set-ReportSubmissionPolicy', 'Get-ReportSubmissionRule', 'New-ReportSubmissionRule', 'Set-ReportSubmissionRule', 'Remove-ReportSubmissionRule',
    'Get-TeamsProtectionPolicy', 'Set-TeamsProtectionPolicy', 'Get-TeamsProtectionPolicyRule', 'Get-QuarantinePolicy',
    'Get-EmailTenantSettings', 'Set-EmailTenantSettings', 'Get-User', 'Set-User', 'Get-Recipient',
    # Customer Settings page: adds the customer's users, domains and URLs to the blueprint email policies
    'Set-AntiPhishPolicy', 'Set-SafeLinksPolicy', 'Set-MalwareFilterPolicy')

$script:ExoGuard = @'
function Assert-ExoTenant([string]$Expected) {
    $connection = @(Get-ConnectionInformation | Where-Object { "$($_.State)" -eq 'Connected' -and -not $_.IsEopSession })[0]
    if (-not $connection) { throw 'EXO-NOT-CONNECTED' }
    if ($Expected -and "$($connection.TenantID)" -ne $Expected) { throw "TENANT-MISMATCH|$($connection.TenantID)" }
}
'@

function Update-ExoModuleStatus {
    $btnExoInstall.Visibility = 'Collapsed'
    if ($ExoModulePath) { Set-Value $lblExoModule "Using the module at $ExoModulePath" 'Warn'; return }
    $newest = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
    if ($newest -and $newest.Version -ge [version]$MinimumExoVersion) {
        Set-Value $lblExoModule "Installed (version $($newest.Version))" 'Good'
        $chkExoNoWam.IsEnabled = ($newest.Version -ge [version]'3.7.2')
        $chkExoNoWam.ToolTip = if ($chkExoNoWam.IsEnabled) { 'Use this when the Windows sign-in window does not appear or fails.' } else { "Needs module version 3.7.2 or later (installed: $($newest.Version)). Update the module with: Update-Module ExchangeOnlineManagement" }
    } else {
        Set-Value $lblExoModule $(if ($newest) { "Version $($newest.Version) is too old; $MinimumExoVersion or later is needed." } else { 'Not installed' }) 'Bad'
        $btnExoInstall.Visibility = 'Visible'
    }
}

# Shows the Exchange connection on the sign-in page and on the five policy pages
function Update-ExoStatus {
    $c = $script:ExoConnection
    $btnExoDisconnect.IsEnabled = [bool]$c
    if ($c) {
        Set-Value $lblExoStatus 'Connected' 'Good'
        Set-Value $lblExoUser $c.UserName; Set-Value $lblExoTenant $c.TenantId
        if ($c.Mdo) { Set-Value $lblExoMdo 'Available' 'Good' } else { Set-Value $lblExoMdo 'Not available (Exchange Online Protection only)' 'Warn' }
        $txtExoDomains.Text = if (@($c.Domains).Count) { @($c.Domains) -join ', ' } else { '(none found)' }
    } else {
        Set-Value $lblExoStatus 'Not connected' 'Muted'
        foreach ($label in $lblExoUser, $lblExoTenant, $lblExoMdo) { Set-Value $label 'N/A' 'Muted' }
        $txtExoDomains.Text = 'N/A'
    }
    foreach ($key in $script:MdoPages.Keys) {
        $banner = Get-Variable -Name "txtMdo$($key)Connection" -ValueOnly
        if ($c) {
            $banner.Text = "Connected as $($c.UserName)  |  tenant $($c.TenantId)" + $(if (-not $c.Mdo) { '  |  no Defender for Office 365 licence: its settings are left out' } else { '' })
            $banner.Foreground = if ($c.Mdo -or -not ($script:MdoPages[$key].Parts | Where-Object { $_.NeedsMdo -and $_.Id -eq 'Main' })) { '#0E700E' } else { '#8A5A00' }
            $domains = Get-Variable -Name "txtMdo$($key)Domains" -ValueOnly
            if (-not $domains.Text.Trim()) { $domains.Text = @($c.Domains) -join ', ' }
        } else {
            $banner.Text = 'Not connected. Sign in on the Exchange Sign-in page first.'
            $banner.Foreground = '#B10E1C'
        }
    }
    # the settings pages: what they read belongs to the previous session
    if (Get-Command Update-MdoSettingsPages -ErrorAction SilentlyContinue) { Update-MdoSettingsPages }
    if (Get-Command Clear-BaselinesPage -ErrorAction SilentlyContinue) { Clear-BaselinesPage }
    if (Get-Command Clear-CustomerPage -ErrorAction SilentlyContinue) { Clear-CustomerPage }
    # a loaded policy file was checked in the previous session; those checks no longer apply
    foreach ($key in @($script:MdoImports.Keys)) {
        foreach ($item in $script:MdoImports[$key].Items) { $item.Check = '' }
        $script:MdoImports[$key].TenantDone = $false
        Show-MdoImport $key
    }
}

# Warns when the Exchange session is on another tenant than the Defender portal or Intune sessions
function Get-ExoTenantWarning {
    param([string]$TenantId)
    $others = @()
    if ($script:Connection -and $script:Connection.TenantId -and $script:Connection.TenantId -ne $TenantId) { $others += "the Defender portal pages ($($script:Connection.TenantId))" }
    $graphTenant = if ($script:Graph -and $script:Graph.Claims) { "$($script:Graph.Claims.tid)" } else { '' }
    if ($graphTenant -and $graphTenant -ne $TenantId) { $others += "the Intune pages ($graphTenant)" }
    if ($others.Count) { return "`n`nWARNING: $($others -join ' and ') are connected to another tenant. Check that this goes to the right customer." }
    return ''
}

# Runs an action in the Exchange session, after checking the tenant in the same call
function Invoke-ExoAction {
    param([string]$Status, [string]$Params = '', [string]$Body, [object[]]$Arguments = @())
    if (-not $script:ExoConnection) { throw 'Sign in to Exchange Online on the Exchange Sign-in page first.' }
    $paramList = if ($Params) { "`$ExpectedTenant, $Params" } else { '$ExpectedTenant' }
    $workerScript = "param($paramList)`n$($script:ExoGuard)`nAssert-ExoTenant `$ExpectedTenant`n$Body"
    $result = $null; $failure = ''
    try { $result = Invoke-Worker -Session Exo -Status $Status -Script $workerScript -Arguments (@($script:ExoConnection.TenantId) + $Arguments) }
    catch { $failure = "$($_.Exception.Message)" }
    $all = "$failure $(if ($result) { @($result.Errors) -join ' ' })"
    $mismatch = [regex]::Match($all, 'TENANT-MISMATCH\|(\S+)')
    if ($mismatch.Success -or $all -match 'EXO-NOT-CONNECTED') {
        $expected = $script:ExoConnection.TenantId
        Reset-ExoWorker; Update-ExoStatus
        if ($mismatch.Success) { throw "The Exchange session now belongs to tenant $($mismatch.Groups[1].Value), not $expected. Nothing was changed and the session was closed. Sign in again." }
        throw 'The Exchange Online session has ended (for example because the sign-in expired). Nothing was changed. Sign in again on the Exchange Sign-in page.'
    }
    if ($failure) { throw $failure }
    return $result
}

$btnExoInstall.Add_Click({
    try {
        if ((Show-Message "Install the ExchangeOnlineManagement module from the PowerShell Gallery for your user account?`n`nThis runs: Install-Module ExchangeOnlineManagement -Scope CurrentUser" 'Install Module' 'Question' 'YesNo') -ne 'Yes') { return }
        Set-Busy $true 'Installing the ExchangeOnlineManagement module...'
        Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Repository PSGallery -Force -ErrorAction Stop
        Set-Busy $false
        Show-Message 'The module was installed.' 'Install Module' | Out-Null
    }
    catch { Set-Busy $false; Show-Message "The module could not be installed:`n`n$($_.Exception.Message)" 'Install Module' 'Error' | Out-Null }
    Update-ExoModuleStatus
})

$btnExoConnect.Add_Click({
    try {
        $user = $txtExoUser.Text.Trim(); $delegated = $txtExoDelegated.Text.Trim()
        if ($user -and $user -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw 'Enter the user name as an address such as admin@customer.com, or leave it empty.' }
        if ($delegated -and $delegated -notmatch '^([0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[A-Za-z0-9-]+\.onmicrosoft\.com)$') { throw "Enter the customer tenant as its tenant ID or its .onmicrosoft.com domain, or leave it empty." }
        if (-not (Get-ExoModuleManifestPath)) { throw "The ExchangeOnlineManagement module (version $MinimumExoVersion or later) is not installed. Use the Install button above first." }
        if ($script:ExoConnection) {
            if ((Show-Message "You are signed in to Exchange Online for tenant $($script:ExoConnection.TenantId).`n`nSign out and sign in again?" 'Exchange Sign-in' 'Question' 'YesNo') -ne 'Yes') { return }
        }
        Reset-ExoWorker; Update-ExoStatus
        $result = Invoke-Worker -Session Exo -Status 'Waiting for the Exchange Online sign-in...' -AllowCancel -Arguments @($user, $delegated, [bool]$chkExoNoWam.IsChecked, [string[]]$script:ExoCommands) -Script @'
param($Upn, $Delegated, $NoWam, $Commands)
$p = @{ ShowBanner = $false; ErrorAction = 'Stop'; CommandName = $Commands }
if ($Upn) { $p.UserPrincipalName = $Upn }
if ($Delegated) { $p.DelegatedOrganization = $Delegated }
$noWamSupported = (Get-Command Connect-ExchangeOnline).Parameters.ContainsKey('DisableWAM')
if ($NoWam -and $noWamSupported) { $p.DisableWAM = $true }
$null = Connect-ExchangeOnline @p
$connection = @(Get-ConnectionInformation | Where-Object { "$($_.State)" -eq 'Connected' -and -not $_.IsEopSession })[0]
$domains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object { "$($_.DomainName)" } | Where-Object { $_ })
[PSCustomObject]@{ Kind = 'ExoConnected'; UserName = "$($connection.UserPrincipalName)"; TenantId = "$($connection.TenantID)"; Mdo = [bool](Get-Command New-SafeLinksPolicy -ErrorAction SilentlyContinue); Domains = $domains; NoWamUsed = [bool]($NoWam -and $noWamSupported) }
'@
        $info = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'ExoConnected' })[-1]
        if (-not $info -or -not $info.TenantId) {
            Reset-ExoWorker
            $messages = @($result.Errors | Select-Object -First 4)
            throw 'The Exchange Online sign-in did not complete.' + $(if ($messages.Count) { "`n`nMessage:`n - " + ($messages -join "`n - ") } else { '' })
        }
        if ($delegated -match '^[0-9a-fA-F-]{36}$' -and $info.TenantId -ne $delegated) { Reset-ExoWorker; throw "You asked for customer tenant $delegated, but the session belongs to tenant $($info.TenantId). The session was closed." }
        $script:ExoConnection = @{ UserName = $info.UserName; TenantId = $info.TenantId; Mdo = [bool]$info.Mdo; Domains = @($info.Domains) }
        Update-ExoStatus
        $Form.Activate() | Out-Null
        $txtStatus.Text = "Connected to Exchange Online for tenant $($info.TenantId)."
        $warning = Get-ExoTenantWarning $info.TenantId
        if ($warning) { Show-Message ("Connected to Exchange Online for tenant $($info.TenantId)." + $warning) 'Exchange Sign-in' 'Warning' | Out-Null }
    }
    catch {
        $script:ExoConnection = $null; Update-ExoStatus
        $message = "$($_.Exception.Message)"
        if ($message -match 'WAM|broker|window handle|parent window' -and $chkExoNoWam.IsEnabled -and -not $chkExoNoWam.IsChecked) { $message += "`n`nThe Windows sign-in window failed. Tick 'Sign in through the browser instead of the Windows sign-in window' and try again." }
        elseif ($message -match 'WAM|broker|window handle|parent window' -and -not $chkExoNoWam.IsEnabled) { $message += "`n`nThe Windows sign-in window failed. Update the module (Update-Module ExchangeOnlineManagement) to version 3.7.2 or later; the tool can then sign in through the browser instead." }
        if (-not $script:Closing) { Show-Message $message 'Exchange Sign-in' 'Error' | Out-Null }
    }
})

$btnExoDisconnect.Add_Click({
    Reset-ExoWorker; Update-ExoStatus
    $txtStatus.Text = 'Signed out of Exchange Online.'
})
$btnMenuExo.Add_Click({ Update-ExoModuleStatus })

# ---------- the settings of each page (Microsoft's Standard and Strict recommendations) ----------
function Split-InputList { param([string]$Text) return @("$Text" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) }

# The options of a page, read from its controls
function Get-MdoOptions {
    param([string]$Key)
    $options = @{}
    foreach ($option in $script:MdoPages[$Key].Options) {
        if ($option.Kind -eq 'Check') { $options[$option.Id] = [bool](Get-Variable -Name "chkMdo$Key$($option.Id)" -ValueOnly).IsChecked }
        else { $options[$option.Id] = (Get-Variable -Name "txtMdo$Key$($option.Id)" -ValueOnly).Text.Trim() }
    }
    return $options
}

# Settings as rows: Part (Main/Outbound/Tenant), Param, Value, Why, Mdo (needs Defender for Office 365)
function Get-MdoSettings {
    param([string]$Key, [string]$Level, [hashtable]$Options)
    $strict = $Level -eq 'Strict'
    $rows = New-Object System.Collections.ArrayList
    $add = { param($Part, $Param, $Value, $Why, [bool]$Mdo = $false) [void]$rows.Add([PSCustomObject]@{ Part = $Part; Param = $Param; Value = $Value; Why = $Why; Mdo = $Mdo }) }
    $notify = if ($strict) { 'DefaultFullAccessWithNotificationPolicy' } else { 'DefaultFullAccessPolicy' }
    $junkOrQuarantine = if ($strict) { 'Quarantine' } else { 'MoveToJmf' }
    switch ($Key) {
        'Phish' {
            & $add Main EnableSpoofIntelligence $true 'Detects senders that spoof your or other domains.'
            & $add Main AuthenticationFailAction $junkOrQuarantine 'What happens to messages from spoofed senders that spoof intelligence blocks.'
            & $add Main SpoofQuarantineTag $notify 'Quarantine policy for spoof detections.'
            & $add Main HonorDmarcPolicy $true "Follows the sender domain's DMARC policy (p=quarantine or p=reject) for spoofed messages."
            & $add Main DmarcQuarantineAction 'Quarantine' 'Action for spoofed messages whose domain has p=quarantine.'
            & $add Main DmarcRejectAction 'Reject' 'Action for spoofed messages whose domain has p=reject.'
            & $add Main EnableFirstContactSafetyTips $true 'Warns users the first time they receive mail from a sender.'
            & $add Main EnableUnauthenticatedSender $true 'Shows a question mark on the photo of unauthenticated senders in Outlook.'
            & $add Main EnableViaTag $true "Shows 'via' when the From domain differs from the signing domain."
            & $add Main PhishThresholdLevel $(if ($strict) { 4 } else { 3 }) 'How aggressively machine learning treats messages as phishing (3 = more aggressive, 4 = most aggressive).' $true
            & $add Main EnableMailboxIntelligence $true "Learns each user's normal contacts to detect impersonation." $true
            & $add Main EnableMailboxIntelligenceProtection $true 'Acts on impersonation detected by mailbox intelligence.' $true
            & $add Main MailboxIntelligenceProtectionAction $junkOrQuarantine 'Action for impersonated users found by mailbox intelligence.' $true
            & $add Main MailboxIntelligenceQuarantineTag $notify 'Quarantine policy for mailbox intelligence detections.' $true
            & $add Main EnableOrganizationDomainsProtection $true 'Protects all domains you own against impersonation.' $true
            & $add Main TargetedDomainProtectionAction 'Quarantine' 'Action for messages that impersonate a protected domain.' $true
            & $add Main TargetedDomainQuarantineTag 'DefaultFullAccessWithNotificationPolicy' 'Quarantine policy for domain impersonation.' $true
            & $add Main EnableSimilarDomainsSafetyTips $true 'Safety tip for domain impersonation.' $true
            & $add Main EnableSimilarUsersSafetyTips $true 'Safety tip for user impersonation.' $true
            & $add Main EnableUnusualCharactersSafetyTips $true 'Safety tip for unusual characters in the sender name.' $true
            $users = @(Split-InputList $Options.Users | ForEach-Object { if ($_ -match ';') { $_ } else { "$_;$_" } })
            if ($users.Count) {
                & $add Main EnableTargetedUserProtection $true 'Protects the listed users against impersonation.' $true
                & $add Main TargetedUsersToProtect ([string[]]$users) 'Key people (Name;address) that attackers are likely to impersonate.' $true
                & $add Main TargetedUserProtectionAction 'Quarantine' 'Action for messages that impersonate a protected user.' $true
                & $add Main TargetedUserQuarantineTag 'DefaultFullAccessWithNotificationPolicy' 'Quarantine policy for user impersonation.' $true
            }
            $domains = @(Split-InputList $Options.PartnerDomains)
            if ($domains.Count) {
                & $add Main EnableTargetedDomainsProtection $true 'Protects the listed partner domains against impersonation.' $true
                & $add Main TargetedDomainsToProtect ([string[]]$domains) 'Domains you do not own but often work with.' $true
            }
        }
        'Spam' {
            & $add Main BulkThreshold $(if ($strict) { 5 } else { 6 }) 'Bulk complaint level from which bulk mail is treated as spam (lower = stricter).'
            & $add Main MarkAsSpamBulkMail 'On' 'Bulk mail above the threshold is handled as spam.'
            & $add Main SpamAction $junkOrQuarantine 'Action for spam.'
            & $add Main SpamQuarantineTag $notify 'Quarantine policy for spam.'
            & $add Main HighConfidenceSpamAction 'Quarantine' 'Action for high confidence spam.'
            & $add Main HighConfidenceSpamQuarantineTag 'DefaultFullAccessWithNotificationPolicy' 'Quarantine policy for high confidence spam.'
            & $add Main PhishSpamAction 'Quarantine' 'Action for phishing.'
            & $add Main PhishQuarantineTag 'DefaultFullAccessWithNotificationPolicy' 'Quarantine policy for phishing.'
            & $add Main HighConfidencePhishAction 'Quarantine' 'Action for high confidence phishing.'
            & $add Main HighConfidencePhishQuarantineTag 'AdminOnlyAccessPolicy' 'Only admins can release high confidence phishing.'
            & $add Main BulkSpamAction $junkOrQuarantine 'Action for bulk mail above the threshold.'
            & $add Main BulkQuarantineTag $notify 'Quarantine policy for bulk mail.'
            & $add Main QuarantineRetentionPeriod 30 'Days that quarantined messages are kept.'
            & $add Main InlineSafetyTipsEnabled $true 'Shows spam safety tips in messages.'
            & $add Main PhishZapEnabled $true 'Zero-hour auto purge removes phishing that is detected after delivery.'
            & $add Main SpamZapEnabled $true 'Zero-hour auto purge removes spam that is detected after delivery.'
            if ($Options.Outbound) {
                & $add Outbound RecipientLimitExternalPerHour $(if ($strict) { 400 } else { 500 }) 'Maximum external recipients per user per hour.'
                & $add Outbound RecipientLimitInternalPerHour $(if ($strict) { 800 } else { 1000 }) 'Maximum internal recipients per user per hour.'
                & $add Outbound RecipientLimitPerDay $(if ($strict) { 800 } else { 1000 }) 'Maximum recipients per user per day.'
                & $add Outbound ActionWhenThresholdReached 'BlockUser' 'A user who exceeds a limit cannot send mail until an admin releases the user.'
                & $add Outbound AutoForwardingMode $(if ($Options.BlockForwarding) { 'Off' } else { 'Automatic' }) $(if ($Options.BlockForwarding) { 'Automatic forwarding to external addresses is blocked (a common way to steal mail).' } else { 'Automatic forwarding is left to the system default.' })
            }
        }
        'Malware' {
            & $add Main EnableFileFilter $true 'The common attachments filter blocks risky file types (the default list of Microsoft).'
            & $add Main FileTypeAction 'Reject' 'Messages with a blocked file type are rejected with a non-delivery report.'
            & $add Main ZapEnabled $true 'Zero-hour auto purge removes malware that is detected after delivery.'
            & $add Main QuarantineTag 'AdminOnlyAccessPolicy' 'Only admins can release messages with malware.'
            if ($Options.AdminAddress) {
                & $add Main EnableInternalSenderAdminNotifications $true 'Notifies an admin about undelivered messages from internal senders.'
                & $add Main InternalSenderAdminAddress $Options.AdminAddress 'The admin who is notified.'
            }
        }
        'SafeAttach' {
            & $add Main Enable $true 'Safe Attachments scanning is on.' $true
            & $add Main Action 'Block' 'Messages with malicious attachments are blocked.' $true
            & $add Main QuarantineTag 'AdminOnlyAccessPolicy' 'Only admins can release blocked messages.' $true
            & $add Main Redirect $false 'No redirect (only used with the Monitor action).' $true
            if ($Options.SpoTeams) { & $add Tenant EnableATPForSPOTeamsODB $true 'Files in SharePoint, OneDrive and Teams are checked too (tenant-wide setting).' $true }
        }
        'SafeLinks' {
            & $add Main EnableSafeLinksForEmail $true 'Links in email are checked when they are clicked.' $true
            & $add Main EnableForInternalSenders $true 'Also for mail between users of the organisation.' $true
            & $add Main ScanUrls $true 'Real-time scanning of suspicious links and links to files.' $true
            & $add Main DeliverMessageAfterScan $true 'Messages are delivered only after the link scan is done.' $true
            & $add Main DisableUrlRewrite $false 'Links are rewritten so they can be checked at click time.' $true
            & $add Main EnableSafeLinksForTeams $true 'Links in Teams are checked when they are clicked.' $true
            & $add Main EnableSafeLinksForOffice $true 'Links in Office apps are checked when they are clicked.' $true
            & $add Main TrackClicks $true 'Clicks are recorded for investigation.' $true
            & $add Main AllowClickThrough $false 'Users cannot click through to a site that was found to be malicious.' $true
            $urls = @(Split-InputList $Options.DoNotRewrite)
            if ($urls.Count) { & $add Main DoNotRewriteUrls ([string[]]$urls) 'These URLs are not rewritten.' $true }
        }
    }
    return $rows
}

function Format-MdoValue { param($Value) if ($Value -is [bool]) { if ($Value) { 'On' } else { 'Off' } } elseif ($Value -is [array]) { @($Value) -join ', ' } else { "$Value" } }

# Everything the page would create: checks the input and returns @{ Name; Level; Domains; Enabled; Parts; Settings }
function Get-MdoRequest {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $name = (Get-Variable -Name "txtMdo$($Key)Name" -ValueOnly).Text.Trim()
    if (-not $name) { throw 'Enter a name for the policy.' }
    if ($name -match '[\\%&*+/=?{}|<>();:\[\],"]') { throw 'The policy name cannot contain these characters: \ % & * + / = ? { } | < > ( ) ; : [ ] , "' }
    if ($name.Length -gt 50) { throw 'Use a policy name of at most 50 characters.' }
    $level = "$((Get-Variable -Name "cmbMdo$($Key)Profile" -ValueOnly).SelectedItem.Tag)"
    $domains = @(Split-InputList (Get-Variable -Name "txtMdo$($Key)Domains" -ValueOnly).Text)
    if ($domains.Count -eq 0) { throw 'Enter at least one domain the policy applies to.' }
    $bad = @($domains | Where-Object { $_ -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' })
    if ($bad.Count) { throw "These are not valid domain names: $($bad -join ', ')" }
    $options = Get-MdoOptions $Key
    if ($Key -eq 'Malware' -and $options.AdminAddress -and $options.AdminAddress -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw 'Enter the admin to notify as an email address, or leave it empty.' }
    if ($Key -eq 'Phish') {
        $badUsers = @(Split-InputList $options.Users | Where-Object { ($_ -split ';')[-1] -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$' })
        if ($badUsers.Count) { throw "Enter users to protect as Name;address (for example Jane Doe;jane@contoso.com). Not valid: $($badUsers -join ', ')" }
    }
    $settings = @(Get-MdoSettings $Key $level $options)
    $enabled = [bool](Get-Variable -Name "chkMdo$($Key)Enable" -ValueOnly).IsChecked
    $parts = foreach ($part in $page.Parts) {
        if ($part.OnlyIf -and -not $options[$part.OnlyIf]) { continue }
        $params = @{}
        foreach ($row in @($settings | Where-Object { $_.Part -eq $part.Id })) { $params[$row.Param] = $row.Value }
        @{ Id = $part.Id; Label = $part.Label; Kind = $(if ($part.Kind) { $part.Kind } else { 'PolicyRule' }); Noun = $part.Noun; RulePolicyParam = $part.RulePolicyParam; Scope = $part.Scope
           Name = $name + $(if ($part.NameSuffix) { $part.NameSuffix } else { '' }); Params = $params; Domains = [string[]]$domains; Enabled = $enabled
           SetCmdlet = $part.SetCmdlet; GetCmdlet = $part.GetCmdlet; NeedsMdo = [bool]$part.NeedsMdo }
    }
    return @{ Name = $name; Level = $level; Domains = $domains; Enabled = $enabled; Parts = @($parts); Settings = $settings; Options = $options }
}

function Show-MdoPreview {
    param([string]$Key)
    $request = Get-MdoRequest $Key
    $mdo = if ($script:ExoConnection) { $script:ExoConnection.Mdo } else { $true }
    $partLabels = @{}; foreach ($part in $request.Parts) { $partLabels[$part.Id] = "$($part.Label): $($part.Name)" }
    $rows = @($request.Settings | Where-Object { $partLabels.ContainsKey($_.Part) } | ForEach-Object {
        [PSCustomObject]@{ Part = $partLabels[$_.Part]; Setting = $_.Param; Value = (Format-MdoValue $_.Value)
            Status = $(if ($_.Mdo -and -not $mdo) { 'Left out: needs Defender for Office 365' } elseif ($_.Mdo) { 'OK (Defender for Office 365)' } else { 'OK' }); Why = $_.Why }
    })
    $rows += @($request.Parts | Where-Object { $_.Kind -eq 'PolicyRule' } | ForEach-Object {
        [PSCustomObject]@{ Part = "$($_.Label): $($_.Name)"; Setting = "Rule: $($_.Scope)"; Value = ($_.Domains -join ', '); Status = $(if ($_.Enabled) { 'Turned on' } else { 'Turned off (turn it on after review)' }); Why = 'The rule decides who the policy applies to.' }
    })
    Show-IntuneGridWindow -Title "$($script:MdoPages[$Key].Title) Policy ($($request.Level))" -Subtitle "$($rows.Count) settings. Values from Microsoft's recommended $($request.Level) settings." -Rows $rows
}

# Creates the policies and rules of a page in the tenant; the worker refuses when a name is already used
$script:MdoCreateBody = @'
function Test-SameValue($Wanted, $Actual) {
    if ($Wanted -is [array]) { return ((@($Wanted | ForEach-Object { "$_".ToLower() } | Sort-Object) -join '|') -eq (@($Actual | ForEach-Object { "$_".ToLower() } | Sort-Object) -join '|')) }
    return ("$Wanted" -eq "$Actual")
}
$existing = @()
foreach ($part in $Parts) {
    if ($part.Kind -ne 'PolicyRule') { continue }
    if (Get-Command "Get-$($part.Noun)Policy" -ErrorAction SilentlyContinue) {
        if (@(& "Get-$($part.Noun)Policy" | Where-Object { "$($_.Name)" -eq $part.Name }).Count) { $existing += "policy '$($part.Name)'" }
        if (@(& "Get-$($part.Noun)Rule" | Where-Object { "$($_.Name)" -eq $part.Name }).Count) { $existing += "rule '$($part.Name)'" }
    }
}
if ($existing.Count) { [PSCustomObject]@{ Kind = 'MdoExists'; Items = $existing }; return }
foreach ($part in $Parts) {
    $result = [ordered]@{ Kind = 'MdoResult'; Id = $part.Id; Label = $part.Label; Name = $part.Name; Status = ''; Message = ''; RuleState = ''; Skipped = @(); Differences = @() }
    if ($part.Kind -eq 'Tenant') {
        $command = Get-Command $part.SetCmdlet -ErrorAction SilentlyContinue
        if (-not $command) { $result.Status = 'Skipped'; $result.Message = 'Not available in this tenant (needs Defender for Office 365).'; [PSCustomObject]$result; continue }
        try {
            $tenantParams = $part.Params
            $null = & $part.SetCmdlet @tenantParams -ErrorAction Stop
            $now = & $part.GetCmdlet -ErrorAction Stop | Select-Object -First 1
            $result.Differences = @(foreach ($key in $part.Params.Keys) { if (-not (Test-SameValue $part.Params[$key] $now.$key)) { "$key (wanted $($part.Params[$key]), is $($now.$key))" } })
            $result.Status = 'Set'
        } catch { $result.Status = 'Failed'; $result.Message = "$($_.Exception.Message)" }
        [PSCustomObject]$result; continue
    }
    $newPolicy = "New-$($part.Noun)Policy"; $newRule = "New-$($part.Noun)Rule"
    $command = Get-Command $newPolicy -ErrorAction SilentlyContinue
    if (-not $command) { $result.Status = 'Skipped'; $result.Message = 'Not available in this tenant (needs Defender for Office 365).'; [PSCustomObject]$result; continue }
    # settings this tenant does not offer (for example Defender for Office 365 settings without that licence) are left out
    $use = @{}
    foreach ($key in $part.Params.Keys) { if ($command.Parameters.ContainsKey($key)) { $use[$key] = $part.Params[$key] } else { $result.Skipped += $key } }
    $result.Skipped = @($result.Skipped | Sort-Object)
    try { $null = & $newPolicy -Name $part.Name @use -ErrorAction Stop }
    catch { $result.Status = 'Failed'; $result.Message = "The policy could not be created: $($_.Exception.Message)"; [PSCustomObject]$result; continue }
    $ruleArgs = @{ Name = $part.Name; ($part.RulePolicyParam) = $part.Name; ($part.Scope) = [string[]]$part.Domains; Enabled = [bool]$part.Enabled; ErrorAction = 'Stop' }
    try { $null = & $newRule @ruleArgs }
    catch {
        $message = "The rule could not be created: $($_.Exception.Message)"
        try { & "Remove-$($part.Noun)Policy" -Identity $part.Name -Confirm:$false -ErrorAction Stop; $message += ' The policy was removed again, so nothing was left behind.' }
        catch { $message += " The policy '$($part.Name)' could not be removed again ($($_.Exception.Message)); remove it in the Defender portal." }
        $result.Status = 'Failed'; $result.Message = $message; [PSCustomObject]$result; continue
    }
    $policy = & "Get-$($part.Noun)Policy" -Identity $part.Name -ErrorAction SilentlyContinue
    $rule = & "Get-$($part.Noun)Rule" -Identity $part.Name -ErrorAction SilentlyContinue
    $result.Differences = @(foreach ($key in $use.Keys) { if (-not (Test-SameValue $use[$key] $policy.$key)) { "$key (wanted $(@($use[$key]) -join ', '), is $(@($policy.$key) -join ', '))" } })
    $result.RuleState = "$($rule.State)"
    $result.Status = 'Created'
    [PSCustomObject]$result
}
'@

function Invoke-MdoCreate {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $request = Get-MdoRequest $Key
    if (-not $script:ExoConnection) { throw 'Sign in to Exchange Online on the Exchange Sign-in page first.' }
    $c = $script:ExoConnection
    $lines = @($request.Parts | ForEach-Object { if ($_.Kind -eq 'Tenant') { " - $($_.Label): on (tenant-wide)" } else { " - $($_.Label) and rule: '$($_.Name)'" } })
    $mdoMissing = -not $c.Mdo -and @($request.Settings | Where-Object { $_.Mdo }).Count
    $question = "Create the $($page.Title.ToLower()) policy in this tenant?`n`nTenant: $($c.TenantId)`nSigned in as: $($c.UserName)`nProtection level: $($request.Level)`n`n" + ($lines -join "`n") +
        "`n`nApplies to: $($request.Domains -join ', ')`nState: " + $(if ($request.Enabled) { 'turned on immediately' } else { 'turned off (turn it on after review)' }) +
        $(if ($mdoMissing) { "`n`nThis tenant has no Defender for Office 365: the settings that need it are left out." } else { '' }) +
        $(if (@($request.Parts | Where-Object { $_.Kind -eq 'Tenant' }).Count) { "`n`nThe SharePoint, OneDrive and Teams setting applies to the whole tenant." } else { '' }) +
        (Get-ExoTenantWarning $c.TenantId)
    if ((Show-Message $question "$($page.Title) Policy" 'Question' 'YesNo') -ne 'Yes') { return }

    $result = Invoke-ExoAction -Status "Creating the $($page.Title.ToLower()) policy..." -Params '$Parts' -Arguments @(, [object[]]$request.Parts) -Body $script:MdoCreateBody
    $exists = @($result.Output | Where-Object { $_.Kind -eq 'MdoExists' })[0]
    if ($exists) { Show-Message "Nothing was created, because the tenant already has: $(@($exists.Items) -join ', ').`n`nChoose another policy name." "$($page.Title) Policy" 'Warning' | Out-Null; return }
    $outcomes = @($result.Output | Where-Object { $_.Kind -eq 'MdoResult' })
    if ($outcomes.Count -eq 0) {
        $messages = @($result.Errors | Select-Object -First 4)
        throw 'Creating the policy failed.' + $(if ($messages.Count) { "`n`nMessage:`n - " + ($messages -join "`n - ") } else { '' })
    }
    $text = foreach ($o in $outcomes) {
        switch ($o.Status) {
            'Created' { "OK: $($o.Label) '$($o.Name)' created; the rule is $(if ("$($o.RuleState)" -eq 'Enabled') { 'turned on' } else { 'turned off' })." }
            'Set'     { "OK: $($o.Label) turned on." }
            'Skipped' { "Skipped: $($o.Label). $($o.Message)" }
            default   { "FAILED: $($o.Label). $($o.Message)" }
        }
        if (@($o.Skipped).Count) { "    Left out (not offered in this tenant): $(@($o.Skipped) -join ', ')" }
        if (@($o.Differences).Count) { "    Read back with a different value: $(@($o.Differences) -join '; ')" }
    }
    $failed = @($outcomes | Where-Object { $_.Status -eq 'Failed' -or @($_.Differences).Count }).Count
    $txtStatus.Text = "$($page.Title): $(@($outcomes | Where-Object { $_.Status -in 'Created', 'Set' }).Count) item(s) created."
    $next = if (-not $request.Enabled -and @($outcomes | Where-Object Status -eq 'Created').Count) { "`n`nNext step: review the policy in the Defender portal (Email & collaboration > Policies & rules > Threat policies) and turn it on." } else { '' }
    Show-Message (($text -join "`n") + $next) "$($page.Title) Policy" $(if ($failed) { 'Warning' } else { 'Information' }) | Out-Null
}

# Lists the existing policies of a page with their rules
function Show-MdoExisting {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $parts = @($page.Parts | Where-Object { -not $_.Kind } | ForEach-Object { @{ Label = $_.Label; Noun = $_.Noun; RulePolicyParam = $_.RulePolicyParam } })
    $result = Invoke-ExoAction -Status "Reading the $($page.Title.ToLower()) policies..." -Params '$Parts' -Arguments @(, [object[]]$parts) -Body @'
foreach ($part in $Parts) {
    if (-not (Get-Command "Get-$($part.Noun)Policy" -ErrorAction SilentlyContinue)) { [PSCustomObject]@{ Kind = 'MdoRow'; Type = $part.Label; Policy = '(not available in this tenant)'; Default = ''; Rule = ''; State = ''; Priority = ''; Changed = '' }; continue }
    $rules = @(& "Get-$($part.Noun)Rule" -ErrorAction SilentlyContinue)
    foreach ($policy in @(& "Get-$($part.Noun)Policy" -ErrorAction Stop)) {
        $rule = @($rules | Where-Object { "$($_.($part.RulePolicyParam))" -eq "$($policy.Name)" })[0]
        $isDefault = [bool]($policy.PSObject.Properties['IsDefault'] -and $policy.IsDefault)
        [PSCustomObject]@{ Kind = 'MdoRow'; Type = $part.Label; Policy = "$($policy.Name)"; Default = $(if ($isDefault) { 'Yes' } else { '' })
            Rule = $(if ($rule) { "$($rule.Name)" } elseif ($isDefault) { '(applies to everyone)' } else { '(no rule: not applied)' }); State = "$($rule.State)"; Priority = "$($rule.Priority)"; Changed = "$($policy.WhenChanged)" }
    }
}
'@
    $rows = @($result.Output | Where-Object { $_.Kind -eq 'MdoRow' } | Select-Object Type, Policy, Default, Rule, State, Priority, Changed)
    if ($rows.Count -eq 0 -and @($result.Errors).Count) { throw "Reading the policies failed:`n - $(@($result.Errors | Select-Object -First 3) -join "`n - ")" }
    Show-IntuneGridWindow -Title "Existing $($page.Title) Policies" -Subtitle "Tenant $($script:ExoConnection.TenantId). Policies with a lower priority number win; preset security policies win over all custom policies." -Rows $rows
}

foreach ($mdoKey in $script:MdoPages.Keys) {
    foreach ($action in 'Preview', 'Create', 'List', 'GoToSignIn') {
        $button = Get-Variable -Name "btnMdo$mdoKey$action" -ValueOnly
        $button.Tag = @{ Key = $mdoKey; Action = $action }
        $button.Add_Click({
            param($src, $e)
            $key = $src.Tag.Key; $title = "$($script:MdoPages[$key].Title) Policy"
            try {
                switch ($src.Tag.Action) {
                    'Preview'    { Show-MdoPreview $key }
                    'Create'     { Invoke-MdoCreate $key }
                    'List'       { Show-MdoExisting $key }
                    'GoToSignIn' { Switch-Panel 'Exo'; Update-ExoModuleStatus }
                }
            }
            catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" $title 'Error' | Out-Null } }
        })
    }
}

# ---------- Your own policy: import from a file / export, on every policy page ----------
# File format (JSON):
#   { "type": "DefenderConfigurator.EmailPolicies", "version": 1,
#     "policies": [ { "kind": "AntiPhish", "name": "My anti-phishing", "settings": { "PhishThresholdLevel": 3, ... },
#                     "rule": { "domains": ["contoso.com"] } }, ... ],
#     "tenantSettings": { "EnableATPForSPOTeamsODB": true } }
# kind: AntiPhish, HostedContentFilter (anti-spam), HostedOutboundSpamFilter (outbound spam), MalwareFilter, SafeAttachment, SafeLinks.
# settings: parameters of New-<kind>Policy. Each page imports only its own kinds, so one file can hold all policy types.
# The state of a rule in the file is not used: imported rules follow the page's "Turn the policy on now" box.
$script:MdoKinds = [ordered]@{}
foreach ($page in $script:MdoPages.Values) { foreach ($part in $page.Parts) { if ($part.Noun) { $script:MdoKinds[$part.Noun] = @{ Label = $part.Label; RulePolicyParam = $part.RulePolicyParam; Scope = $part.Scope; NeedsMdo = [bool]$part.NeedsMdo } } } }
$script:MdoImports = @{}    # page key -> @{ Path; Items; TenantSettings; TenantDone; Other }

function Get-MdoPageKinds { param([string]$Key) return @($script:MdoPages[$Key].Parts | Where-Object { $_.Noun } | ForEach-Object { $_.Noun }) }
function Test-MdoPageHasTenantSetting { param([string]$Key) return [bool](@($script:MdoPages[$Key].Parts | Where-Object { $_.Kind -eq 'Tenant' }).Count) }
function Get-MdoControl { param([string]$Key, [string]$Name) return (Get-Variable -Name ($Name -f $Key) -ValueOnly) }

# A setting value from a file must be a plain value or a list of plain values
function Test-PlainValue { param($Value) if ($null -eq $Value -or $Value -is [string] -or $Value -is [bool] -or $Value -is [ValueType]) { return $true }; if ($Value -is [array]) { return -not @($Value | Where-Object { $_ -isnot [string] -and $_ -isnot [ValueType] }).Count }; return $false }

# Reads and checks a policy file for one page. Policies of other pages are counted, not loaded.
# An item that cannot be used gets a Problem and is not imported.
function Read-MdoPolicyFile {
    param([string]$Path, [string]$Key)
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The file is not valid JSON: $($_.Exception.Message)" }
    $policies = if ($json -is [array]) { @($json) } elseif ($json.PSObject.Properties['policies']) { @($json.policies) } else { throw "The file has no 'policies' list." }
    if ($json -isnot [array] -and $json.PSObject.Properties['type'] -and "$($json.type)" -notlike 'DefenderConfigurator.EmailPolicies*') { throw "This is not an email policy file (type '$($json.type)')." }
    $pageKinds = Get-MdoPageKinds $Key
    $items = New-Object System.Collections.ArrayList
    $other = 0
    foreach ($entry in $policies) {
        $kindName = "$($entry.kind)"; $name = "$($entry.name)".Trim()
        $kind = @($script:MdoKinds.Keys | Where-Object { $_ -eq $kindName })[0]    # case-insensitive, exact module spelling
        if ($kind -and $pageKinds -notcontains $kind) { $other++; continue }       # belongs on another page
        $problems = @()
        if (-not $kind) { $problems += "unknown kind '$kindName' (on this page: $($pageKinds -join ' or '))" }
        if (-not $name) { $problems += 'no name' }
        elseif ($name -match '[\\%&*+/=?{}|<>();:\[\],"]' -or $name.Length -gt 64) { $problems += 'the name has a character that is not allowed or is longer than 64 characters' }
        $settings = [ordered]@{}
        if ($entry.PSObject.Properties['settings'] -and $entry.settings) {
            foreach ($property in $entry.settings.PSObject.Properties) {
                if ($property.Name -in 'Name', 'Identity', 'MakeDefault', 'Confirm', 'WhatIf') { $problems += "the setting '$($property.Name)' cannot be imported"; continue }
                if (-not (Test-PlainValue $property.Value)) { $problems += "the value of '$($property.Name)' must be text, a number, true/false or a list"; continue }
                $settings[$property.Name] = $(if ($property.Value -is [array]) { [string[]]@($property.Value) } else { $property.Value })
            }
        }
        $domains = @(); if ($entry.PSObject.Properties['rule'] -and $entry.rule -and $entry.rule.PSObject.Properties['domains']) { $domains = @($entry.rule.domains | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
        if ($kind -and $name -and @($items | Where-Object { $_.Kind -eq $kind -and $_.Name -eq $name }).Count) { $problems += 'listed twice in the file' }
        [void]$items.Add(@{ Kind = $kind; KindName = $kindName; Name = $name; Settings = $settings; FileDomains = $domains; Problem = ($problems -join '; '); Check = '' })
    }
    $tenantSettings = $null
    if ((Test-MdoPageHasTenantSetting $Key) -and $json -isnot [array] -and $json.PSObject.Properties['tenantSettings'] -and $json.tenantSettings -and $json.tenantSettings.PSObject.Properties['EnableATPForSPOTeamsODB']) {
        $tenantSettings = @{ EnableATPForSPOTeamsODB = [bool]$json.tenantSettings.EnableATPForSPOTeamsODB }
    }
    if ($items.Count -eq 0 -and -not $tenantSettings) {
        throw $(if ($other -eq 1) { "The file has no $($script:MdoPages[$Key].Title.ToLower()) policies (1 policy of another type: import it on its own page)." } elseif ($other) { "The file has no $($script:MdoPages[$Key].Title.ToLower()) policies ($other policies of other types: import those on their own page)." } else { 'The file contains no policies.' })
    }
    return @{ Items = $items; TenantSettings = $tenantSettings; Other = $other }
}

# The domains a policy's rule gets: the domains from the file that are accepted domains here, otherwise the domains on the page
function Get-MdoImportDomains {
    param($Item, [string]$Key)
    $accepted = if ($script:ExoConnection) { @($script:ExoConnection.Domains) } else { @() }
    $fromFile = @($Item.FileDomains | Where-Object { $accepted -contains $_ })
    if ($fromFile.Count) { return @{ Domains = $fromFile; Source = 'file' } }
    return @{ Domains = @(Split-InputList (Get-MdoControl $Key 'txtMdo{0}Domains').Text); Source = 'page' }
}

function Show-MdoImport {
    param([string]$Key)
    $import = $script:MdoImports[$Key]
    $grid = Get-MdoControl $Key 'dgMdo{0}Import'
    if (-not $import) { $grid.ItemsSource = $null; $grid.Visibility = 'Collapsed'; return }
    $rows = @(foreach ($item in $import.Items) {
        $label = if ($item.Kind) { $script:MdoKinds[$item.Kind].Label } else { $item.KindName }
        $target = Get-MdoImportDomains $item $Key
        [PSCustomObject]@{
            Type = $label; Name = $item.Name; Count = $item.Settings.Count
            AppliesTo = $(if ($target.Domains.Count) { ($target.Domains -join ', ') + $(if ($target.Source -eq 'page' -and $item.FileDomains.Count) { '  (the domains in the file are not accepted here)' } else { '' }) } else { '(enter the domains above)' })
            Status = $(if ($item.Problem) { "Cannot be imported: $($item.Problem)" } elseif ($item.Check) { $item.Check } else { 'Ready (not checked against the tenant yet)' })
            Item = $item
        }
    })
    if ($import.TenantSettings) {
        $tenantCheck = if ($import.TenantDone) { 'Already exists in this tenant: set now' }
                       elseif ($script:ExoConnection -and -not $script:ExoConnection.Mdo) { 'Not available in this tenant (needs Defender for Office 365)' }
                       else { '' }
        $rows += [PSCustomObject]@{ Type = 'Tenant setting'; Name = 'Safe Attachments for SharePoint, OneDrive and Teams'; Count = 1; AppliesTo = 'Whole tenant'
            Status = $(if ($tenantCheck) { $tenantCheck } elseif ($import.TenantSettings.EnableATPForSPOTeamsODB) { 'Turn on' } else { 'Turn off' }); Item = @{ Tenant = $true; Problem = ''; Check = $tenantCheck } }
    }
    $grid.ItemsSource = $rows
    $grid.Visibility = 'Visible'
    $grid.SelectAll()
    foreach ($row in @($rows | Where-Object { $_.Item.Problem -or "$($_.Item.Check)" -like 'Already exists*' -or "$($_.Item.Check)" -like 'Not available*' })) { [void]$grid.SelectedItems.Remove($row) }
    $usable = @($import.Items | Where-Object { -not $_.Problem }).Count
    (Get-MdoControl $Key 'txtMdo{0}ImportInfo').Text = "$($import.Items.Count) $(if ($import.Items.Count -eq 1) { 'policy' } else { 'policies' }) in $([IO.Path]::GetFileName($import.Path)), $usable can be imported." +
        $(if ($import.TenantSettings) { ' The file also has the SharePoint, OneDrive and Teams setting.' } else { '' }) +
        $(if ($import.Other -eq 1) { ' 1 policy of another type was skipped; import it on its own page.' } elseif ($import.Other) { " $($import.Other) policies of other types were skipped; import those on their own page." } else { '' })
    (Get-MdoControl $Key 'btnMdo{0}Import').IsEnabled = ($rows.Count -gt 0)
    (Get-MdoControl $Key 'btnMdo{0}ImportCheck').IsEnabled = ($usable -gt 0)
}

function Import-MdoFile {
    param([string]$Key)
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Filter = 'Email policy files (*.json)|*.json|All files (*.*)|*.*'
    if (-not $dialog.ShowDialog($Form)) { return }
    try { $file = Read-MdoPolicyFile $dialog.FileName $Key }
    catch { throw "The file cannot be used:`n`n$($_.Exception.Message)" }
    $script:MdoImports[$Key] = @{ Path = $dialog.FileName; Items = $file.Items; TenantSettings = $file.TenantSettings; TenantDone = $false; Other = $file.Other }
    Show-MdoImport $Key
}

# Checks the loaded file against the tenant: names already in use, and settings this tenant does not offer
function Test-MdoImport {
    param([string]$Key)
    $import = $script:MdoImports[$Key]
    $items = @($import.Items | Where-Object { -not $_.Problem } | ForEach-Object { @{ Kind = $_.Kind; Name = $_.Name; Keys = [string[]]@($_.Settings.Keys) } })
    $result = Invoke-ExoAction -Status 'Checking the policy file against the tenant...' -Params '$Items' -Arguments @(, [object[]]$items) -Body @'
foreach ($item in $Items) {
    $new = Get-Command "New-$($item.Kind)Policy" -ErrorAction SilentlyContinue
    if (-not $new) { [PSCustomObject]@{ Kind = 'MdoCheck'; Key = "$($item.Kind)|$($item.Name)"; Status = 'Not available in this tenant (needs Defender for Office 365)' }; continue }
    $exists = @(& "Get-$($item.Kind)Policy" | Where-Object { "$($_.Name)" -eq $item.Name }).Count -or @(& "Get-$($item.Kind)Rule" | Where-Object { "$($_.Name)" -eq $item.Name }).Count
    $unknown = @($item.Keys | Where-Object { -not $new.Parameters.ContainsKey($_) })
    $status = if ($exists) { 'Already exists in this tenant: not imported' } elseif ($unknown.Count) { "Ready; left out because this tenant does not offer them: $($unknown -join ', ')" } else { 'Ready (checked)' }
    [PSCustomObject]@{ Kind = 'MdoCheck'; Key = "$($item.Kind)|$($item.Name)"; Status = $status }
}
'@
    $checks = @{}; foreach ($check in @($result.Output | Where-Object { $_.Kind -eq 'MdoCheck' })) { $checks[$check.Key] = $check.Status }
    foreach ($item in $import.Items) { if ($checks.ContainsKey("$($item.Kind)|$($item.Name)")) { $item.Check = $checks["$($item.Kind)|$($item.Name)"] } }
    Show-MdoImport $Key
}

function Invoke-MdoImport {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $import = $script:MdoImports[$Key]
    if (-not $script:ExoConnection) { throw 'Sign in to Exchange Online on the Exchange Sign-in page first.' }
    $selected = @((Get-MdoControl $Key 'dgMdo{0}Import').SelectedItems)
    if ($selected.Count -eq 0) { throw 'Select the policies to import.' }
    $blocked = @($selected | Where-Object { $_.Item.Problem -or "$($_.Item.Check)" -like 'Already exists*' -or "$($_.Item.Check)" -like 'Not available*' })
    if ($blocked.Count) { throw "These selected policies cannot be imported: $(@($blocked | ForEach-Object { $_.Name }) -join ', '). Deselect them first." }
    $enabled = [bool](Get-MdoControl $Key 'chkMdo{0}Enable').IsChecked
    $parts = @(foreach ($row in $selected) {
        if ($row.Item.Tenant) { @{ Id = 'Tenant'; Label = 'Safe Attachments for SharePoint, OneDrive and Teams'; Kind = 'Tenant'; SetCmdlet = 'Set-AtpPolicyForO365'; GetCmdlet = 'Get-AtpPolicyForO365'; Params = @{ EnableATPForSPOTeamsODB = [bool]$import.TenantSettings.EnableATPForSPOTeamsODB }; Name = 'tenant' }; continue }
        $item = $row.Item; $kind = $script:MdoKinds[$item.Kind]
        $target = Get-MdoImportDomains $item $Key
        if ($target.Domains.Count -eq 0) { throw "No domains for '$($item.Name)'. Enter the domains to apply the policy to in 'Apply to domains' above." }
        $badDomains = @($target.Domains | Where-Object { $_ -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' })
        if ($badDomains.Count) { throw "These are not valid domain names: $($badDomains -join ', ')" }
        $params = @{}; foreach ($name in $item.Settings.Keys) { $params[$name] = $item.Settings[$name] }
        @{ Id = "$($item.Kind)|$($item.Name)"; Label = $kind.Label; Kind = 'PolicyRule'; Noun = $item.Kind; RulePolicyParam = $kind.RulePolicyParam; Scope = $kind.Scope
           Name = $item.Name; Params = $params; Domains = [string[]]$target.Domains; Enabled = $enabled }
    })
    $c = $script:ExoConnection
    $lines = @($parts | Select-Object -First 12 | ForEach-Object { if ($_.Kind -eq 'Tenant') { " - $($_.Label): $(if ($_.Params.EnableATPForSPOTeamsODB) { 'on' } else { 'off' }) (tenant-wide)" } else { " - $($_.Label) '$($_.Name)' ($($_.Params.Count) settings) for $($_.Domains -join ', ')" } })
    if ($parts.Count -gt 12) { $lines += " - ... and $($parts.Count - 12) more" }
    $question = "Import $($parts.Count) item(s) from $([IO.Path]::GetFileName($import.Path)) into this tenant?`n`nTenant: $($c.TenantId)`nSigned in as: $($c.UserName)`n`n" + ($lines -join "`n") +
        "`n`nRules: " + $(if ($enabled) { 'turned on immediately' } else { 'turned off (turn them on after review)' }) + (Get-ExoTenantWarning $c.TenantId)
    if ((Show-Message $question "$($page.Title) Policy" 'Question' 'YesNo') -ne 'Yes') { return }

    $result = Invoke-ExoAction -Status "Importing $($parts.Count) item(s)..." -Params '$Parts' -Arguments @(, [object[]]$parts) -Body $script:MdoCreateBody
    $exists = @($result.Output | Where-Object { $_.Kind -eq 'MdoExists' })[0]
    if ($exists) { Show-Message "Nothing was imported, because the tenant already has: $(@($exists.Items) -join ', ').`n`nRename them in the file, or deselect them." "$($page.Title) Policy" 'Warning' | Out-Null; return }
    $outcomes = @($result.Output | Where-Object { $_.Kind -eq 'MdoResult' })
    if ($outcomes.Count -eq 0) { throw 'The import failed.' + $(if (@($result.Errors).Count) { "`n`nMessage:`n - " + (@($result.Errors | Select-Object -First 4) -join "`n - ") } else { '' }) }
    $text = foreach ($o in $outcomes) {
        switch ($o.Status) {
            'Created' { "OK: $($o.Label) '$($o.Name)' created; the rule is $(if ("$($o.RuleState)" -eq 'Enabled') { 'turned on' } else { 'turned off' })." }
            'Set'     { "OK: $($o.Label) set." }
            'Skipped' { "Skipped: $($o.Label) '$($o.Name)'. $($o.Message)" }
            default   { "FAILED: $($o.Label) '$($o.Name)'. $($o.Message)" }
        }
        if (@($o.Skipped).Count) { "    Left out (not offered in this tenant): $(@($o.Skipped) -join ', ')" }
        if (@($o.Differences).Count) { "    Read back with a different value: $(@($o.Differences) -join '; ')" }
    }
    foreach ($o in @($outcomes | Where-Object { $_.Status -eq 'Created' })) { $item = @($import.Items | Where-Object { "$($_.Kind)|$($_.Name)" -eq $o.Id })[0]; if ($item) { $item.Check = 'Already exists in this tenant: imported now' } }
    if (@($outcomes | Where-Object { $_.Id -eq 'Tenant' -and $_.Status -eq 'Set' }).Count) { $import.TenantDone = $true }
    Show-MdoImport $Key
    $problems = @($outcomes | Where-Object { $_.Status -eq 'Failed' -or @($_.Differences).Count }).Count
    $txtStatus.Text = "$($page.Title): imported $(@($outcomes | Where-Object { $_.Status -in 'Created', 'Set' }).Count) of $($outcomes.Count) item(s)."
    Show-Message ($text -join "`n") "$($page.Title) Policy" $(if ($problems) { 'Warning' } else { 'Information' }) | Out-Null
}

# An example file with Microsoft's Standard values for the policy types of one page
function Save-MdoExample {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Filter = 'Email policy files (*.json)|*.json'
    $dialog.FileName = "$($page.Title.ToLower() -replace '\s+', '-')-example.json"
    if (-not $dialog.ShowDialog($Form)) { return }
    $options = @{}; foreach ($option in $page.Options) { $options[$option.Id] = $(if ($option.Kind -eq 'Check') { [bool]$option.Default } else { '' }) }
    $settings = @(Get-MdoSettings $Key 'Standard' $options)
    $policies = foreach ($part in @($page.Parts | Where-Object { $_.Noun })) {
        $values = [ordered]@{}; foreach ($row in @($settings | Where-Object { $_.Part -eq $part.Id })) { $values[$row.Param] = $row.Value }
        [ordered]@{ kind = $part.Noun; name = "Example $($part.Label.ToLower())"; settings = $values; rule = [ordered]@{ domains = @('contoso.com') } }
    }
    $file = [ordered]@{ type = 'DefenderConfigurator.EmailPolicies'; version = 1
        description = "Example with Microsoft's Standard values. Change the name, settings and domains, then import it on the $($page.Title) page. Setting names are parameters of $($page.CmdletList)."
        policies = @($policies) }
    if (Test-MdoPageHasTenantSetting $Key) { $file.tenantSettings = [ordered]@{ EnableATPForSPOTeamsODB = $true } }
    [IO.File]::WriteAllText($dialog.FileName, ($file | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    $txtStatus.Text = "Example file saved: $($dialog.FileName)"
    Show-Message "Example file saved:`n$($dialog.FileName)`n`nEdit it, then load it with Import from File." "$($page.Title) Policy" | Out-Null
}

# Exports the page's policies and rules (only settings the New-...Policy cmdlets accept)
function Export-MdoPolicies {
    param([string]$Key)
    $page = $script:MdoPages[$Key]
    $kinds = @(Get-MdoPageKinds $Key | ForEach-Object { @{ Noun = $_; Label = $script:MdoKinds[$_].Label; RulePolicyParam = $script:MdoKinds[$_].RulePolicyParam; Scope = $script:MdoKinds[$_].Scope } })
    $includeDefaults = [bool](Get-MdoControl $Key 'chkMdo{0}ExportDefaults').IsChecked
    $result = Invoke-ExoAction -Status "Reading the $($page.Title.ToLower()) policies..." -Params '$IncludeDefaults, $Kinds, $WithTenantSetting' -Arguments @($includeDefaults, [object[]]$kinds, (Test-MdoPageHasTenantSetting $Key)) -Body @'
$skip = @('Name', 'Identity', 'MakeDefault', 'Confirm', 'WhatIf', 'IgnoreDehydratedFlag', 'RecommendedPolicyType') + [System.Management.Automation.PSCmdlet]::CommonParameters + [System.Management.Automation.PSCmdlet]::OptionalCommonParameters
function ConvertTo-PlainValue($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double]) { return $Value }
    if ($Value -is [enum]) { return "$Value" }
    if ($Value -is [System.Collections.IEnumerable]) { return ,[string[]]@($Value | ForEach-Object { "$_" }) }
    return "$Value"
}
$policies = New-Object System.Collections.ArrayList
$skipped = @()
foreach ($kind in $Kinds) {
    $new = Get-Command "New-$($kind.Noun)Policy" -ErrorAction SilentlyContinue
    if (-not $new) { $skipped += $kind.Label; continue }
    $settable = @($new.Parameters.Keys | Where-Object { $skip -notcontains $_ })
    $rules = @(& "Get-$($kind.Noun)Rule" -ErrorAction SilentlyContinue)
    foreach ($policy in @(& "Get-$($kind.Noun)Policy" -ErrorAction Stop)) {
        $isDefault = [bool]($policy.PSObject.Properties['IsDefault'] -and $policy.IsDefault)
        if ($isDefault -and -not $IncludeDefaults) { continue }
        $settings = [ordered]@{}
        foreach ($name in ($settable | Sort-Object)) {
            if (-not $policy.PSObject.Properties[$name]) { continue }
            $value = ConvertTo-PlainValue $policy.$name
            if ($null -eq $value -or ($value -is [string] -and $value -eq '') -or ($value -is [array] -and $value.Count -eq 0)) { continue }
            $settings[$name] = $value
        }
        $rule = @($rules | Where-Object { "$($_.($kind.RulePolicyParam))" -eq "$($policy.Name)" })[0]
        $entry = [ordered]@{ kind = $kind.Noun; name = $(if ($isDefault) { "Copy of default $($kind.Label.ToLower())" } else { "$($policy.Name)" }); settings = $settings }
        if ($rule) { $entry.rule = [ordered]@{ domains = @($rule.($kind.Scope) | ForEach-Object { "$_" }); stateInSourceTenant = "$($rule.State)" } }
        [void]$policies.Add($entry)
    }
}
$file = [ordered]@{ type = 'DefenderConfigurator.EmailPolicies'; version = 1; exportedFrom = (Get-ConnectionInformation | Select-Object -First 1).TenantID; exportedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm'); policies = @($policies) }
if ($WithTenantSetting -and (Get-Command Get-AtpPolicyForO365 -ErrorAction SilentlyContinue)) { $file.tenantSettings = [ordered]@{ EnableATPForSPOTeamsODB = [bool](Get-AtpPolicyForO365 | Select-Object -First 1).EnableATPForSPOTeamsODB } }
[PSCustomObject]@{ Kind = 'MdoExport'; Json = ($file | ConvertTo-Json -Depth 8); Count = $policies.Count; Skipped = $skipped }
'@
    $export = @($result.Output | Where-Object { $_.Kind -eq 'MdoExport' })[0]
    if (-not $export) { throw 'Reading the policies failed.' + $(if (@($result.Errors).Count) { "`n`nMessage:`n - " + (@($result.Errors | Select-Object -First 4) -join "`n - ") } else { '' }) }
    if (@($export.Skipped).Count -and $export.Count -eq 0) { Show-Message "$(@($export.Skipped) -join ', ') is not available in this tenant (needs Defender for Office 365), so there is nothing to export." "$($page.Title) Policy" | Out-Null; return }
    if ($export.Count -eq 0) { Show-Message ("This tenant has no custom $($page.Title.ToLower()) policies to export." + $(if (-not $includeDefaults) { " Tick 'Include the default policy in the export' to export the default policy." } else { '' })) "$($page.Title) Policy" | Out-Null; return }
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Filter = 'Email policy files (*.json)|*.json'
    $dialog.FileName = "$($page.Title.ToLower() -replace '\s+', '-')-$($script:ExoConnection.TenantId).json"
    if (-not $dialog.ShowDialog($Form)) { return }
    [IO.File]::WriteAllText($dialog.FileName, $export.Json, (New-Object Text.UTF8Encoding($false)))
    (Get-MdoControl $Key 'txtMdo{0}ImportInfo').Text = "$($export.Count) $(if ($export.Count -eq 1) { 'policy' } else { 'policies' }) exported to $($dialog.FileName)."
    $txtStatus.Text = "Exported $($export.Count) $($page.Title.ToLower()) policies."
}

foreach ($mdoKey in $script:MdoPages.Keys) {
    foreach ($action in 'ImportBrowse', 'ImportExample', 'ImportCheck', 'Import', 'Export') {
        $button = Get-Variable -Name "btnMdo$mdoKey$action" -ValueOnly
        $button.Tag = @{ Key = $mdoKey; Action = $action }
        $button.Add_Click({
            param($src, $e)
            $key = $src.Tag.Key; $title = "$($script:MdoPages[$key].Title) Policy"
            try {
                switch ($src.Tag.Action) {
                    'ImportBrowse'  { Import-MdoFile $key }
                    'ImportExample' { Save-MdoExample $key }
                    'ImportCheck'   { Test-MdoImport $key }
                    'Import'        { Invoke-MdoImport $key }
                    'Export'        { Export-MdoPolicies $key }
                }
            }
            catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" $title 'Error' | Out-Null } }
        })
    }
    # the "Applies to" column follows the page's domains
    $domainsBox = Get-Variable -Name "txtMdo$($mdoKey)Domains" -ValueOnly
    $domainsBox.Tag = $mdoKey
    $domainsBox.Add_LostFocus({ param($src, $e) if ($script:MdoImports[$src.Tag]) { Show-MdoImport $src.Tag } })
}

# ==================== EMAIL AND COLLABORATION: SETTINGS PAGES ====================
# User Reported Settings, Teams Protection and Priority Accounts change existing tenant settings with documented Exchange
# Online cmdlets (in the Exchange session, tenant checked in the same call). User Tags uses the portal API behind
# Settings > Email & collaboration > User tags, through the Defender portal session; its requests were recorded from the
# portal (read: di/Find/CustomTag, create: di/Save/CustomTag). Every change asks for confirmation and is read back.
$script:MdoReportedState = $null
$script:MdoTeamsState = $null
$script:MdoPriorityState = $null
$script:MdoUserTags = $null
$script:MdoPriorityLimit = 250

function Format-YesNo { param($Value) if ($null -eq $Value) { return '-' }; if ($Value) { return 'Yes' }; return 'No' }
function Test-MailAddress { param([string]$Text) return ($Text -match '^[^@\s,;<>]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+$') }

# The output item of a kind from an Exchange action; a 'MdoMissing' item means the session lacks the cmdlets
function Get-MdoWorkerItem {
    param($Result, [string]$Kind, [string]$What)
    $missing = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'MdoMissing' })[0]
    if ($missing) {
        throw "$What is not possible in this Exchange session: it does not have $(@($missing.Names) -join ', ').`n`nSign in to Exchange again on the Exchange Sign-in page (a session started before this tool version does not load these cmdlets). If it still fails, the tenant does not have the licence for this feature (Defender for Office 365 Plan 2), or your account lacks the role."
    }
    $item = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq $Kind })[-1]
    if (-not $item) {
        $messages = @($Result.Errors | Select-Object -First 4)
        throw "$What failed." + $(if ($messages.Count) { "`n`nMessage from Exchange Online:`n - " + ($messages -join "`n - ") } else { '' })
    }
    return $item
}

# Connection banners of the three Exchange pages; what they read belongs to the previous session
function Update-MdoSettingsPages {
    $c = $script:ExoConnection
    foreach ($key in 'Reported', 'Teams', 'Priority') {
        $banner = Get-Variable -Name "txtMdo$($key)Connection" -ValueOnly -ErrorAction SilentlyContinue
        if (-not $banner) { continue }
        if ($c) { $banner.Text = "Connected as $($c.UserName)  |  tenant $($c.TenantId)"; $banner.Foreground = '#0E700E' }
        else { $banner.Text = 'Not connected. Sign in on the Exchange Sign-in page first.'; $banner.Foreground = '#B10E1C' }
    }
    Clear-MdoReportedPage; Clear-MdoTeamsPage; Clear-MdoPriorityPage
}

# ---------- User reported settings ----------
# The policy parameter combinations are the ones Microsoft documents for Set-ReportSubmissionPolicy (examples 1 to 3):
# Microsoft only (rule removed), Microsoft and my reporting mailbox, my reporting mailbox only (rule with the same address).
$script:MdoReportedDestinations = [ordered]@{
    Microsoft = 'Microsoft only'; Both = 'Microsoft and my reporting mailbox'; Mailbox = 'My reporting mailbox only'
    ThirdParty = 'A third-party tool'; Off = 'Reporting in Outlook turned off'; Other = 'Another combination (check in the portal)'; None = 'Not set up yet'
}
$script:MdoReportedReadWorker = @'
$missing = @('Get-ReportSubmissionPolicy', 'Get-ReportSubmissionRule' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$policy = @(Get-ReportSubmissionPolicy -ErrorAction Stop)[0]
$rules = @(Get-ReportSubmissionRule -ErrorAction Stop | Where-Object { $_ })
$names = 'Name', 'EnableReportToMicrosoft', 'EnableThirdPartyAddress', 'ThirdPartyReportAddresses', 'ReportJunkToCustomizedAddress', 'ReportNotJunkToCustomizedAddress',
         'ReportPhishToCustomizedAddress', 'ReportJunkAddresses', 'ReportNotJunkAddresses', 'ReportPhishAddresses', 'ReportChatMessageEnabled',
         'ReportChatMessageToCustomizedAddressEnabled', 'ReportChatMessageAddresses', 'EnableUserEmailNotification', 'DisableQuarantineReportingOption', 'WhenChanged'
$p = $null
if ($policy) {
    $p = [ordered]@{}
    foreach ($n in $names) {
        if (-not $policy.PSObject.Properties[$n]) { continue }
        $v = $policy.$n
        $p[$n] = if ($null -eq $v -or $v -is [bool]) { $v } elseif ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { @($v | ForEach-Object { "$_" } | Where-Object { $_ }) } else { "$v" }
    }
}
$r = @($rules | ForEach-Object { [ordered]@{ Name = "$($_.Name)"; Identity = "$($_.Identity)"; State = "$($_.State)"; SentTo = @($_.SentTo | ForEach-Object { "$_" } | Where-Object { $_ }) } })
[PSCustomObject]@{ Kind = 'MdoReported'; Policy = $(if ($p) { ConvertTo-Json -InputObject $p -Depth 4 -Compress } else { '' }); Rules = (ConvertTo-Json -InputObject @($r) -Depth 4 -Compress) }
'@

$script:MdoReportedApplyWorker = @'
$errors = @(); $steps = @()
function Write-Outcome { [PSCustomObject]@{ Kind = 'MdoReportedSet'; Errors = @($errors); Steps = @($steps) } }
$missing = @('Get-ReportSubmissionPolicy', 'Set-ReportSubmissionPolicy', 'Get-ReportSubmissionRule', 'New-ReportSubmissionRule', 'Set-ReportSubmissionRule', 'Remove-ReportSubmissionRule', 'Get-Recipient' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$policy = @(Get-ReportSubmissionPolicy -ErrorAction Stop)[0]
if (-not $policy) { $errors += 'There is no report submission policy yet. Open Settings > Email & collaboration > User reported settings in the portal once; that creates it.'; Write-Outcome; return }
$policyName = if ("$($policy.Name)") { "$($policy.Name)" } else { 'DefaultReportSubmissionPolicy' }
$teams = if ($TeamsJson) { ConvertFrom-Json -InputObject $TeamsJson } else { $null }
$address = ''
if ($Dest -in 'Both', 'Mailbox' -or ($teams -and $teams.ToMailbox)) {
    # Microsoft allows only an Exchange Online mailbox of the tenant: no group, no external or on-premises address
    $recipient = $null
    try { $recipient = @(Get-Recipient -Identity $Mailbox -ErrorAction Stop)[0] } catch { $errors += "The reporting mailbox $Mailbox was not found in this tenant: $($_.Exception.Message)" }
    if ($recipient -and "$($recipient.RecipientTypeDetails)" -notmatch '^(UserMailbox|SharedMailbox)$') { $errors += "$Mailbox is a $($recipient.RecipientTypeDetails), not a user or shared mailbox. Microsoft does not allow a group, an external or an on-premises address as the reporting mailbox." }
    if ($errors.Count) { Write-Outcome; return }
    $address = if ("$($recipient.PrimarySmtpAddress)") { "$($recipient.PrimarySmtpAddress)" } else { $Mailbox }
}
$p = @{ Identity = $policyName; ErrorAction = 'Stop' }
if ($Dest -eq 'Microsoft') {
    $p += @{ EnableReportToMicrosoft = $true; EnableThirdPartyAddress = $false; ThirdPartyReportAddresses = $null; ReportJunkToCustomizedAddress = $false; ReportJunkAddresses = $null
             ReportNotJunkToCustomizedAddress = $false; ReportNotJunkAddresses = $null; ReportPhishToCustomizedAddress = $false; ReportPhishAddresses = $null }
} elseif ($Dest -in 'Both', 'Mailbox') {
    $p += @{ EnableReportToMicrosoft = ($Dest -eq 'Both'); EnableThirdPartyAddress = $false; ThirdPartyReportAddresses = $null; ReportJunkToCustomizedAddress = $true; ReportJunkAddresses = $address
             ReportNotJunkToCustomizedAddress = $true; ReportNotJunkAddresses = $address; ReportPhishToCustomizedAddress = $true; ReportPhishAddresses = $address }
}
if ($teams) {
    $p.ReportChatMessageEnabled = [bool]$teams.Enabled
    $p.ReportChatMessageToCustomizedAddressEnabled = [bool]$teams.ToMailbox
    if ($teams.ToMailbox) { $p.ReportChatMessageAddresses = $address }
}
try { Set-ReportSubmissionPolicy @p; $steps += "Set-ReportSubmissionPolicy -Identity $policyName" }
catch { $errors += "Set-ReportSubmissionPolicy: $($_.Exception.Message)"; Write-Outcome; return }
if ($Dest -eq 'Microsoft') {
    foreach ($rule in @(Get-ReportSubmissionRule -ErrorAction Stop | Where-Object { $_ })) {
        try { Remove-ReportSubmissionRule -Identity "$($rule.Identity)" -Confirm:$false -ErrorAction Stop; $steps += "Remove-ReportSubmissionRule -Identity $($rule.Name)" }
        catch { $errors += "Remove-ReportSubmissionRule $($rule.Name): $($_.Exception.Message)" }
    }
} elseif ($Dest -in 'Both', 'Mailbox') {
    $rule = @(Get-ReportSubmissionRule -ErrorAction Stop | Where-Object { $_ })[0]
    try {
        if ($rule) { Set-ReportSubmissionRule -Identity "$($rule.Identity)" -SentTo $address -ErrorAction Stop; $steps += "Set-ReportSubmissionRule -Identity $($rule.Name) -SentTo $address" }
        else { New-ReportSubmissionRule -Name 'DefaultReportSubmissionRule' -ReportSubmissionPolicy $policyName -SentTo $address -ErrorAction Stop | Out-Null; $steps += "New-ReportSubmissionRule -Name DefaultReportSubmissionRule -SentTo $address" }
    } catch { $errors += "Report submission rule: $($_.Exception.Message)" }
}
Write-Outcome
'@

function Get-MdoReportedDestination {
    param($Policy)
    if (-not $Policy) { return 'None' }
    $flags = @($Policy.ReportJunkToCustomizedAddress, $Policy.ReportNotJunkToCustomizedAddress, $Policy.ReportPhishToCustomizedAddress)
    $all = -not @($flags | Where-Object { -not $_ }).Count; $any = [bool]@($flags | Where-Object { $_ }).Count
    if ($Policy.EnableThirdPartyAddress -and @($Policy.ThirdPartyReportAddresses).Count) { return 'ThirdParty' }
    if ($all -and $Policy.EnableReportToMicrosoft) { return 'Both' }
    if ($all) { return 'Mailbox' }
    if (-not $any -and $Policy.EnableReportToMicrosoft) { return 'Microsoft' }
    if (-not $any -and -not $Policy.EnableThirdPartyAddress) { return 'Off' }
    return 'Other'
}

function Clear-MdoReportedPage {
    $script:MdoReportedState = $null
    if (-not $dgMdoReported) { return }
    $dgMdoReported.ItemsSource = $null
    foreach ($control in $cmbMdoReportedDestination, $txtMdoReportedMailbox, $chkMdoReportedTeams, $chkMdoReportedTeamsMailbox, $btnMdoReportedApply) { $control.IsEnabled = $false }
    $cmbMdoReportedDestination.SelectedIndex = 0; $txtMdoReportedMailbox.Text = ''; $chkMdoReportedTeams.IsChecked = $false; $chkMdoReportedTeamsMailbox.IsChecked = $false
    $txtMdoReportedInfo.Text = 'Read the current settings first.'
}

function Read-MdoReported {
    try {
        $result = Invoke-ExoAction -Status 'Reading the user reported settings...' -Body $script:MdoReportedReadWorker
        $item = Get-MdoWorkerItem $result 'MdoReported' 'Reading the user reported settings'
    } catch { Clear-MdoReportedPage; throw }
    $policy = if ($item.Policy) { ConvertFrom-Json -InputObject $item.Policy } else { $null }
    $rules = @(ConvertFrom-JsonArray $item.Rules)
    $destination = Get-MdoReportedDestination $policy
    $address = if ($policy) { @($policy.ReportPhishAddresses)[0] } else { '' }
    $rows = [System.Collections.Generic.List[object]]::new()
    $add = { param($Setting, $Value) $rows.Add([PSCustomObject]@{ Setting = $Setting; Value = "$Value" }) }
    & $add 'Outlook: reported messages go to' $script:MdoReportedDestinations[$destination]
    if ($policy) {
        $mailboxes = @(@($policy.ReportJunkAddresses) + @($policy.ReportNotJunkAddresses) + @($policy.ReportPhishAddresses) | Where-Object { $_ } | Sort-Object -Unique)
        & $add 'Reporting mailbox (policy)' $(if ($mailboxes.Count) { $mailboxes -join ', ' } else { '(none)' })
        if ($mailboxes.Count -gt 1) { & $add 'Warning' 'The junk, not junk and phishing addresses differ; Microsoft requires the same address for all three.' }
    }
    if ($rules.Count) { foreach ($rule in $rules) { & $add "Rule $($rule.Name)" "$($rule.State), sent to $(if (@($rule.SentTo).Count) { @($rule.SentTo) -join ', ' } else { '(nobody)' })" } }
    else { & $add 'Report submission rule' '(none)' }
    if ($destination -in 'Both', 'Mailbox') {
        $sentTo = @($rules | ForEach-Object { @($_.SentTo) })
        if (-not $rules.Count) { & $add 'Warning' 'Reports should go to a mailbox, but there is no report submission rule. Apply the setting again to create it.' }
        elseif (@($rules | Where-Object { "$($_.State)" -eq 'Disabled' }).Count) { & $add 'Warning' 'The report submission rule is turned off.' }
        elseif ($address -and -not @($sentTo | Where-Object { "$_" -eq $address -or "$_" -like "$($address.Split('@')[0])*" }).Count) { & $add 'Note' "The rule sends to $($sentTo -join ', '), the policy to $address. Microsoft advises the same address in both." }
    }
    if ($policy) {
        if ($policy.EnableThirdPartyAddress) { & $add 'Third-party tool addresses' (@($policy.ThirdPartyReportAddresses) -join ', ') }
        & $add 'Teams: users can report messages' (Format-YesNo $policy.ReportChatMessageEnabled)
        & $add 'Teams: reports also go to the mailbox' ("$(Format-YesNo $policy.ReportChatMessageToCustomizedAddressEnabled)$(if (@($policy.ReportChatMessageAddresses).Count) { " ($(@($policy.ReportChatMessageAddresses) -join ', '))" })")
        & $add 'Email notification to the user after review' (Format-YesNo $policy.EnableUserEmailNotification)
        if ($policy.PSObject.Properties['DisableQuarantineReportingOption']) { & $add 'Report from quarantine' $(if ($policy.DisableQuarantineReportingOption) { 'Turned off' } else { 'Allowed' }) }
        & $add 'Last changed' $policy.WhenChanged
    }
    $dgMdoReported.ItemsSource = $rows
    $script:MdoReportedState = @{ Policy = $policy; Rules = $rules; Destination = $destination; Address = "$address" }
    $cmbMdoReportedDestination.SelectedIndex = 0
    $txtMdoReportedMailbox.Text = if ($address) { $address } elseif ($policy -and @($policy.ReportChatMessageAddresses).Count) { @($policy.ReportChatMessageAddresses)[0] } elseif ($rules.Count) { "$(@($rules[0].SentTo)[0])" } else { '' }
    $chkMdoReportedTeams.IsChecked = [bool]($policy -and $policy.ReportChatMessageEnabled)
    $chkMdoReportedTeamsMailbox.IsChecked = [bool]($policy -and $policy.ReportChatMessageToCustomizedAddressEnabled)
    $editable = [bool]$policy
    foreach ($control in $cmbMdoReportedDestination, $txtMdoReportedMailbox, $chkMdoReportedTeams, $chkMdoReportedTeamsMailbox, $btnMdoReportedApply) { $control.IsEnabled = $editable }
    $txtMdoReportedInfo.Text = if ($policy) { "Read at $((Get-Date).ToString('HH:mm:ss'))." } else { 'There is no report submission policy yet. Open Settings > Email & collaboration > User reported settings in the portal once; that creates it.' }
}

$btnMdoReportedRead.Add_Click({
    try { Read-MdoReported }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Reported Settings' 'Error' | Out-Null } }
})

$btnMdoReportedApply.Add_Click({
    try {
        $state = $script:MdoReportedState
        if (-not $state -or -not $state.Policy) { throw 'Read the current settings first.' }
        $policy = $state.Policy
        $dest = "$($cmbMdoReportedDestination.SelectedItem.Tag)"
        $mailbox = $txtMdoReportedMailbox.Text.Trim()
        $mailboxChanged = $mailbox -and $mailbox -ne $state.Address
        # "Leave as it is" with another address while reports already go to a mailbox: change only the address
        if ($dest -eq 'Keep' -and $mailboxChanged -and $state.Destination -in 'Both', 'Mailbox') { $dest = $state.Destination }
        $outlookChange = $false
        if ($dest -eq 'Microsoft') { $outlookChange = $state.Destination -ne 'Microsoft' -or $state.Rules.Count -gt 0 }
        elseif ($dest -in 'Both', 'Mailbox') {
            $ruleOk = @($state.Rules | Where-Object { @($_.SentTo) -contains $mailbox }).Count -gt 0
            $outlookChange = $state.Destination -ne $dest -or $mailboxChanged -or -not $ruleOk
        }
        $teamsOn = [bool]$chkMdoReportedTeams.IsChecked; $teamsMailbox = [bool]$chkMdoReportedTeamsMailbox.IsChecked
        $teamsAddress = @($policy.ReportChatMessageAddresses)[0]
        $teamsChange = $teamsOn -ne [bool]$policy.ReportChatMessageEnabled -or $teamsMailbox -ne [bool]$policy.ReportChatMessageToCustomizedAddressEnabled -or ($teamsMailbox -and $mailbox -ne "$teamsAddress")
        if (-not $outlookChange -and -not $teamsChange) { Show-Message 'These are already the current settings; nothing was changed.' 'User Reported Settings' | Out-Null; return }
        if (($outlookChange -and $dest -in 'Both', 'Mailbox') -or ($teamsChange -and $teamsMailbox)) {
            if (-not (Test-MailAddress $mailbox)) { throw 'Enter the address of the reporting mailbox, for example reportedmessages@contoso.com.' }
        }
        $lines = @()
        if ($outlookChange) {
            $lines += " - Outlook: $($script:MdoReportedDestinations[$state.Destination]) -> $($script:MdoReportedDestinations[$dest])$(if ($dest -in 'Both', 'Mailbox') { " ($mailbox)" })"
            $lines += $(if ($dest -eq 'Microsoft') { ' - The report submission rule is removed.' } else { " - The report submission rule sends to $mailbox (created when it does not exist)." })
        }
        if ($teamsChange) { $lines += " - Teams reporting: $(if ($teamsOn) { 'on' } else { 'off' }), reports to the mailbox: $(if ($teamsMailbox) { "yes ($mailbox)" } else { 'no' })" }
        $question = "Change the user reported settings?`n`nTenant: $($script:ExoConnection.TenantId)`n`n$($lines -join "`n")$(Get-ExoTenantWarning $script:ExoConnection.TenantId)"
        if ((Show-Message $question 'User Reported Settings' 'Question' 'YesNo') -ne 'Yes') { return }
        $teamsJson = if ($teamsChange) { ConvertTo-Json -InputObject @{ Enabled = $teamsOn; ToMailbox = $teamsMailbox } -Compress } else { '' }
        $result = Invoke-ExoAction -Status 'Saving the user reported settings...' -Params '$Dest, $Mailbox, $TeamsJson' -Arguments @($(if ($outlookChange) { $dest } else { 'Keep' }), $mailbox, $teamsJson) -Body $script:MdoReportedApplyWorker
        $outcome = Get-MdoWorkerItem $result 'MdoReportedSet' 'Saving the user reported settings'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdoReported
        $now = $script:MdoReportedState
        $notApplied = @()
        if ($outlookChange -and -not @($outcome.Errors).Count) {
            if ($now.Destination -ne $dest) { $notApplied += "Outlook destination (now: $($script:MdoReportedDestinations[$now.Destination]))" }
            elseif ($dest -in 'Both', 'Mailbox' -and $now.Address -ne $mailbox -and -not "$($now.Address)".StartsWith($mailbox.Split('@')[0], 'OrdinalIgnoreCase')) { $notApplied += "reporting mailbox (now: $($now.Address))" }
            if ($dest -eq 'Microsoft' -and $now.Rules.Count) { $notApplied += 'removing the report submission rule' }
        }
        if ($teamsChange -and $now.Policy -and ([bool]$now.Policy.ReportChatMessageEnabled -ne $teamsOn -or [bool]$now.Policy.ReportChatMessageToCustomizedAddressEnabled -ne $teamsMailbox)) { $notApplied += 'Teams reporting' }
        if ($notApplied.Count -or $problems.Count) {
            $text = if ($notApplied.Count) { "Not applied: $($notApplied -join ', ')." } elseif (@($outcome.Errors).Count) { 'The change was not saved completely.' } else { 'The settings were read back as requested, but Exchange Online reported a problem.' }
            if (@($outcome.Steps).Count) { $text += "`n`nDone:`n - " + (@($outcome.Steps) -join "`n - ") }
            if ($problems.Count) { $text += "`n`nMessages from Exchange Online:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'User Reported Settings' 'Warning' | Out-Null
        } else { Show-Message "The change was saved and read back:`n$($lines -join "`n")" 'User Reported Settings' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Reported Settings' 'Error' | Out-Null } }
})

# ---------- Microsoft Teams protection ----------
$script:MdoTeamsReadWorker = @'
$missing = @('Get-TeamsProtectionPolicy', 'Get-QuarantinePolicy' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$policy = @(Get-TeamsProtectionPolicy -ErrorAction Stop)[0]
$exceptions = @()
if (Get-Command Get-TeamsProtectionPolicyRule -ErrorAction SilentlyContinue) {
    $rule = @(Get-TeamsProtectionPolicyRule -ErrorAction SilentlyContinue)[0]
    if ($rule) {
        foreach ($pair in @(@('ExceptIfSentTo', 'Users'), @('ExceptIfSentToMemberOf', 'Groups'), @('ExceptIfRecipientDomainIs', 'Domains'))) {
            $values = @($rule.($pair[0]) | ForEach-Object { "$_" } | Where-Object { $_ })
            if ($values.Count) { $exceptions += "$($pair[1]): $($values -join ', ')" }
        }
    }
}
$quarantine = @(Get-QuarantinePolicy -ErrorAction Stop | Where-Object { "$($_.QuarantinePolicyType)" -ne 'GlobalQuarantinePolicy' } | ForEach-Object { "$($_.Name)" } | Where-Object { $_ } | Sort-Object -Unique)
[PSCustomObject]@{ Kind = 'MdoTeams'; Exists = [bool]$policy; Name = "$($policy.Name)"; ZapEnabled = $(if ($policy) { [bool]$policy.ZapEnabled } else { $null })
    Malware = "$($policy.MalwareQuarantineTag)"; Phish = "$($policy.HighConfidencePhishQuarantineTag)"; Exceptions = @($exceptions); Quarantine = @($quarantine); Changed = "$($policy.WhenChanged)" }
'@

$script:MdoTeamsApplyWorker = @'
$missing = @('Set-TeamsProtectionPolicy' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$errors = @()
$p = @{ Identity = $PolicyName; ErrorAction = 'Stop' }
$changes = ConvertFrom-Json -InputObject $ChangesJson
foreach ($name in 'ZapEnabled', 'MalwareQuarantineTag', 'HighConfidencePhishQuarantineTag') { if ($changes.PSObject.Properties[$name]) { $p[$name] = $changes.$name } }
try { Set-TeamsProtectionPolicy @p } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoTeamsSet'; Errors = @($errors) }
'@

function Clear-MdoTeamsPage {
    $script:MdoTeamsState = $null
    if (-not $chkMdoTeamsZap) { return }
    $chkMdoTeamsZap.IsChecked = $false
    foreach ($control in $chkMdoTeamsZap, $cmbMdoTeamsMalware, $cmbMdoTeamsPhish, $btnMdoTeamsApply) { $control.IsEnabled = $false }
    foreach ($combo in $cmbMdoTeamsMalware, $cmbMdoTeamsPhish) { $combo.Items.Clear() }
    $txtMdoTeamsExceptions.Text = '-'; $txtMdoTeamsInfo.Text = 'Read the current settings first.'
}

function Set-MdoQuarantineChoices {
    param($Combo, [string[]]$Names, [string]$Current)
    $Combo.Items.Clear()
    $choices = [System.Collections.Generic.List[object]]::new()
    if (-not $Current) { $choices.Add(@('(not set: AdminOnlyAccessPolicy is used)', '')) }
    elseif ($Names -notcontains $Current) { $choices.Add(@($Current, $Current)) }
    foreach ($name in $Names) { $choices.Add(@($name, $name)) }
    foreach ($choice in $choices) {
        $entry = New-Object System.Windows.Controls.ComboBoxItem
        $entry.Content = $choice[0]; $entry.Tag = $choice[1]
        [void]$Combo.Items.Add($entry)
        if ($choice[1] -eq $Current) { $Combo.SelectedItem = $entry }
    }
}

function Read-MdoTeams {
    try {
        $result = Invoke-ExoAction -Status 'Reading the Teams protection policy...' -Body $script:MdoTeamsReadWorker
        $item = Get-MdoWorkerItem $result 'MdoTeams' 'Reading the Teams protection policy'
    } catch { Clear-MdoTeamsPage; throw }
    if (-not $item.Exists) {
        Clear-MdoTeamsPage
        $txtMdoTeamsInfo.Text = 'This tenant has no Teams protection policy. It needs Defender for Office 365 Plan 2.'
        return
    }
    $script:MdoTeamsState = @{ Name = "$($item.Name)"; ZapEnabled = [bool]$item.ZapEnabled; Malware = "$($item.Malware)"; Phish = "$($item.Phish)" }
    $chkMdoTeamsZap.IsChecked = [bool]$item.ZapEnabled
    Set-MdoQuarantineChoices $cmbMdoTeamsMalware @($item.Quarantine) "$($item.Malware)"
    Set-MdoQuarantineChoices $cmbMdoTeamsPhish @($item.Quarantine) "$($item.Phish)"
    $txtMdoTeamsExceptions.Text = if (@($item.Exceptions).Count) { @($item.Exceptions) -join "`n" } else { 'Nobody' }
    foreach ($control in $chkMdoTeamsZap, $cmbMdoTeamsMalware, $cmbMdoTeamsPhish, $btnMdoTeamsApply) { $control.IsEnabled = $true }
    $txtMdoTeamsInfo.Text = "Policy '$($item.Name)': ZAP is $(if ($item.ZapEnabled) { 'on' } else { 'off' }). Read at $((Get-Date).ToString('HH:mm:ss'))."
}

$btnMdoTeamsRead.Add_Click({
    try { Read-MdoTeams }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Teams Protection' 'Error' | Out-Null } }
})

$btnMdoTeamsApply.Add_Click({
    try {
        $state = $script:MdoTeamsState
        if (-not $state) { throw 'Read the current settings first.' }
        $changes = [ordered]@{}; $lines = @()
        $zap = [bool]$chkMdoTeamsZap.IsChecked
        if ($zap -ne $state.ZapEnabled) { $changes.ZapEnabled = $zap; $lines += " - ZAP for Teams: $(if ($state.ZapEnabled) { 'on' } else { 'off' }) -> $(if ($zap) { 'on' } else { 'off' })" }
        foreach ($pair in @(@($cmbMdoTeamsMalware, 'Malware', 'MalwareQuarantineTag', 'Quarantine policy for malware'), @($cmbMdoTeamsPhish, 'Phish', 'HighConfidencePhishQuarantineTag', 'Quarantine policy for high-confidence phishing'))) {
            $chosen = "$($pair[0].SelectedItem.Tag)"
            if ($chosen -and $chosen -ne $state[$pair[1]]) { $changes[$pair[2]] = $chosen; $lines += " - $($pair[3]): $(if ($state[$pair[1]]) { $state[$pair[1]] } else { '(not set)' }) -> $chosen" }
        }
        if (-not $changes.Count) { Show-Message 'These are already the current settings; nothing was changed.' 'Teams Protection' | Out-Null; return }
        $question = "Change the Teams protection policy?`n`nTenant: $($script:ExoConnection.TenantId)`nPolicy: $($state.Name)`n`n$($lines -join "`n")$(Get-ExoTenantWarning $script:ExoConnection.TenantId)"
        if ((Show-Message $question 'Teams Protection' 'Question' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-ExoAction -Status 'Saving the Teams protection policy...' -Params '$PolicyName, $ChangesJson' -Arguments @($state.Name, (ConvertTo-Json -InputObject $changes -Compress)) -Body $script:MdoTeamsApplyWorker
        $outcome = Get-MdoWorkerItem $result 'MdoTeamsSet' 'Saving the Teams protection policy'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdoTeams
        $now = $script:MdoTeamsState
        $map = @{ ZapEnabled = 'ZapEnabled'; MalwareQuarantineTag = 'Malware'; HighConfidencePhishQuarantineTag = 'Phish' }
        $notApplied = @($changes.Keys | Where-Object { -not $now -or "$($now[$map[$_]])" -ne "$($changes[$_])" })
        if ($notApplied.Count -or $problems.Count) {
            $text = if ($notApplied.Count) { "Not applied: $($notApplied -join ', ')." } else { 'The settings were read back as requested, but Exchange Online reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from Exchange Online:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'Teams Protection' 'Warning' | Out-Null
        } else { Show-Message "The change was saved and read back:`n$($lines -join "`n")" 'Teams Protection' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Teams Protection' 'Error' | Out-Null } }
})

# ---------- Priority accounts ----------
$script:MdoPriorityReadWorker = @'
$missing = @('Get-User' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$protection = $null; $protectionNote = ''
if (Get-Command Get-EmailTenantSettings -ErrorAction SilentlyContinue) {
    try { $settings = @(Get-EmailTenantSettings -ErrorAction Stop)[0]; if ($settings -and $settings.PSObject.Properties['EnablePriorityAccountProtection']) { $protection = [bool]$settings.EnablePriorityAccountProtection } }
    catch { $protectionNote = "$($_.Exception.Message)" }
} else { $protectionNote = 'Get-EmailTenantSettings is not available in this session' }
$users = @(Get-User -IsVIP -ResultSize Unlimited -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{ Name = $(if ("$($_.DisplayName)") { "$($_.DisplayName)" } else { "$($_.Name)" }); Upn = "$($_.UserPrincipalName)"; Type = "$($_.RecipientTypeDetails)"; Id = $(if ("$($_.UserPrincipalName)") { "$($_.UserPrincipalName)" } else { "$($_.Identity)" }) }
})
[PSCustomObject]@{ Kind = 'MdoPriority'; Protection = $protection; ProtectionNote = $protectionNote; Users = (ConvertTo-Json -InputObject @($users) -Depth 3 -Compress) }
'@

$script:MdoPriorityProtectionWorker = @'
$missing = @('Set-EmailTenantSettings' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$errors = @()
try { Set-EmailTenantSettings -EnablePriorityAccountProtection:([bool]$Enable) -ErrorAction Stop } catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoPrioritySet'; Errors = @($errors) }
'@

# $Users: the users to change; $Vip: $true to add the tag, $false to remove it. Adding checks the limit in the same call.
$script:MdoPriorityUsersWorker = @'
$missing = @('Get-User', 'Set-User' | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missing.Count) { [PSCustomObject]@{ Kind = 'MdoMissing'; Names = $missing }; return }
$results = @()
$count = @(Get-User -IsVIP -ResultSize Unlimited -ErrorAction Stop).Count
foreach ($name in @($Users)) {
    $user = $null
    try { $user = @(Get-User -Identity $name -ErrorAction Stop)[0] } catch { $results += [PSCustomObject]@{ User = $name; Status = 'Not found'; Message = "$($_.Exception.Message)" }; continue }
    $isVip = [bool]($user.PSObject.Properties['IsVIP'] -and $user.IsVIP)
    if ($Vip -and $isVip) { $results += [PSCustomObject]@{ User = $name; Status = 'Already a priority account'; Message = '' }; continue }
    if ($Vip -and $count -ge $Limit) { $results += [PSCustomObject]@{ User = $name; Status = 'Not added'; Message = "The tenant already has $count priority accounts (maximum $Limit)." }; continue }
    try {
        Set-User -Identity $name -VIP:([bool]$Vip) -Confirm:$false -ErrorAction Stop
        if ($Vip) { $count++ } else { $count-- }
        $results += [PSCustomObject]@{ User = $name; Status = $(if ($Vip) { 'Added' } else { 'Removed' }); Message = '' }
    } catch { $results += [PSCustomObject]@{ User = $name; Status = 'Failed'; Message = "$($_.Exception.Message)" } }
}
[PSCustomObject]@{ Kind = 'MdoPriorityUsers'; Results = (ConvertTo-Json -InputObject @($results) -Depth 3 -Compress) }
'@

function Clear-MdoPriorityPage {
    $script:MdoPriorityState = $null
    if (-not $dgMdoPriority) { return }
    $dgMdoPriority.ItemsSource = $null; $chkMdoPriorityProtection.IsChecked = $false
    foreach ($control in $chkMdoPriorityProtection, $btnMdoPriorityApply, $txtMdoPriorityAdd, $btnMdoPriorityAdd, $btnMdoPriorityRemove) { $control.IsEnabled = $false }
    $txtMdoPriorityInfo.Text = 'Read the current settings first.'
}

function Read-MdoPriority {
    try {
        $result = Invoke-ExoAction -Status 'Reading the priority accounts...' -Body $script:MdoPriorityReadWorker
        $item = Get-MdoWorkerItem $result 'MdoPriority' 'Reading the priority accounts'
    } catch { Clear-MdoPriorityPage; throw }
    $users = @(ConvertFrom-JsonArray $item.Users | Sort-Object { "$($_.Name)" })
    $script:MdoPriorityState = @{ Protection = $item.Protection; Users = $users }
    $dgMdoPriority.ItemsSource = $users
    $chkMdoPriorityProtection.IsChecked = [bool]$item.Protection
    $chkMdoPriorityProtection.IsEnabled = ($null -ne $item.Protection); $btnMdoPriorityApply.IsEnabled = ($null -ne $item.Protection)
    foreach ($control in $txtMdoPriorityAdd, $btnMdoPriorityAdd, $btnMdoPriorityRemove) { $control.IsEnabled = $true }
    $protectionText = if ($null -eq $item.Protection) { "Priority account protection: not available in this session or tenant$(if ($item.ProtectionNote) { " ($($item.ProtectionNote))" }). It needs Defender for Office 365 Plan 2; if the tenant has it, sign in to Exchange again." } else { "Priority account protection is $(if ($item.Protection) { 'on' } else { 'OFF' })." }
    $txtMdoPriorityInfo.Text = "$protectionText $($users.Count) priority account(s) of at most $($script:MdoPriorityLimit). Read at $((Get-Date).ToString('HH:mm:ss'))."
}

function Invoke-MdoPriorityUsers {
    param([string[]]$Users, [bool]$Vip)
    $verb = if ($Vip) { 'Add' } else { 'Remove' }
    $question = "$verb the priority account tag $(if ($Vip) { 'to' } else { 'from' }) these users?`n`nTenant: $($script:ExoConnection.TenantId)`n`n - $(($Users | Select-Object -First 25) -join "`n - ")$(if ($Users.Count -gt 25) { "`n   ... and $($Users.Count - 25) more" })$(if ($Vip) { "`n`nIt can take up to eight hours before the tag applies everywhere." })$(Get-ExoTenantWarning $script:ExoConnection.TenantId)"
    if ((Show-Message $question 'Priority Accounts' 'Question' 'YesNo') -ne 'Yes') { return $false }
    $result = Invoke-ExoAction -Status "$(if ($Vip) { 'Adding' } else { 'Removing' }) priority accounts..." -Params '$Users, $Vip, $Limit' -Arguments (@(, [string[]]$Users) + @($Vip, $script:MdoPriorityLimit)) -Body $script:MdoPriorityUsersWorker
    $outcome = Get-MdoWorkerItem $result 'MdoPriorityUsers' "$(if ($Vip) { 'Adding' } else { 'Removing' }) priority accounts"
    $results = @(ConvertFrom-JsonArray $outcome.Results)
    Read-MdoPriority
    $now = @($script:MdoPriorityState.Users | ForEach-Object { "$($_.Upn)".ToLowerInvariant(); "$($_.Id)".ToLowerInvariant() })
    $lines = @($results | ForEach-Object {
        $status = $_.Status
        if ($status -in 'Added', 'Removed') {
            $present = $now -contains "$($_.User)".ToLowerInvariant()
            if ($Vip -and -not $present) { $status = 'Added (not in the list yet; check again later)' }
            if (-not $Vip -and $present) { $status = 'Removed (still in the list; check again later)' }
        }
        " - $($_.User): $status$(if ($_.Message) { " ($($_.Message))" })"
    })
    $failed = @($results | Where-Object { $_.Status -notin 'Added', 'Removed', 'Already a priority account' }).Count
    Show-Message "Result:`n$($lines -join "`n")$(if (@($result.Errors).Count) { "`n`nMessages from Exchange Online:`n - " + ((@($result.Errors) | Select-Object -First 3) -join "`n - ") })" 'Priority Accounts' $(if ($failed) { 'Warning' } else { 'Information' }) | Out-Null
    return $true
}

$btnMdoPriorityRead.Add_Click({
    try { Read-MdoPriority }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Priority Accounts' 'Error' | Out-Null } }
})

$btnMdoPriorityApply.Add_Click({
    try {
        $state = $script:MdoPriorityState
        if (-not $state -or $null -eq $state.Protection) { throw 'Read the current settings first.' }
        $wanted = [bool]$chkMdoPriorityProtection.IsChecked
        if ($wanted -eq [bool]$state.Protection) { Show-Message 'This is already the current setting; nothing was changed.' 'Priority Accounts' | Out-Null; return }
        $question = "Turn priority account protection $(if ($wanted) { 'on' } else { 'OFF' })?`n`nTenant: $($script:ExoConnection.TenantId)$(if (-not $wanted) { "`n`nMicrosoft turns it on by default; without it, priority accounts lose their extra protection." })$(Get-ExoTenantWarning $script:ExoConnection.TenantId)"
        if ((Show-Message $question 'Priority Accounts' $(if ($wanted) { 'Question' } else { 'Warning' }) 'YesNo') -ne 'Yes') { return }
        $result = Invoke-ExoAction -Status 'Saving priority account protection...' -Params '$Enable' -Arguments @($wanted) -Body $script:MdoPriorityProtectionWorker
        $outcome = Get-MdoWorkerItem $result 'MdoPrioritySet' 'Saving priority account protection'
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        Read-MdoPriority
        if ([bool]$script:MdoPriorityState.Protection -ne $wanted -or $problems.Count) {
            $text = if ([bool]$script:MdoPriorityState.Protection -ne $wanted) { 'Not applied: priority account protection.' } else { 'The setting was read back as requested, but Exchange Online reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from Exchange Online:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'Priority Accounts' 'Warning' | Out-Null
        } else { Show-Message "Priority account protection is now $(if ($wanted) { 'on' } else { 'off' }) (read back)." 'Priority Accounts' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Priority Accounts' 'Error' | Out-Null } }
})

$btnMdoPriorityAdd.Add_Click({
    try {
        if (-not $script:MdoPriorityState) { throw 'Read the current settings first.' }
        $users = @(Split-InputList $txtMdoPriorityAdd.Text)
        if (-not $users.Count) { throw 'Enter the email address or user principal name of one or more users, separated by commas.' }
        $wrong = @($users | Where-Object { -not (Test-MailAddress $_) })
        if ($wrong.Count) { throw "Not an email address or user principal name: $($wrong -join ', ')" }
        $known = @($script:MdoPriorityState.Users | ForEach-Object { "$($_.Upn)".ToLowerInvariant() })
        $new = @($users | Where-Object { $known -notcontains $_.ToLowerInvariant() })
        if (-not $new.Count) { Show-Message 'These users are already priority accounts; nothing was changed.' 'Priority Accounts' | Out-Null; return }
        if ($script:MdoPriorityState.Users.Count + $new.Count -gt $script:MdoPriorityLimit) { throw "The tenant has $($script:MdoPriorityState.Users.Count) priority accounts; adding $($new.Count) would exceed the maximum of $($script:MdoPriorityLimit)." }
        if (Invoke-MdoPriorityUsers -Users $new -Vip $true) { $txtMdoPriorityAdd.Text = '' }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Priority Accounts' 'Error' | Out-Null } }
})

$btnMdoPriorityRemove.Add_Click({
    try {
        $selected = @($dgMdoPriority.SelectedItems | ForEach-Object { "$($_.Id)" } | Where-Object { $_ })
        if (-not $selected.Count) { throw 'Select the users in the list first (Ctrl or Shift for more than one).' }
        [void](Invoke-MdoPriorityUsers -Users $selected -Vip $false)
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Priority Accounts' 'Error' | Out-Null } }
})

foreach ($button in $btnMdoReportedGoToSignIn, $btnMdoTeamsGoToSignIn, $btnMdoPriorityGoToSignIn) { $button.Add_Click({ Switch-Panel 'Exo'; Update-ExoModuleStatus }) }

# ---------- User tags (portal API, Defender portal session) ----------
# Read:   GET  apiproxy/di/Find/CustomTag?tenantid=<tenant>&Filter=IncludeMembers eq True
# Create: POST apiproxy/di/Save/CustomTag with the body the portal sends for a new tag without users.
# Edit:   POST apiproxy/di/Save/CustomTag with TagId, the description and the full list of users (as the portal sends it).
# Delete: POST apiproxy/di/Delete/CustomTag with TagId and TenantId.
# Users are looked up like the portal's user picker does, through its Graph proxy (apiproxy/msgraph/v1.0/users, GET).
# The answer is an envelope { ResultCode, ErrorData { ErrorMessage }, ResultData [...] }.
$script:MdoUserTagsReadWorker = @'
function Read-Tags {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Find/CustomTag?tenantid=$ExpectedTenant&Filter=IncludeMembers%20eq%20True" -ErrorAction Stop
    if ($answer -is [string] -or -not $answer.PSObject.Properties['ResultData']) { throw "The portal did not answer in the expected form: $("$answer".Substring(0, [Math]::Min(200, "$answer".Length)))" }
    if ($answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { throw "The portal answered with result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    if ($answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { throw "The portal reported: $($answer.ErrorData.ErrorMessage)" }
    return @($answer.ResultData | Where-Object { $_ })
}
'@

$script:MdoTagEditControls = @('dgMdoUserTagMembers', 'txtMdoUserTagEditDescription', 'txtMdoUserTagAddUsers', 'btnMdoUserTagSave', 'btnMdoUserTagRemoveUsers', 'btnMdoUserTagDelete')

function Clear-MdoUserTagsPage {
    $script:MdoUserTags = $null
    if (-not $dgMdoUserTags) { return }
    $dgMdoUserTags.ItemsSource = $null
    foreach ($control in $txtMdoUserTagName, $txtMdoUserTagDescription, $btnMdoUserTagCreate) { $control.IsEnabled = $false }
    Update-MdoUserTagSelection
    $txtMdoUserTagsInfo.Text = if ($script:Connection) { 'Click Read Tags to read the tags of this tenant.' } else { 'Connect to a tenant on the Defender Sign-in page, then read its tags.' }
}

# The tag selected in the list, as the portal returned it (or $null)
function Get-MdoSelectedTag {
    $row = $dgMdoUserTags.SelectedItem
    if (-not $row -or $null -eq $script:MdoUserTags) { return $null }
    return @($script:MdoUserTags | Where-Object { "$($_.TagId)" -eq "$($row.TagId)" })[0]
}

function Update-MdoUserTagSelection {
    $tag = Get-MdoSelectedTag
    $editable = [bool]($tag -and "$($tag.TagType)" -ne 'System')
    foreach ($name in $script:MdoTagEditControls) { (Get-Variable -Name $name -ValueOnly).IsEnabled = $editable }
    $txtMdoUserTagAddUsers.Text = ''
    if (-not $tag) { $lblMdoUserTagSelected.Content = 'Selected tag: none (select a tag in the list)'; $dgMdoUserTagMembers.ItemsSource = $null; $txtMdoUserTagEditDescription.Text = ''; return }
    if (-not $editable) { $lblMdoUserTagSelected.Content = "Selected tag: $($tag.TagName) (built-in: its users are managed on the Priority Accounts page)"; $dgMdoUserTagMembers.ItemsSource = $null; $txtMdoUserTagEditDescription.Text = "$($tag.TagDescription)"; return }
    $lblMdoUserTagSelected.Content = "Selected tag: $($tag.TagName)"
    $dgMdoUserTagMembers.ItemsSource = @($tag.Mailboxes | Where-Object { $_ } | ForEach-Object { [PSCustomObject]@{ DisplayName = "$($_.DisplayName)"; Name = "$($_.Name)"; Type = "$($_.Type)"; Id = "$($_.Id)" } })
    $txtMdoUserTagEditDescription.Text = "$($tag.TagDescription)"
}

function Show-MdoUserTags {
    param($Tags)
    $selectedId = if ($dgMdoUserTags.SelectedItem) { "$($dgMdoUserTags.SelectedItem.TagId)" } else { '' }
    $script:MdoUserTags = @($Tags)
    $dgMdoUserTags.ItemsSource = @($Tags | Sort-Object { "$($_.TagType)" -ne 'System' }, { "$($_.TagName)" } | ForEach-Object {
        $tag = $_
        $members = @($tag.Mailboxes | Where-Object { $_ } | ForEach-Object { if ("$($_.DisplayName)") { "$($_.DisplayName) <$($_.Name)>" } else { "$($_.Name)" } })
        $count = if ($null -ne $tag.MailboxCount) { [int]$tag.MailboxCount } else { $members.Count }
        $applied = if ("$($tag.SolutionType)" -eq 'PriorityAccount') { 'See the Priority Accounts page' } elseif ($count -eq 0) { 'No users' } else { "$count user(s): $($members -join '; ')" }
        $created = ''
        if ("$($tag.CreationTime)" -and "$($tag.TagType)" -ne 'System') {
            # the system tag reports the time of the request as its creation time, so it is not shown
            $created = try { ([datetime]$tag.CreationTime).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { "$($tag.CreationTime)" }
        }
        [PSCustomObject]@{ Tag = "$($tag.TagName)"; Type = "$($tag.TagType)"; Description = "$($tag.TagDescription)"; AppliedTo = $applied; Created = $created; CreatedBy = "$($tag.CreatedBy)"
            Tip = $(if ($members.Count) { $members -join "`n" } else { $applied }); TagId = "$($tag.TagId)" }
    })
    # keep the tag that was selected, so its users are shown again after a change
    if ($selectedId) { $dgMdoUserTags.SelectedItem = @($dgMdoUserTags.ItemsSource | Where-Object { $_.TagId -eq $selectedId })[0] }
    Update-MdoUserTagSelection
    foreach ($control in $txtMdoUserTagName, $txtMdoUserTagDescription, $btnMdoUserTagCreate) { $control.IsEnabled = $true }
    $custom = @($Tags | Where-Object { "$($_.TagType)" -ne 'System' }).Count
    $txtMdoUserTagsInfo.Text = "$(@($Tags).Count) tag(s), of which $custom custom. Read at $((Get-Date).ToString('HH:mm:ss'))."
}

function Read-MdoUserTags {
    try {
        $result = Invoke-PortalAction -Status 'Reading the user tags...' -Body ($script:MdoUserTagsReadWorker + "`n[PSCustomObject]@{ Kind = 'MdoUserTags'; Json = (ConvertTo-Json -InputObject @(Read-Tags) -Depth 6 -Compress) }")
        $item = Get-WorkerItem $result 'MdoUserTags' 'Reading the user tags'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdoUserTagsPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The user tags could not be read. Does the tenant have Defender for Office 365, and does your account have access to Email & collaboration settings?`n`nMessage: $message"
    }
    Show-MdoUserTags (ConvertFrom-JsonArray $item.Json)
}

$btnMdoUserTagsRead.Add_Click({
    try { Read-MdoUserTags }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Tags' 'Error' | Out-Null } }
})

$btnMdoUserTagCreate.Add_Click({
    try {
        if ($null -eq $script:MdoUserTags) { throw 'Read the tags first.' }
        $name = $txtMdoUserTagName.Text.Trim(); $description = $txtMdoUserTagDescription.Text.Trim()
        if (-not $name) { throw 'Enter a name for the tag.' }
        if ($name.Length -gt 64 -or $name -match '[<>"\\]') { throw 'Use a name of at most 64 characters, without < > " or \.' }
        if ($description.Length -gt 256) { throw 'Use a description of at most 256 characters.' }
        if (@($script:MdoUserTags | Where-Object { "$($_.TagName)" -ieq $name }).Count) { Show-Message "A tag named '$name' already exists; nothing was created." 'User Tags' | Out-Null; return }
        $user = "$($script:Connection.UserName)"
        if (-not $user) { throw 'The name of the signed-in account is not known, and the portal stores it with the tag. Sign in again on the Defender Sign-in page.' }
        $question = "Create this user tag?`n`nTenant: $($script:Connection.TenantId)`nName: $name`nDescription: $(if ($description) { $description } else { '(none)' })`n`nThe tag is created without users; add users to it in the portal."
        if ((Show-Message $question 'User Tags' 'Question' 'YesNo') -ne 'Yes') { return }
        # the body the portal sends for a new tag without users
        $body = [ordered]@{ TagName = $name; TagDescription = $description; TenantId = $script:Connection.TenantId; TagType = 'User'; Mailboxes = @(); CreatedBy = $user; LastModifiedBy = $user } | ConvertTo-Json -Compress
        $result = Invoke-PortalAction -Status 'Creating the user tag...' -Params '$BodyJson, $TagName' -Arguments @($body, $name) -Body ($script:MdoUserTagsReadWorker + @'

# checked again in the same call: never create a tag that exists already
if (@(Read-Tags | Where-Object { "$($_.TagName)" -ieq $TagName }).Count) { [PSCustomObject]@{ Kind = 'MdoUserTagCreate'; Status = 'Exists'; Errors = @() }; return }
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Save/CustomTag?tenantid=$ExpectedTenant" -Method POST -Body $BodyJson -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { $errors += "Result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    elseif ($answer -and $answer -isnot [string] -and $answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { $errors += "$($answer.ErrorData.ErrorMessage)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoUserTagCreate'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdoUserTagCreate' 'Creating the user tag'
        Read-MdoUserTags
        if ($outcome.Status -eq 'Exists') { Show-Message "A tag named '$name' already exists in the tenant; nothing was created." 'User Tags' | Out-Null; return }
        $found = @($script:MdoUserTags | Where-Object { "$($_.TagName)" -ieq $name }).Count -gt 0
        if ($found -and -not @($outcome.Errors).Count) {
            $txtMdoUserTagName.Text = ''; $txtMdoUserTagDescription.Text = ''
            Show-Message "The tag '$name' was created and read back." 'User Tags' | Out-Null
        } else {
            $text = if ($found) { 'The tag is in the list now, but the portal reported a problem.' } else { 'The tag was not created.' }
            if (@($outcome.Errors).Count) { $text += "`n`nMessage from the portal:`n - " + ((@($outcome.Errors) | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'User Tags' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Tags' 'Error' | Out-Null } }
})

$dgMdoUserTags.Add_SelectionChanged({ Update-MdoUserTagSelection })

# Edits one tag in a single call: reads it fresh, looks up the users to add, and saves the description and the full
# user list. $Add: addresses to add; $Remove: user IDs to remove.
$script:MdoUserTagSaveWorker = @'

$tag = @(Read-Tags | Where-Object { "$($_.TagId)" -eq $TagId })[0]
if (-not $tag) { [PSCustomObject]@{ Kind = 'MdoUserTagSave'; Status = 'NotFound'; Errors = @(); Results = '[]' }; return }
if ("$($tag.TagType)" -eq 'System') { [PSCustomObject]@{ Kind = 'MdoUserTagSave'; Status = 'System'; Errors = @(); Results = '[]' }; return }
$members = [System.Collections.Generic.List[object]]::new()
foreach ($m in @($tag.Mailboxes | Where-Object { $_ })) { $members.Add([ordered]@{ Id = "$($m.Id)"; Name = "$($m.Name)"; DisplayName = "$($m.DisplayName)"; Operation = $null; Type = $(if ("$($m.Type)") { "$($m.Type)" } else { 'User' }) }) }
$results = @(); $changed = $false
foreach ($wanted in @($Add | Where-Object { $_ })) {
    $q = "$wanted".Replace("'", "''")
    $filter = [uri]::EscapeDataString("userPrincipalName eq '$q' or mail eq '$q'")
    $found = @()
    try { $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/msgraph/v1.0/users?`$filter=$filter&`$select=id,displayName,userPrincipalName,mail" -ErrorAction Stop; $found = @($answer.value | Where-Object { $_ -and $_.id }) }
    catch { $results += [PSCustomObject]@{ User = $wanted; Status = 'Lookup failed'; Message = "$($_.Exception.Message)" }; continue }
    if ($found.Count -ne 1) { $results += [PSCustomObject]@{ User = $wanted; Status = $(if ($found.Count) { 'More than one user found' } else { 'Not found' }); Message = '' }; continue }
    $u = $found[0]
    if (@($members | Where-Object { $_.Id -eq "$($u.id)" }).Count) { $results += [PSCustomObject]@{ User = $wanted; Status = 'Already in the tag'; Message = '' }; continue }
    $members.Add([ordered]@{ Id = "$($u.id)"; Name = $(if ("$($u.mail)") { "$($u.mail)" } else { "$($u.userPrincipalName)" }); DisplayName = "$($u.displayName)"; Operation = $null; Type = 'User' })
    $results += [PSCustomObject]@{ User = $wanted; Status = 'Added'; Message = ''; Id = "$($u.id)" }; $changed = $true
}
foreach ($id in @($Remove | Where-Object { $_ })) {
    $member = @($members | Where-Object { $_.Id -eq $id })[0]
    if ($member) { [void]$members.Remove($member); $results += [PSCustomObject]@{ User = $(if ($member.Name) { $member.Name } else { $id }); Status = 'Removed'; Message = ''; Id = $id }; $changed = $true }
}
if ("$Description" -ne "$($tag.TagDescription)") { $changed = $true }
if (-not $changed) { [PSCustomObject]@{ Kind = 'MdoUserTagSave'; Status = 'NoChange'; Errors = @(); Results = (ConvertTo-Json -InputObject @($results) -Compress) }; return }
$body = [ordered]@{ TagId = "$($tag.TagId)"; TagDescription = "$Description"; TenantId = $ExpectedTenant; TagType = 'User'; Mailboxes = @($members); LastModifiedBy = $User } | ConvertTo-Json -Depth 4 -Compress
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Save/CustomTag?tenantid=$ExpectedTenant" -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { $errors += "Result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    elseif ($answer -and $answer -isnot [string] -and $answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { $errors += "$($answer.ErrorData.ErrorMessage)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoUserTagSave'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors); Results = (ConvertTo-Json -InputObject @($results) -Compress) }
'@

function Invoke-MdoUserTagSave {
    param([string]$Description, [string[]]$Add = @(), [string[]]$Remove = @(), [string]$Question)
    $tag = Get-MdoSelectedTag
    if (-not $tag) { throw 'Select a tag in the list first.' }
    if ("$($tag.TagType)" -eq 'System') { throw "The built-in tag '$($tag.TagName)' cannot be changed here; its users are managed on the Priority Accounts page." }
    $user = "$($script:Connection.UserName)"
    if (-not $user) { throw 'The name of the signed-in account is not known, and the portal stores it with the change. Sign in again on the Defender Sign-in page.' }
    if ((Show-Message $Question 'User Tags' 'Question' 'YesNo') -ne 'Yes') { return }
    $result = Invoke-PortalAction -Status 'Saving the user tag...' -Params '$TagId, $Description, $Add, $Remove, $User' -Arguments @("$($tag.TagId)", $Description, [string[]]@($Add), [string[]]@($Remove), $user) -Body ($script:MdoUserTagsReadWorker + $script:MdoUserTagSaveWorker)
    $outcome = Get-WorkerItem $result 'MdoUserTagSave' 'Saving the user tag'
    $results = @(ConvertFrom-JsonArray $outcome.Results)
    switch ($outcome.Status) {
        'NotFound' { Read-MdoUserTags; Show-Message "The tag '$($tag.TagName)' no longer exists in the tenant; nothing was saved." 'User Tags' 'Warning' | Out-Null; return }
        'System'   { Show-Message 'The built-in tag cannot be changed here.' 'User Tags' 'Warning' | Out-Null; return }
        'NoChange' { Show-Message ("Nothing to save." + $(if ($results.Count) { "`n`n" + (($results | ForEach-Object { " - $($_.User): $($_.Status)" }) -join "`n") })) 'User Tags' $(if (@($results | Where-Object { $_.Status -notin 'Already in the tag' }).Count) { 'Warning' } else { 'Information' }) | Out-Null; return }
    }
    Read-MdoUserTags
    $now = @($script:MdoUserTags | Where-Object { "$($_.TagId)" -eq "$($tag.TagId)" })[0]
    $nowIds = @($now.Mailboxes | Where-Object { $_ } | ForEach-Object { "$($_.Id)" })
    $lines = @($results | ForEach-Object {
        $status = $_.Status
        if ($status -eq 'Added' -and $nowIds -notcontains "$($_.Id)") { $status = 'NOT added (missing after reading back)' }
        if ($status -eq 'Removed' -and $nowIds -contains "$($_.Id)") { $status = 'NOT removed (still in the tag after reading back)' }
        " - $($_.User): $status$(if ($_.Message) { " ($($_.Message))" })"
    })
    $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
    $descriptionOk = $now -and "$($now.TagDescription)" -eq $Description
    $bad = $problems.Count -or -not $descriptionOk -or @($lines | Where-Object { $_ -match 'NOT |Not found|failed|More than one' }).Count
    $text = if ($problems.Count -and -not $now) { 'The tag was not saved.' } else { "Saved and read back for tag '$($tag.TagName)'." }
    if (-not $descriptionOk -and $now) { $text += "`nThe description is '$($now.TagDescription)', not '$Description'." }
    if ($lines.Count) { $text += "`n`n" + ($lines -join "`n") }
    if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 3) -join "`n - ") }
    Show-Message $text 'User Tags' $(if ($bad) { 'Warning' } else { 'Information' }) | Out-Null
}

$btnMdoUserTagSave.Add_Click({
    try {
        $tag = Get-MdoSelectedTag
        if (-not $tag) { throw 'Select a tag in the list first.' }
        $description = $txtMdoUserTagEditDescription.Text.Trim()
        if ($description.Length -gt 256) { throw 'Use a description of at most 256 characters.' }
        $add = @(Split-InputList $txtMdoUserTagAddUsers.Text)
        $wrong = @($add | Where-Object { -not (Test-MailAddress $_) })
        if ($wrong.Count) { throw "Not a user principal name or email address: $($wrong -join ', ')" }
        if (-not $add.Count -and $description -eq "$($tag.TagDescription)") { Show-Message 'Change the description or enter users to add first; nothing was changed.' 'User Tags' | Out-Null; return }
        $lines = @()
        if ($description -ne "$($tag.TagDescription)") { $lines += " - Description: '$($tag.TagDescription)' -> '$description'" }
        if ($add.Count) { $lines += " - Add users: $($add -join ', ')" }
        Invoke-MdoUserTagSave -Description $description -Add $add -Question "Change the tag '$($tag.TagName)'?`n`nTenant: $($script:Connection.TenantId)`n`n$($lines -join "`n")"
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Tags' 'Error' | Out-Null } }
})

$btnMdoUserTagRemoveUsers.Add_Click({
    try {
        $tag = Get-MdoSelectedTag
        if (-not $tag) { throw 'Select a tag in the list first.' }
        $selected = @($dgMdoUserTagMembers.SelectedItems | Where-Object { $_.Id })
        if (-not $selected.Count) { throw 'Select the users to remove in the list of the tag''s users (Ctrl or Shift for more than one).' }
        Invoke-MdoUserTagSave -Description "$($tag.TagDescription)" -Remove @($selected | ForEach-Object { $_.Id }) -Question "Remove these users from the tag '$($tag.TagName)'?`n`nTenant: $($script:Connection.TenantId)`n`n - $(($selected | ForEach-Object { if ($_.Name) { $_.Name } else { $_.DisplayName } }) -join "`n - ")"
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Tags' 'Error' | Out-Null } }
})

$btnMdoUserTagDelete.Add_Click({
    try {
        $tag = Get-MdoSelectedTag
        if (-not $tag) { throw 'Select a tag in the list first.' }
        if ("$($tag.TagType)" -eq 'System') { throw "The built-in tag '$($tag.TagName)' cannot be deleted." }
        $count = @($tag.Mailboxes | Where-Object { $_ }).Count
        $question = "Delete the tag '$($tag.TagName)'?`n`nTenant: $($script:Connection.TenantId)$(if ($count) { "`n`nThe tag is applied to $count user(s); they lose it. Policies or reports that use the tag no longer find these users." })`n`nThis cannot be undone."
        if ((Show-Message $question 'User Tags' 'Warning' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Deleting the user tag...' -Params '$TagId' -Arguments @("$($tag.TagId)") -Body ($script:MdoUserTagsReadWorker + @'

# checked again in the same call: only an existing custom tag is deleted
$tag = @(Read-Tags | Where-Object { "$($_.TagId)" -eq $TagId })[0]
if (-not $tag -or "$($tag.TagType)" -eq 'System') { [PSCustomObject]@{ Kind = 'MdoUserTagDelete'; Status = $(if ($tag) { 'System' } else { 'NotFound' }); Errors = @() }; return }
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Delete/CustomTag?tenantid=$ExpectedTenant" -Method POST -Body (ConvertTo-Json -InputObject ([ordered]@{ TagId = $TagId; TenantId = $ExpectedTenant }) -Compress) -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { $errors += "Result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoUserTagDelete'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdoUserTagDelete' 'Deleting the user tag'
        Read-MdoUserTags
        $still = @($script:MdoUserTags | Where-Object { "$($_.TagId)" -eq "$($tag.TagId)" }).Count -gt 0
        if ($outcome.Status -eq 'NotFound') { Show-Message "The tag '$($tag.TagName)' was already gone." 'User Tags' | Out-Null }
        elseif (-not $still -and -not @($outcome.Errors).Count) { Show-Message "The tag '$($tag.TagName)' was deleted (read back)." 'User Tags' | Out-Null }
        else {
            $text = if ($still) { "The tag '$($tag.TagName)' was not deleted." } else { 'The tag is gone, but the portal reported a problem.' }
            if (@($outcome.Errors).Count) { $text += "`n`nMessage from the portal:`n - " + ((@($outcome.Errors) | Select-Object -First 3) -join "`n - ") }
            Show-Message $text 'User Tags' 'Warning' | Out-Null
        }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'User Tags' 'Error' | Out-Null } }
})

# ---------- MDO automation settings (portal API, Defender portal session) ----------
# Read: GET apiproxy/di/Find/AirConfiguration. Save: POST apiproxy/di/Save/AirConfiguration with the whole object as
# read (including its _etag), the changed switches and, like the portal, the signed-in account as AutomationApproverUpn.
$script:MdoAirSwitches = [ordered]@{ EmailSimilarityClustersAutoRemediationEnabled = 'Similar email message clusters'; UrlSimilarityClustersAutoRemediationEnabled = 'Similar URL clusters'; FileSimilarityClustersAutoRemediationEnabled = 'Similar file clusters' }
$script:MdoAirState = $null
$script:MdoAirReadWorker = @'
function Read-Air {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Find/AirConfiguration?tenantid=$ExpectedTenant" -ErrorAction Stop
    if ($answer -is [string] -or -not $answer.PSObject.Properties['ResultData']) { throw "The portal did not answer in the expected form: $("$answer".Substring(0, [Math]::Min(200, "$answer".Length)))" }
    if ($answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { throw "The portal answered with result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    if ($answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { throw "The portal reported: $($answer.ErrorData.ErrorMessage)" }
    return @($answer.ResultData | Where-Object { $_ })[0]
}
'@

function Clear-MdoAutomationPage {
    $script:MdoAirState = $null
    if (-not $chkMdoAirEmail) { return }
    foreach ($box in $chkMdoAirEmail, $chkMdoAirUrl, $chkMdoAirFile) { $box.IsChecked = $false; $box.IsEnabled = $false }
    $btnMdoAutomationApply.IsEnabled = $false; $txtMdoAirOther.Text = '-'
    $txtMdoAutomationInfo.Text = if ($script:Connection) { 'Read the current settings first.' } else { 'Connect to a tenant on the Defender Sign-in page, then read its settings.' }
}

function Read-MdoAutomation {
    try {
        $result = Invoke-PortalAction -Status 'Reading the MDO automation settings...' -Body ($script:MdoAirReadWorker + "`n`$c = Read-Air`n[PSCustomObject]@{ Kind = 'MdoAir'; Json = `$(if (`$c) { ConvertTo-Json -InputObject `$c -Depth 5 -Compress } else { '' }) }")
        $item = Get-WorkerItem $result 'MdoAir' 'Reading the MDO automation settings'
    }
    catch {
        $message = "$($_.Exception.Message)"
        Clear-MdoAutomationPage
        if ($message -match 'session now belongs|Connect to a tenant') { throw }
        throw "The MDO automation settings could not be read. Does the tenant have Defender for Office 365 Plan 2, and does your account have access to Email & collaboration settings?`n`nMessage: $message"
    }
    $config = if ($item.Json) { ConvertFrom-Json -InputObject $item.Json } else { $null }
    $missing = @($script:MdoAirSwitches.Keys | Where-Object { -not $config -or $config.$_ -isnot [bool] })
    if (-not $config -or $missing.Count) {
        Clear-MdoAutomationPage
        throw "The portal did not return the automation settings in the expected form$(if ($config) { " (missing: $($missing -join ', '))" }). The portal API may have changed; use the portal for now."
    }
    $script:MdoAirState = @{ Id = "$($config.id)"; Values = @{} }
    foreach ($pair in @(@('EmailSimilarityClustersAutoRemediationEnabled', $chkMdoAirEmail), @('UrlSimilarityClustersAutoRemediationEnabled', $chkMdoAirUrl), @('FileSimilarityClustersAutoRemediationEnabled', $chkMdoAirFile))) {
        $script:MdoAirState.Values[$pair[0]] = [bool]$config.($pair[0]); $pair[1].IsChecked = [bool]$config.($pair[0]); $pair[1].IsEnabled = $true
    }
    $approver = "$($config.AutomationApproverUpn)"
    $txtMdoAirOther.Text = "Attack disruption: remediate similar clusters automatically: $(Format-YesNo $config.AttackDisruptionSimilarityClustersAutoRemediationEnabled)`n" +
        "Maximum number of messages per automatic remediation: $(if ($null -ne $config.MaxEmailsAutoRemediateCount) { $config.MaxEmailsAutoRemediateCount } else { '-' })`n" +
        "Default remediation action (value as the portal stores it): $(if ($null -ne $config.DefaultRemediationAction) { $config.DefaultRemediationAction } else { '-' })`n" +
        "Automation approver: $(if ($approver -eq 'airautomation@microsoft.com') { "$approver (Microsoft's default; nobody saved these settings yet)" } elseif ($approver) { $approver } else { '-' })"
    $btnMdoAutomationApply.IsEnabled = $true
    $txtMdoAutomationInfo.Text = "Read at $((Get-Date).ToString('HH:mm:ss'))."
}

$btnMdoAutomationRead.Add_Click({
    try { Read-MdoAutomation }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDO Automation Settings' 'Error' | Out-Null } }
})

$btnMdoAutomationApply.Add_Click({
    try {
        $state = $script:MdoAirState
        if (-not $state) { throw 'Read the current settings first.' }
        $wanted = @{ EmailSimilarityClustersAutoRemediationEnabled = [bool]$chkMdoAirEmail.IsChecked; UrlSimilarityClustersAutoRemediationEnabled = [bool]$chkMdoAirUrl.IsChecked; FileSimilarityClustersAutoRemediationEnabled = [bool]$chkMdoAirFile.IsChecked }
        $changes = [ordered]@{}
        foreach ($name in $script:MdoAirSwitches.Keys) { if ($wanted[$name] -ne $state.Values[$name]) { $changes[$name] = $wanted[$name] } }
        if (-not $changes.Count) { Show-Message 'These are already the current settings; nothing was changed.' 'MDO Automation Settings' | Out-Null; return }
        $user = "$($script:Connection.UserName)"
        if (-not $user) { throw 'The name of the signed-in account is not known, and the portal records it as the automation approver. Sign in again on the Defender Sign-in page.' }
        $lines = @($changes.Keys | ForEach-Object { " - $($script:MdoAirSwitches[$_]): $(if ($state.Values[$_]) { 'automatic' } else { 'needs approval' }) -> $(if ($changes[$_]) { 'automatic' } else { 'needs approval' })" })
        $question = "Change the MDO automation settings?`n`nTenant: $($script:Connection.TenantId)`n`n$($lines -join "`n")`n`nLike the portal, $user is recorded as the automation approver."
        if ((Show-Message $question 'MDO Automation Settings' 'Question' 'YesNo') -ne 'Yes') { return }
        $result = Invoke-PortalAction -Status 'Saving the MDO automation settings...' -Params '$ChangesJson, $User, $ExpectedId' -Arguments @((ConvertTo-Json -InputObject $changes -Compress), $user, $state.Id) -Body ($script:MdoAirReadWorker + @'

# read fresh in the same call (with its current _etag) and change only the chosen switches
$config = Read-Air
if (-not $config -or "$($config.id)" -ne $ExpectedId) { [PSCustomObject]@{ Kind = 'MdoAirSet'; Status = 'Changed'; Errors = @() }; return }
$changes = ConvertFrom-Json -InputObject $ChangesJson
foreach ($name in $changes.PSObject.Properties.Name) { $config.$name = [bool]$changes.$name }
$config.AutomationApproverUpn = $User
$errors = @()
try {
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Save/AirConfiguration?tenantid=$ExpectedTenant" -Method POST -Body (ConvertTo-Json -InputObject $config -Depth 5 -Compress) -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { $errors += "Result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    elseif ($answer -and $answer -isnot [string] -and $answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { $errors += "$($answer.ErrorData.ErrorMessage)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'MdoAirSet'; Status = $(if ($errors.Count) { 'Failed' } else { 'Sent' }); Errors = @($errors) }
'@)
        $outcome = Get-WorkerItem $result 'MdoAirSet' 'Saving the MDO automation settings'
        Read-MdoAutomation
        if ($outcome.Status -eq 'Changed') { Show-Message 'The settings in the tenant are not the ones read before; nothing was saved. Check the values shown now and try again.' 'MDO Automation Settings' 'Warning' | Out-Null; return }
        $notApplied = @($changes.Keys | Where-Object { $script:MdoAirState.Values[$_] -ne $changes[$_] })
        $problems = @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        if ($notApplied.Count -or $problems.Count) {
            $text = if ($notApplied.Count) { "Not applied: $(($notApplied | ForEach-Object { $script:MdoAirSwitches[$_] }) -join ', ')." } else { 'The settings were read back as requested, but the portal reported a problem.' }
            if ($problems.Count) { $text += "`n`nMessages from the portal:`n - " + (($problems | Select-Object -First 4) -join "`n - ") }
            Show-Message $text 'MDO Automation Settings' 'Warning' | Out-Null
        } else { Show-Message "The change was saved and read back:`n$($lines -join "`n")" 'MDO Automation Settings' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'MDO Automation Settings' 'Error' | Out-Null } }
})

# ==================== INTUNE POLICIES ====================
# Moved from MDE Troubleshooter. These pages use their own Microsoft Graph sign-in (Intune Sign-in page),
# separate from the Defender portal session of the pages above.

# Warns when the Intune policy would go to another tenant than the Defender portal session
function Get-TenantMismatchWarning {
    param([string]$GraphTenant)
    if ($script:Connection -and $script:Connection.TenantId -and $GraphTenant -and $script:Connection.TenantId -ne $GraphTenant) {
        return "`n`nWARNING: the Defender portal pages are connected to another tenant ($($script:Connection.TenantId)). Check that this policy goes to the right customer."
    }
    return ''
}
# ---------- CSV export for the result windows ----------
Function Export-GridRows {
    param($Grid, [string]$Path)
    $rows = @($Grid.ItemsSource)    # the rows currently shown, so an active filter is respected
    $rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
    return $rows.Count
}

# Adds an "Export to CSV" button to the header of a result window
Function Add-ExportButton {
    param($Window)
    $grid = $null
    foreach ($gridName in @('dgIntune')) {
        $grid = $Window.FindName($gridName)
        if ($grid) { break }
    }
    $header = $Window.Content.Children[0]
    if (-not $grid -or $header -isnot [System.Windows.Controls.Border]) { return }

    $button = New-Object System.Windows.Controls.Button
    $button.Content = 'Export to CSV'
    $button.Padding = '14,6'
    $button.Margin = '10,0,0,0'
    $button.FontFamily = 'Segoe UI'
    $button.VerticalAlignment = 'Center'
    $button.Cursor = [System.Windows.Input.Cursors]::Hand
    $button.ToolTip = 'Save the rows currently shown (after filtering) to a CSV file'
    $button.Tag = @{ Window = $Window; Grid = $grid }    # the click handler reads these (no closure needed)
    $button.Add_Click({
        param($src, $e)
        try {
            $target = $src.Tag
            $dialog = New-Object Microsoft.Win32.SaveFileDialog
            $dialog.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
            $dialog.FileName = (($target.Window.Title -replace '[^\w\- ]', '').Trim() -replace '\s+', '_') + "_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
            if ($dialog.ShowDialog($target.Window)) {
                $count = Export-GridRows -Grid $target.Grid -Path $dialog.FileName
                [System.Windows.MessageBox]::Show("Exported $count row(s) to:`n$($dialog.FileName)", 'Export to CSV', 'OK', 'Information')
            }
        } catch {
            [System.Windows.MessageBox]::Show("Export failed:`n`n$($_.Exception.Message)", 'Export to CSV', 'OK', 'Error')
        }
    })

    # Put the button to the right of the existing title block
    $titleBlock = $header.Child
    $header.Child = $null
    $dock = New-Object System.Windows.Controls.DockPanel
    [System.Windows.Controls.DockPanel]::SetDock($button, [System.Windows.Controls.Dock]::Right)
    [void]$dock.Children.Add($button)
    [void]$dock.Children.Add($titleBlock)
    $header.Child = $dock
}

# ==================== MICROSOFT GRAPH AUTHENTICATION ====================
# Plain REST calls, so no PowerShell modules are needed. Nothing is written to disk: the token, the refresh token
# and the client secret only live in $script:Graph while the tool is open.
$script:Graph              = $null
$script:AuthCancel         = $false
$script:GraphPermission    = 'DeviceManagementConfiguration.ReadWrite.All'
$script:GraphRbacPermission = 'RoleManagement.ReadWrite.Defender'    # Defender RBAC page; requested only when chosen on the sign-in page
$script:GraphPublicClient  = '14d82eec-204b-4c2f-b7e8-296a70dab67e'    # "Microsoft Graph Command Line Tools", Microsoft's public client for user sign-in
$script:GraphNotConnected  = 'Not connected to Microsoft Graph. Sign in on the Graph Sign-in page first.'

Function ConvertTo-Base64Url {
    param([byte[]]$Bytes)
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

# Reads the claims of an access token (who signed in, which tenant, which permissions). Returns $null when it cannot be read.
Function Get-JwtClaims {
    param([string]$Token)
    try {
        $payload = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
        return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    } catch { return $null }
}

# Turns a failed web request into the readable message that Entra ID or Graph sent back
Function Get-RestErrorMessage {
    param($ErrorRecord)
    $text = ''
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $text = $ErrorRecord.ErrorDetails.Message }
    else {
        try {
            $response = $ErrorRecord.Exception.Response
            if ($response -and $response.PSObject.Methods['GetResponseStream']) {
                $streamReader = New-Object IO.StreamReader($response.GetResponseStream())
                $text = $streamReader.ReadToEnd()
                $streamReader.Close()
            }
        } catch { }
    }
    if ($text) {
        try {
            $parsed = $text | ConvertFrom-Json
            if ($parsed.error_description) { return ($parsed.error_description -split "`r?`n")[0] }
            if ($parsed.error.message)     { return "$($parsed.error.code): $($parsed.error.message)" }
        } catch { }
        return $text
    }
    return $ErrorRecord.Exception.Message
}

Function Invoke-TokenRequest {
    param([string]$Tenant, [hashtable]$Body)
    try {
        return Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/token" -Body $Body -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 60 -ErrorAction Stop
    } catch { throw (Get-RestErrorMessage $_) }
}

Function Get-AuthCertificate {
    param([string]$Thumbprint)
    $clean = ($Thumbprint -replace '[^0-9a-fA-F]', '').ToUpper()
    if ($clean.Length -ne 40) { throw 'The certificate thumbprint must be 40 hexadecimal characters.' }
    # .NET store classes instead of the Cert: drive, so this does not depend on a PowerShell module being loadable
    foreach ($location in 'CurrentUser', 'LocalMachine') {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', [Security.Cryptography.X509Certificates.StoreLocation]$location)
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            $certificate = @($store.Certificates | Where-Object { $_.Thumbprint -eq $clean })[0]
        }
        catch { $certificate = $null }
        finally { $store.Close() }
        if ($certificate) {
            if (-not $certificate.HasPrivateKey) { throw "The certificate $clean was found in the Personal store ($location), but it has no private key." }
            return $certificate
        }
    }
    throw "No certificate with thumbprint $clean was found in the Personal store of the current user or the local machine."
}

# Signed JWT that proves the service principal owns the certificate (used instead of a client secret)
Function New-ClientAssertion {
    param($Certificate, [string]$ClientId, [string]$Tenant)
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (-not $rsa) { throw 'The private key of the certificate cannot be used (an RSA key is required).' }
    $epoch   = [int][Math]::Floor(([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds)
    $header  = @{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-Base64Url $Certificate.GetCertHash()) } | ConvertTo-Json -Compress
    $payload = @{ aud = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/token"; iss = $ClientId; sub = $ClientId
                  jti = [guid]::NewGuid().ToString(); nbf = $epoch - 60; exp = $epoch + 600 } | ConvertTo-Json -Compress
    $unsigned  = (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($header))) + '.' + (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($payload)))
    $signature = $rsa.SignData([Text.Encoding]::ASCII.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    return $unsigned + '.' + (ConvertTo-Base64Url $signature)
}

# User sign-in in the default browser (authorization code flow with PKCE). The browser hands the result
# back to a temporary listener on http://localhost. The window stays responsive, so the sign-in can be cancelled.
# The delegated scope of a user sign-in: the Intune permission, plus the Defender RBAC permission when it was chosen
Function Get-GraphUserScope {
    param([hashtable]$Session)
    $permissions = @($script:GraphPermission) + @(if ($Session -and $Session.Rbac) { $script:GraphRbacPermission })
    return (($permissions | ForEach-Object { "https://graph.microsoft.com/$_" }) -join ' ') + ' offline_access openid profile'
}

Function Request-UserToken {
    param([string]$Tenant, [string]$ClientId, [string]$Scope)

    $probe = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $redirectUri = "http://localhost:$port"

    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $verifierBytes = New-Object byte[] 32; $random.GetBytes($verifierBytes)
    $stateBytes    = New-Object byte[] 16; $random.GetBytes($stateBytes)
    $verifier  = ConvertTo-Base64Url $verifierBytes
    $state     = ConvertTo-Base64Url $stateBytes
    $sha256    = [Security.Cryptography.SHA256]::Create()
    $challenge = ConvertTo-Base64Url $sha256.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))
    $scope     = if ($Scope) { $Scope } else { Get-GraphUserScope $null }

    $authorizeUrl = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/authorize?client_id=$ClientId&response_type=code&response_mode=query" +
        "&redirect_uri=$([uri]::EscapeDataString($redirectUri))&scope=$([uri]::EscapeDataString($scope))&state=$state" +
        "&code_challenge=$challenge&code_challenge_method=S256&prompt=select_account"

    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("$redirectUri/")
    $listener.Start()
    try {
        $contextTask = $listener.GetContextAsync()
        Start-Process $authorizeUrl
        $deadline = [DateTime]::UtcNow.AddMinutes(5)
        while (-not $contextTask.IsCompleted) {
            if ($script:AuthCancel)               { throw 'Sign-in cancelled.' }
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Sign-in timed out after 5 minutes.' }
            $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)    # keeps the window (and the Cancel button) responsive
            Start-Sleep -Milliseconds 50
        }
        $context = $contextTask.Result
        $query   = $context.Request.QueryString
        $failed  = [bool]$query['error']
        $page    = if ($failed) { 'Sign-in failed. Go back to Defender Configurator for the details.' } else { 'Sign-in complete. You can close this tab and go back to Defender Configurator.' }
        $html    = [Text.Encoding]::UTF8.GetBytes("<html><body style='font-family:Segoe UI,sans-serif;margin:60px'><h2>Defender Configurator</h2><p>$page</p></body></html>")
        $context.Response.ContentType = 'text/html; charset=utf-8'
        # Send the page completely before the listener is stopped; otherwise the browser can be cut off and show an empty tab
        $context.Response.ContentLength64 = $html.Length
        $context.Response.KeepAlive = $false
        $context.Response.Close($html, $true)
        Start-Sleep -Milliseconds 500

        if ($failed) { throw (("$($query['error']): $($query['error_description'])") -split "`r?`n")[0] }
        if ($query['state'] -ne $state -or -not $query['code']) { throw 'The answer from the sign-in page was not valid (state mismatch).' }
    }
    finally { try { $listener.Stop(); $listener.Close() } catch { } }

    return Invoke-TokenRequest -Tenant $Tenant -Body @{
        client_id = $ClientId; grant_type = 'authorization_code'; code = $query['code']
        redirect_uri = $redirectUri; code_verifier = $verifier; scope = $scope
    }
}

# Gets a token for the session: silently where possible (refresh token, client secret, certificate), otherwise with a sign-in
Function Update-GraphToken {
    param([hashtable]$Session, [switch]$Interactive)
    $appScope = 'https://graph.microsoft.com/.default'
    switch ($Session.Method) {
        'User' {
            if ($Interactive) { $response = Request-UserToken -Tenant $Session.Tenant -ClientId $Session.ClientId -Scope (Get-GraphUserScope $Session) }
            elseif ($Session.RefreshToken) {
                $response = Invoke-TokenRequest -Tenant $Session.Tenant -Body @{
                    client_id = $Session.ClientId; grant_type = 'refresh_token'; refresh_token = $Session.RefreshToken
                    scope = (Get-GraphUserScope $Session)
                }
            }
            else { throw 'The sign-in has expired. Sign in again on the Graph Sign-in page.' }
        }
        'Secret' {
            $plain = (New-Object Net.NetworkCredential('', $Session.Secret)).Password
            $response = Invoke-TokenRequest -Tenant $Session.Tenant -Body @{ client_id = $Session.ClientId; grant_type = 'client_credentials'; scope = $appScope; client_secret = $plain }
        }
        'Certificate' {
            $assertion = New-ClientAssertion -Certificate $Session.Certificate -ClientId $Session.ClientId -Tenant $Session.Tenant
            $response = Invoke-TokenRequest -Tenant $Session.Tenant -Body @{
                client_id = $Session.ClientId; grant_type = 'client_credentials'; scope = $appScope
                client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'; client_assertion = $assertion
            }
        }
    }
    if (-not $response.access_token) { throw 'No access token was returned.' }
    $Session.Token   = $response.access_token
    $Session.Expires = (Get-Date).AddSeconds([int]$response.expires_in)
    if ($response.refresh_token) { $Session.RefreshToken = $response.refresh_token }
    $Session.Claims  = Get-JwtClaims $response.access_token
}

# Returns a valid access token and renews it when it is about to expire
Function Get-GraphAccessToken {
    if (-not $script:Graph) { throw $script:GraphNotConnected }
    if ($script:Graph.Expires -lt (Get-Date).AddMinutes(5)) {
        Update-GraphToken -Session $script:Graph
        Update-GraphStatus
    }
    return $script:Graph.Token
}

Function Test-GraphPermission {
    param([string]$Permission = $script:GraphPermission)
    if (-not $script:Graph -or -not $script:Graph.Claims) { return $null }    # unknown
    $granted = @("$($script:Graph.Claims.scp)" -split ' ') + @($script:Graph.Claims.roles)
    return ($granted -contains $Permission)
}

# The account of the Graph sign-in: the user, or the app of a service principal
Function Get-GraphAccountName {
    $session = $script:Graph
    if (-not $session) { return '' }
    $claims = $session.Claims
    if (-not $claims) { return 'Unknown' }
    if ($session.Method -eq 'User') { return "$(@($claims.upn, $claims.preferred_username, $claims.unique_name, $claims.name | Where-Object { $_ })[0])" }
    $appName = if ($claims.app_displayname) { $claims.app_displayname } else { 'Service principal' }
    return "$appName ($($session.ClientId))"
}

# Shows the connection on the Authentication page and on the Intune page
Function Update-GraphStatus {
    if (Get-Command Update-BlSessionText -ErrorAction SilentlyContinue) { Update-BlSessionText }
    $session = $script:Graph
    if (-not $session) {
        Set-Value $lblGraphStatus 'Not connected' 'Muted'
        foreach ($label in $lblGraphAccount, $lblGraphTenant, $lblGraphPermission, $lblGraphRbacPermission, $lblGraphExpires) { Set-Value $label 'N/A' 'Muted' }
        if (Get-Command Update-RbacConnection -ErrorAction SilentlyContinue) { Update-RbacConnection }
        $txtIntuneConnection.Text = 'Not connected. Sign in on the Graph Sign-in page first.'
        $txtIntuneConnection.Foreground = $script:StateColor['Bad']
        foreach ($banner in $txtAsrConnection, $txtDocsConnection, $txtForgottenConnection, $txtAiAgentConnection) { $banner.Text = $txtIntuneConnection.Text; $banner.Foreground = $txtIntuneConnection.Foreground }
        $btnGraphDisconnect.IsEnabled = $false
        return
    }
    $claims  = $session.Claims
    $account = 'Unknown'
    if ($claims) {
        if ($session.Method -eq 'User') { $account = @($claims.upn, $claims.preferred_username, $claims.unique_name, $claims.name | Where-Object { $_ })[0] }
        else {
            $appName = if ($claims.app_displayname) { $claims.app_displayname } else { 'Service principal' }
            $account = "$appName ($($session.ClientId))"
        }
    }
    $tenant = if ($claims -and $claims.tid) { $claims.tid } else { $session.Tenant }
    $methodText = @{ User = 'user sign-in'; Secret = 'service principal, client secret'; Certificate = 'service principal, certificate' }[$session.Method]

    Set-Value $lblGraphStatus "Connected ($methodText)" 'Good'
    Set-Value $lblGraphAccount $account
    Set-Value $lblGraphTenant $tenant
    Set-Value $lblGraphExpires ($session.Expires.ToString('yyyy-MM-dd HH:mm') + '  (renewed automatically)')
    $hasPermission = Test-GraphPermission
    if ($null -eq $hasPermission) { Set-Value $lblGraphPermission 'Could not be read from the token' 'Warn' }
    elseif ($hasPermission)       { Set-Value $lblGraphPermission "$($script:GraphPermission)  (granted)" 'Good' }
    else                          { Set-Value $lblGraphPermission "Missing: $($script:GraphPermission)" 'Bad' }

    $txtIntuneConnection.Text = "Connected as $account  |  tenant $tenant"
    $txtIntuneConnection.Foreground = $script:StateColor['Good']
    if ($hasPermission -eq $false) {
        $txtIntuneConnection.Text += "  |  the permission $($script:GraphPermission) is missing"
        $txtIntuneConnection.Foreground = $script:StateColor['Warn']
    }
    foreach ($banner in $txtAsrConnection, $txtDocsConnection, $txtForgottenConnection, $txtAiAgentConnection) { $banner.Text = $txtIntuneConnection.Text; $banner.Foreground = $txtIntuneConnection.Foreground }
    $hasRbac = Test-GraphPermission $script:GraphRbacPermission
    if ($null -eq $hasRbac) { Set-Value $lblGraphRbacPermission 'Could not be read from the token' 'Warn' }
    elseif ($hasRbac)       { Set-Value $lblGraphRbacPermission "$($script:GraphRbacPermission)  (granted)" 'Good' }
    else                     { Set-Value $lblGraphRbacPermission "Not granted (only needed for the Defender RBAC page)" 'Muted' }
    if (Get-Command Update-RbacConnection -ErrorAction SilentlyContinue) { Update-RbacConnection }
    $btnGraphDisconnect.IsEnabled = $true
}

# Shows only the input fields that belong to the chosen sign-in method
Function Update-AuthMethodFields {
    $secret = [bool]$rbAuthSecret.IsChecked
    $cert   = [bool]$rbAuthCert.IsChecked
    $user   = -not ($secret -or $cert)
    $lblAuthSecret.Visibility     = if ($secret) { 'Visible' } else { 'Collapsed' }
    $pwdAuthSecret.Visibility     = $lblAuthSecret.Visibility
    $lblAuthThumbprint.Visibility = if ($cert) { 'Visible' } else { 'Collapsed' }
    $txtAuthThumbprint.Visibility = $lblAuthThumbprint.Visibility
    $lblAuthTenant.Content        = if ($user) { 'Tenant ID or domain (optional):' } else { 'Tenant ID or domain:' }
    if ($user) {
        if (-not $txtAuthClientId.Text.Trim()) { $txtAuthClientId.Text = $script:GraphPublicClient }
        $txtAuthMethodHelp.Text = "The pre-filled application ID is Microsoft's own 'Microsoft Graph Command Line Tools' app. You can replace it with your own app registration (public client with the redirect URI http://localhost). Your browser opens for the sign-in."
    } else {
        if ($txtAuthClientId.Text.Trim() -eq $script:GraphPublicClient) { $txtAuthClientId.Text = '' }
        $txtAuthMethodHelp.Text = if ($secret) { 'Enter the application ID and a client secret of your app registration. The secret is only kept in memory.' }
                                  else { 'Enter the application ID of your app registration and the thumbprint of a certificate that is uploaded to it. The certificate, with its private key, must be in the Personal store of the current user or the local machine.' }
    }
}
foreach ($radio in $rbAuthUser, $rbAuthSecret, $rbAuthCert) { $radio.Add_Checked({ Update-AuthMethodFields }) }
Update-AuthMethodFields
Update-GraphStatus

$btnGraphConnect.Add_Click({
    $connectingText = 'Signing in to Microsoft Graph...'
    try {
        $tenant   = $txtAuthTenant.Text.Trim()
        $clientId = $txtAuthClientId.Text.Trim()
        if ($clientId -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { throw 'Enter the application (client) ID as a GUID.' }
        if ($tenant -and $tenant -notmatch '^[A-Za-z0-9][A-Za-z0-9.\-]*$') { throw 'Enter the tenant as a GUID or a domain name, for example contoso.onmicrosoft.com.' }

        $session = @{ ClientId = $clientId; Tenant = $tenant }
        if ($rbAuthSecret.IsChecked) {
            if (-not $tenant) { throw 'A tenant ID or domain is required for a service principal.' }
            if ($pwdAuthSecret.SecurePassword.Length -eq 0) { throw 'Enter the client secret.' }
            $session.Method = 'Secret'
            $session.Secret = $pwdAuthSecret.SecurePassword.Copy()
        }
        elseif ($rbAuthCert.IsChecked) {
            if (-not $tenant) { throw 'A tenant ID or domain is required for a service principal.' }
            $session.Method = 'Certificate'
            $session.Certificate = Get-AuthCertificate $txtAuthThumbprint.Text
        }
        else {
            $session.Method = 'User'
            $session.Rbac = [bool]$chkGraphRbac.IsChecked
            if (-not $tenant) { $session.Tenant = 'organizations' }    # any work or school account
            $connectingText = 'Waiting for the sign-in in your browser...'
            $btnGraphCancel.IsEnabled = $true
        }

        $script:AuthCancel = $false
        $btnGraphConnect.IsEnabled = $false
        $txtStatus.Text = $connectingText
        $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Render)

        Update-GraphToken -Session $session -Interactive
        if (-not $Form.IsVisible) { return }    # the tool was closed during the sign-in
        $script:Graph = $session
        $pwdAuthSecret.Clear()
        Update-GraphStatus
        $Form.Activate() | Out-Null
        $txtStatus.Text = 'Connected to Microsoft Graph.'
        if ((Test-GraphPermission) -eq $false) {
            [System.Windows.MessageBox]::Show("The sign-in worked, but the token does not contain the permission $($script:GraphPermission).`n`nCreating a policy will fail until that permission is granted (see 'Required permissions' on the Graph Sign-in page).", 'Microsoft Graph', 'OK', 'Warning')
        }
    }
    catch {
        $txtStatus.Text = 'Sign-in to Microsoft Graph failed.'
        if ($Form.IsVisible) { [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Microsoft Graph sign-in', 'OK', 'Error') }
    }
    finally {
        $btnGraphConnect.IsEnabled = $true
        $btnGraphCancel.IsEnabled = $false
    }
})

$btnGraphCancel.Add_Click({ $script:AuthCancel = $true })

$btnGraphDisconnect.Add_Click({
    $script:Graph = $null
    $pwdAuthSecret.Clear()
    Update-GraphStatus
    $txtStatus.Text = 'Disconnected from Microsoft Graph. The token was removed from memory.'
})

# Closing the tool ends a pending sign-in and drops the token
$Form.Add_Closed({ $script:AuthCancel = $true; $script:Graph = $null })

# ==================== INTUNE: DEFENDER ANTIVIRUS POLICY ====================
Function Invoke-IntuneGraph {
    param([string]$Method = 'GET', [string]$Path, $Body)
    $uri = if ($Path -like 'https://*') { $Path } else { "https://graph.microsoft.com/beta/$Path" }
    $request = @{ Method = $Method; Uri = $uri; Headers = @{ Authorization = "Bearer $(Get-GraphAccessToken)" }; TimeoutSec = 60; ErrorAction = 'Stop' }
    if ($null -ne $Body) {
        $request['Body'] = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 20))
        $request['ContentType'] = 'application/json; charset=utf-8'
    }
    try { return Invoke-RestMethod @request }
    catch { throw (Get-RestErrorMessage $_) }
}

# The Endpoint security antivirus policies that exist in the tenant (all pages)
Function Get-IntuneAvPolicies {
    $filter = [uri]::EscapeDataString("templateReference/templateFamily eq 'endpointSecurityAntivirus'")
    $path = "deviceManagement/configurationPolicies?`$filter=$filter&`$top=100"
    $policies = @()
    while ($path) {
        $page = Invoke-IntuneGraph -Path $path
        $policies += @($page.value)
        $path = $page.'@odata.nextLink'
    }
    return $policies
}

# The baseline. Id / InstanceTemplate / ValueTemplate are the identifiers of the Intune template
# "Microsoft Defender Antivirus" (Endpoint security > Antivirus > Windows). Key marks a setting that is filled from the Intune page.
$script:AvTemplateId = '804339ad-1553-4478-a742-138fb5807418_1'
$avPrefix = 'device_vendor_msft_policy_config_defender_'
$script:AvBaseline = @(
    @{ Setting = 'Allow Archive Scanning';                    Id = "${avPrefix}allowarchivescanning";                Value = '_1'; Text = 'Allowed';                    It = '7c5c9cde-f74d-4d11-904f-de4c27f72d89'; Vt = '9ead75d4-6f30-4bc5-8cc5-ab0f999d79f0'; Why = 'Malware is often delivered inside zip and cab files.' }
    @{ Setting = 'Allow Behavior Monitoring';                 Id = "${avPrefix}allowbehaviormonitoring";             Value = '_1'; Text = 'Allowed';                    It = '8eef615a-1aa0-46f4-a25a-12cbe65de5ab'; Vt = '905921da-95e2-4a10-9e30-fe5540002ce1'; Why = 'Detects threats by what a process does, not only by file signature.' }
    @{ Setting = 'Allow Cloud Protection';                    Id = "${avPrefix}allowcloudprotection";                Value = '_1'; Text = 'Allowed';                    It = '7da139f1-9b7e-407d-853a-c2e5037cdc70'; Vt = '16fe8afd-67be-4c50-8619-d535451a500c'; Why = 'Cloud-delivered protection; needed for block at first sight.' }
    @{ Setting = 'Allow Email Scanning';                      Id = "${avPrefix}allowemailscanning";                  Value = '_1'; Text = 'Allowed';                    It = 'b0d9ee81-de6a-4750-86d7-9397961c9852'; Vt = 'fdf107fd-e13b-4507-9d8f-db4d93476af9'; Why = 'Scans mail stores such as pst files and their attachments.' }
    @{ Setting = 'Allow Full Scan Removable Drive Scanning';  Id = "${avPrefix}allowfullscanremovabledrivescanning"; Value = '_1'; Text = 'Allowed';                    It = 'fb36e70b-5bc9-488a-a949-8ea3ac1634d5'; Vt = '366c5727-629b-4a81-b50b-52f90282fa2c'; Why = 'USB drives are included when a full scan runs.' }
    @{ Setting = 'Allow scanning of all downloaded files and attachments'; Id = "${avPrefix}allowioavprotection"; Value = '_1'; Text = 'Allowed';                   It = 'fa06231d-aed4-4601-b631-3a37e85b62a0'; Vt = 'df4e6cbd-f7ff-41c8-88cd-fa25264a237e'; Why = 'Scans downloads and attachments when they arrive (IOAV).' }
    @{ Setting = 'Allow Realtime Monitoring';                 Id = "${avPrefix}allowrealtimemonitoring";             Value = '_1'; Text = 'Allowed';                    It = 'f0790e28-9231-4d37-8f44-84bb47ca1b3e'; Vt = '0492c452-1069-4b91-9363-93b8e006ab12'; Why = 'Real-time protection; the core of Defender Antivirus.' }
    @{ Setting = 'Allow On Access Protection';                Id = "${avPrefix}allowonaccessprotection";             Value = '_1'; Text = 'Allowed';                    It = 'afbc322b-083c-4281-8242-ebbb91398b41'; Vt = 'ed077fee-9803-44f3-b045-aab34d8e6d52'; Why = 'Files are scanned when they are opened or run.' }
    @{ Setting = 'Real Time Scan Direction';                  Id = "${avPrefix}realtimescandirection";               Value = '_0'; Text = 'Monitor all files (bi-directional)'; It = 'f5ff00a4-e5c7-44cf-a650-9c7619ff1561'; Vt = '6b4e3497-cfbb-4761-a152-de935bbf3f07'; Why = 'Incoming and outgoing file activity is monitored.' }
    @{ Setting = 'Allow Scanning Network Files';              Id = "${avPrefix}allowscanningnetworkfiles";           Value = '_1'; Text = 'Allowed';                    It = 'f8f28442-0a6b-4b52-b42c-d31d9687c1cf'; Vt = '7b8c858c-a17d-4623-9e20-f34b851670ce'; Why = 'Files opened from network shares are scanned.' }
    @{ Setting = 'Allow Script Scanning';                     Id = "${avPrefix}allowscriptscanning";                 Value = '_1'; Text = 'Allowed';                    It = '000cf176-949c-4c08-a5d4-90ed43718db7'; Vt = 'ab9e4320-c953-4067-ac9a-be2becd06b4a'; Why = 'Scripts (PowerShell, JavaScript, VBScript) are scanned through AMSI.' }
    @{ Setting = 'Allow User UI Access';                      Id = "${avPrefix}allowuseruiaccess";                   Value = '_1'; Text = 'Allowed';                    It = '0170a900-b0bc-4ccc-b7ce-dda9be49189b'; Vt = '4b6c9739-4449-4006-8e5f-3049136470ea'; Why = 'Users keep seeing Windows Security and its notifications.' }
    @{ Setting = 'Cloud Block Level';                         Id = "${avPrefix}cloudblocklevel";                     Value = '_2'; Text = 'High';                       It = 'c7a37009-c16e-4145-84c8-89a8c121fb15'; Vt = '517b4e84-e933-42b9-b92f-00e640b1a82d'; Why = 'Blocks unknown files more aggressively than the default level.'; Key = 'CloudBlockLevel' }
    @{ Setting = 'Cloud Extended Timeout';                    Id = "${avPrefix}cloudextendedtimeout";                Number = 50;  Text = '50 seconds';                 It = 'f61c2788-14e4-4e80-a5a7-bf2ff5052f63'; Vt = '608f1561-b603-46bd-bf5f-0b9872002f75'; Why = 'Gives the cloud the maximum time to analyse a suspicious file before it runs.' }
    @{ Setting = 'Submit Samples Consent';                    Id = "${avPrefix}submitsamplesconsent";                Value = '_3'; Text = 'Send all samples automatically'; It = 'bc47ce7d-a251-4cae-a8a2-6e8384904ab7'; Vt = '826ed4b6-e04f-4975-9d23-6f0904b0d87e'; Why = 'Lets the cloud analyse unknown files without asking the user.'; Key = 'Samples' }
    @{ Setting = 'Enable Network Protection';                 Id = "${avPrefix}enablenetworkprotection";             Value = '_1'; Text = 'Enabled (block mode)';       It = 'f53ab20e-8af6-48f5-9fa1-46863e1e517e'; Vt = 'ee58fb51-9ae5-408b-9406-b92b643f388a'; Why = 'Blocks connections to malicious sites; required for web content filtering and custom indicators.'; Key = 'NetworkProtection' }
    @{ Setting = 'PUA Protection';                            Id = "${avPrefix}puaprotection";                       Value = '_1'; Text = 'PUA Protection on (block)';  It = 'c0135c2a-f802-44f4-9b71-b0b976411b8c'; Vt = '2d790211-18cb-4e32-b8cc-97407e2c0b45'; Why = 'Blocks potentially unwanted applications such as adware and bundleware.'; Key = 'Pua' }
    @{ Setting = 'Check For Signatures Before Running Scan';  Id = "${avPrefix}checkforsignaturesbeforerunningscan"; Value = '_1'; Text = 'Enabled';                    It = '4fea56e3-7bb6-4ad3-88c6-e364dd2f97b9'; Vt = '010779d1-edd4-441d-8034-89ad57a863fe'; Why = 'A scheduled scan always runs with the latest security intelligence.' }
    @{ Setting = 'Signature Update Interval';                 Id = "${avPrefix}signatureupdateinterval";             Number = 1;   Text = 'Every hour';                 It = '89879f27-6b7d-44d4-a08e-0a0de3e9663d'; Vt = '0af6bbed-a74a-4d08-8587-b16b10b774cb'; Why = 'Checks for new security intelligence every hour.' }
    @{ Setting = 'Metered Connection Updates';                Id = 'device_vendor_msft_defender_configuration_meteredconnectionupdates'; Value = '_1'; Text = 'Allowed'; It = '7e3aaffb-309f-46de-8cd7-25c1a3b19e5b'; Vt = '20cf972c-be3f-4bc1-93d3-781829d55233'; Why = 'Devices on a metered (mobile) connection still receive updates.' }
    @{ Setting = 'Schedule Quick Scan Time';                  Id = "${avPrefix}schedulequickscantime";               Number = 720; Text = '12:00';                      It = '784a4af1-33fa-45f2-b945-138b7ff3bcb6'; Vt = '5d5c55c8-1a4e-4272-830d-8dc64cd3ac03'; Why = 'Daily quick scan at a time most devices are switched on.'; Key = 'QuickScanTime' }
    @{ Setting = 'Disable Catchup Quick Scan';                Id = "${avPrefix}disablecatchupquickscan";             Value = '_0'; Text = 'Enabled (catch-up scan runs)'; It = 'dabf6781-9d5d-42da-822a-d4327aa2bdd1'; Vt = 'd263ced7-0d23-4095-9326-99c8b3f5d35b'; Why = 'A missed quick scan runs as soon as the device is back on.' }
    @{ Setting = 'Avg CPU Load Factor';                       Id = "${avPrefix}avgcpuloadfactor";                    Number = 50;  Text = '50 %';                       It = '816cc03e-8f96-4cba-b14f-2658d031a79a'; Vt = '37195fb1-3743-4c8e-a0ce-b6fae6fa3acd'; Why = 'Upper limit for CPU use during a scheduled scan.'; Key = 'CpuLimit' }
    @{ Setting = 'Enable Low CPU Priority';                   Id = "${avPrefix}enablelowcpupriority";                Value = '_1'; Text = 'Enabled';                    It = 'cdeb96cf-18f5-4477-a710-0ea9ecc618af'; Vt = '045a4a13-deee-4e24-9fe4-985c9357680d'; Why = 'Scheduled scans run with low priority, so users notice them less.' }
    @{ Setting = 'Disable Local Admin Merge';                 Id = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'; Value = '_1'; Text = 'Disable Local Admin Merge'; It = '5f9a9c65-dea7-4987-a5f5-b28cfd9762ba'; Vt = '3a9774b2-3143-47eb-bbca-d73c0ace2b7e'; Why = 'Exclusions added by a local administrator (or by malware running as admin) are ignored.'; Key = 'LocalAdminMerge' }
)

# The choices of the Intune page (and of the Intune blueprint): blueprint name -> Intune value suffix, and the text shown
$script:AvChoices = @{
    NetworkProtection       = [ordered]@{ Block = '_1'; Audit = '_2' }
    PotentiallyUnwantedApps = [ordered]@{ Block = '_1'; Audit = '_2' }
    CloudBlockLevel         = [ordered]@{ High = '_2'; HighPlus = '_4'; ZeroTolerance = '_6' }
    SampleSubmission        = [ordered]@{ SendAll = '_3'; SendSafe = '_1' }
}
$script:AvChoiceText = @{
    NetworkProtection       = @{ '_1' = 'Enabled (block mode)'; '_2' = 'Enabled (audit mode)' }
    PotentiallyUnwantedApps = @{ '_1' = 'PUA Protection on (block)'; '_2' = 'Audit mode' }
    CloudBlockLevel         = @{ '_2' = 'High'; '_4' = 'High plus'; '_6' = 'Zero tolerance' }
    SampleSubmission        = @{ '_3' = 'Send all samples automatically'; '_1' = 'Send safe samples automatically' }
}
$script:AvRowKeys = @{ NetworkProtection = 'NetworkProtection'; PotentiallyUnwantedApps = 'Pua'; CloudBlockLevel = 'CloudBlockLevel'; SampleSubmission = 'Samples' }

# The baseline rows for a set of choices: NetworkProtection, PotentiallyUnwantedApps, CloudBlockLevel, SampleSubmission
# (blueprint names, see $script:AvChoices), QuickScanTime ('HH:mm'), CpuLimit (5-100) and IgnoreLocalAdminExclusions (bool).
# Throws when a choice is not valid.
Function Get-IntuneAvRows {
    param([System.Collections.IDictionary]$Options)
    if ("$($Options.QuickScanTime)" -notmatch '^([01]?\d|2[0-3]):([0-5]\d)$') { throw 'Enter the quick scan time as HH:mm, for example 12:00.' }
    $scanHour = [int]$Matches[1]; $scanMinute = [int]$Matches[2]
    $cpu = 0
    if (-not [int]::TryParse("$($Options.CpuLimit)", [ref]$cpu) -or $cpu -lt 5 -or $cpu -gt 100) { throw 'Enter the CPU limit as a number from 5 to 100.' }
    $suffix = @{}
    foreach ($option in $script:AvChoices.Keys) {
        $value = $script:AvChoices[$option]["$($Options[$option])"]
        if (-not $value) { throw "$option must be one of $(@($script:AvChoices[$option].Keys) -join ', ')." }
        $suffix[$script:AvRowKeys[$option]] = @{ Value = $value; Text = $script:AvChoiceText[$option][$value] }
    }
    foreach ($definition in $script:AvBaseline) {
        $row = $definition.Clone()
        switch ("$($row.Key)") {
            'QuickScanTime'   { $row.Number = $scanHour * 60 + $scanMinute; $row.Text = '{0:d2}:{1:d2}' -f $scanHour, $scanMinute }
            'CpuLimit'        { $row.Number = $cpu; $row.Text = "$cpu %" }
            'LocalAdminMerge' { if (-not $Options.IgnoreLocalAdminExclusions) { $row = $null } }
            { $suffix.ContainsKey($_) } { $row.Value = $suffix[$_].Value; $row.Text = $suffix[$_].Text }
        }
        if ($row) { [PSCustomObject]$row }
    }
}

# Blueprint name of the choice selected in a combo box of the Intune page
Function Get-IntuneAvComboChoice([string]$Option, $Combo) {
    $tag = "$($Combo.SelectedItem.Tag)"
    return @($script:AvChoices[$Option].Keys | Where-Object { $script:AvChoices[$Option][$_] -eq $tag })[0]
}

# The baseline with the choices from the Intune page applied. Throws when an input is not valid.
Function Get-IntuneAvBaseline {
    Get-IntuneAvRows ([ordered]@{
        NetworkProtection          = Get-IntuneAvComboChoice 'NetworkProtection' $cmbIntuneNetworkProtection
        PotentiallyUnwantedApps    = Get-IntuneAvComboChoice 'PotentiallyUnwantedApps' $cmbIntunePua
        CloudBlockLevel            = Get-IntuneAvComboChoice 'CloudBlockLevel' $cmbIntuneCloudBlockLevel
        SampleSubmission           = Get-IntuneAvComboChoice 'SampleSubmission' $cmbIntuneSamples
        QuickScanTime              = $txtIntuneQuickScanTime.Text.Trim()
        CpuLimit                   = $txtIntuneCpuLimit.Text.Trim()
        IgnoreLocalAdminExclusions = [bool]$chkIntuneDisableLocalAdminMerge.IsChecked
    })
}

# The request body for POST deviceManagement/configurationPolicies
Function New-IntuneAvPolicyBody {
    param([string]$Name, [string]$Description, $Rows)
    $settings = foreach ($row in $Rows) {
        $instance = [ordered]@{
            '@odata.type'                    = ''
            settingDefinitionId              = $row.Id
            settingInstanceTemplateReference = @{ settingInstanceTemplateId = $row.It }
        }
        $valueReference = [ordered]@{ settingValueTemplateId = $row.Vt; useTemplateDefault = $false }
        if ($row.Value) {
            $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            $instance['choiceSettingValue'] = [ordered]@{
                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
                value = $row.Id + $row.Value; settingValueTemplateReference = $valueReference; children = @()
            }
        } else {
            $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
            $instance['simpleSettingValue'] = [ordered]@{
                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue'
                value = [int]$row.Number; settingValueTemplateReference = $valueReference
            }
        }
        [ordered]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = $instance }
    }
    return [ordered]@{
        name              = $Name
        description       = $Description
        platforms         = 'windows10'
        technologies      = 'mdm,microsoftSense'
        roleScopeTagIds   = @('0')
        templateReference = @{ templateId = $script:AvTemplateId }
        settings          = @($settings)
    }
}

Function Show-IntuneGridWindow {
    param([string]$Title, [string]$Subtitle, $Rows, [switch]$Highlight)
    (New-IntuneGridWindow -Title $Title -Subtitle $Subtitle -Rows $Rows -Highlight:$Highlight).ShowDialog() | Out-Null
}

# The grid window. -Highlight colours the rows by their State column (Match, Differs, Mixed, Not configured).
Function New-IntuneGridWindow {
    param([string]$Title, [string]$Subtitle, $Rows, [switch]$Highlight)
    $alternate = if ($Highlight) { '' } else { 'AlternatingRowBackground="#F8FAFC"' }
    $triggers = if ($Highlight) { @'
                    <Style.Triggers>
                        <DataTrigger Binding="{Binding State}" Value="Match"><Setter Property="Background" Value="#E8F5E9"/></DataTrigger>
                        <DataTrigger Binding="{Binding State}" Value="Differs"><Setter Property="Background" Value="#FDE7E9"/></DataTrigger>
                        <DataTrigger Binding="{Binding State}" Value="Mixed"><Setter Property="Background" Value="#FFF4CE"/></DataTrigger>
                        <DataTrigger Binding="{Binding State}" Value="Not configured"><Setter Property="Background" Value="#FFF4CE"/></DataTrigger>
                        <DataTrigger Binding="{Binding State}" Value="Not in baseline"><Setter Property="Foreground" Value="#5B6472"/></DataTrigger>
                    </Style.Triggers>
'@ } else { '' }
    $intuneXaml = @"
<Window
    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
    Height="680" Width="1100"
    WindowStartupLocation="CenterOwner" Background="#F3F4F6"
    ResizeMode="CanResizeWithGrip" MinHeight="400" MinWidth="600">
    <Grid Margin="10">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <Border Grid.Row="0" Background="White" BorderBrush="#E1E4EA" BorderThickness="1,1,1,2" Padding="15,10" Margin="0,0,0,10" CornerRadius="8">
            <StackPanel>
                <TextBlock Name="txtIntuneGridTitle" FontSize="18" FontWeight="Bold" Foreground="#1A1A1A" FontFamily="Segoe UI"/>
                <TextBlock Name="txtIntuneGridSubtitle" FontSize="12" Foreground="#555555" FontFamily="Segoe UI" TextWrapping="Wrap"/>
            </StackPanel>
        </Border>
        <DataGrid Grid.Row="1" Name="dgIntune" AutoGenerateColumns="True" IsReadOnly="True" Background="White"
                  $alternate GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#E5E7EB" HeadersVisibility="Column"
                  CanUserSortColumns="True" CanUserResizeColumns="True" CanUserReorderColumns="True"
                  HorizontalScrollBarVisibility="Auto" VerticalScrollBarVisibility="Auto">
            <DataGrid.ColumnHeaderStyle>
                <Style TargetType="DataGridColumnHeader">
                    <Setter Property="Background"  Value="#EEF2F7"/>
                    <Setter Property="Foreground"  Value="#1A1A1A"/>
                    <Setter Property="FontWeight"  Value="Bold"/>
                    <Setter Property="Padding"     Value="10,5"/>
                    <Setter Property="BorderBrush" Value="#BBBBBB"/>
                    <Setter Property="BorderThickness" Value="0,0,1,0"/>
                </Style>
            </DataGrid.ColumnHeaderStyle>
            <DataGrid.RowStyle>
                <Style TargetType="DataGridRow">
                    <Setter Property="Height" Value="28"/>
$triggers
                </Style>
            </DataGrid.RowStyle>
        </DataGrid>
    </Grid>
</Window>
"@
    $intuneReader = (New-Object System.Xml.XmlNodeReader ([xml]$intuneXaml))
    $intuneWindow = [Windows.Markup.XamlReader]::Load($intuneReader)
    if ($Form.IsVisible) { $intuneWindow.Owner = $Form }
    $intuneWindow.Title = $Title
    $intuneWindow.FindName('txtIntuneGridTitle').Text = $Title
    $intuneWindow.FindName('txtIntuneGridSubtitle').Text = $Subtitle
    Add-ExportButton $intuneWindow
    $intuneWindow.FindName('dgIntune').ItemsSource = @($Rows)
    return $intuneWindow
}

# ---- Compare the existing antivirus policies with the baseline (read only) ----
# One configured setting, and the settings nested in it, added to $Map as Id -> Name, Raw (compared with the baseline) and Text (shown)
Function Add-IntuneAvValue {
    param($Instance, [hashtable]$Definitions, [hashtable]$Map)
    if (-not $Instance) { return }
    $id = "$($Instance.settingDefinitionId)"
    $definition = $Definitions[$id]
    $name = if ($definition -and $definition.displayName) { $definition.displayName } else { Get-IntuneReadableId $id }
    $optionName = {
        param($value)
        $option = if ($definition) { @($definition.options | Where-Object { $_.itemId -eq $value })[0] } else { $null }
        if ($option -and $option.displayName) { $option.displayName } else { Get-IntuneReadableId "$value" }
    }
    $add = { param($raw, $text) $Map[$id] = [PSCustomObject]@{ Name = $name; Raw = "$raw"; Text = "$text" } }
    switch -Wildcard ("$($Instance.'@odata.type')") {
        '*ChoiceSettingInstance' {
            & $add $Instance.choiceSettingValue.value (& $optionName $Instance.choiceSettingValue.value)
            foreach ($child in @($Instance.choiceSettingValue.children)) { Add-IntuneAvValue $child $Definitions $Map }
        }
        '*ChoiceSettingCollectionInstance' {
            $values = @($Instance.choiceSettingCollectionValue)
            & $add (($values | ForEach-Object { $_.value }) -join '|') (($values | ForEach-Object { & $optionName $_.value }) -join ', ')
        }
        '*SimpleSettingInstance' {
            $simple = $Instance.simpleSettingValue
            $text = if ("$($simple.'@odata.type')" -like '*SecretSettingValue') { '(secret value, not shown)' }
                    elseif ($id -like '*schedulequickscantime' -and "$($simple.value)" -match '^\d+$') { '{0:d2}:{1:d2}' -f [int]([math]::Floor([int]$simple.value / 60)), ([int]$simple.value % 60) }
                    else { "$($simple.value)" }
            & $add $simple.value $text
        }
        '*SimpleSettingCollectionInstance' {
            $values = @($Instance.simpleSettingCollectionValue | ForEach-Object { "$($_.value)" })
            & $add ($values -join '|') ($values -join '; ')
        }
        '*GroupSettingCollectionInstance' { foreach ($group in @($Instance.groupSettingCollectionValue)) { foreach ($child in @($group.children)) { Add-IntuneAvValue $child $Definitions $Map } } }
        '*GroupSettingInstance'           { foreach ($child in @($Instance.groupSettingValue.children)) { Add-IntuneAvValue $child $Definitions $Map } }
    }
}

# Every setting one policy configures: the result of configurationPolicies('id')/settings?$expand=settingDefinitions
Function Get-IntuneAvValueMap {
    param($Settings)
    $definitions = @{}
    foreach ($setting in @($Settings)) { foreach ($definition in @($setting.settingDefinitions)) { if ($definition.id) { $definitions[$definition.id] = $definition } } }
    $map = @{}
    foreach ($setting in @($Settings)) { Add-IntuneAvValue $setting.settingInstance $definitions $map }
    return $map
}

# One row per baseline setting, then the settings the policies configure that the baseline does not have.
# $Policies: objects with Name and Map (from Get-IntuneAvValueMap). Each policy becomes a column.
Function Compare-IntuneAvBaseline {
    param($Baseline, $Policies)
    $used = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($fixed in 'Setting', 'Baseline', 'State', 'Why') { [void]$used.Add($fixed) }
    $columns = foreach ($policy in @($Policies)) {
        # a dot, bracket, slash or parenthesis in a column name breaks the grid's binding
        $base = ("$($policy.Name)" -replace '[\.\[\]\(\)/\\]', ' ' -replace '\s+', ' ').Trim()
        if (-not $base) { $base = 'Policy' }
        $column = $base; $number = 2
        while (-not $used.Add($column)) { $column = "$base $number"; $number++ }
        $column
    }
    $policies = @($Policies)
    $baselineIds = @{}
    foreach ($setting in @($Baseline)) {
        $baselineIds[$setting.Id] = $true
        $expected = if ($setting.Value) { "$($setting.Id)$($setting.Value)" } else { "$($setting.Number)" }
        $row = [ordered]@{ Setting = $setting.Setting; Baseline = $setting.Text; State = '' }
        $results = [System.Collections.Generic.List[bool]]::new()
        for ($i = 0; $i -lt $policies.Count; $i++) {
            $value = $policies[$i].Map[$setting.Id]
            if ($value) { $results.Add($value.Raw -eq $expected); $row[$columns[$i]] = $value.Text } else { $row[$columns[$i]] = 'Not configured' }
        }
        $row.State = if (-not $results.Count) { 'Not configured' } elseif (-not $results.Contains($false)) { 'Match' } elseif (-not $results.Contains($true)) { 'Differs' } else { 'Mixed' }
        $row['Why'] = $setting.Why
        [PSCustomObject]$row
    }
    $extra = @{}
    foreach ($policy in $policies) { foreach ($id in $policy.Map.Keys) { if (-not $baselineIds.ContainsKey($id)) { $extra[$id] = $policy.Map[$id].Name } } }
    foreach ($id in @($extra.Keys | Sort-Object { $extra[$_] })) {
        $row = [ordered]@{ Setting = $extra[$id]; Baseline = '(not in the baseline)'; State = 'Not in baseline' }
        for ($i = 0; $i -lt $policies.Count; $i++) { $value = $policies[$i].Map[$id]; $row[$columns[$i]] = if ($value) { $value.Text } else { 'Not configured' } }
        $row['Why'] = ''
        [PSCustomObject]$row
    }
}

$btnIntuneGoToAuth.Add_Click({ Switch-Panel -PanelName "Auth" })

$btnIntunePreview.Add_Click({
    try {
        $rows = @(Get-IntuneAvBaseline | Select-Object Setting, @{ Name = 'Value'; Expression = { $_.Text } }, @{ Name = 'Why'; Expression = { $_.Why } })
        Show-IntuneGridWindow -Title 'Defender Antivirus Baseline' -Subtitle "$($rows.Count) settings will be written to the new policy. Settings that are not listed stay 'Not configured'." -Rows $rows
    }
    catch { [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Defender Antivirus Baseline', 'OK', 'Warning') }
})

$btnIntuneCreatePolicy.Add_Click({
    try {
        $name = $txtIntunePolicyName.Text.Trim()
        if (-not $name) { throw 'Enter a name for the policy.' }
        $rows = @(Get-IntuneAvBaseline)
        [void](Get-GraphAccessToken)    # stops here when not connected

        Set-Busy $true 'Checking the existing antivirus policies in Intune...'
        $sameName = @(Get-IntuneAvPolicies | Where-Object { $_.name -eq $name })
        Set-Busy $false

        $tenant = if ($script:Graph.Claims -and $script:Graph.Claims.tid) { $script:Graph.Claims.tid } else { $script:Graph.Tenant }
        $question = "Create the antivirus policy '$name' with $($rows.Count) settings?`n`nTenant: $tenant`n`nThe policy is created without an assignment."
        $question += Get-TenantMismatchWarning $tenant
        if ($sameName.Count) { $question += "`n`nWARNING: a policy with this name already exists. It is not changed; a second policy with the same name is created." }
        $answer = [System.Windows.MessageBox]::Show($question, 'Create Intune Policy', 'YesNo', 'Question')
        if ($answer -ne 'Yes') { return }

        Set-Busy $true "Creating the policy '$name' in Intune..."
        $created = Invoke-IntuneGraph -Method 'POST' -Path 'deviceManagement/configurationPolicies' -Body (New-IntuneAvPolicyBody -Name $name -Description $txtIntunePolicyDescription.Text.Trim() -Rows $rows)
        Set-Busy $false
        $txtStatus.Text = "Policy '$name' created in Intune (ID $($created.id))."
        [System.Windows.MessageBox]::Show("The policy '$name' was created.`n`nPolicy ID: $($created.id)`n`nNext step: open Endpoint security > Antivirus in the Intune admin center, review the policy and assign it to a pilot group.", 'Create Intune Policy', 'OK', 'Information')
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Create Intune Policy', 'OK', 'Error')
    }
})

$btnIntuneListPolicies.Add_Click({
    try {
        Set-Busy $true 'Reading the antivirus policies from Intune...'
        $rows = @(Get-IntuneAvPolicies | Sort-Object name | Select-Object @{ Name = 'Name'; Expression = { $_.name } },
            @{ Name = 'Template'; Expression = { $_.templateReference.templateDisplayName } },
            @{ Name = 'Platform'; Expression = { $_.platforms } },
            @{ Name = 'Settings'; Expression = { $_.settingCount } },
            @{ Name = 'Assigned'; Expression = { if ($_.isAssigned) { 'Yes' } else { 'No' } } },
            @{ Name = 'LastModified'; Expression = { try { ([datetime]$_.lastModifiedDateTime).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { "$($_.lastModifiedDateTime)" } } },
            @{ Name = 'Id'; Expression = { $_.id } })
        Set-Busy $false
        if ($rows.Count -eq 0) { [System.Windows.MessageBox]::Show('There are no Endpoint security antivirus policies in this tenant yet.', 'Intune Antivirus Policies', 'OK', 'Information'); return }
        Show-IntuneGridWindow -Title 'Intune Antivirus Policies' -Subtitle "$($rows.Count) Endpoint security antivirus policies in the tenant." -Rows $rows
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Intune Antivirus Policies', 'OK', 'Error')
    }
})

$btnIntuneCompare.Add_Click({
    try {
        $baseline = @(Get-IntuneAvBaseline)    # with the choices on this page; stops on an invalid input
        [void](Get-GraphAccessToken)           # stops here when not connected
        Set-Busy $true 'Reading the antivirus policies from Intune...'
        $all = @(Get-IntuneAvPolicies)
        # only the 'Microsoft Defender Antivirus' profile for Windows (any template version); macOS, Linux, Security experience and update profiles have other settings
        $templateGuid = $script:AvTemplateId.Split('_')[0]
        $policies = @($all | Where-Object { "$($_.templateReference.templateId)" -like "$templateGuid*" } | Sort-Object name)
        $skipped = $all.Count - $policies.Count
        if (-not $policies.Count) {
            Set-Busy $false
            [System.Windows.MessageBox]::Show("There is no 'Microsoft Defender Antivirus' policy for Windows in this tenant yet$(if ($skipped) { " ($skipped other antivirus profiles were skipped)" }).", 'Compare with Baseline', 'OK', 'Information')
            return
        }
        $items = foreach ($policy in $policies) {
            Set-Busy $true "Reading the settings of '$($policy.name)'..."
            $settings = @(Get-IntuneGraphPaged "deviceManagement/configurationPolicies('$($policy.id)')/settings?`$expand=settingDefinitions&`$top=1000")
            [PSCustomObject]@{ Name = $policy.name; Assigned = [bool]$policy.isAssigned; Map = (Get-IntuneAvValueMap $settings) }
        }
        Set-Busy $false
        $rows = @(Compare-IntuneAvBaseline -Baseline $baseline -Policies $items)
        $count = { param($state) @($rows | Where-Object { $_.State -eq $state }).Count }
        $subtitle = "$($policies.Count) 'Microsoft Defender Antivirus' policies compared with the $($baseline.Count) baseline settings: $(& $count 'Match') match, $(& $count 'Differs') differ, $(& $count 'Mixed') mixed (the policies disagree), $(& $count 'Not configured') not configured in any policy, $(& $count 'Not in baseline') extra settings."
        $unassigned = @($items | Where-Object { -not $_.Assigned } | ForEach-Object { $_.Name })
        if ($unassigned.Count) { $subtitle += " Not assigned, so not applied to any device: $($unassigned -join ', ')." }
        if ($skipped) { $subtitle += " $skipped other antivirus profiles (macOS, Linux, Security experience, updates) were skipped." }
        $txtStatus.Text = 'Antivirus policies compared with the baseline. Nothing was changed.'
        Show-IntuneGridWindow -Title 'Antivirus Policies Compared with the Baseline' -Subtitle $subtitle -Rows $rows -Highlight
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Compare with Baseline', 'OK', 'Error')
    }
})

$btnIntuneOpenPortal.Add_Click({
    try { Start-Process 'https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/antivirus' }
    catch { [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Open Intune Admin Center', 'OK', 'Error') }
})

# ==================== INTUNE: ATTACK SURFACE REDUCTION POLICIES ====================
# Four profiles of Endpoint security > Attack surface reduction:
#   - Attack Surface Reduction Rules : fixed identifiers of the Intune template (same approach as the antivirus baseline)
#   - Exploit Protection             : the identifiers are read from the Intune template at run time
#   - App and Browser Isolation      : the identifiers are read from the Intune template at run time
#   - Application control            : still Intune's older template format (deviceManagement/templates + createInstance)
$btnAsrGoToAuth.Add_Click({ Switch-Panel -PanelName "Auth" })

Function Get-IntuneGraphPaged {
    param([string]$Path)
    $items = @()
    while ($Path) {
        $page = Invoke-IntuneGraph -Path $Path
        $items += @($page.value)
        $Path = $page.'@odata.nextLink'
    }
    return $items
}

Function Get-IntunePoliciesByFamily {
    param([string]$Family)
    $filter = [uri]::EscapeDataString("templateReference/templateFamily eq '$Family'")
    return @(Get-IntuneGraphPaged "deviceManagement/configurationPolicies?`$filter=$filter&`$top=100")
}

# Envelope of a settings catalog based endpoint security policy
Function New-IntuneCatalogPolicyBody {
    param([string]$Name, [string]$Description, [string]$TemplateId, $Settings, [string]$Technologies = 'mdm,microsoftSense')
    return [ordered]@{
        name              = $Name
        description       = $Description
        platforms         = 'windows10'
        technologies      = $Technologies
        roleScopeTagIds   = @('0')
        templateReference = @{ templateId = $TemplateId }
        settings          = @($Settings | ForEach-Object { [ordered]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = $_ } })
    }
}

# Shared flow of the four Create buttons: connected? -> build the request -> name already used? -> confirm -> create.
# $Build returns @{ Path; Body; Count; Skipped (optional list of settings that could not be included) }
Function Invoke-IntunePolicyCreation {
    param([string]$Name, [string]$ProfileName, [scriptblock]$Build, [switch]$LegacyTemplate, [scriptblock]$NamesQuery,
          [string]$NextStep = 'open Endpoint security > Attack surface reduction in the Intune admin center, review the policy and assign it to a pilot group.')
    try {
        if (-not $Name) { throw 'Enter a name for the policy.' }
        [void](Get-GraphAccessToken)    # stops here when not connected

        Set-Busy $true "Preparing the '$ProfileName' policy..."
        $request = & $Build
        $existingNames = if ($NamesQuery) { @(& $NamesQuery) }
                         elseif ($LegacyTemplate) { @(Get-IntuneGraphPaged 'deviceManagement/intents?$select=id,displayName' | ForEach-Object { $_.displayName }) }
                         else { @(Get-IntunePoliciesByFamily 'endpointSecurityAttackSurfaceReduction' | ForEach-Object { $_.name }) }
        Set-Busy $false

        $tenant = if ($script:Graph.Claims -and $script:Graph.Claims.tid) { $script:Graph.Claims.tid } else { $script:Graph.Tenant }
        $question = "Create the '$ProfileName' policy '$Name' with $($request.Count) setting(s)?`n`nTenant: $tenant`n`nThe policy is created without an assignment."
        $question += Get-TenantMismatchWarning $tenant
        if (@($request.Skipped).Count) { $question += "`n`nNot included, because Intune does not offer it:`n - " + (@($request.Skipped) -join "`n - ") }
        if ($existingNames -contains $Name) { $question += "`n`nWARNING: a policy with this name already exists. It is not changed; a second policy with the same name is created." }
        $answer = [System.Windows.MessageBox]::Show($question, 'Create Intune Policy', 'YesNo', 'Question')
        if ($answer -ne 'Yes') { return }

        Set-Busy $true "Creating the policy '$Name' in Intune..."
        $created = Invoke-IntuneGraph -Method 'POST' -Path $request.Path -Body $request.Body
        Set-Busy $false
        $txtStatus.Text = "Policy '$Name' created in Intune (ID $($created.id))."
        [System.Windows.MessageBox]::Show("The policy '$Name' was created.`n`nPolicy ID: $($created.id)`n`nNext step: $NextStep", 'Create Intune Policy', 'OK', 'Information')
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Create Intune Policy', 'OK', 'Error')
    }
}

# ---------- Attack surface reduction rules ----------
$script:AsrTemplateId     = 'e8c053d6-9f95-42b1-a7f1-ebfd71c67a4b_1'
$script:AsrRulesSettingId = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules'
$script:AsrRulesInstance  = '19600663-e264-4c02-8f55-f2983216d6d7'
$script:CfaSetting        = @{ Id = 'device_vendor_msft_policy_config_defender_enablecontrolledfolderaccess'; It = '78c83b32-56c0-445a-932a-872d69af6e49'; Vt = 'e57db701-c3c6-4264-ab50-7896cb90dfd6' }
# Standard = one of Microsoft's three "standard protection" rules, which are safe to block from day one
$script:AsrPolicyRules = @(
    @{ Key = 'blockabuseofexploitedvulnerablesigneddrivers';                              Name = 'Block abuse of exploited vulnerable signed drivers'; Standard = $true }
    @{ Key = 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem';         Name = 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)'; Standard = $true }
    @{ Key = 'blockpersistencethroughwmieventsubscription';                               Name = 'Block persistence through WMI event subscription'; Standard = $true }
    @{ Key = 'blockexecutablecontentfromemailclientandwebmail';                           Name = 'Block executable content from email client and webmail' }
    @{ Key = 'blockallofficeapplicationsfromcreatingchildprocesses';                      Name = 'Block all Office applications from creating child processes' }
    @{ Key = 'blockofficeapplicationsfromcreatingexecutablecontent';                      Name = 'Block Office applications from creating executable content' }
    @{ Key = 'blockofficeapplicationsfrominjectingcodeintootherprocesses';                Name = 'Block Office applications from injecting code into other processes' }
    @{ Key = 'blockofficecommunicationappfromcreatingchildprocesses';                     Name = 'Block Office communication application from creating child processes' }
    @{ Key = 'blockwin32apicallsfromofficemacros';                                        Name = 'Block Win32 API calls from Office macros' }
    @{ Key = 'blockadobereaderfromcreatingchildprocesses';                                Name = 'Block Adobe Reader from creating child processes' }
    @{ Key = 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent';         Name = 'Block JavaScript or VBScript from launching downloaded executable content' }
    @{ Key = 'blockexecutionofpotentiallyobfuscatedscripts';                              Name = 'Block execution of potentially obfuscated scripts' }
    @{ Key = 'blockuntrustedunsignedprocessesthatrunfromusb';                             Name = 'Block untrusted and unsigned processes that run from USB' }
    @{ Key = 'useadvancedprotectionagainstransomware';                                    Name = 'Use advanced protection against ransomware' }
    @{ Key = 'blockuseofcopiedorimpersonatedsystemtools';                                 Name = 'Block use of copied or impersonated system tools' }
    @{ Key = 'blockrebootingmachineinsafemode';                                           Name = 'Block rebooting machine in Safe Mode' }
    @{ Key = 'blockprocesscreationsfrompsexecandwmicommands';                             Name = 'Block process creations originating from PSExec and WMI commands'; Note = 'Not compatible with devices managed by Configuration Manager; review the audit events before blocking.' }
    @{ Key = 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion'; Name = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'; Note = 'Can block in-house or rarely used software; review the audit events before blocking.' }
)

# The rows of the ASR rules policy. Mode: Standard, Block or Audit. Cfa: '_2' (audit), '_1' (block) or '' (not configured).
# Without parameters, the choices of the Attack Surface Reduction page are used.
Function Get-AsrRulesRows {
    param([string]$Mode = "$($cmbAsrRulesMode.SelectedItem.Tag)", [AllowEmptyString()][string]$Cfa = "$($cmbAsrCfa.SelectedItem.Tag)")
    $mode = $Mode
    foreach ($rule in $script:AsrPolicyRules) {
        $block = ($mode -eq 'Block') -or ($mode -eq 'Standard' -and $rule.Standard)
        [PSCustomObject]@{
            Setting = $rule.Name
            Value   = if ($block) { 'Block' } else { 'Audit' }
            Why     = if ($rule.Standard) { 'Standard protection rule: Microsoft recommends block mode from the start.' } elseif ($rule.Note) { $rule.Note } else { 'Audit first, then switch to block once the audit events are reviewed.' }
            Key     = $rule.Key
            Suffix  = if ($block) { '_block' } else { '_audit' }
        }
    }
    $cfa = $Cfa
    if ($cfa) {
        [PSCustomObject]@{
            Setting = 'Enable Controlled Folder Access'
            Value   = if ($cfa -eq '_1') { 'Enabled' } else { 'Audit Mode' }
            Why     = 'Protects documents against ransomware; apps that legitimately write to protected folders must be allowed first, so start in audit mode.'
            Key     = ''
            Suffix  = $cfa
        }
    }
}

Function New-AsrRulesPolicyBody {
    param([string]$Name, $Rows)
    $choiceInstance = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
    $choiceValue    = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
    $children = foreach ($row in @($Rows | Where-Object { $_.Key })) {
        $id = "$($script:AsrRulesSettingId)_$($row.Key)"
        [ordered]@{ '@odata.type' = $choiceInstance; settingDefinitionId = $id; choiceSettingValue = [ordered]@{ '@odata.type' = $choiceValue; value = $id + $row.Suffix; children = @() } }
    }
    $settings = @([ordered]@{
        '@odata.type'                    = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'
        settingDefinitionId              = $script:AsrRulesSettingId
        settingInstanceTemplateReference = @{ settingInstanceTemplateId = $script:AsrRulesInstance }
        groupSettingCollectionValue      = @([ordered]@{ children = @($children) })
    })
    $cfaRow = @($Rows | Where-Object { -not $_.Key })[0]
    if ($cfaRow) {
        $settings += [ordered]@{
            '@odata.type'                    = $choiceInstance
            settingDefinitionId              = $script:CfaSetting.Id
            settingInstanceTemplateReference = @{ settingInstanceTemplateId = $script:CfaSetting.It }
            choiceSettingValue               = [ordered]@{
                '@odata.type' = $choiceValue; value = $script:CfaSetting.Id + $cfaRow.Suffix
                settingValueTemplateReference = [ordered]@{ settingValueTemplateId = $script:CfaSetting.Vt; useTemplateDefault = $false }; children = @()
            }
        }
    }
    return New-IntuneCatalogPolicyBody -Name $Name -Description 'Attack surface reduction rules baseline, created with Defender Configurator.' -TemplateId $script:AsrTemplateId -Settings $settings
}

$btnAsrRulesPreview.Add_Click({
    $rows = @(Get-AsrRulesRows | Select-Object Setting, Value, Why)
    Show-IntuneGridWindow -Title 'Attack Surface Reduction Rules Baseline' -Subtitle "$($rows.Count) settings will be written to the new policy. Rule mode: $($cmbAsrRulesMode.SelectedItem.Content)" -Rows $rows
})

$btnAsrRulesCreate.Add_Click({
    Invoke-IntunePolicyCreation -Name $txtAsrRulesName.Text.Trim() -ProfileName 'Attack Surface Reduction Rules' -Build {
        $rows = @(Get-AsrRulesRows)
        @{ Path = 'deviceManagement/configurationPolicies'; Count = $rows.Count; Body = (New-AsrRulesPolicyBody -Name $txtAsrRulesName.Text.Trim() -Rows $rows) }
    }
})

# ---------- Profiles whose identifiers are read from the Intune template ----------
$script:IntuneTemplateCache = @{}

# Walks a setting template of any shape and remembers, per setting, the template identifiers Intune expects back
Function Add-IntuneTemplateReference {
    param($Node, [hashtable]$References)
    if ($null -eq $Node) { return }
    if ($Node -is [array]) { foreach ($item in $Node) { Add-IntuneTemplateReference $item $References }; return }
    if ($Node -isnot [System.Management.Automation.PSCustomObject]) { return }
    $names = @($Node.PSObject.Properties.Name)
    if ($names -contains 'settingDefinitionId' -and $names -contains 'settingInstanceTemplateId' -and $Node.settingDefinitionId) {
        $valueTemplate = $null
        foreach ($property in $Node.PSObject.Properties) {
            if ($property.Name -like '*ValueTemplate' -and $property.Value) {
                $first = @($property.Value)[0]
                if ($first.settingValueTemplateId) { $valueTemplate = $first.settingValueTemplateId }
            }
        }
        $References[$Node.settingDefinitionId] = @{ It = $Node.settingInstanceTemplateId; Vt = $valueTemplate }
    }
    foreach ($property in $Node.PSObject.Properties) {
        if ($property.Value -is [array] -or $property.Value -is [System.Management.Automation.PSCustomObject]) { Add-IntuneTemplateReference $property.Value $References }
    }
}

# The settings an Intune endpoint security template offers: their definitions (names, options) and template identifiers
Function Get-IntuneTemplateInfo {
    param([string]$TemplateId)
    $cacheKey = "$($script:Graph.Claims.tid)|$TemplateId"
    if ($script:IntuneTemplateCache.ContainsKey($cacheKey)) { return $script:IntuneTemplateCache[$cacheKey] }
    $templates = @(Get-IntuneGraphPaged "deviceManagement/configurationPolicyTemplates('$TemplateId')/settingTemplates?`$expand=settingDefinitions")
    if ($templates.Count -eq 0) { throw "Intune returned no settings for the policy template $TemplateId." }
    # The policy must use the same technologies as its template (Exploit Protection is 'mdm' only, the
    # antivirus and ASR rules templates are 'mdm,microsoftSense'); Intune refuses a mismatch with BadRequest.
    $technologies = 'mdm'
    try {
        $templateObject = Invoke-IntuneGraph -Path "deviceManagement/configurationPolicyTemplates('$TemplateId')?`$select=id,technologies"
        if ($templateObject.technologies) { $technologies = "$($templateObject.technologies)" }
    } catch { }
    $info = @{ Definitions = @{}; References = @{}; Technologies = $technologies }
    foreach ($template in $templates) {
        foreach ($definition in @($template.settingDefinitions)) { if ($definition.id) { $info.Definitions[$definition.id] = $definition } }
        Add-IntuneTemplateReference $template.settingInstanceTemplate $info.References
    }
    $script:IntuneTemplateCache[$cacheKey] = $info
    return $info
}

# Compares the wanted settings with what the Intune template offers. Nothing is guessed: a setting or option
# that Intune does not list is marked as skipped, and the names shown come from Intune itself.
Function Resolve-IntuneTemplateRows {
    param([string]$TemplateId, $Rows)
    $info = Get-IntuneTemplateInfo $TemplateId
    foreach ($wanted in $Rows) {
        $row = $wanted.Clone()
        $row.Status = 'OK'; $row.It = $null; $row.Vt = $null; $row.Parent = $null
        $definition = $info.Definitions[$row.Id]
        if (-not $definition) { $row.Status = 'Skipped: not in the Intune template' }
        else {
            if ($definition.displayName) { $row.Setting = $definition.displayName }
            if ($row.Suffix) {
                $option = @($definition.options | Where-Object { $_.itemId -eq ($row.Id + $row.Suffix) })[0]
                if ($option) { if ($option.displayName) { $row.Text = $option.displayName } }
                else { $row.Status = 'Skipped: this option is not offered by Intune' }
            }
            $dependency = @($definition.dependentOn)[0]
            if ($dependency -and $dependency.parentSettingId) { $row.Parent = $dependency.parentSettingId }
            $reference = $info.References[$row.Id]
            if ($reference) { $row.It = $reference.It; $row.Vt = $reference.Vt }
        }
        [PSCustomObject]$row
    }
}

Function ConvertTo-IntuneSettingInstance {
    param($Row, $AllRows)
    $instance = [ordered]@{ '@odata.type' = ''; settingDefinitionId = $Row.Id }
    if ($Row.It) { $instance['settingInstanceTemplateReference'] = @{ settingInstanceTemplateId = $Row.It } }
    $valueReference = if ($Row.Vt) { [ordered]@{ settingValueTemplateId = $Row.Vt; useTemplateDefault = $false } } else { $null }
    if ($Row.Suffix) {
        $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
        $value = [ordered]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'; value = $Row.Id + $Row.Suffix }
        if ($valueReference) { $value['settingValueTemplateReference'] = $valueReference }
        # settings that Intune only shows once this option is chosen travel inside it
        $value['children'] = @($AllRows | Where-Object { $_.Parent -eq $Row.Id } | ForEach-Object { ConvertTo-IntuneSettingInstance $_ $AllRows })
        $instance['choiceSettingValue'] = $value
    } else {
        $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
        $value = [ordered]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = "$($Row.String)" }
        if ($valueReference) { $value['settingValueTemplateReference'] = $valueReference }
        $instance['simpleSettingValue'] = $value
    }
    return $instance
}

# Turns the resolved rows into a create request (see Invoke-IntunePolicyCreation)
Function New-IntuneTemplateRequest {
    param([string]$Name, [string]$Description, [string]$TemplateId, $ResolvedRows)
    $usable  = @($ResolvedRows | Where-Object { $_.Status -eq 'OK' })
    $missing = @($ResolvedRows | Where-Object { $_.Status -ne 'OK' })
    $blocking = @($missing | Where-Object { $_.Required })
    if ($blocking.Count) { throw "The policy cannot be created: Intune's template does not offer '$($blocking[0].Setting)'. Nothing was created." }
    $usableIds = @($usable | ForEach-Object { $_.Id })
    $topLevel  = @($usable | Where-Object { -not $_.Parent -or $usableIds -notcontains $_.Parent })
    $settings  = @($topLevel | ForEach-Object { ConvertTo-IntuneSettingInstance $_ $usable })
    return @{
        Path    = 'deviceManagement/configurationPolicies'
        Count   = $usable.Count
        Skipped = @($missing | ForEach-Object { $_.Setting })
        Body    = (New-IntuneCatalogPolicyBody -Name $Name -Description $Description -TemplateId $TemplateId -Settings $settings -Technologies (Get-IntuneTemplateInfo $TemplateId).Technologies)
    }
}

# Preview for these profiles: compared with Intune when connected, otherwise the plan as it stands
Function Show-IntuneTemplatePreview {
    param([string]$Title, [string]$TemplateId, $Rows)
    try {
        if ($script:Graph) {
            Set-Busy $true 'Comparing the baseline with the Intune template...'
            $resolved = @(Resolve-IntuneTemplateRows -TemplateId $TemplateId -Rows $Rows)
            Set-Busy $false
            $subtitle = "$(@($resolved | Where-Object { $_.Status -eq 'OK' }).Count) of $($resolved.Count) settings will be written. Names and values are shown as Intune lists them."
        } else {
            $resolved = @($Rows | ForEach-Object { $row = $_.Clone(); $row.Status = 'Not checked yet: sign in to compare with Intune'; [PSCustomObject]$row })
            $subtitle = 'Planned settings. Sign in on the Graph Sign-in page to compare them with the Intune template.'
        }
        Show-IntuneGridWindow -Title $Title -Subtitle $subtitle -Rows @($resolved | Select-Object Setting, @{ Name = 'Value'; Expression = { $_.Text } }, Status, Why)
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", $Title, 'OK', 'Error')
    }
}

# ---------- Exploit protection ----------
$script:ExploitTemplateId = 'd02f2162-fcac-48db-9b7b-b0a3f160d2c2_1'

Function Update-ExploitSourceFields {
    $useFile = [bool]$rbExploitFile.IsChecked
    $txtExploitFile.IsEnabled = $useFile
    $btnExploitBrowse.IsEnabled = $useFile
}
foreach ($radio in $rbExploitLocal, $rbExploitFile) { $radio.Add_Checked({ Update-ExploitSourceFields }) }

$btnExploitBrowse.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Filter = 'Exploit protection XML (*.xml)|*.xml|All files (*.*)|*.*'
    if ($dialog.ShowDialog($Form)) { $txtExploitFile.Text = $dialog.FileName }
})

# The exploit protection XML: exported from this device, or read from the chosen file. Throws when it is not usable.
Function Get-ExploitProtectionXml {
    if ($rbExploitFile.IsChecked) {
        $path = $txtExploitFile.Text.Trim().Trim('"')
        if (-not $path) { throw 'Choose the exploit protection XML file first.' }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "The file '$path' does not exist." }
        $xmlText = [IO.File]::ReadAllText($path)
    } else {
        $temp = Join-Path $env:TEMP ("ExploitProtection-" + [guid]::NewGuid().ToString('N') + '.xml')
        try {
            Get-ProcessMitigation -RegistryConfigFilePath $temp -ErrorAction Stop | Out-Null    # only reads the configuration and writes it to the file
            $xmlText = [IO.File]::ReadAllText($temp)
        }
        finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } }
    }
    try { $document = [xml]$xmlText } catch { throw 'The exploit protection XML is not valid XML.' }
    if ($document.DocumentElement.LocalName -ne 'MitigationPolicy') { throw "This is not an exploit protection XML (the root element is '$($document.DocumentElement.LocalName)', expected 'MitigationPolicy')." }
    return $xmlText
}

Function Get-ExploitRows {
    $xmlText = Get-ExploitProtectionXml
    $appCount = @(([xml]$xmlText).DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'AppConfig' }).Count
    $source = if ($rbExploitFile.IsChecked) { Split-Path -Leaf $txtExploitFile.Text.Trim().Trim('"') } else { "this device ($env:COMPUTERNAME)" }
    @{ Id = 'device_vendor_msft_policy_config_exploitguard_exploitprotectionsettings'; Setting = 'Exploit Protection Settings'; String = $xmlText; Required = $true
       Text = "XML from $source, $appCount app-specific entries"; Why = 'The system and per-app mitigations of the reference configuration.' }
    if ($chkExploitBlockOverride.IsChecked) {
        @{ Id = 'device_vendor_msft_policy_config_windowsdefendersecuritycenter_disallowexploitprotectionoverride'; Setting = 'Disallow Exploit Protection Override'; Suffix = '_1'
           Text = 'Users cannot change the settings'; Why = 'Users (and malware running as the user) cannot weaken the mitigations in the Windows Security app.' }
    }
}

$btnExploitPreview.Add_Click({
    try { $rows = @(Get-ExploitRows) }
    catch { [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Exploit Protection', 'OK', 'Warning'); return }
    Show-IntuneTemplatePreview -Title 'Exploit Protection Policy' -TemplateId $script:ExploitTemplateId -Rows $rows
})

$btnExploitCreate.Add_Click({
    Invoke-IntunePolicyCreation -Name $txtExploitName.Text.Trim() -ProfileName 'Exploit Protection' -Build {
        $resolved = @(Resolve-IntuneTemplateRows -TemplateId $script:ExploitTemplateId -Rows @(Get-ExploitRows))
        New-IntuneTemplateRequest -Name $txtExploitName.Text.Trim() -Description 'Exploit protection configuration, created with Defender Configurator.' -TemplateId $script:ExploitTemplateId -ResolvedRows $resolved
    }
})

# ---------- App and browser isolation (Application Guard) ----------
$script:AppIsolationTemplateId = '9f667e40-8f3c-4f88-80d8-457f16906315_1'

Function Get-AppIsolationRows {
    $prefix = 'device_vendor_msft_windowsdefenderapplicationguard_'
    @{ Id = "${prefix}installwindowsdefenderapplicationguard";             Suffix = '_install'; Setting = 'Install Application Guard';      Text = 'Install';  Why = 'Installs the Windows feature that Application Guard needs.' }
    @{ Id = "${prefix}settings_allowwindowsdefenderapplicationguard";      Suffix = '_1';       Setting = 'Turn on Application Guard';      Text = 'Enabled for Microsoft Edge'; Why = 'Untrusted sites open in an isolated Hyper-V container.'; Required = $true }
    @{ Id = "${prefix}settings_clipboardsettings";                         Suffix = '_0';       Setting = 'Clipboard behavior';             Text = 'Block copy and paste between PC and browser'; Why = 'No data moves between the container and the device.' }
    @{ Id = "${prefix}settings_blocknonenterprisecontent";                 Suffix = '_1';       Setting = 'Block external content from non-enterprise approved sites'; Text = 'Block'; Why = 'Trusted sites cannot load content from untrusted sites.' }
    @{ Id = "${prefix}settings_allowpersistence";                          Suffix = '_0';       Setting = 'Allow user-generated browser data to be saved'; Text = 'Not allowed'; Why = 'The container is discarded after every session.' }
    @{ Id = "${prefix}settings_allowvirtualgpu";                           Suffix = '_0';       Setting = 'Enable hardware graphics acceleration'; Text = 'Not allowed'; Why = 'Keeps untrusted sites away from the graphics driver.' }
    @{ Id = "${prefix}settings_savefilestohost";                           Suffix = '_0';       Setting = 'Allow users to download files onto the host'; Text = 'Not allowed'; Why = 'Downloads from untrusted sites stay inside the container.' }
    @{ Id = "${prefix}settings_allowcameramicrophoneredirection";          Suffix = '_0';       Setting = 'Allow camera and microphone access'; Text = 'Not allowed'; Why = 'Untrusted sites cannot use the camera or microphone.' }
    @{ Id = "${prefix}audit_auditapplicationguard";                        Suffix = '_1';       Setting = 'Collect logs for Application Guard sessions'; Text = 'Enabled'; Why = 'Events from the container are available for investigation.' }
}

$btnAppIsoPreview.Add_Click({ Show-IntuneTemplatePreview -Title 'App and Browser Isolation Policy' -TemplateId $script:AppIsolationTemplateId -Rows @(Get-AppIsolationRows) })

$btnAppIsoCreate.Add_Click({
    Invoke-IntunePolicyCreation -Name $txtAppIsoName.Text.Trim() -ProfileName 'App and Browser Isolation' -Build {
        $resolved = @(Resolve-IntuneTemplateRows -TemplateId $script:AppIsolationTemplateId -Rows @(Get-AppIsolationRows))
        New-IntuneTemplateRequest -Name $txtAppIsoName.Text.Trim() -Description 'Application Guard for Microsoft Edge, created with Defender Configurator.' -TemplateId $script:AppIsolationTemplateId -ResolvedRows $resolved
    }
})

# ---------- Microsoft Defender AI agent runtime protection ----------
# A new endpoint security profile. Its template, settings and options are read from Intune (nothing is hard-coded):
# every choice setting gets its audit option (or its block option in Block mode), and a setting that Intune only shows
# under a parent option gets that parent option too. Settings without such an option stay Not configured.
$script:AiAgentTemplateName = 'Microsoft Defender AI agent runtime protection'
$script:AiAgentTemplateCache = @{}
$script:AiAgentLastSeen = @()

# The template in Intune, found by its name for Windows: the newest version that is not deprecated
Function Get-AiAgentTemplate {
    $key = "$($script:Graph.Claims.tid)"
    if ($script:AiAgentTemplateCache.ContainsKey($key)) { return $script:AiAgentTemplateCache[$key] }
    $found = @(Get-IntuneGraphPaged 'deviceManagement/configurationPolicyTemplates?$top=500' | Where-Object { "$($_.displayName)" -eq $script:AiAgentTemplateName -and "$($_.platforms)" -like '*windows10*' })
    if (-not $found.Count) { throw "Intune does not offer the profile '$($script:AiAgentTemplateName)' in this tenant (yet). Check Endpoint security > Create a profile in the Intune admin center." }
    $current = @($found | Where-Object { "$($_.lifecycleState)" -notin 'deprecated', 'retired' })
    if ($current.Count) { $found = $current }
    $version = { param($t) if ("$($t.version)" -match '^\d+$') { [int]$t.version } elseif ("$($t.id)" -match '_(\d+)$') { [int]$Matches[1] } else { 0 } }
    $template = @($found | Sort-Object { & $version $_ } -Descending)[0]
    $script:AiAgentTemplateCache[$key] = $template
    return $template
}

# The audit (or block) option of a choice setting: by the end of its option id, or a display name that starts with the word
Function Find-AiAgentOption {
    param($Definition, [string]$Mode)
    $options = @($Definition.options | Where-Object { $_ })
    $pick = { param($word) @($options | Where-Object { "$($_.itemId)" -match "_$($word)(mode|ed|s)?$" -or "$($_.displayName)" -match "\b$($word)" -or "$($_.name)" -match "\b$($word)" })[0] }
    if ($Mode -eq 'Block') { $option = & $pick 'block'; if ($option) { return $option } }
    return (& $pick 'audit')
}

# The rows of the policy for a mode (Audit or Block), plus the settings that stay Not configured
Function Get-AiAgentRows {
    param([string]$Mode = 'Audit')
    $template = Get-AiAgentTemplate
    $info = Get-IntuneTemplateInfo $template.id
    $rows = [ordered]@{}; $skipped = [ordered]@{}
    $script:AiAgentLastSeen = @()    # what the template offers, for the message when nothing can be set
    $describe = { param($d) $text = "$($d.description)" -replace '\s+', ' '; if ($text.Length -gt 220) { $text.Substring(0, 217) + '...' } else { $text } }
    foreach ($definition in @($info.Definitions.Values | Sort-Object { "$($_.displayName)" })) {
        $name = if ($definition.displayName) { "$($definition.displayName)" } else { Get-IntuneReadableId "$($definition.id)" }
        $isChoice = "$($definition.'@odata.type')" -like '*ChoiceSettingDefinition'
        if ($isChoice -and -not @($definition.options | Where-Object { $_ }).Count) {
            # some templates list their settings without the options: read the full setting definition
            try { $full = Invoke-IntuneGraph -Path "deviceManagement/configurationSettings('$($definition.id)')"; if (@($full.options).Count) { $definition = $full; $info.Definitions[$definition.id] = $full } } catch { }
        }
        $option = if ($isChoice) { Find-AiAgentOption $definition $Mode } else { $null }
        $optionText = if ($isChoice) { (@($definition.options | Where-Object { $_ } | ForEach-Object { if ($_.displayName) { "$($_.displayName)" } else { "$($_.itemId)" } }) -join ' / ') } else { "$("$($definition.'@odata.type')" -replace '^#microsoft\.graph\.deviceManagementConfiguration', '')" }
        $script:AiAgentLastSeen += "$name ($(if ($optionText) { $optionText } else { 'no options' }))"
        if ($option) { $rows[$definition.id] = @{ Id = $definition.id; Suffix = "$($option.itemId)".Substring("$($definition.id)".Length); Setting = $name; Text = "$($option.displayName)"; Why = (& $describe $definition) } }
        else { $skipped[$definition.id] = $name }
    }
    # a setting that Intune only shows under an option of a parent setting needs that option
    do {
        $added = $false
        foreach ($row in @($rows.Values)) {
            $dependency = @($info.Definitions[$row.Id].dependentOn | Where-Object { $_.parentSettingId })[0]
            if (-not $dependency -or $rows.Contains($dependency.parentSettingId)) { continue }
            $parent = $info.Definitions[$dependency.parentSettingId]
            if (-not $parent -or -not "$($dependency.dependentOn)".StartsWith("$($parent.id)")) { continue }
            $parentOption = @($parent.options | Where-Object { $_.itemId -eq $dependency.dependentOn })[0]
            $rows[$parent.id] = @{ Id = $parent.id; Suffix = "$($dependency.dependentOn)".Substring("$($parent.id)".Length); Setting = $(if ($parent.displayName) { "$($parent.displayName)" } else { Get-IntuneReadableId "$($parent.id)" })
                                   Text = "$(if ($parentOption) { $parentOption.displayName } else { $dependency.dependentOn })"; Why = "Needed for '$($row.Setting)'. $(& $describe $parent)".Trim() }
            $skipped.Remove($parent.id)
            $added = $true
        }
    } while ($added)
    return [PSCustomObject]@{ Template = $template; Rows = @($rows.Values); NotConfigured = @($skipped.Values) }
}

# The create request for the policy (see Invoke-IntunePolicyCreation); throws when the template has nothing to set
Function New-AiAgentRequest {
    param([string]$Name, [string]$Description, [string]$Mode)
    $plan = Get-AiAgentRows $Mode
    if (-not $plan.Rows.Count) {
        $seen = @($script:AiAgentLastSeen | Select-Object -First 8)
        $offered = if ($seen.Count) { " The template (id $($plan.Template.id)) offers: $($seen -join '; ')$(if (@($script:AiAgentLastSeen).Count -gt 8) { '; ...' })." } else { " The template (id $($plan.Template.id)) returned no settings." }
        throw "Intune's '$($script:AiAgentTemplateName)' template has no setting with an $($Mode.ToLower()) option.$offered Nothing was created; configure the profile in the Intune admin center."
    }
    $resolved = @(Resolve-IntuneTemplateRows -TemplateId $plan.Template.id -Rows $plan.Rows)
    $request = New-IntuneTemplateRequest -Name $Name -Description $Description -TemplateId $plan.Template.id -ResolvedRows $resolved
    $request['Resolved'] = $resolved; $request['Plan'] = $plan
    return $request
}

$btnAiAgentGoToAuth.Add_Click({ Switch-Panel -PanelName 'Auth' })

$btnAiAgentPreview.Add_Click({
    $mode = "$($cmbAiAgentMode.SelectedItem.Tag)"
    try {
        [void](Get-GraphAccessToken)    # the settings come from the Intune template, so a sign-in is needed
        Set-Busy $true 'Reading the AI agent runtime protection template from Intune...'
        $plan = Get-AiAgentRows $mode
        $resolved = @(if ($plan.Rows.Count) { Resolve-IntuneTemplateRows -TemplateId $plan.Template.id -Rows $plan.Rows })
        Set-Busy $false
        $rows = @($resolved | Select-Object Setting, @{ Name = 'Value'; Expression = { $_.Text } }, Status, Why) +
                @($plan.NotConfigured | ForEach-Object { [PSCustomObject]@{ Setting = $_; Value = 'Not configured'; Status = "No $($mode.ToLower()) option: choose it in Intune if needed"; Why = '' } })
        Show-IntuneGridWindow -Title 'AI Agent Runtime Protection' -Subtitle "$(@($resolved | Where-Object { $_.Status -eq 'OK' }).Count) setting(s) will be written in $($mode.ToLower()) mode, $($plan.NotConfigured.Count) stay Not configured. Template: $($plan.Template.displayName) (version $($plan.Template.version), id $($plan.Template.id))." -Rows $rows
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'AI Agent Runtime Protection', 'OK', 'Error')
    }
})

$btnAiAgentCreate.Add_Click({
    $name = $txtAiAgentName.Text.Trim()
    $mode = "$($cmbAiAgentMode.SelectedItem.Tag)"
    Invoke-IntunePolicyCreation -Name $name -ProfileName 'AI agent runtime protection' `
        -NamesQuery { $t = Get-AiAgentTemplate; @(Get-IntunePoliciesByFamily "$($t.templateFamily)" | Where-Object { "$($_.templateReference.templateId)" -like "$("$($t.id)".Split('_')[0])*" } | ForEach-Object { $_.name }) } `
        -NextStep 'open Endpoint security in the Intune admin center, review the policy and assign it to a pilot group. Review the audit events before you switch a protection method to block.' `
        -Build { New-AiAgentRequest -Name $name -Description $txtAiAgentDescription.Text.Trim() -Mode $mode }
})

$btnAiAgentList.Add_Click({
    try {
        [void](Get-GraphAccessToken)
        Set-Busy $true 'Reading the AI agent runtime protection policies from Intune...'
        $template = Get-AiAgentTemplate
        $rows = @(Get-IntunePoliciesByFamily "$($template.templateFamily)" | Where-Object { "$($_.templateReference.templateId)" -like "$("$($template.id)".Split('_')[0])*" } | Sort-Object name | ForEach-Object {
            [PSCustomObject]@{ Name = $_.name; Settings = $_.settingCount; Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); LastModified = (Format-IntuneDate $_.lastModifiedDateTime); Id = $_.id }
        })
        Set-Busy $false
        if (-not $rows.Count) { [System.Windows.MessageBox]::Show('There are no AI agent runtime protection policies in this tenant yet.', 'AI Agent Runtime Protection', 'OK', 'Information'); return }
        Show-IntuneGridWindow -Title 'AI Agent Runtime Protection Policies' -Subtitle "$($rows.Count) policies in the tenant." -Rows $rows
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'AI Agent Runtime Protection', 'OK', 'Error')
    }
})

# ---------- Application control (older Intune template format) ----------
Function Get-AppControlRows {
    # 'Not configured' (empty tag): the setting is left out of the policy, so devices are not asked to restart
    if ("$($cmbAppCtlMode.SelectedItem.Tag)") {
        @{ Suffix = 'appLockerApplicationControl'; Setting = 'App locker application control'; ValueJson = '"' + "$($cmbAppCtlMode.SelectedItem.Tag)" + '"'
           Text = ("$($cmbAppCtlMode.SelectedItem.Content)" -replace '\s*\(.*\)$', ''); Why = 'Only Windows components and Store apps (and, with Smartlocker, reputable apps) are trusted. Audit mode logs what would be blocked. Devices ask for a restart when this setting arrives.'; Required = $true }
    }
    if ($chkAppCtlSmartScreen.IsChecked) {
        @{ Suffix = 'smartScreenEnableInShell'; Setting = 'Turn on Windows SmartScreen'; ValueJson = 'true'; Text = 'Yes'; Why = 'Checks downloaded files and apps against Microsoft reputation data.' }
    }
    if ($chkAppCtlBlockOverride.IsChecked) {
        @{ Suffix = 'smartScreenBlockOverrideForFiles'; Setting = 'Block users from ignoring SmartScreen warnings'; ValueJson = 'true'; Text = 'Yes'; Why = 'Users cannot run a file that SmartScreen warned about.' }
    }
}

# The settings of an older-format template, as objects with definitionId and '@odata.type' (the instance type
# createInstance expects). templates/{id}/settings is documented but Graph does not route it in every tenant
# ("No method match route template"), so the template's categories are used instead.
Function Get-AppControlOfferedSettings {
    param([string]$TemplateId)
    try { return @(Get-IntuneGraphPaged "deviceManagement/templates/$TemplateId/settings") } catch { }
    $categories = @(Get-IntuneGraphPaged "deviceManagement/templates/$TemplateId/categories")
    if ($categories.Count -eq 0) { throw "Intune returned no setting categories for the 'Application control' template." }
    $offered = @()
    foreach ($category in $categories) {
        $recommended = $null
        try { $recommended = @(Get-IntuneGraphPaged "deviceManagement/templates/$TemplateId/categories/$($category.id)/recommendedSettings") } catch { }
        if ($recommended) { $offered += $recommended; continue }
        # last route: the definitions; the instance type follows from the value type of the definition
        foreach ($definition in @(Get-IntuneGraphPaged "deviceManagement/templates/$TemplateId/categories/$($category.id)/settingDefinitions")) {
            $type = switch ("$($definition.valueType)") {
                'boolean'    { '#microsoft.graph.deviceManagementBooleanSettingInstance' }
                'integer'    { '#microsoft.graph.deviceManagementIntegerSettingInstance' }
                'string'     { '#microsoft.graph.deviceManagementStringSettingInstance' }
                'collection' { '#microsoft.graph.deviceManagementCollectionSettingInstance' }
                default      { '#microsoft.graph.deviceManagementComplexSettingInstance' }
            }
            $offered += [PSCustomObject]@{ definitionId = $definition.id; '@odata.type' = $type }
        }
    }
    return $offered
}

# Finds the 'Application control' template in the tenant and matches the wanted settings with the ones it offers
Function Resolve-AppControlRows {
    param($Rows)
    $template = @(Get-IntuneGraphPaged 'deviceManagement/templates' | Where-Object { $_.displayName -eq 'Application control' -and -not $_.isDeprecated })[0]
    if (-not $template) { throw "The 'Application control' template was not found in this tenant." }
    $offered = @(Get-AppControlOfferedSettings $template.id)
    foreach ($wanted in $Rows) {
        $row = $wanted.Clone()
        $match = @($offered | Where-Object { $_.definitionId -like "*_$($row.Suffix)" })[0]
        $row.TemplateId = $template.id
        if ($match) { $row.Status = 'OK'; $row.DefinitionId = $match.definitionId; $row.Type = $match.'@odata.type' }
        else { $row.Status = 'Skipped: not in the Intune template' }
        [PSCustomObject]$row
    }
}

$btnAppCtlPreview.Add_Click({
    try {
        $rows = @(Get-AppControlRows)
        if ($rows.Count -eq 0) { throw 'Nothing to configure: Application control is Not configured and both SmartScreen options are off.' }
        if ($script:Graph) {
            Set-Busy $true 'Comparing the baseline with the Intune template...'
            $resolved = @(Resolve-AppControlRows $rows)
            Set-Busy $false
            $subtitle = "$(@($resolved | Where-Object { $_.Status -eq 'OK' }).Count) of $($resolved.Count) settings will be written."
        } else {
            $resolved = @($rows | ForEach-Object { $row = $_.Clone(); $row.Status = 'Not checked yet: sign in to compare with Intune'; [PSCustomObject]$row })
            $subtitle = 'Planned settings. Sign in on the Graph Sign-in page to compare them with the Intune template.'
        }
        Show-IntuneGridWindow -Title 'Application Control Policy' -Subtitle $subtitle -Rows @($resolved | Select-Object Setting, @{ Name = 'Value'; Expression = { $_.Text } }, Status, Why)
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Application Control Policy', 'OK', 'Error')
    }
})

$btnAppCtlCreate.Add_Click({
    Invoke-IntunePolicyCreation -Name $txtAppCtlName.Text.Trim() -ProfileName 'Application control' -LegacyTemplate -Build {
        $wanted = @(Get-AppControlRows)
        if ($wanted.Count -eq 0) { throw 'Nothing to configure: Application control is Not configured and both SmartScreen options are off. Nothing was created.' }
        $resolved = @(Resolve-AppControlRows $wanted)
        $usable   = @($resolved | Where-Object { $_.Status -eq 'OK' })
        if ($usable.Count -eq 0) { throw 'None of the chosen settings is offered by the Intune template. Nothing was created.' }
        $missing  = @($resolved | Where-Object { $_.Status -ne 'OK' })
        if (@($missing | Where-Object { $_.Required }).Count) { throw "The policy cannot be created: Intune's template does not offer '$(@($missing | Where-Object { $_.Required })[0].Setting)'. Nothing was created." }
        @{
            Path    = "deviceManagement/templates/$($resolved[0].TemplateId)/createInstance"
            Count   = $usable.Count
            Skipped = @($missing | ForEach-Object { $_.Setting })
            Body    = [ordered]@{
                displayName     = $txtAppCtlName.Text.Trim()
                description     = 'Application control baseline, created with Defender Configurator.'
                roleScopeTagIds = @('0')
                settingsDelta   = @($usable | ForEach-Object { [ordered]@{ '@odata.type' = $_.Type; definitionId = $_.DefinitionId; valueJson = $_.ValueJson } })
            }
        }
    }
})

# ==================== INTUNE: FORGOTTEN DEFENDER SETTINGS (settings catalog) ====================
# Defender CSP settings (./Device/Vendor/MSFT/Defender/Configuration/...) that the Endpoint security antivirus
# profile does not show. Settings catalog id: device_vendor_msft_defender_configuration_<key>, option id: <id>_<value>.
# The definitions are read from Intune before anything is created: a setting or value that Intune does not list is skipped.
# Default = the value proposed on the page.
$script:ForgottenMarker   = 'Forgotten Defender settings'    # in the description: lets the Documentation page find the policy
$script:ForgottenSettings = @(
    @{ Key = 'enablefilehashcomputation'; Name = 'Enable File Hash Computation'; Default = 1
       Options = @(@{ Value = 1; Text = 'Enable' }, @{ Value = 0; Text = 'Disable' })
       Why = 'Defender computes the hash of the files it scans. Needed for file indicators (allow or block by hash) to work reliably. Small extra CPU load. Windows 10 1903 and later.' }
    @{ Key = 'allowswitchtoasyncinspection'; Name = 'Allow Switch To Async Inspection'; Default = 0
       Options = @(@{ Value = 0; Text = 'Not allowed (always inspect in real time)' }, @{ Value = 1; Text = 'Allow switching to asynchronous inspection' })
       Why = 'Lets network protection switch from real-time to asynchronous inspection to improve performance. Not allowed = every connection is inspected before it continues.' }
    @{ Key = 'enableconvertwarntoblock'; Name = 'Enable Convert Warn To Block'; Default = 1
       Options = @(@{ Value = 1; Text = 'Warn verdicts are converted to block' }, @{ Value = 0; Text = 'Warn verdicts are not converted to block' })
       Why = 'Network protection blocks connections that would otherwise only show a warning the user can click through.' }
    @{ Key = 'oobeenablertpandsigupdate'; Name = 'Oobe Enable Rtp And Sig Update'; Default = 1
       Options = @(@{ Value = 1; Text = 'Enabled during the out-of-box experience (OOBE)' }, @{ Value = 0; Text = 'Not enabled during OOBE' })
       Why = 'Real-time protection and security intelligence updates are already active during Windows setup (Autopilot), before the user signs in.' }
    @{ Key = 'hideexclusionsfromlocaladmins'; Name = 'Hide Exclusions From Local Admins'; Default = 1
       Options = @(@{ Value = 1; Text = 'Local admins cannot see the exclusions' }, @{ Value = 0; Text = 'Local admins can see the exclusions' })
       Why = 'Attackers with local admin rights cannot read the exclusion list (Windows Security app and PowerShell) to hide malware in an excluded path. Also hides them from local users.' }
    @{ Key = 'hideexclusionsfromlocalusers'; Name = 'Hide Exclusions From Local Users'; Default = 1
       Options = @(@{ Value = 1; Text = 'Local users cannot see the exclusions' }, @{ Value = 0; Text = 'Local users can see the exclusions' })
       Why = 'Standard users cannot read the exclusion list.' }
    @{ Key = 'quickscanincludeexclusions'; Name = 'Quick Scan Include Exclusions'; Default = 1
       Options = @(@{ Value = 1; Text = 'Scan contextually excluded files during quick scans' }, @{ Value = 0; Text = 'Do not scan excluded files during quick scans' })
       Why = 'Files and folders excluded from real-time protection by contextual exclusions are still checked by the (daily) quick scan.' }
    @{ Key = 'inteltdtenabled'; Name = 'Intel TDT Enabled'; Default = 1
       Options = @(@{ Value = 1; Text = 'Intel TDT integration on' }, @{ Value = 0; Text = 'Default: controlled by security intelligence updates' }, @{ Value = 2; Text = 'Intel TDT integration off' })
       Why = 'Intel Threat Detection Technology helps detect ransomware and crypto-mining with the CPU. Only has effect on supported Intel processors. Microsoft marks this policy as deprecated.' }
)
$script:ForgottenRows = @{}    # Key -> @{ Check; Combo }

Function Update-ForgottenState {
    $selected = @($script:ForgottenSettings | Where-Object { $script:ForgottenRows[$_.Key].Check.IsChecked }).Count
    foreach ($setting in $script:ForgottenSettings) { $row = $script:ForgottenRows[$setting.Key]; if ($row) { $row.Combo.IsEnabled = [bool]$row.Check.IsChecked } }
    $txtForgottenCount.Text = "$selected of $($script:ForgottenSettings.Count) settings selected. The others stay Not configured."
}

# One row per setting: a check box with the name, the value list, and the reason underneath
$rowNumber = 0
foreach ($setting in $script:ForgottenSettings) {
    foreach ($i in 0, 1) { $gridForgottenSettings.RowDefinitions.Add((New-Object System.Windows.Controls.RowDefinition -Property @{ Height = [System.Windows.GridLength]::Auto })) }
    $check = New-Object System.Windows.Controls.CheckBox -Property @{ Content = $setting.Name; IsChecked = $true; Margin = (New-Object System.Windows.Thickness(0, 10, 0, 0)); FontFamily = 'Segoe UI'; FontWeight = [System.Windows.FontWeights]::SemiBold; VerticalAlignment = 'Center' }
    $combo = New-Object System.Windows.Controls.ComboBox -Property @{ Margin = (New-Object System.Windows.Thickness(0, 6, 0, 0)); FontFamily = 'Segoe UI' }
    foreach ($option in $setting.Options) { [void]$combo.Items.Add((New-Object System.Windows.Controls.ComboBoxItem -Property @{ Content = $option.Text; Tag = $option.Value })) }
    $combo.SelectedIndex = [array]::IndexOf(@($setting.Options | ForEach-Object { $_.Value }), $setting.Default)
    $why = New-Object System.Windows.Controls.TextBlock -Property @{ Text = $setting.Why; TextWrapping = 'Wrap'; Margin = (New-Object System.Windows.Thickness(22, 2, 0, 0)); FontFamily = 'Segoe UI'; FontSize = 11
                                                                     Foreground = (New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString('#6B7280'))) }
    [System.Windows.Controls.Grid]::SetRow($check, $rowNumber);     [System.Windows.Controls.Grid]::SetColumn($check, 0)
    [System.Windows.Controls.Grid]::SetRow($combo, $rowNumber);     [System.Windows.Controls.Grid]::SetColumn($combo, 1)
    [System.Windows.Controls.Grid]::SetRow($why, $rowNumber + 1);   [System.Windows.Controls.Grid]::SetColumn($why, 0); [System.Windows.Controls.Grid]::SetColumnSpan($why, 2)
    foreach ($element in $check, $combo, $why) { [void]$gridForgottenSettings.Children.Add($element) }
    $check.Add_Checked({ Update-ForgottenState }); $check.Add_Unchecked({ Update-ForgottenState })
    $script:ForgottenRows[$setting.Key] = @{ Check = $check; Combo = $combo }
    $rowNumber += 2
}
Update-ForgottenState
$btnForgottenSelectAll.Add_Click({ foreach ($row in $script:ForgottenRows.Values) { $row.Check.IsChecked = $true } })
$btnForgottenSelectNone.Add_Click({ foreach ($row in $script:ForgottenRows.Values) { $row.Check.IsChecked = $false } })
$btnForgottenGoToAuth.Add_Click({ Switch-Panel -PanelName "Auth" })

# The ticked settings with the chosen value
Function Get-ForgottenRows {
    foreach ($setting in $script:ForgottenSettings) {
        $row = $script:ForgottenRows[$setting.Key]
        if (-not $row.Check.IsChecked) { continue }
        $item = $row.Combo.SelectedItem
        @{ Id = "device_vendor_msft_defender_configuration_$($setting.Key)"; Value = [int]$item.Tag; Setting = $setting.Name; Text = "$($item.Content)"; Why = $setting.Why; Status = '' }
    }
}

# Checks every setting and value against Intune's own definition; names and value texts shown come from Intune
Function Resolve-ForgottenRows {
    param($Rows)
    foreach ($wanted in $Rows) {
        $row = $wanted.Clone()
        $row.Status = 'OK'
        $definition = $null
        try { $definition = Invoke-IntuneGraph -Path "deviceManagement/configurationSettings('$($row.Id)')" }
        catch {
            if ("$($_.Exception.Message)" -match '404|NotFound|not found|does not exist') { $row.Status = 'Skipped: not offered by Intune' }
            else { throw }
        }
        if ($definition) {
            if ($definition.displayName) { $row.Setting = "$($definition.displayName)" }
            $optionId = "$($row.Id)_$($row.Value)"
            $option = @($definition.options | Where-Object { $_.itemId -eq $optionId })[0]
            if ($option) { if ($option.displayName) { $row.Text = "$($option.displayName)" } }
            else { $row.Status = 'Skipped: this value is not offered by Intune' }
        }
        [PSCustomObject]$row
    }
}

Function New-ForgottenPolicyRequest {
    param([string]$Name, [string]$Description, $ResolvedRows)
    $usable  = @($ResolvedRows | Where-Object { $_.Status -eq 'OK' })
    $missing = @($ResolvedRows | Where-Object { $_.Status -ne 'OK' })
    if ($usable.Count -eq 0) { throw 'None of the selected settings is offered by Intune. Nothing was created.' }
    $settings = @($usable | ForEach-Object {
        [ordered]@{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = $_.Id
            choiceSettingValue  = [ordered]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'; value = "$($_.Id)_$($_.Value)"; children = @() }
        }
    })
    # the marker in the description lets the Documentation page recognise the policy
    if ($Description -notmatch [regex]::Escape($script:ForgottenMarker)) { $Description = ("$Description [$($script:ForgottenMarker)]").Trim() }
    return @{
        Path    = 'deviceManagement/configurationPolicies'
        Count   = $usable.Count
        Skipped = @($missing | ForEach-Object { "$($_.Setting) ($($_.Status -replace '^Skipped: ', ''))" })
        Body    = (New-IntuneCatalogPolicyBody -Name $Name -Description $Description -TemplateId '' -Settings $settings -Technologies 'mdm')
    }
}

$btnForgottenPreview.Add_Click({
    try {
        $rows = @(Get-ForgottenRows)
        if ($rows.Count -eq 0) { throw 'Select at least one setting.' }
        if ($script:Graph) {
            Set-Busy $true 'Checking the settings against Intune...'
            $resolved = @(Resolve-ForgottenRows $rows)
            Set-Busy $false
            $subtitle = "$(@($resolved | Where-Object { $_.Status -eq 'OK' }).Count) of $($resolved.Count) settings will be written. Settings that are not selected stay Not configured."
        } else {
            $resolved = @($rows | ForEach-Object { $row = $_.Clone(); $row.Status = 'Not checked yet: sign in to compare with Intune'; [PSCustomObject]$row })
            $subtitle = 'Planned settings. Sign in on the Graph Sign-in page to check them against Intune.'
        }
        Show-IntuneGridWindow -Title 'Forgotten Defender Settings' -Subtitle $subtitle -Rows @($resolved | Select-Object Setting, @{ Name = 'Value'; Expression = { $_.Text } }, Status, Why)
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Forgotten Defender Settings', 'OK', 'Error')
    }
})

$btnForgottenCreate.Add_Click({
    $name = $txtForgottenName.Text.Trim()
    Invoke-IntunePolicyCreation -Name $name -ProfileName 'Forgotten Defender settings' `
        -NamesQuery { @(Get-IntuneGraphPaged 'deviceManagement/configurationPolicies?$select=id,name&$top=100' | ForEach-Object { $_.name }) } `
        -NextStep 'open Devices > Configuration in the Intune admin center, review the policy and assign it to a pilot group.' `
        -Build {
            $rows = @(Get-ForgottenRows)
            if ($rows.Count -eq 0) { throw 'Select at least one setting. Nothing was created.' }
            New-ForgottenPolicyRequest -Name $name -Description $txtForgottenDescription.Text.Trim() -ResolvedRows @(Resolve-ForgottenRows $rows)
        }
})

# ---------- Existing attack surface reduction policies ----------
$btnAsrListPolicies.Add_Click({
    try {
        Set-Busy $true 'Reading the attack surface reduction policies from Intune...'
        $rows = @(Get-IntunePoliciesByFamily 'endpointSecurityAttackSurfaceReduction' | ForEach-Object {
            [PSCustomObject]@{ Name = $_.name; Profile = $_.templateReference.templateDisplayName; Settings = $_.settingCount; Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); LastModified = "$($_.lastModifiedDateTime)"; Id = $_.id }
        })
        # Application control policies live in the older template format; a problem there must not hide the list above
        try {
            $appControl = @(Get-IntuneGraphPaged 'deviceManagement/templates' | Where-Object { $_.displayName -eq 'Application control' } | ForEach-Object { $_.id })
            $rows += @(Get-IntuneGraphPaged 'deviceManagement/intents' | Where-Object { $appControl -contains $_.templateId } | ForEach-Object {
                [PSCustomObject]@{ Name = $_.displayName; Profile = 'Application control'; Settings = ''; Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); LastModified = "$($_.lastModifiedDateTime)"; Id = $_.id }
            })
        } catch { }
        Set-Busy $false
        if ($rows.Count -eq 0) { [System.Windows.MessageBox]::Show('There are no attack surface reduction policies in this tenant yet.', 'Intune Attack Surface Reduction Policies', 'OK', 'Information'); return }
        Show-IntuneGridWindow -Title 'Intune Attack Surface Reduction Policies' -Subtitle "$($rows.Count) attack surface reduction policies in the tenant." -Rows @($rows | Sort-Object Name)
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Intune Attack Surface Reduction Policies', 'OK', 'Error')
    }
})

# ==================== INTUNE: POLICY DOCUMENTATION ====================
# Reads endpoint security policies from Intune and writes one self-contained HTML document. Read-only.
$btnDocsGoToAuth.Add_Click({ Switch-Panel -PanelName "Auth" })
$txtDocsFolder.Text = [Environment]::GetFolderPath('MyDocuments')
$script:DocsGroupNames  = @{}
$script:DocsGroupLookup = $true    # switched off after the first refusal, so a missing permission costs one request only

Function ConvertTo-HtmlText { param($Text) return [System.Net.WebUtility]::HtmlEncode("$Text") }

Function Format-IntuneDate {
    param($Value)
    if (-not $Value) { return '' }
    try { return ([datetime]$Value).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { return "$Value" }
}

# 'endpointSecurityAttackSurfaceReduction' -> 'Attack Surface Reduction'
Function Get-IntuneAreaName {
    param([string]$Family)
    $name = $Family -replace '^endpointSecurity', ''
    if (-not $name) { return 'Endpoint security' }
    return ([regex]::Replace($name, '(?<=[a-z])(?=[A-Z])', ' '))
}

# 'deviceConfiguration--windows10EndpointProtectionConfiguration_smartScreenEnableInShell' -> 'Smart Screen Enable In Shell'
Function Get-IntuneReadableId {
    param([string]$Id)
    $last = ($Id -split '_')[-1]
    $text = [regex]::Replace($last, '(?<=[a-z0-9])(?=[A-Z])', ' ')
    if ($text.Length -gt 0) { $text = $text.Substring(0, 1).ToUpper() + $text.Substring(1) }
    return $text
}

# The endpoint security policies of the tenant: settings catalog based ones plus 'Application control' (older format)
Function Get-IntuneDocumentablePolicies {
    $all = @(Get-IntuneGraphPaged 'deviceManagement/configurationPolicies?$top=100')
    $policies = @($all | Where-Object { "$($_.templateReference.templateFamily)" -like 'endpointSecurity*' } | ForEach-Object {
        [PSCustomObject]@{
            Name = $_.name; Area = (Get-IntuneAreaName $_.templateReference.templateFamily); Profile = "$($_.templateReference.templateDisplayName)"
            Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); Modified = (Format-IntuneDate $_.lastModifiedDateTime); Kind = 'Catalog'; Id = $_.id; Raw = $_
        }
    })
    # settings catalog policies made on the 'Forgotten Settings' page (recognised by the marker in their description)
    $policies += @($all | Where-Object { -not "$($_.templateReference.templateId)" -and "$($_.description)" -like "*$($script:ForgottenMarker)*" } | ForEach-Object {
        [PSCustomObject]@{
            Name = $_.name; Area = 'Defender AV'; Profile = 'Forgotten settings (settings catalog)'
            Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); Modified = (Format-IntuneDate $_.lastModifiedDateTime); Kind = 'Catalog'; Id = $_.id; Raw = $_
        }
    })
    try {
        $templates = @{}
        foreach ($template in @(Get-IntuneGraphPaged 'deviceManagement/templates')) { $templates[$template.id] = $template }
        $policies += @(Get-IntuneGraphPaged 'deviceManagement/intents' | Where-Object { $templates["$($_.templateId)"] -and $templates["$($_.templateId)"].displayName -eq 'Application control' } | ForEach-Object {
            [PSCustomObject]@{
                Name = $_.displayName; Area = 'Attack Surface Reduction'; Profile = 'Application control'
                Assigned = $(if ($_.isAssigned) { 'Yes' } else { 'No' }); Modified = (Format-IntuneDate $_.lastModifiedDateTime); Kind = 'Intent'; Id = $_.id; Raw = $_
            }
        })
    } catch { }    # the older template format is optional; the settings catalog policies are still listed
    return @($policies | Sort-Object Area, Profile, Name)
}

# One configured setting (and everything nested in it) as flat rows: Level, Setting, Value, Description
Function Get-IntuneSettingRows {
    param($Instance, [hashtable]$Definitions, [int]$Level = 0)
    if (-not $Instance) { return }
    $definition  = $Definitions["$($Instance.settingDefinitionId)"]
    $name        = if ($definition -and $definition.displayName) { $definition.displayName } else { Get-IntuneReadableId "$($Instance.settingDefinitionId)" }
    $description = if ($definition) { "$($definition.description)" } else { '' }
    $optionName  = {
        param($value)
        $option = if ($definition) { @($definition.options | Where-Object { $_.itemId -eq $value })[0] } else { $null }
        if ($option -and $option.displayName) { $option.displayName } else { (Get-IntuneReadableId "$value") }
    }
    $row = { param($value) [PSCustomObject]@{ Level = $Level; Setting = $name; Value = $value; Description = $description } }

    switch -Wildcard ("$($Instance.'@odata.type')") {
        '*ChoiceSettingInstance' {
            & $row (& $optionName $Instance.choiceSettingValue.value)
            foreach ($child in @($Instance.choiceSettingValue.children)) { Get-IntuneSettingRows $child $Definitions ($Level + 1) }
        }
        '*ChoiceSettingCollectionInstance' {
            & $row ((@($Instance.choiceSettingCollectionValue) | ForEach-Object { & $optionName $_.value }) -join "`n")
            foreach ($item in @($Instance.choiceSettingCollectionValue)) { foreach ($child in @($item.children)) { Get-IntuneSettingRows $child $Definitions ($Level + 1) } }
        }
        '*SimpleSettingInstance' {
            $simple = $Instance.simpleSettingValue
            if ("$($simple.'@odata.type')" -like '*SecretSettingValue') { & $row '(secret value, not shown)' } else { & $row "$($simple.value)" }
        }
        '*SimpleSettingCollectionInstance' {
            & $row ((@($Instance.simpleSettingCollectionValue) | ForEach-Object { "$($_.value)" }) -join "`n")
        }
        '*GroupSettingCollectionInstance' {
            $groups = @($Instance.groupSettingCollectionValue)
            & $row $(if ($groups.Count -eq 1) { '' } else { "$($groups.Count) entries" })
            $number = 0
            foreach ($group in $groups) {
                $number++
                $childLevel = $Level + 1
                if ($groups.Count -gt 1) { [PSCustomObject]@{ Level = $childLevel; Setting = "Entry $number"; Value = ''; Description = '' }; $childLevel++ }
                foreach ($child in @($group.children)) { Get-IntuneSettingRows $child $Definitions $childLevel }
            }
        }
        '*GroupSettingInstance' {
            & $row ''
            foreach ($child in @($Instance.groupSettingValue.children)) { Get-IntuneSettingRows $child $Definitions ($Level + 1) }
        }
        default { & $row '(this kind of setting cannot be shown)' }
    }
}

Function Get-IntuneGroupName {
    param([string]$GroupId)
    if ($script:DocsGroupNames.ContainsKey($GroupId)) { return $script:DocsGroupNames[$GroupId] }
    $name = $null
    if ($script:DocsGroupLookup) {
        try { $name = (Invoke-IntuneGraph -Path "https://graph.microsoft.com/v1.0/groups/$GroupId`?`$select=displayName").displayName }
        catch { $script:DocsGroupLookup = $false }    # usually: the sign-in has no permission to read groups
    }
    $script:DocsGroupNames[$GroupId] = $name
    return $name
}

Function ConvertTo-IntuneAssignmentRows {
    param($Assignments)
    foreach ($assignment in @($Assignments | Where-Object { $_ })) {
        $target = $assignment.target
        $type = "$($target.'@odata.type')"
        $kind = switch -Wildcard ($type) {
            '*exclusionGroupAssignmentTarget'    { 'Exclude group'; break }
            '*groupAssignmentTarget'             { 'Include group'; break }
            '*allDevicesAssignmentTarget'        { 'All devices'; break }
            '*allLicensedUsersAssignmentTarget'  { 'All users'; break }
            default                              { ($type -replace '^#microsoft\.graph\.', '') }
        }
        $targetText = ''
        if ($target.groupId) {
            $groupName = Get-IntuneGroupName "$($target.groupId)"
            $targetText = if ($groupName) { "$groupName ($($target.groupId))" } else { "Group ID $($target.groupId)" }
        }
        $filter = if ($target.deviceAndAppManagementAssignmentFilterId) { "$($target.deviceAndAppManagementAssignmentFilterType) filter $($target.deviceAndAppManagementAssignmentFilterId)" } else { '' }
        [PSCustomObject]@{ Type = $kind; Target = $targetText; Filter = $filter }
    }
}

# Everything the document needs to know about one policy. A policy that cannot be read is reported inside the document.
Function Get-IntunePolicyDocument {
    param($Item)
    $doc = [ordered]@{ Name = $Item.Name; Area = $Item.Area; Profile = $Item.Profile; Id = $Item.Id; Description = ''; Details = [ordered]@{}; Assignments = @(); Rows = @(); Error = '' }
    try {
        $raw = $Item.Raw
        $doc.Description = "$($raw.description)"
        if ($Item.Kind -eq 'Catalog') {
            $settings = @(Get-IntuneGraphPaged "deviceManagement/configurationPolicies('$($Item.Id)')/settings?`$expand=settingDefinitions&`$top=1000")
            $definitions = @{}
            foreach ($setting in $settings) { foreach ($definition in @($setting.settingDefinitions)) { if ($definition.id) { $definitions[$definition.id] = $definition } } }
            $doc.Rows = @($settings | ForEach-Object { Get-IntuneSettingRows $_.settingInstance $definitions 0 })
            $doc.Assignments = @(ConvertTo-IntuneAssignmentRows (Get-IntuneGraphPaged "deviceManagement/configurationPolicies('$($Item.Id)')/assignments"))
            $doc.Details['Platform']     = "$($raw.platforms)"
            $doc.Details['Technologies'] = "$($raw.technologies)"
            $doc.Details['Template']     = "$($raw.templateReference.templateDisplayName) $($raw.templateReference.templateDisplayVersion)".Trim()
            if (-not $doc.Details['Template']) { $doc.Details['Template'] = 'Settings catalog (no template)' }
        } else {
            $settings = @(Get-IntuneGraphPaged "deviceManagement/intents/$($Item.Id)/settings")
            $doc.Rows = @($settings | ForEach-Object {
                $value = "$($_.valueJson)"
                try { $parsed = $_.valueJson | ConvertFrom-Json; if ($null -ne $parsed -and $parsed -isnot [System.Management.Automation.PSCustomObject] -and $parsed -isnot [array]) { $value = "$parsed" } } catch { }
                if ($value -ne 'null' -and $value -ne '') { [PSCustomObject]@{ Level = 0; Setting = (Get-IntuneReadableId "$($_.definitionId)"); Value = (Get-IntuneReadableId $value); Description = '' } }
            })
            $doc.Assignments = @(ConvertTo-IntuneAssignmentRows (Get-IntuneGraphPaged "deviceManagement/intents/$($Item.Id)/assignments"))
            $doc.Details['Platform'] = 'windows10'
            $doc.Details['Template'] = 'Application control (older template format)'
        }
        $doc.Details['Scope tags']    = (@($raw.roleScopeTagIds) -join ', ')
        $doc.Details['Created']       = Format-IntuneDate $raw.createdDateTime
        $doc.Details['Last modified'] = Format-IntuneDate $raw.lastModifiedDateTime
        $doc.Details['Policy ID']     = "$($Item.Id)"
    }
    catch { $doc.Error = "$($_.Exception.Message)" }
    return [PSCustomObject]$doc
}

$script:DocsHtmlShell = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
  :root { --navy:#1B2A41; --blue:#0F6CBD; --ink:#111827; --muted:#5B6472; --line:#E1E4EA; --bg:#F3F4F6; --tint:#EEF2F7; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:"Segoe UI",Arial,sans-serif; font-size:14px; line-height:1.45; color:var(--ink); background:var(--bg); }
  header { background:var(--navy); color:#fff; padding:28px 40px; }
  header h1 { margin:0 0 6px; font-size:26px; font-weight:600; }
  header p { margin:0; color:#C9D4E3; }
  main { max-width:1180px; margin:0 auto; padding:24px 40px 60px; }
  .card { background:#fff; border:1px solid var(--line); border-bottom-width:2px; border-radius:8px; padding:20px 24px; margin-bottom:22px; }
  h2 { margin:0 0 4px; font-size:19px; font-weight:600; }
  h3 { margin:22px 0 8px; font-size:13px; font-weight:600; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }
  .sub { color:var(--muted); margin:0 0 6px; }
  .pill { display:inline-block; padding:1px 10px; border-radius:10px; font-size:12px; background:var(--tint); color:#24385A; margin-right:6px; }
  .pill.yes { background:#DFF6DD; color:#0E700E; } .pill.no { background:#FFF4CE; color:#8A5A00; }
  table { width:100%; border-collapse:collapse; }
  th { text-align:left; background:var(--tint); padding:7px 10px; font-size:12.5px; border-bottom:1px solid var(--line); }
  td { padding:7px 10px; border-bottom:1px solid #EEF0F3; vertical-align:top; overflow-wrap:anywhere; }
  tr:last-child td { border-bottom:none; }
  table.meta { width:auto; } table.meta td { border:none; padding:2px 18px 2px 0; } table.meta td:first-child { color:var(--muted); white-space:nowrap; }
  td.value { font-weight:600; white-space:pre-wrap; }
  td.desc { color:var(--muted); font-size:12.5px; }
  tr.group td { background:#FAFBFC; font-weight:600; }
  .l1 { padding-left:30px; } .l2 { padding-left:52px; } .l3 { padding-left:74px; } .l4 { padding-left:96px; }
  a { color:var(--blue); text-decoration:none; } a:hover { text-decoration:underline; }
  pre { margin:6px 0 0; padding:10px; background:#F8FAFC; border:1px solid var(--line); border-radius:6px; font:12px Consolas,monospace; white-space:pre-wrap; overflow-wrap:anywhere; max-height:420px; overflow:auto; font-weight:400; }
  details summary { cursor:pointer; color:var(--blue); font-weight:400; }
  .error { background:#FDE7E9; color:#B10E1C; padding:10px 12px; border-radius:6px; }
  .empty { color:var(--muted); font-style:italic; }
  #filter { width:100%; max-width:420px; padding:8px 12px; border:1px solid #C4CAD4; border-radius:6px; font:inherit; margin-bottom:18px; }
  .hidden { display:none; }
  footer { color:var(--muted); font-size:12px; text-align:center; padding:0 0 30px; }
  @media print {
    body { background:#fff; font-size:11px; } header { background:#fff; color:#000; padding:0 0 12px; border-bottom:2px solid #000; } header p { color:#333; }
    main { padding:12px 0; max-width:none; } .card { border:none; padding:0; page-break-inside:auto; } .policy { page-break-before:always; }
    #filter { display:none; } pre { max-height:none; } details > *:not(summary) { display:block; } tr { page-break-inside:avoid; }
  }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <p>__SUBTITLE__</p>
</header>
<main>
<input id="filter" type="search" placeholder="Filter settings, for example: cloud, scan, block" aria-label="Filter settings">
__BODY__
</main>
<footer>Created with Defender Configurator v__VERSION__ on __DATE__. This document shows the configuration at that moment.</footer>
<script>
  // Hides the setting rows that do not contain the typed text
  var box = document.getElementById('filter');
  box.addEventListener('input', function () {
    var text = box.value.toLowerCase();
    var rows = document.querySelectorAll('table.settings tbody tr');
    for (var i = 0; i < rows.length; i++) {
      rows[i].classList.toggle('hidden', text !== '' && rows[i].textContent.toLowerCase().indexOf(text) === -1);
    }
  });
</script>
</body>
</html>
'@

# Builds the HTML document from the policy documents (see Get-IntunePolicyDocument)
Function New-IntuneDocumentationHtml {
    param([string]$Title, $Documents, [string]$Tenant, [string]$Author, [bool]$IncludeDescriptions = $true)
    $h = { param($t) ConvertTo-HtmlText $t }
    $body = New-Object System.Text.StringBuilder

    # overview
    [void]$body.Append('<section class="card"><h2>Overview</h2><p class="sub">' + $Documents.Count + ' policies in this document</p><table><thead><tr><th>Policy</th><th>Area</th><th>Profile</th><th>Settings</th><th>Assigned</th></tr></thead><tbody>')
    $index = 0
    foreach ($doc in $Documents) {
        $index++
        $settingCount = @($doc.Rows | Where-Object { "$($_.Value)" -ne '' }).Count
        $assigned = if (@($doc.Assignments).Count) { '<span class="pill yes">Yes</span>' } else { '<span class="pill no">No</span>' }
        [void]$body.Append("<tr><td><a href=`"#policy$index`">$(& $h $doc.Name)</a></td><td>$(& $h $doc.Area)</td><td>$(& $h $doc.Profile)</td><td>$settingCount</td><td>$assigned</td></tr>")
    }
    [void]$body.Append('</tbody></table></section>')

    $index = 0
    foreach ($doc in $Documents) {
        $index++
        [void]$body.Append("<section class=`"card policy`" id=`"policy$index`"><h2>$(& $h $doc.Name)</h2>")
        [void]$body.Append("<p><span class=`"pill`">$(& $h $doc.Area)</span><span class=`"pill`">$(& $h $doc.Profile)</span></p>")
        if ($doc.Description) { [void]$body.Append("<p class=`"sub`">$(& $h $doc.Description)</p>") }
        if ($doc.Error) { [void]$body.Append("<p class=`"error`">This policy could not be read: $(& $h $doc.Error)</p></section>"); continue }

        [void]$body.Append('<h3>Details</h3><table class="meta"><tbody>')
        foreach ($key in $doc.Details.Keys) { if ("$($doc.Details[$key])" -ne '') { [void]$body.Append("<tr><td>$(& $h $key)</td><td>$(& $h $doc.Details[$key])</td></tr>") } }
        [void]$body.Append('</tbody></table>')

        [void]$body.Append('<h3>Assignments</h3>')
        if (@($doc.Assignments).Count) {
            [void]$body.Append('<table><thead><tr><th>Type</th><th>Target</th><th>Filter</th></tr></thead><tbody>')
            foreach ($assignment in $doc.Assignments) { [void]$body.Append("<tr><td>$(& $h $assignment.Type)</td><td>$(& $h $assignment.Target)</td><td>$(& $h $assignment.Filter)</td></tr>") }
            [void]$body.Append('</tbody></table>')
        } else { [void]$body.Append('<p class="empty">Not assigned. No device receives this policy.</p>') }

        [void]$body.Append('<h3>Settings</h3>')
        if (@($doc.Rows).Count) {
            $descriptionHeader = if ($IncludeDescriptions) { '<th style="width:42%">Description</th>' } else { '' }
            [void]$body.Append("<table class=`"settings`"><thead><tr><th style=`"width:34%`">Setting</th><th>Value</th>$descriptionHeader</tr></thead><tbody>")
            foreach ($row in $doc.Rows) {
                $value = "$($row.Value)"
                $valueHtml = if ($value.Length -gt 400) { "<details><summary>Show value ($($value.Length) characters)</summary><pre>$(& $h $value)</pre></details>" } else { & $h $value }
                $level = [Math]::Min([int]$row.Level, 4)
                $settingClass = if ($level -gt 0) { " class=`"l$level`"" } else { '' }
                $rowClass = if ($value -eq '') { ' class="group"' } else { '' }
                $descriptionCell = if ($IncludeDescriptions) { "<td class=`"desc`">$(& $h $row.Description)</td>" } else { '' }
                [void]$body.Append("<tr$rowClass><td$settingClass>$(& $h $row.Setting)</td><td class=`"value`">$valueHtml</td>$descriptionCell</tr>")
            }
            [void]$body.Append('</tbody></table>')
        } else { [void]$body.Append('<p class="empty">No settings are configured in this policy.</p>') }
        [void]$body.Append('</section>')
    }

    $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
    $subtitle = "Tenant $Tenant  |  created $now"
    if ($Author) { $subtitle += "  |  by $Author" }
    return $script:DocsHtmlShell.Replace('__TITLE__', (& $h $Title)).Replace('__SUBTITLE__', (& $h $subtitle)).Replace('__VERSION__', (& $h $ScriptVersion)).Replace('__DATE__', $now).Replace('__BODY__', $body.ToString())
}

Function Update-DocsSelectionState {
    $selected = @($dgDocsPolicies.SelectedItems).Count
    $total = @($dgDocsPolicies.ItemsSource).Count
    $btnDocsGenerate.IsEnabled = ($selected -gt 0)
    if ($total -gt 0) { $txtDocsCount.Text = "$selected of $total policies selected." }
}
$dgDocsPolicies.Add_SelectionChanged({ Update-DocsSelectionState })
$btnDocsSelectAll.Add_Click({ $dgDocsPolicies.SelectAll(); Update-DocsSelectionState })
$btnDocsSelectNone.Add_Click({ $dgDocsPolicies.UnselectAll(); Update-DocsSelectionState })

$btnDocsBrowse.Add_Click({
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = 'Folder for the documentation'
        if (Test-Path -LiteralPath $txtDocsFolder.Text.Trim()) { $dialog.SelectedPath = $txtDocsFolder.Text.Trim() }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $txtDocsFolder.Text = $dialog.SelectedPath }
    } catch { [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Policy Documentation', 'OK', 'Error') }
})

$btnDocsLoad.Add_Click({
    try {
        [void](Get-GraphAccessToken)
        Set-Busy $true 'Reading the endpoint security policies from Intune...'
        $policies = @(Get-IntuneDocumentablePolicies)
        Set-Busy $false
        $dgDocsPolicies.ItemsSource = $policies
        $txtDocsResult.Text = ''
        if ($policies.Count -eq 0) { $txtDocsCount.Text = 'There are no endpoint security policies in this tenant.'; $btnDocsGenerate.IsEnabled = $false }
        else { Update-DocsSelectionState }
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Policy Documentation', 'OK', 'Error')
    }
})

$btnDocsGenerate.Add_Click({
    try {
        $items = @($dgDocsPolicies.ItemsSource | Where-Object { $dgDocsPolicies.SelectedItems -contains $_ })    # in the order of the list
        if ($items.Count -eq 0) { throw 'Select at least one policy.' }
        $folder = $txtDocsFolder.Text.Trim().Trim('"')
        if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) { throw "The folder '$folder' does not exist." }
        $title = $txtDocsTitle.Text.Trim(); if (-not $title) { $title = 'Endpoint Security Policy Documentation' }
        [void](Get-GraphAccessToken)

        $documents = @()
        $number = 0
        foreach ($item in $items) {
            $number++
            Set-Busy $true "Reading policy $number of $($items.Count): $($item.Name)"
            $documents += Get-IntunePolicyDocument $item
        }
        Set-Busy $true 'Writing the document...'
        $claims = $script:Graph.Claims
        $tenant = if ($claims -and $claims.tid) { $claims.tid } else { $script:Graph.Tenant }
        $author = if ($claims) { @($claims.upn, $claims.preferred_username, $claims.app_displayname | Where-Object { $_ })[0] } else { '' }
        $html = New-IntuneDocumentationHtml -Title $title -Documents $documents -Tenant $tenant -Author $author -IncludeDescriptions ([bool]$chkDocsDescriptions.IsChecked)
        $path = Join-Path $folder ("Intune-EndpointSecurity-Documentation_$(Get-Date -Format 'yyyyMMdd_HHmmss').html")
        [IO.File]::WriteAllText($path, $html, (New-Object Text.UTF8Encoding($true)))
        Set-Busy $false

        $failed = @($documents | Where-Object { $_.Error }).Count
        $txtDocsResult.Text = "Saved: $path"
        $txtStatus.Text = "Documentation of $($documents.Count) policies saved."
        if ($failed) { [System.Windows.MessageBox]::Show("$failed of $($documents.Count) policies could not be read. The document says which ones and why.`n`n$path", 'Policy Documentation', 'OK', 'Warning') }
        if ($chkDocsOpen.IsChecked) { Start-Process $path }
    }
    catch {
        Set-Busy $false
        [System.Windows.MessageBox]::Show("$($_.Exception.Message)", 'Policy Documentation', 'OK', 'Error')
    }
})

$Form.Add_Closing({ $script:Closing = $true; $script:CancelRequested = $true })
$Form.Add_Closed({ $script:OrphanTimer.Stop(); Reset-Worker; Reset-ExoWorker })

# ==================== DEFENDER XDR UNIFIED RBAC (Microsoft Graph beta, roleManagement/defender) ====================
# Custom Defender roles and their assignments, through Microsoft's documented Graph beta API (permission
# RoleManagement.ReadWrite.Defender). Microsoft does not publish the full list of Defender permissions, so the templates
# use only the permission names from Microsoft's own Graph examples; a "recommended" permission is added only when the
# tenant reports it as available. Graph itself rejects a role with an unknown permission, so nothing half-made is left.
$script:RbacBase = 'roleManagement/defender'
$script:RbacDocumented = @(
    'microsoft.xdr/secops/rawdata/huntingschema/read'
    'microsoft.xdr/secops/securitydata/alerts/manage'
    'microsoft.xdr/secops/securitydata/response/manage'
    'microsoft.xdr/secops/securitydata/liveresponse-basic/manage'
    'microsoft.xdr/configuration/security/read'
    'microsoft.xdr/configuration/security/manage'
    'microsoft.xdr/securityposture/read'
    'microsoft.xdr/securityposture/posturemanagement/read'
    'microsoft.xdr/securityposture/posturemanagement/exceptionhandling/manage'
    'microsoft.xdr/securityposture/posturemanagement/remediate/manage'
    'microsoft.xdr/securityposture/posturemanagement/applicationhandling/manage'
)
$x = 'microsoft.xdr/'
$script:RbacTemplates = [ordered]@{
    'SOC analyst' = @{ Description = 'Investigates and handles alerts and incidents, takes response actions and uses advanced hunting.'
        Permissions = @("${x}secops/rawdata/huntingschema/read", "${x}secops/securitydata/alerts/manage", "${x}secops/securitydata/response/manage", "${x}securityposture/posturemanagement/read")
        Recommended = @("${x}secops/securitydata/read") }
    'SOC responder (with basic live response)' = @{ Description = 'SOC analyst who can also run basic live response commands on devices.'
        Permissions = @("${x}secops/rawdata/huntingschema/read", "${x}secops/securitydata/alerts/manage", "${x}secops/securitydata/response/manage", "${x}secops/securitydata/liveresponse-basic/manage", "${x}securityposture/posturemanagement/read")
        Recommended = @("${x}secops/securitydata/read") }
    'Security posture manager' = @{ Description = 'Reads the security posture and handles exceptions, remediation and applications.'
        Permissions = @("${x}securityposture/posturemanagement/read", "${x}securityposture/posturemanagement/exceptionhandling/manage", "${x}securityposture/posturemanagement/remediate/manage", "${x}securityposture/posturemanagement/applicationhandling/manage")
        Recommended = @() }
    'Security settings administrator' = @{ Description = 'Reads and manages the security settings of the Defender portal.'
        Permissions = @("${x}configuration/security/read", "${x}configuration/security/manage"); Recommended = @() }
    'Security posture reader' = @{ Description = 'Read-only access to the security posture.'
        Permissions = @("${x}securityposture/read"); Recommended = @() }
    'Empty (choose the permissions yourself)' = @{ Description = ''; Permissions = @(); Recommended = @() }
}
$script:RbacScopeNames = @{ '/' = 'All workloads'; Mde = 'Endpoint'; Mdo = 'Office 365'; Mdi = 'Identity'; Mda = 'Cloud Apps'; Mdc = 'Cloud'; SecureScoreExternal = 'Secure Score (external)' }
$script:RbacCatalog = [ordered]@{}           # permission name -> description ('' when unknown)
$script:RbacCatalogSource = 'documented'     # documented | tenant | tenant roles
$script:RbacRoles = @()                      # last read: rows for the grid
$script:RbacImport = $null
$script:RbacLastTemplate = $null

function Update-RbacConnection {
    if (-not $script:Graph) {
        $txtRbacConnection.Text = 'Not connected. Sign in on the Graph Sign-in page with the Defender RBAC option ticked.'
        $txtRbacConnection.Foreground = $script:StateColor['Bad']; return
    }
    $tenant = if ($script:Graph.Claims -and $script:Graph.Claims.tid) { $script:Graph.Claims.tid } else { $script:Graph.Tenant }
    $hasRbac = Test-GraphPermission $script:GraphRbacPermission
    $txtRbacConnection.Text = "Connected to tenant $tenant" + $(if ($hasRbac -eq $false) { "  |  the permission $($script:GraphRbacPermission) is missing: sign in again with the Defender RBAC option ticked (a service principal needs it as an application permission)" } else { '' })
    $txtRbacConnection.Foreground = if ($hasRbac -eq $false) { $script:StateColor['Warn'] } else { $script:StateColor['Good'] }
}

# The permission check boxes; ticked ones stay ticked
function Show-RbacPermissions {
    param([string[]]$Tick)
    $ticked = @(Get-RbacChecked) + @($Tick)
    $pnlRbacPermissions.Children.Clear()
    foreach ($name in ($script:RbacCatalog.Keys | Sort-Object)) {
        $description = $script:RbacCatalog[$name]
        $box = New-Object System.Windows.Controls.CheckBox -Property @{ Tag = $name; IsChecked = ($ticked -contains $name); Margin = (New-Object System.Windows.Thickness(0, 2, 0, 2)); FontFamily = 'Consolas'; FontSize = 12
            Content = $(if ($description) { "$name  -  $description" } else { $name }); ToolTip = $(if ($description) { $description } else { $name }) }
        [void]$pnlRbacPermissions.Children.Add($box)
    }
    $txtRbacPermissionSource.Text = switch ($script:RbacCatalogSource) {
        'tenant'       { "$($script:RbacCatalog.Count) permissions, as reported by this tenant." }
        'tenant roles' { "The tenant did not return its list of permissions, so these are the permissions from Microsoft's documentation and the ones the existing roles use ($($script:RbacCatalog.Count)). Graph rejects a permission that does not exist." }
        default        { "The permission names from Microsoft's documentation ($($script:RbacCatalog.Count)). Read the roles to load the list of this tenant." }
    }
}
function Get-RbacChecked { @($pnlRbacPermissions.Children | Where-Object { $_.IsChecked } | ForEach-Object { "$($_.Tag)" }) }

function Set-RbacCatalog {
    param([hashtable]$Entries, [string]$Source)
    $script:RbacCatalog = [ordered]@{}
    foreach ($name in ($Entries.Keys | Sort-Object)) { $script:RbacCatalog[$name] = $Entries[$name] }
    $script:RbacCatalogSource = $Source
    Show-RbacPermissions
}
$documented = @{}; foreach ($name in $script:RbacDocumented) { $documented[$name] = '' }
Set-RbacCatalog $documented 'documented'

# A template ticks its permissions; the recommended ones only when the tenant reports them
function Set-RbacTemplate {
    $name = "$($cmbRbacTemplate.SelectedItem)"
    $template = $script:RbacTemplates[$name]
    if (-not $template) { return }
    $previous = $(if ($script:RbacLastTemplate) { $script:RbacTemplates[$script:RbacLastTemplate] } else { $null })
    if (-not $txtRbacName.Text.Trim() -or ($script:RbacLastTemplate -and $txtRbacName.Text -eq $script:RbacLastTemplate)) { $txtRbacName.Text = $(if ($template.Permissions.Count) { $name } else { '' }) }
    if (-not $txtRbacDescription.Text.Trim() -or ($previous -and $txtRbacDescription.Text -eq $previous.Description)) { $txtRbacDescription.Text = $template.Description }
    $tick = @($template.Permissions) + @($template.Recommended | Where-Object { $script:RbacCatalogSource -eq 'tenant' -and $script:RbacCatalog.Contains($_) })
    foreach ($permission in $tick) { if (-not $script:RbacCatalog.Contains($permission) -and $script:RbacCatalogSource -ne 'tenant') { $script:RbacCatalog[$permission] = '' } }
    foreach ($box in $pnlRbacPermissions.Children) { $box.IsChecked = $false }
    Show-RbacPermissions -Tick $tick
    $script:RbacLastTemplate = $name
}
foreach ($name in $script:RbacTemplates.Keys) { [void]$cmbRbacTemplate.Items.Add($name) }
$cmbRbacTemplate.Add_SelectionChanged({ Set-RbacTemplate })
$cmbRbacTemplate.SelectedIndex = 0

$chkRbacScopeAll.Add_Checked({ $pnlRbacScopes.IsEnabled = $false })
$chkRbacScopeAll.Add_Unchecked({ $pnlRbacScopes.IsEnabled = $true })
$btnRbacGoToSignIn.Add_Click({ Switch-Panel 'Auth'; $chkGraphRbac.IsChecked = $true })

function Get-RbacScopes {
    if ($chkRbacScopeAll.IsChecked) { return @('/') }
    $scopes = @($pnlRbacScopes.Children | Where-Object { $_.IsChecked } | ForEach-Object { "$($_.Tag)" })
    if ($scopes.Count -eq 0) { throw 'Choose at least one workload for the assignment, or tick All workloads.' }
    return $scopes
}
function Get-RbacGroups {
    $groups = @("$($txtRbacGroups.Text)" -split '[,;\s]+' | Where-Object { $_ } | Select-Object -Unique)
    $bad = @($groups | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' })
    if ($bad.Count) { throw "Enter the groups as object IDs (GUIDs). Not valid: $($bad -join ', ')" }
    return $groups
}
function Format-RbacScopes { param($Scopes) (@($Scopes) | ForEach-Object { if ($script:RbacScopeNames.ContainsKey("$_")) { $script:RbacScopeNames["$_"] } else { "$_" } }) -join ', ' }
function Test-RbacName { param([string]$Name) if (-not $Name.Trim()) { throw 'Enter a name for the role.' }; if ($Name.Length -gt 100) { throw 'Use a role name of at most 100 characters.' } }

# Reads the permission list of the tenant; when Graph does not offer it, falls back to the documented names plus the ones in use
function Read-RbacCatalog {
    param($Roles)
    try {
        $actions = @(Get-IntuneGraphPaged "$($script:RbacBase)/resourceNamespaces/microsoft.xdr/resourceActions")
        if ($actions.Count) {
            $entries = @{}; foreach ($action in $actions) { if ($action.name) { $entries["$($action.name)"] = "$($action.description)" } }
            Set-RbacCatalog $entries 'tenant'; return
        }
    } catch { }
    $entries = @{}; foreach ($name in $script:RbacDocumented) { $entries[$name] = '' }
    foreach ($role in @($Roles)) { foreach ($permission in @($role.rolePermissions | ForEach-Object { $_.allowedResourceActions })) { if ($permission) { $entries["$permission"] = '' } } }
    Set-RbacCatalog $entries 'tenant roles'
}

function Read-RbacRoles {
    [void](Get-GraphAccessToken)
    Set-Busy $true 'Reading the Defender roles...'
    try {
        $definitions = @(Get-IntuneGraphPaged "$($script:RbacBase)/roleDefinitions")
        $assignments = @(Get-IntuneGraphPaged "$($script:RbacBase)/roleAssignments")
        Read-RbacCatalog $definitions
    } finally { Set-Busy $false }
    $script:RbacRoles = @(foreach ($role in $definitions) {
        $permissions = @($role.rolePermissions | ForEach-Object { $_.allowedResourceActions } | Where-Object { $_ })
        $mine = @($assignments | Where-Object { "$($_.roleDefinitionId)" -eq "$($role.id)" })
        $principals = @($mine | ForEach-Object { $_.principalIds } | Where-Object { $_ } | Select-Object -Unique)
        $names = @($principals | ForEach-Object { $groupName = Get-IntuneGroupName "$_"; if ($groupName) { $groupName } else { "$_" } })
        [PSCustomObject]@{
            Name = "$($role.displayName)"; Description = "$($role.description)"; Count = $permissions.Count
            AssignedTo = $(if ($names.Count) { $names -join ', ' } else { '(not assigned)' })
            Scope = (Format-RbacScopes @($mine | ForEach-Object { $_.appScopeIds } | Where-Object { $_ } | Select-Object -Unique))
            Tip = ($permissions -join "`n"); Id = "$($role.id)"; Permissions = $permissions; BuiltIn = [bool]$role.isBuiltIn
            Principals = $principals; Scopes = @($mine | ForEach-Object { $_.appScopeIds } | Where-Object { $_ } | Select-Object -Unique)
        }
    })
    $dgRbacRoles.ItemsSource = $script:RbacRoles
    $dgRbacRoles.Visibility = 'Visible'
    $btnRbacShowPermissions.IsEnabled = ($script:RbacRoles.Count -gt 0); $btnRbacExport.IsEnabled = ($script:RbacRoles.Count -gt 0)
    $txtRbacInfo.Text = "$($script:RbacRoles.Count) Defender role(s), $($assignments.Count) assignment(s). Read at $((Get-Date).ToString('HH:mm:ss'))."
    if ($script:RbacImport) { Show-RbacImport }
}

# Creates one role (and its assignment). Returns @{ Status; Message; Id; Differences }; never changes an existing role.
# Graph sometimes answers a Defender POST with a redirect to an http:// address. PowerShell rightly refuses to follow
# it (the token would travel unencrypted), but the object is usually created. Look for it over the normal https address.
function Test-InsecureRedirect { param($ErrorRecord) return ("$($ErrorRecord.Exception.Message)" -match 'insecure redirect') }
function Find-RbacCreated {
    param([string]$Collection, [scriptblock]$Match)
    foreach ($attempt in 1..4) {
        $found = @(Get-IntuneGraphPaged "$($script:RbacBase)/$Collection" | Where-Object $Match)
        if ($found.Count) { return $found[0] }
        if ($attempt -lt 4) { Start-Sleep -Seconds 2 }
    }
    return $null
}

function New-RbacRole {
    param([string]$Name, [string]$Description, [string[]]$Permissions, [string[]]$Groups, [string[]]$Scopes)
    $redirectNote = 'Graph answered with a redirect to an unencrypted (http) address, which is not followed; the result was checked over the normal Graph address instead.'
    $existing = @(Get-IntuneGraphPaged "$($script:RbacBase)/roleDefinitions" | Where-Object { "$($_.displayName)" -eq $Name })
    if ($existing.Count) { return @{ Status = 'Exists'; Message = "A role named '$Name' already exists; nothing was created." } }
    # Only the fields of Microsoft's Defender example: the Defender service cannot read the request when it contains
    # other fields (such as isEnabled) and then answers 'The roleDefinitionRequest field is required'
    $body = [ordered]@{ description = $Description; displayName = $Name; rolePermissions = @([ordered]@{ allowedResourceActions = @($Permissions) }) }
    $redirected = $false; $created = $null
    try { $created = Invoke-IntuneGraph -Method 'POST' -Path "$($script:RbacBase)/roleDefinitions" -Body $body }
    catch {
        $failure = $_
        if (-not (Test-InsecureRedirect $failure)) {
            $message = "The role could not be created: $($failure.Exception.Message)"
            if ($message -match 'roleDefinitionRequest') { $message += "`n`nThe Defender service could not read the request. This was sent:`n$($body | ConvertTo-Json -Depth 5 -Compress)" }
            return @{ Status = 'Failed'; Message = $message }
        }
        $created = Find-RbacCreated 'roleDefinitions' { "$($_.displayName)" -eq $Name }
        if (-not $created) { return @{ Status = 'Failed'; Message = "$redirectNote No role named '$Name' was found, so it was probably not created. Click Read Roles in a minute to check before you try again." } }
        $redirected = $true
    }
    $id = "$($created.id)"
    $result = @{ Status = 'Created'; Message = ''; Id = $id; Differences = @(); Notes = @() }
    if ($redirected) { $result.Notes += $redirectNote }
    try {
        $read = Invoke-IntuneGraph -Path "$($script:RbacBase)/roleDefinitions/$id"
        $now = @($read.rolePermissions | ForEach-Object { $_.allowedResourceActions } | Where-Object { $_ })
        $missing = @($Permissions | Where-Object { $now -notcontains $_ }); $extra = @($now | Where-Object { $Permissions -notcontains $_ })
        # The service converts older names to their current ones, for example
        # microsoft.xdr/configuration/security/read -> microsoft.xdr/configuration/security/core/read
        foreach ($old in @($missing)) {
            $parent = $old.Substring(0, $old.LastIndexOf('/') + 1); $leaf = $old.Substring($old.LastIndexOf('/'))
            $new = @($extra | Where-Object { $_.StartsWith($parent) -and $_.EndsWith($leaf) })
            if ($new.Count -eq 1) {
                $result.Notes += "the service stored $old under its current name $($new[0])"
                $missing = @($missing | Where-Object { $_ -ne $old }); $extra = @($extra | Where-Object { $_ -ne $new[0] })
            }
        }
        if ($missing.Count) { $result.Differences += "missing after creation: $($missing -join ', ')" }
        if ($extra.Count) { $result.Differences += "added by the service: $($extra -join ', ')" }
    } catch { $result.Differences += "the role could not be read back: $($_.Exception.Message)" }
    if (@($Groups).Count) {
        $assignment = [ordered]@{ '@odata.type' = '#microsoft.graph.unifiedRoleAssignmentMultiple'; displayName = "$Name assignment"; roleDefinitionId = $id; principalIds = @($Groups); appScopeIds = @($Scopes) }
        try { [void](Invoke-IntuneGraph -Method 'POST' -Path "$($script:RbacBase)/roleAssignments" -Body $assignment); $result.Assigned = $true }
        catch {
            $failure = $_
            if ((Test-InsecureRedirect $failure) -and (Find-RbacCreated 'roleAssignments' { "$($_.roleDefinitionId)" -eq $id })) {
                $result.Assigned = $true
                if (-not $redirected) { $result.Notes += $redirectNote }
                return $result
            }
            $message = "The role was created, but the assignment failed: $($failure.Exception.Message)"
            try { [void](Invoke-IntuneGraph -Method 'DELETE' -Path "$($script:RbacBase)/roleDefinitions/$id"); $message += ' The role was removed again, so nothing was left behind.' }
            catch { $message += " The role could not be removed again ($($_.Exception.Message)); remove it in the Defender portal (System > Permissions)." }
            return @{ Status = 'Failed'; Message = $message }
        }
    }
    return $result
}

function Format-RbacOutcome {
    param([string]$Name, $Outcome, [string[]]$Groups, [string[]]$Scopes)
    $line = switch ($Outcome.Status) {
        'Created' { "OK: role '$Name' created" + $(if ($Outcome.Assigned) { " and assigned to $(@($Groups).Count) group(s) for $(Format-RbacScopes $Scopes)." } else { ' (not assigned).' }) }
        'Exists'  { "Skipped: $($Outcome.Message)" }
        default   { "FAILED: '$Name'. $($Outcome.Message)" }
    }
    $differences = @($Outcome.Differences | Where-Object { $_ })
    if ($differences.Count) { $line += "`n    Read back: $($differences -join '; ')" }
    foreach ($note in @($Outcome.Notes | Where-Object { $_ })) { $line += "`n    Note: $note" }
    return $line
}

function Get-RbacRequest {
    $name = $txtRbacName.Text.Trim(); Test-RbacName $name
    $permissions = @(Get-RbacChecked)
    if ($permissions.Count -eq 0) { throw 'Tick at least one permission.' }
    $groups = @(Get-RbacGroups)
    $scopes = if ($groups.Count) { @(Get-RbacScopes) } else { @() }
    return @{ Name = $name; Description = $txtRbacDescription.Text.Trim(); Permissions = $permissions; Groups = $groups; Scopes = $scopes }
}

function Get-RbacTenantLines {
    $tenant = if ($script:Graph.Claims -and $script:Graph.Claims.tid) { $script:Graph.Claims.tid } else { $script:Graph.Tenant }
    $account = if ($script:Graph.Claims) { @($script:Graph.Claims.upn, $script:Graph.Claims.preferred_username, $script:Graph.Claims.app_displayname | Where-Object { $_ })[0] } else { '' }
    return @{ Tenant = $tenant; Text = "Tenant: $tenant`nSigned in as: $account" }
}

$btnRbacPreview.Add_Click({
    try {
        $request = Get-RbacRequest
        $rows = @([PSCustomObject]@{ Setting = 'Role name'; Value = $request.Name }, [PSCustomObject]@{ Setting = 'Description'; Value = $request.Description })
        $rows += @($request.Permissions | ForEach-Object { [PSCustomObject]@{ Setting = 'Permission'; Value = $_ } })
        $rows += [PSCustomObject]@{ Setting = 'Assigned to'; Value = $(if ($request.Groups.Count) { $request.Groups -join ', ' } else { '(not assigned)' }) }
        if ($request.Groups.Count) { $rows += [PSCustomObject]@{ Setting = 'Scope'; Value = (Format-RbacScopes $request.Scopes) } }
        Show-IntuneGridWindow -Title "Defender Role: $($request.Name)" -Subtitle "$($request.Permissions.Count) permission(s). Nothing is created until you click Create Role." -Rows $rows
    }
    catch { Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null }
})

$btnRbacCreate.Add_Click({
    try {
        $request = Get-RbacRequest
        [void](Get-GraphAccessToken)
        if ((Test-GraphPermission $script:GraphRbacPermission) -eq $false) { throw "The sign-in does not have the permission $($script:GraphRbacPermission). Sign in again on the Graph Sign-in page with the Defender RBAC option ticked." }
        $who = Get-RbacTenantLines
        $question = "Create this Defender role?`n`n$($who.Text)`n`nRole: $($request.Name)`nPermissions ($($request.Permissions.Count)):`n - " + ($request.Permissions -join "`n - ") +
            "`n`n" + $(if ($request.Groups.Count) { "Assign to $($request.Groups.Count) group(s) for: $(Format-RbacScopes $request.Scopes)" } else { 'Not assigned (you can assign it in the Defender portal later).' }) +
            (Get-TenantMismatchWarning $who.Tenant)
        if ((Show-Message $question 'Defender RBAC' 'Question' 'YesNo') -ne 'Yes') { return }
        Set-Busy $true "Creating the role '$($request.Name)'..."
        try { $outcome = New-RbacRole -Name $request.Name -Description $request.Description -Permissions $request.Permissions -Groups $request.Groups -Scopes $request.Scopes }
        finally { Set-Busy $false }
        $text = Format-RbacOutcome $request.Name $outcome $request.Groups $request.Scopes
        if ($outcome.Status -eq 'Created') { try { Read-RbacRoles } catch { } }
        $txtStatus.Text = "Defender role: $($outcome.Status)."
        Show-Message $text 'Defender RBAC' $(if ($outcome.Status -eq 'Created' -and -not @($outcome.Differences).Count) { 'Information' } else { 'Warning' }) | Out-Null
    }
    catch { if (-not $script:Closing) { Set-Busy $false; Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null } }
})

$btnRbacRead.Add_Click({
    try { Read-RbacRoles }
    catch { Set-Busy $false; Show-Message "The Defender roles could not be read:`n`n$($_.Exception.Message)`n`nThe sign-in needs the permission $($script:GraphRbacPermission) (or RoleManagement.Read.Defender to read only)." 'Defender RBAC' 'Error' | Out-Null }
})

$btnRbacShowPermissions.Add_Click({
    $role = $dgRbacRoles.SelectedItem
    if (-not $role) { Show-Message 'Select a role first.' 'Defender RBAC' | Out-Null; return }
    Show-IntuneGridWindow -Title "Permissions of '$($role.Name)'" -Subtitle "$($role.Count) permission(s). Assigned to: $($role.AssignedTo). Scope: $($role.Scope)." -Rows @($role.Permissions | ForEach-Object { [PSCustomObject]@{ Permission = $_; Description = "$($script:RbacCatalog[$_])" } })
})

$btnRbacWorkloads.Add_Click({
    try {
        $result = Invoke-PortalAction -Status 'Reading the unified RBAC status...' -Body @'
foreach ($w in @(Get-XdrConfigurationUnifiedRBACWorkload -Force -ErrorAction Stop | Where-Object { $_.Workload -ne 'CloudScopingActivationStatus' })) {
    [PSCustomObject]@{ Kind = 'RbacWorkload'; Workload = "$($w.Workload)"; Eligible = $w.IsWorkloadEligible; Provisioned = $w.IsWorkloadProvisioned; Urbac = $w.IsUrbacEnabled }
}
'@
        $rows = @($result.Output | Where-Object { $_.Kind -eq 'RbacWorkload' } | ForEach-Object {
            [PSCustomObject]@{ Workload = ([regex]::Replace($_.Workload, '(?<=[a-z])(?=[A-Z0-9])', ' ')); Eligible = $(if ($_.Eligible) { 'Yes' } else { 'No' }); Provisioned = $(if ($_.Provisioned) { 'Yes' } else { 'No' }); Urbac = $(if ($_.Urbac) { 'On' } else { 'Off' })
                Meaning = $(if ($_.Urbac) { 'Defender roles apply to this workload.' } elseif ($_.Provisioned) { 'The old permissions still apply. Turn unified RBAC on for this workload to use Defender roles.' } elseif ($_.Eligible) { 'Available, but not set up in this tenant yet.' } else { 'Not available in this tenant.' }) }
        })
        if ($rows.Count -eq 0) { throw 'Reading the status failed.' + $(if (@($result.Errors).Count) { "`n`nMessage:`n - " + (@($result.Errors | Select-Object -First 3) -join "`n - ") } else { '' }) }
        $dgRbacWorkloads.ItemsSource = $rows; $dgRbacWorkloads.Visibility = 'Visible'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null } }
})

# ---------- role files ----------
# { "type": "DefenderConfigurator.DefenderRoles", "version": 1,
#   "roles": [ { "name": "SOC analyst", "description": "...", "permissions": ["microsoft.xdr/..."] } ] }
function ConvertTo-RbacFile { param($Roles, [hashtable]$Extra = @{}) $file = [ordered]@{ type = 'DefenderConfigurator.DefenderRoles'; version = 1 }; foreach ($k in $Extra.Keys) { $file[$k] = $Extra[$k] }; $file.roles = @($Roles); return ($file | ConvertTo-Json -Depth 6) }

$btnRbacExport.Add_Click({
    try {
        $roles = @($dgRbacRoles.SelectedItems); if ($roles.Count -eq 0) { $roles = @($script:RbacRoles | Where-Object { -not $_.BuiltIn }) }
        if ($roles.Count -eq 0) { throw 'There are no custom roles to export.' }
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'Defender role files (*.json)|*.json'
        $dialog.FileName = "defender-roles-$((Get-RbacTenantLines).Tenant).json"
        if (-not $dialog.ShowDialog($Form)) { return }
        $entries = @($roles | ForEach-Object { [ordered]@{ name = $_.Name; description = $_.Description; permissions = @($_.Permissions); assignmentInSourceTenant = [ordered]@{ groups = @($_.Principals); scopes = @($_.Scopes) } } })
        [IO.File]::WriteAllText($dialog.FileName, (ConvertTo-RbacFile $entries @{ exportedFrom = (Get-RbacTenantLines).Tenant; exportedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm') }), (New-Object Text.UTF8Encoding($false)))
        $txtRbacInfo.Text = "$($roles.Count) role(s) exported to $($dialog.FileName)."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null }
})

$btnRbacImportExample.Add_Click({
    try {
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'Defender role files (*.json)|*.json'
        $dialog.FileName = 'defender-roles-example.json'
        if (-not $dialog.ShowDialog($Form)) { return }
        $entries = @($script:RbacTemplates.Keys | Where-Object { $script:RbacTemplates[$_].Permissions.Count } | ForEach-Object { [ordered]@{ name = $_; description = $script:RbacTemplates[$_].Description; permissions = @($script:RbacTemplates[$_].Permissions) } })
        [IO.File]::WriteAllText($dialog.FileName, (ConvertTo-RbacFile $entries @{ description = "Example roles. Change names, descriptions and permissions, then import the file on the Defender RBAC page. Permission names come from Microsoft's documentation; the page lists the permissions of the tenant after Read Roles." }), (New-Object Text.UTF8Encoding($false)))
        Show-Message "Example file saved:`n$($dialog.FileName)" 'Defender RBAC' | Out-Null
    }
    catch { Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null }
})

function Read-RbacFile {
    param([string]$Path)
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop } catch { throw "The file is not valid JSON: $($_.Exception.Message)" }
    if ($json -isnot [array] -and $json.PSObject.Properties['type'] -and "$($json.type)" -notlike 'DefenderConfigurator.DefenderRoles*') { throw "This is not a Defender role file (type '$($json.type)')." }
    $roles = if ($json -is [array]) { @($json) } elseif ($json.PSObject.Properties['roles']) { @($json.roles) } else { throw "The file has no 'roles' list." }
    if ($roles.Count -eq 0) { throw 'The file contains no roles.' }
    $items = New-Object System.Collections.ArrayList
    foreach ($entry in $roles) {
        $name = "$($entry.name)".Trim(); $problems = @()
        if (-not $name) { $problems += 'no name' } elseif ($name.Length -gt 100) { $problems += 'the name is longer than 100 characters' }
        $permissions = @($entry.permissions | Where-Object { $_ } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
        if ($permissions.Count -eq 0) { $problems += 'no permissions' }
        $bad = @($permissions | Where-Object { $_ -notmatch '^microsoft\.xdr/[a-z0-9/._-]+$' })
        if ($bad.Count) { $problems += "not a Defender permission name: $($bad -join ', ')" }
        if ($name -and @($items | Where-Object { $_.Name -eq $name }).Count) { $problems += 'listed twice in the file' }
        [void]$items.Add(@{ Name = $name; Description = "$($entry.description)"; Permissions = $permissions; Problem = ($problems -join '; '); Done = $false })
    }
    return $items
}

function Show-RbacImport {
    $existing = @($script:RbacRoles | ForEach-Object { $_.Name })
    $rows = @(foreach ($item in $script:RbacImport.Items) {
        $unknown = if ($script:RbacCatalogSource -eq 'tenant') { @($item.Permissions | Where-Object { -not $script:RbacCatalog.Contains($_) }) } else { @() }
        $status = if ($item.Problem) { "Cannot be imported: $($item.Problem)" }
                  elseif ($item.Done) { 'Imported now' }
                  elseif ($existing -contains $item.Name) { 'Already exists in this tenant: not imported' }
                  elseif ($unknown.Count) { "Cannot be imported: this tenant does not offer $($unknown -join ', ')" }
                  elseif ($script:RbacRoles.Count -or $script:RbacCatalogSource -ne 'documented') { 'Ready' }
                  else { 'Ready (click Read Roles to check against the tenant)' }
        [PSCustomObject]@{ Name = $item.Name; Count = $item.Permissions.Count; Status = $status; Item = $item }
    })
    $dgRbacImport.ItemsSource = $rows; $dgRbacImport.Visibility = 'Visible'
    $dgRbacImport.SelectAll()
    foreach ($row in @($rows | Where-Object { $_.Status -notlike 'Ready*' })) { [void]$dgRbacImport.SelectedItems.Remove($row) }
    $txtRbacImportInfo.Text = "$($rows.Count) role(s) in $([IO.Path]::GetFileName($script:RbacImport.Path)), $(@($rows | Where-Object { $_.Status -like 'Ready*' }).Count) can be imported."
    $btnRbacImport.IsEnabled = ($rows.Count -gt 0)
}

$btnRbacImportBrowse.Add_Click({
    try {
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Filter = 'Defender role files (*.json)|*.json|All files (*.*)|*.*'
        if (-not $dialog.ShowDialog($Form)) { return }
        $items = Read-RbacFile $dialog.FileName
        $script:RbacImport = @{ Path = $dialog.FileName; Items = $items }
        Show-RbacImport
    }
    catch { Show-Message "The file cannot be used:`n`n$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null }
})

$btnRbacImport.Add_Click({
    try {
        $selected = @($dgRbacImport.SelectedItems)
        if ($selected.Count -eq 0) { throw 'Select the roles to import.' }
        $blocked = @($selected | Where-Object { $_.Status -notlike 'Ready*' })
        if ($blocked.Count) { throw "These selected roles cannot be imported: $(@($blocked | ForEach-Object { $_.Name }) -join ', '). Deselect them first." }
        [void](Get-GraphAccessToken)
        if ((Test-GraphPermission $script:GraphRbacPermission) -eq $false) { throw "The sign-in does not have the permission $($script:GraphRbacPermission). Sign in again on the Graph Sign-in page with the Defender RBAC option ticked." }
        $groups = @(Get-RbacGroups); $scopes = if ($groups.Count) { @(Get-RbacScopes) } else { @() }
        $who = Get-RbacTenantLines
        $question = "Import $($selected.Count) role(s) into this tenant?`n`n$($who.Text)`n`n" + (($selected | ForEach-Object { " - $($_.Name) ($($_.Count) permissions)" }) -join "`n") +
            "`n`n" + $(if ($groups.Count) { "Assign each to $($groups.Count) group(s) for: $(Format-RbacScopes $scopes)" } else { 'Not assigned (the groups field above is empty).' }) + (Get-TenantMismatchWarning $who.Tenant)
        if ((Show-Message $question 'Defender RBAC' 'Question' 'YesNo') -ne 'Yes') { return }
        $lines = @(); $problems = 0
        foreach ($row in $selected) {
            Set-Busy $true "Creating the role '$($row.Name)'..."
            try { $outcome = New-RbacRole -Name $row.Item.Name -Description $row.Item.Description -Permissions $row.Item.Permissions -Groups $groups -Scopes $scopes }
            finally { Set-Busy $false }
            if ($outcome.Status -eq 'Created') { $row.Item.Done = $true }
            if ($outcome.Status -ne 'Created' -or @($outcome.Differences).Count) { $problems++ }
            $lines += Format-RbacOutcome $row.Item.Name $outcome $groups $scopes
        }
        try { Read-RbacRoles } catch { Show-RbacImport }
        Show-Message ($lines -join "`n") 'Defender RBAC' $(if ($problems) { 'Warning' } else { 'Information' }) | Out-Null
    }
    catch { if (-not $script:Closing) { Set-Busy $false; Show-Message "$($_.Exception.Message)" 'Defender RBAC' 'Error' | Out-Null } }
})
Update-RbacConnection

# ==================== BASELINES PER MENU ====================
# One JSON file per menu in the Blueprint folder next to the tool:
#   { "menu": "Identities", "name": "...", "version": "1.0", "description": "...",
#     "settings": [ { "area": "MdiFeatures", "name": "IsAutoWindowsAuditingEnabled", "value": true, "reason": "..." } ] }
# A blueprint holds only settings that fit any tenant; device groups, tags, accounts, IP ranges, RBAC roles, user tags and
# priority accounts stay on their own pages. The Blueprints page reads the tenant, compares and applies the ticked settings
# with the same requests as the menu's own pages: a confirmation, a fresh read right before the change, the tenant check
# in the same call as every read and write, and a read-back afterwards.
$script:BaselineFolder = Join-Path $PSScriptRoot 'Blueprint'
$script:BaselineMenus = [ordered]@{
    DefenderPortal        = @{ Title = 'Defender Portal';         File = 'DefenderPortal.json' }
    Endpoints             = @{ Title = 'Endpoints';               File = 'Endpoints.json' }
    Intune                = @{ Title = 'Intune';                  File = 'Intune.json' }
    Identities            = @{ Title = 'Identities';              File = 'Identities.json' }
    CloudApps             = @{ Title = 'Cloud Apps';              File = 'CloudApps.json' }
    EmailAndCollaboration = @{ Title = 'Email and Collaboration'; File = 'EmailAndCollaboration.json' }
}
$script:BlSessionNames = @{ Xdr = 'Defender Sign-in'; Exo = 'Exchange Sign-in'; Graph = 'Graph Sign-in' }
$script:BlSessionOrder = @('Xdr', 'Exo', 'Graph')

# Intune policies of the blueprint. Like the email policies: a missing policy is created (without an assignment), an existing
# policy with this name is compared but never changed. Options: the keys of the blueprint value, with their defaults.
$script:BlIntunePolicies = [ordered]@{
    DefenderAntivirus = @{
        PolicyName = 'Defender Antivirus - Baseline'; Family = 'endpointSecurityAntivirus'; TemplateId = '804339ad-1553-4478-a742-138fb5807418_1'
        Options = [ordered]@{
            NetworkProtection = @{ Default = 'Block'; Choices = @('Block', 'Audit'); Label = 'Network protection' }
            PotentiallyUnwantedApps = @{ Default = 'Block'; Choices = @('Block', 'Audit'); Label = 'PUA' }
            CloudBlockLevel = @{ Default = 'High'; Choices = @('High', 'HighPlus', 'ZeroTolerance'); Label = 'Cloud block level' }
            SampleSubmission = @{ Default = 'SendAll'; Choices = @('SendAll', 'SendSafe'); Label = 'Samples' }
            QuickScanTime = @{ Default = '12:00'; Pattern = '^([01]?\d|2[0-3]):([0-5]\d)$'; Hint = 'a time as HH:mm'; Label = 'Quick scan' }
            CpuLimit = @{ Default = 50; Min = 5; Max = 100; Label = 'CPU limit %' }
            IgnoreLocalAdminExclusions = @{ Default = $true; Bool = $true; Label = 'Ignore local admin exclusions' } } }
    AsrRules = @{
        PolicyName = 'ASR Rules - Baseline'; Family = 'endpointSecurityAttackSurfaceReduction'; TemplateId = 'e8c053d6-9f95-42b1-a7f1-ebfd71c67a4b_1'
        Options = [ordered]@{
            Mode = @{ Default = 'Standard'; Choices = @('Standard', 'Block', 'Audit'); Label = 'Rules' }
            ControlledFolderAccess = @{ Default = 'Audit'; Choices = @('Audit', 'Block', 'NotConfigured'); Label = 'Controlled folder access' } } }
}
# Forgotten Defender settings (settings catalog, no template): one option per setting of the Forgotten Settings page, named
# after the setting without spaces. true = the setting's value 1, false = 0; Intel TDT: On (1), Default (0), Off (2).
# NotConfigured leaves the setting out of the policy. Map: blueprint value -> Defender CSP value.
$blForgottenOptions = [ordered]@{}
foreach ($blForgotten in $script:ForgottenSettings) {
    $blMap = if (@($blForgotten.Options | ForEach-Object { $_.Value }) -contains 2) { [ordered]@{ On = 1; Default = 0; Off = 2; NotConfigured = $null } } else { [ordered]@{ 'true' = 1; 'false' = 0; NotConfigured = $null } }
    $blDefault = @($blMap.Keys | Where-Object { $null -ne $blMap[$_] -and $blMap[$_] -eq $blForgotten.Default })[0]
    $blForgottenOptions[($blForgotten.Name -replace '\s', '')] = @{ Default = $(if ($blDefault -in 'true', 'false') { $blDefault -eq 'true' } else { $blDefault }); Map = $blMap; Key = $blForgotten.Key; Label = $blForgotten.Name }
}
$script:BlIntunePolicies.ForgottenSettings = @{ PolicyName = 'Defender - Forgotten Settings'; Family = ''; TemplateId = ''; NeedOne = $true; Options = $blForgottenOptions }
# AI agent runtime protection: the template and its settings are read from Intune (see Get-AiAgentRows)
$script:BlIntunePolicies.AiAgentProtection = @{ PolicyName = 'AI Agent Runtime Protection - Baseline'; Family = ''; TemplateId = ''
    Options = [ordered]@{ Mode = @{ Default = 'Audit'; Choices = @('Audit', 'Block'); Label = 'Protection methods' } } }

# The Defender CSP value of a Map option for a blueprint value (true/false or a name); $null = not configured
function Get-BlMapValue($Option, $Value) {
    $key = if ($Value -is [bool]) { "$Value".ToLowerInvariant() } else { "$Value" }
    $hit = @($Option.Map.Keys | Where-Object { $_ -eq $key })[0]
    if ($hit) { return $Option.Map[$hit] }
    return $null
}
# blueprint name -> key of the email policy page whose Standard/Strict settings it uses
$script:BlPolicyPages = [ordered]@{ AntiPhishing = 'Phish'; AntiSpam = 'Spam'; AntiMalware = 'Malware'; SafeAttachments = 'SafeAttach'; SafeLinks = 'SafeLinks' }

# Areas: the settings a blueprint may contain, which menu they belong to and which sign-in reads and writes them.
# Type: Bool (true/false), Text (a name such as a quarantine policy) or Level (Standard/Strict: an email policy).
$script:BaselineAreas = [ordered]@{
    PreviewFeatures = @{ Menu = 'DefenderPortal'; Label = 'Preview features'; Session = 'Xdr'; Settings = [ordered]@{
        XdrAndMdi = @{ Label = 'Defender XDR and Defender for Identity'; Type = 'Bool' }
        Mde       = @{ Label = 'Defender for Endpoint'; Type = 'Bool' }
        Mda       = @{ Label = 'Defender for Cloud Apps'; Type = 'Bool' } } }
    AdvancedFeatures = @{ Menu = 'Endpoints'; Label = 'Advanced features'; Session = 'Xdr'; Settings = [ordered]@{} }
    MdeScope = @{ Menu = 'Endpoints'; Label = 'Enforcement scope'; Session = 'Xdr'; Settings = [ordered]@{
        Enabled           = @{ Label = 'Use MDE to enforce security configuration settings from Intune'; Type = 'Bool' }
        WindowsClient     = @{ Label = 'Enforcement scope: Windows Client devices'; Type = 'Choice'; Choices = @('Off', 'AllDevices', 'TaggedDevices') }
        WindowsServer     = @{ Label = 'Enforcement scope: Windows Server devices'; Type = 'Choice'; Choices = @('Off', 'AllDevices', 'TaggedDevices') }
        DomainControllers = @{ Label = 'Enforcement scope: Windows Server Domain Controller devices'; Type = 'Choice'; Choices = @('Off', 'TaggedDevices') }
        Linux             = @{ Label = 'Enforcement scope: Linux devices'; Type = 'Choice'; Choices = @('Off', 'AllDevices', 'TaggedDevices') }
        MacOS             = @{ Label = 'Enforcement scope: macOS devices'; Type = 'Choice'; Choices = @('Off', 'AllDevices', 'TaggedDevices') } } }
    IntunePolicies = @{ Menu = 'Intune'; Label = 'Endpoint security policies'; Session = 'Graph'; Settings = [ordered]@{
        DefenderAntivirus = @{ Label = "Defender Antivirus policy '$($script:BlIntunePolicies.DefenderAntivirus.PolicyName)'"; Type = 'IntunePolicy' }
        AsrRules          = @{ Label = "Attack surface reduction rules policy '$($script:BlIntunePolicies.AsrRules.PolicyName)'"; Type = 'IntunePolicy' }
        ForgottenSettings = @{ Label = "Forgotten Defender settings policy '$($script:BlIntunePolicies.ForgottenSettings.PolicyName)'"; Type = 'IntunePolicy' }
        AiAgentProtection = @{ Label = "AI agent runtime protection policy '$($script:BlIntunePolicies.AiAgentProtection.PolicyName)'"; Type = 'IntunePolicy' } } }
    MdiFeatures = @{ Menu = 'Identities'; Label = 'Advanced features'; Session = 'Xdr'; Settings = [ordered]@{
        IsAutoWindowsAuditingEnabled = @{ Label = 'Automatic Windows auditing configuration'; Type = 'Bool' }
        IsAutoActivationEnabled      = @{ Label = 'Automatic sensor v3.x activation'; Type = 'Bool' } } }
    MdiActionAccount = @{ Menu = 'Identities'; Label = 'Action account'; Session = 'Xdr'; Settings = [ordered]@{
        UseLocalSystem = @{ Label = 'Response actions use the Local System account of the sensor'; Type = 'Bool' } } }
    MdaSettings = @{ Menu = 'CloudApps'; Label = 'Settings'; Session = 'Xdr'; Settings = [ordered]@{
        FileMonitoring   = @{ Label = 'File monitoring'; Type = 'Bool' }
        EnforceAppAccess = @{ Label = 'Enforce app access (Defender for Endpoint)'; Type = 'Bool' }
        UserEnrichment   = @{ Label = 'User enrichment (Cloud Discovery)'; Type = 'Bool' }
        M365Components   = @{ Label = 'All Microsoft 365 app connector components on'; Type = 'Bool'; OnlyOn = $true }    # only switching on was recorded
        AzureConnector   = @{ Label = 'Microsoft Azure app connector enabled'; Type = 'Bool'; OnlyOn = $true } } }
    MdoPolicies = @{ Menu = 'EmailAndCollaboration'; Label = 'Threat policies'; Session = 'Exo'; Settings = [ordered]@{
        AntiPhishing    = @{ Label = "Anti-phishing policy '$($script:MdoPages.Phish.DefaultName)'"; Type = 'Level' }
        AntiSpam        = @{ Label = "Anti-spam policies '$($script:MdoPages.Spam.DefaultName)'"; Type = 'Level' }
        AntiMalware     = @{ Label = "Anti-malware policy '$($script:MdoPages.Malware.DefaultName)'"; Type = 'Level' }
        SafeAttachments = @{ Label = "Safe Attachments policy '$($script:MdoPages.SafeAttach.DefaultName)'"; Type = 'Level' }
        SafeLinks       = @{ Label = "Safe Links policy '$($script:MdoPages.SafeLinks.DefaultName)'"; Type = 'Level' } } }
    MdoTenant = @{ Menu = 'EmailAndCollaboration'; Label = 'Tenant settings'; Session = 'Exo'; Settings = [ordered]@{
        SafeAttachmentsForSpoTeamsOdb = @{ Label = 'Safe Attachments for SharePoint, OneDrive and Teams'; Type = 'Bool' }
        PriorityAccountProtection     = @{ Label = 'Priority account protection'; Type = 'Bool' } } }
    MdoTeams = @{ Menu = 'EmailAndCollaboration'; Label = 'Teams protection'; Session = 'Exo'; Settings = [ordered]@{
        ZapEnabled                       = @{ Label = 'Zero-hour auto purge (ZAP) for Teams'; Type = 'Bool' }
        MalwareQuarantineTag             = @{ Label = 'Quarantine policy for malware'; Type = 'Text' }
        HighConfidencePhishQuarantineTag = @{ Label = 'Quarantine policy for high confidence phishing'; Type = 'Text' } } }
    MdoReported = @{ Menu = 'EmailAndCollaboration'; Label = 'User reported settings'; Session = 'Exo'; Settings = [ordered]@{
        TeamsReporting = @{ Label = 'Users can report messages in Teams'; Type = 'Bool' } } }
    MdoAutomation = @{ Menu = 'EmailAndCollaboration'; Label = 'MDO automation'; Session = 'Xdr'; Settings = [ordered]@{
        EmailSimilarityClustersAutoRemediationEnabled = @{ Label = 'Remediate similar email message clusters automatically'; Type = 'Bool' }
        UrlSimilarityClustersAutoRemediationEnabled   = @{ Label = 'Remediate similar URL clusters automatically'; Type = 'Bool' }
        FileSimilarityClustersAutoRemediationEnabled  = @{ Label = 'Remediate similar file clusters automatically'; Type = 'Bool' } } }
}
foreach ($blName in $script:KnownSettings.AdvancedFeatures) { $script:BaselineAreas.AdvancedFeatures.Settings[$blName] = @{ Label = (Get-SettingDisplayName 'AdvancedFeatures' $blName); Type = 'Bool' } }

$script:BlFiles = @{}        # menu -> the file chosen for it in this session
$script:BlMenu = $null       # the menu shown
$script:BlPath = ''          # the file of that menu
$script:BlBaseline = $null   # the loaded blueprint
$script:BlState = $null      # what was last read from the tenant
$script:BlTable = $null
$script:BlLastApply = $null

function Resolve-BlMenu([string]$Text) {
    $wanted = ($Text -replace '[^A-Za-z]', '').ToLowerInvariant()
    if (-not $wanted) { return $null }
    foreach ($key in $script:BaselineMenus.Keys) {
        if ($wanted -eq $key.ToLowerInvariant() -or $wanted -eq ($script:BaselineMenus[$key].Title -replace '[^A-Za-z]', '').ToLowerInvariant()) { return $key }
    }
    return $null
}

# Reads and checks a menu blueprint. Throws with a message that names every problem found.
function Import-MenuBaseline {
    param([string]$Path, [string]$Menu)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The blueprint file '$Path' does not exist." }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The blueprint file is not valid JSON: $($_.Exception.Message)" }
    $fileMenu = if ($json.PSObject.Properties['menu'] -and "$($json.menu)") { Resolve-BlMenu "$($json.menu)" } else { $Menu }
    if (-not $fileMenu) { throw "The blueprint file names an unknown menu '$($json.menu)'. Use one of: $($script:BaselineMenus.Keys -join ', ')." }
    if ($Menu -and $fileMenu -ne $Menu) { throw "This is the blueprint of the menu '$($script:BaselineMenus[$fileMenu].Title)', not of '$($script:BaselineMenus[$Menu].Title)'." }
    $problems = @(); $settings = @(); $seen = @{}; $number = 0
    foreach ($item in @($json.settings | Where-Object { $null -ne $_ })) {
        $number++
        $areaKey = @($script:BaselineAreas.Keys | Where-Object { $_ -eq "$($item.area)" })[0]
        if (-not $areaKey) { $problems += "Setting $number`: unknown area '$($item.area)'."; continue }
        $area = $script:BaselineAreas[$areaKey]
        if ($area.Menu -ne $fileMenu) { $problems += "Setting $number`: the area '$areaKey' belongs to the blueprint of '$($script:BaselineMenus[$area.Menu].Title)'."; continue }
        $name = @($area.Settings.Keys | Where-Object { $_ -eq "$($item.name)" })[0]    # -eq is case-insensitive; take the exact spelling
        if (-not $name) { $problems += "Setting $number`: '$($item.name)' is not a known setting in $areaKey (known: $(@($area.Settings.Keys) -join ', '))."; continue }
        $value = $item.value
        switch ($area.Settings[$name].Type) {
            'Bool'  { if ($value -isnot [bool]) { $problems += "Setting $number ($name): the value must be true or false."; $value = $null } elseif ($area.Settings[$name].OnlyOn -and -not $value) { $problems += "Setting $number ($name): only true is supported; turning this off is done in the portal."; $value = $null } }
            'Level' { $level = @('Standard', 'Strict' | Where-Object { $_ -eq "$value" })[0]; if ($level) { $value = $level } else { $problems += "Setting $number ($name): the value must be Standard or Strict."; $value = $null } }
            'Text'  { if ($value -isnot [string] -or $value -notmatch '^[\w .\-]{1,100}$') { $problems += "Setting $number ($name): the value must be a name (letters, digits, spaces, dots and dashes)."; $value = $null } }
            'Choice' { $choice = @($area.Settings[$name].Choices | Where-Object { $_ -eq "$value" })[0]; if ($value -is [string] -and $choice) { $value = $choice } else { $problems += "Setting $number ($name): the value must be one of $($area.Settings[$name].Choices -join ', ')."; $value = $null } }
            'IntunePolicy' { $checked = ConvertTo-BlIntuneValue $name $value; if ($checked.Problem) { $problems += "Setting $number ($name): $($checked.Problem)"; $value = $null } else { $value = $checked.Value } }
        }
        if ($null -eq $value) { continue }
        $key = "$areaKey|$name"
        if ($seen.ContainsKey($key)) { $problems += "Setting $number ($name): listed more than once."; continue }
        $seen[$key] = $true
        $settings += [PSCustomObject]@{ Area = $areaKey; Name = $name; Value = $value; Reason = "$($item.reason)" }
    }
    if ($number -eq 0) { $problems += 'The file contains no settings.' }
    if ($problems.Count) { throw "The blueprint file has $($problems.Count) problem(s):`n - " + ($problems -join "`n - ") }
    return [PSCustomObject]@{
        Menu = $fileMenu; Name = $(if ($json.name) { "$($json.name)" } else { [IO.Path]::GetFileNameWithoutExtension($Path) })
        Version = "$($json.version)"; Description = "$($json.description)"; Path = (Resolve-Path -LiteralPath $Path).Path; Settings = $settings
    }
}

function Test-BlSession([string]$Session) { switch ($Session) { 'Exo' { return [bool]$script:ExoConnection } 'Graph' { return [bool]$script:Graph } }; return [bool]$script:Connection }
function Get-BlSessions($Settings) { return @(@($Settings | ForEach-Object { $script:BaselineAreas[$_.Area].Session }) | Select-Object -Unique) }
function Get-BlSessionAccount([string]$Session) { switch ($Session) { 'Exo' { return "$(if ($script:ExoConnection) { $script:ExoConnection.UserName })" } 'Graph' { return (Get-GraphAccountName) } }; return "$(if ($script:Connection) { $script:Connection.UserName })" }

# Checks the value of an Intune policy in a blueprint or customer file: true (the default options) or an object with options.
# Returns @{ Value = ordered options with every option filled in } or @{ Problem = text }.
function ConvertTo-BlIntuneValue {
    param([string]$Name, $Value)
    $def = $script:BlIntunePolicies[$Name]
    $known = @($def.Options.Keys)
    $given = @{}
    if ($Value -is [bool]) { if (-not $Value) { return @{ Problem = 'use true or an object with options; removing a policy is done in Intune.' } } }
    elseif ($Value -is [System.Management.Automation.PSCustomObject]) { foreach ($property in $Value.PSObject.Properties) { $given[$property.Name] = $property.Value } }
    elseif ($Value -is [System.Collections.IDictionary]) { foreach ($k in $Value.Keys) { $given["$k"] = $Value[$k] } }
    else { return @{ Problem = "the value must be true or an object with options ($($known -join ', '))." } }
    $problems = @()
    foreach ($key in @($given.Keys)) { if ($known -notcontains $key) { $problems += "unknown option '$key' (known: $($known -join ', '))" } }
    $result = [ordered]@{}
    foreach ($option in $known) {
        $o = $def.Options[$option]
        $match = @($given.Keys | Where-Object { $_ -eq $option })[0]
        if (-not $match) { $result[$option] = $o.Default; continue }
        $v = $given[$match]
        if ($o.Map) {
            $key = if ($v -is [bool]) { "$v".ToLowerInvariant() } elseif ($v -is [string]) { $v } else { $null }
            $hit = if ($null -ne $key) { @($o.Map.Keys | Where-Object { $_ -eq $key })[0] }
            if ($hit) { $result[$option] = if ($hit -in 'true', 'false') { $hit -eq 'true' } else { $hit } }
            else {
                $allowed = @($o.Map.Keys | ForEach-Object { if ($_ -in 'true', 'false') { $_ } else { '"' + $_ + '"' } }) -join ', '
                $problems += "$option must be one of $allowed"
            }
        }
        elseif ($o.Choices) { $choice = @($o.Choices | Where-Object { $_ -eq "$v" })[0]; if ($v -is [string] -and $choice) { $result[$option] = $choice } else { $problems += "$option must be one of $($o.Choices -join ', ')" } }
        elseif ($o.Pattern) { if ($v -is [string] -and $v -match $o.Pattern) { $result[$option] = $v } else { $problems += "$option must be $($o.Hint)" } }
        elseif ($o.Bool) { if ($v -is [bool]) { $result[$option] = $v } else { $problems += "$option must be true or false" } }
        else {
            $isWhole = ($v -is [int] -or $v -is [long]) -or ($v -is [double] -and $v -eq [math]::Floor($v))
            if ($isWhole -and $v -ge $o.Min -and $v -le $o.Max) { $result[$option] = [int]$v } else { $problems += "$option must be a whole number from $($o.Min) to $($o.Max)" }
        }
    }
    if (-not $problems.Count -and $def.NeedOne -and -not @($known | Where-Object { $null -ne (Get-BlMapValue $def.Options[$_] $result[$_]) }).Count) { $problems += 'at least one setting must be configured (not every setting NotConfigured)' }
    if ($problems.Count) { return @{ Problem = ($problems -join '; ') + '.' } }
    return @{ Value = $result }
}

# What the blueprint expects of an Intune policy: the settings to compare an existing policy with, and the request that creates it
function Get-BlIntuneSpec {
    param([string]$Name, [System.Collections.IDictionary]$Value)
    $def = $script:BlIntunePolicies[$Name]
    $family = $def.Family; $templateId = "$($def.TemplateId)"
    switch ($Name) {
        'AiAgentProtection' {
            # read from the Intune template; only the settings Intune accepted are compared
            $request = New-AiAgentRequest -Name $def.PolicyName -Description 'AI agent runtime protection, created with Defender Configurator (Intune blueprint).' -Mode "$($Value.Mode)"
            $rows = @($request.Resolved | Where-Object { $_.Status -eq 'OK' })
            $expected = @($rows | ForEach-Object { [PSCustomObject]@{ Id = $_.Id; Raw = "$($_.Id)$($_.Suffix)"; Setting = $_.Setting } })
            $body = $request.Body
            $family = "$($request.Plan.Template.templateFamily)"; $templateId = "$($request.Plan.Template.id)"
        }
        'DefenderAntivirus' {
            $rows = @(Get-IntuneAvRows $Value)
            $expected = @($rows | ForEach-Object { [PSCustomObject]@{ Id = $_.Id; Raw = $(if ($_.Value) { "$($_.Id)$($_.Value)" } else { "$($_.Number)" }); Setting = $_.Setting } })
            $body = New-IntuneAvPolicyBody -Name $def.PolicyName -Description 'Defender Antivirus best-practice baseline, created with Defender Configurator (Intune blueprint).' -Rows $rows
        }
        'AsrRules' {
            $cfa = @{ Audit = '_2'; Block = '_1'; NotConfigured = '' }["$($Value.ControlledFolderAccess)"]
            $rows = @(Get-AsrRulesRows -Mode "$($Value.Mode)" -Cfa $cfa)
            $expected = @($rows | ForEach-Object {
                $id = if ($_.Key) { "$($script:AsrRulesSettingId)_$($_.Key)" } else { $script:CfaSetting.Id }
                [PSCustomObject]@{ Id = $id; Raw = "$id$($_.Suffix)"; Setting = $_.Setting }
            })
            $body = New-AsrRulesPolicyBody -Name $def.PolicyName -Rows $rows
        }
        'ForgottenSettings' {
            # the same rows as the Forgotten Settings page; the request is built when creating, after Intune's definitions are checked
            $rows = @(foreach ($option in $def.Options.Keys) {
                $o = $def.Options[$option]; $number = Get-BlMapValue $o $Value[$option]
                if ($null -eq $number) { continue }
                $page = @($script:ForgottenSettings | Where-Object { $_.Key -eq $o.Key })[0]
                @{ Id = "device_vendor_msft_defender_configuration_$($o.Key)"; Value = [int]$number; Setting = $o.Label; Text = "$(@($page.Options | Where-Object { $_.Value -eq $number })[0].Text)"; Why = $page.Why; Status = '' }
            })
            $expected = @($rows | ForEach-Object { [PSCustomObject]@{ Id = $_.Id; Raw = "$($_.Id)_$($_.Value)"; Setting = $_.Setting } })
            $body = $null
        }
    }
    return [PSCustomObject]@{ Name = $Name; PolicyName = $def.PolicyName; Family = $family; TemplateGuid = $templateId.Split('_')[0]; Expected = $expected; Body = $body; Rows = $rows; Count = $rows.Count }
}

# Reads the Intune policies of a blueprint (Graph, in this window): Missing, Matches or Differs, with the settings that differ
function Read-BlIntuneState {
    param($Baseline, $State)
    $policies = @{}
    foreach ($setting in @($Baseline.Settings | Where-Object { $script:BaselineAreas[$_.Area].Session -eq 'Graph' })) {
        $key = "$($setting.Area)|$($setting.Name)"
        try {
            $spec = Get-BlIntuneSpec $setting.Name $setting.Value
            # an endpoint security profile is found by its template family; a settings catalog policy has no template
            $query = if ($spec.Family) { $spec.Family } else { 'catalog' }
            if (-not $policies.ContainsKey($query)) {
                $policies[$query] = if ($spec.Family) { @(Get-IntunePoliciesByFamily $spec.Family) }
                                    else { @(Get-IntuneGraphPaged 'deviceManagement/configurationPolicies?$top=100' | Where-Object { -not "$($_.templateReference.templateId)" }) }
            }
            $same = @($policies[$query] | Where-Object { "$($_.name)" -eq $spec.PolicyName -and (-not $spec.TemplateGuid -or "$($_.templateReference.templateId)" -like "$($spec.TemplateGuid)*") })
            if (-not $same.Count) { $State.Values[$key] = 'Missing'; continue }
            $best = $null
            foreach ($policy in $same) {
                $map = Get-IntuneAvValueMap @(Get-IntuneGraphPaged "deviceManagement/configurationPolicies('$($policy.id)')/settings?`$expand=settingDefinitions&`$top=1000")
                $differences = @($spec.Expected | Where-Object { -not $map[$_.Id] -or "$($map[$_.Id].Raw)" -ne $_.Raw } | ForEach-Object { $_.Setting })
                if ($null -eq $best -or $differences.Count -lt $best.Count) { $best = $differences }
            }
            $State.Values[$key] = if ($best.Count) { 'Differs' } else { 'Matches' }
            $State.Extra["Intune|$($setting.Name)"] = [PSCustomObject]@{ Count = $same.Count; Differences = @($best) }
        }
        catch {
            $State.Notes[$key] = "Could not be read: $($_.Exception.Message)"
            $State.Warnings += "$($script:BaselineAreas[$setting.Area].Label): $($_.Exception.Message)"
        }
    }
}

# Creates the missing Intune policies of the blueprint, without an assignment
function Invoke-BlIntunePolicies {
    param([hashtable]$Changes)
    $problems = @()
    foreach ($name in @($Changes.Keys)) {
        $policyName = $script:BlIntunePolicies[$name].PolicyName
        try {
            $spec = Get-BlIntuneSpec $name $Changes[$name]
            Set-Busy $true "Creating the Intune policy '$policyName'..."
            $body = $spec.Body
            if ($name -eq 'ForgottenSettings') {
                # as on the Forgotten Settings page: a setting or value Intune does not offer is left out
                $request = New-ForgottenPolicyRequest -Name $policyName -Description 'Forgotten Defender settings (Defender CSP), created with Defender Configurator (Intune blueprint).' -ResolvedRows @(Resolve-ForgottenRows $spec.Rows)
                $body = $request.Body
                if (@($request.Skipped).Count) { $problems += "$policyName was created without $(@($request.Skipped) -join ', ')" }
            }
            $null = Invoke-IntuneGraph -Method 'POST' -Path 'deviceManagement/configurationPolicies' -Body $body
        }
        catch { $problems += "$policyName`: $($_.Exception.Message)" }
        finally { Set-Busy $false }
    }
    return $problems
}

function Format-BlValue {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) { return (@($Value.Keys | ForEach-Object { "$_ $(Format-BlValue $Value[$_])" }) -join ', ') }
    if ($Value -is [bool]) { if ($Value) { return 'On' } else { return 'Off' } }
    if ($null -eq $Value -or "$Value" -eq '') { return '-' }
    return "$Value"
}

# The options of an email policy page with their defaults; Safe Attachments for SharePoint, OneDrive and Teams is a
# separate blueprint setting, so the policy itself is created without it. -WithCustomer adds the values of the chosen
# customer file (users and partner domains to protect, URLs not to rewrite, admin to notify), used when a policy is created.
function Get-BlMdoOptions([string]$PageKey, [switch]$WithCustomer) {
    $options = @{}
    foreach ($option in $script:MdoPages[$PageKey].Options) { $options[$option.Id] = $option.Default }
    if ($PageKey -eq 'SafeAttach') { $options.SpoTeams = $false }
    $customer = $script:Customer
    if ($WithCustomer -and $customer) {
        switch ($PageKey) {
            'Phish'     { $options.Users = @($customer.PhishUsers) -join ', '; $options.PartnerDomains = @($customer.PhishDomains) -join ', ' }
            'Malware'   { $options.AdminAddress = "$($customer.MalwareAdmin)" }
            'SafeLinks' { $options.DoNotRewrite = @($customer.NoRewrite) -join ', ' }
        }
    }
    return $options
}

# What an email policy of the blueprint looks like at each level: used to recognise a Standard or Strict policy
function Get-BlPolicySpecs {
    param($Baseline)
    $mdo = [bool]($script:ExoConnection -and $script:ExoConnection.Mdo)
    foreach ($setting in @($Baseline.Settings | Where-Object { $_.Area -eq 'MdoPolicies' })) {
        $pageKey = $script:BlPolicyPages[$setting.Name]
        $page = $script:MdoPages[$pageKey]
        $spec = @{ Setting = $setting.Name; Noun = @($page.Parts | Where-Object { $_.Id -eq 'Main' })[0].Noun; Name = $page.DefaultName }
        foreach ($level in 'Standard', 'Strict') {
            $params = @{}
            foreach ($row in @(Get-MdoSettings $pageKey $level (Get-BlMdoOptions $pageKey) | Where-Object { $_.Part -eq 'Main' -and ($mdo -or -not $_.Mdo) })) { $params[$row.Param] = $row.Value }
            $spec[$level] = $params
        }
        $spec
    }
}

# The policy and rule pairs to create for an email policy of the blueprint (same shape as on the policy pages)
function Get-BlMdoParts {
    param([string]$PageKey, [string]$Level)
    $page = $script:MdoPages[$PageKey]
    $options = Get-BlMdoOptions $PageKey -WithCustomer
    $settings = @(Get-MdoSettings $PageKey $Level $options)
    foreach ($part in $page.Parts) {
        if ($part.Kind -eq 'Tenant' -or ($part.OnlyIf -and -not $options[$part.OnlyIf])) { continue }
        $params = @{}
        foreach ($row in @($settings | Where-Object { $_.Part -eq $part.Id })) { $params[$row.Param] = $row.Value }
        @{ Id = $part.Id; Label = $part.Label; Kind = 'PolicyRule'; Noun = $part.Noun; RulePolicyParam = $part.RulePolicyParam; Scope = $part.Scope
           Name = $page.DefaultName + $(if ($part.NameSuffix) { $part.NameSuffix } else { '' }); Params = $params; Domains = [string[]]@($script:ExoConnection.Domains)
           Enabled = $true; SetCmdlet = $null; GetCmdlet = $null; NeedsMdo = [bool]$part.NeedsMdo }
    }
}

# ---------- reading ----------
# One worker call per sign-in; every area runs in its own try/catch, so one area that cannot be read does not hide the others.
$script:BlAreaTemplate = @'
try {
    $data = @{}
#BODY#
    [PSCustomObject]@{ Kind = 'BlArea'; Area = '#AREA#'; Json = (ConvertTo-Json -InputObject $data -Depth 6 -Compress); Error = '' }
} catch { [PSCustomObject]@{ Kind = 'BlArea'; Area = '#AREA#'; Json = ''; Error = "$($_.Exception.Message)" } }
'@
$script:BlTestSameValue = @'
function Test-SameValue($Wanted, $Actual) {
    if ($Wanted -is [array]) { return ((@($Wanted | ForEach-Object { "$_".ToLower() } | Sort-Object) -join '|') -eq (@($Actual | ForEach-Object { "$_".ToLower() } | Sort-Object) -join '|')) }
    return ("$Wanted" -eq "$Actual")
}
'@
$script:BlXdrReaders = @{
    PreviewFeatures = @'
    $p = Get-XdrConfigurationPreviewFeatures -Force -ErrorAction Stop
    $data = @{ XdrAndMdi = "$($p['XDR+MDI'])"; Mde = "$($p['MDE'])"; Mda = "$($p['MDA'])" }
'@
    AdvancedFeatures = @'
    # always fresh: the module's cache is not per tenant. One portal request failing (the PUA one answers 404 in some
    # tenants) must not lose the other features: only the features of a failed request are left out.
    $sources = [ordered]@{
        'Get-XdrEndpointConfigurationAdvancedFeatures'                = @()
        'Get-XdrEndpointConfigurationIntuneConnection'                = @('MicrosoftIntuneConnection')
        'Get-XdrEndpointConfigurationLiveResponse'                    = @('LiveResponse', 'LiveResponseForServers', 'LiveResponseUnsignedScriptExecution')
        'Get-XdrEndpointConfigurationPotentiallyUnwantedApplications' = @('AlwaysRemediatePUA', 'EnableAutomaticAttackDisruption')
        'Get-XdrEndpointConfigurationPreviewFeature'                  = @('PreviewFeatures')
        'Get-XdrEndpointConfigurationPurviewSharing'                  = @('PurviewSharing')
        'Get-XdrEndpointConfigurationAuthenticatedTelemetry'          = @('AuthenticatedTelemetry')
    }
    $unread = @(); $failed = @()
    foreach ($getter in $sources.Keys) {
        try { $null = & $getter -Force -ErrorAction Stop }
        catch {
            if ($getter -eq 'Get-XdrEndpointConfigurationAdvancedFeatures') { throw }
            $unread += $sources[$getter]
            $message = "$($_.Exception.Message)" -replace '\s+', ' '
            $reason = if ($message -match '\b([45]\d\d) ([A-Z][a-z]+( [A-Z][a-z]+)*)') { "the portal answered $($Matches[1]) $($Matches[2])" } else { $message.Substring(0, [Math]::Min(120, $message.Length)) }
            $failed += "$(($getter -replace '^Get-XdrEndpointConfiguration', '') -creplace '([a-z])([A-Z])', '$1 $2') ($reason)"
        }
    }
    foreach ($feature in @(Get-XdrEndpointAdvancedFeatures -ErrorAction SilentlyContinue)) { if ($unread -notcontains "$($feature.Name)") { $data["$($feature.Name)"] = $feature.Value } }
    if (-not $data.Count) { throw 'The advanced features could not be read.' }
    if ($unread.Count) { $data['__Unread'] = $unread; $data['__Warning'] = "not read: $($failed -join '; ')" }
'@
    MdeScope = @'
    $s = @(Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mtp/siamApi/mdestatus' -ErrorAction Stop)[0]
    if ($s -and $s -isnot [string] -and $s.ascEnabled -is [bool]) {
        $data.Enabled = $s.ascEnabled
        $map = @{ 'Windows Client devices' = 'WindowsClient'; 'Windows Server devices' = 'WindowsServer'; 'Windows Server Domain Controller devices' = 'DomainControllers'; 'Linux devices' = 'Linux'; 'macOS devices' = 'MacOS' }
        $names = @{ 0 = 'Off'; 1 = 'AllDevices'; 2 = 'TaggedDevices' }
        foreach ($family in @($s.osFamilies | Where-Object { $_ })) { $key = $map["$($family.osFamily)"]; if ($key -and $names.ContainsKey([int]$family.mdeEnabled)) { $data[$key] = $names[[int]$family.mdeEnabled] } }
    }
'@
    MdiFeatures = @'
    $c = @(Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/aatp/api/defensor/defensorConfiguration' -ErrorAction Stop)[0]
    foreach ($name in 'IsAutoWindowsAuditingEnabled', 'IsAutoActivationEnabled') { if ($c -and $c -isnot [string] -and $c.PSObject.Properties[$name]) { $data[$name] = $c.$name } }
'@
    MdiActionAccount = @'
    $c = Get-XdrIdentityConfigurationRemediationActionAccount -Force -ErrorAction Stop
    $data = @{ UseLocalSystem = $c.IsRemediationWithLocalSystemEnabled; Accounts = @($c.RemediationAccounts | Where-Object { $_ }).Count }
'@
    MdaSettings = @'
    $base = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
    $s = Invoke-XdrRestMethod -Uri "$base/v1/settings/" -ErrorAction Stop
    $license = $null
    try { $license = [bool](Invoke-XdrRestMethod -Uri "$base/v1/MDATP/is_mdatp_license_enabled/" -ErrorAction Stop).isEnabled } catch { }
    if ($s -and $s -isnot [string] -and $s.PSObject.Properties['fileMonitoringEnabled']) { $data = @{ FileMonitoring = $s.fileMonitoringEnabled; EnforceAppAccess = $s.appControlEnabled; MdeLicense = $license } }
    else { $data = @{ SettingsMissing = $true } }
    # user enrichment and the Microsoft 365 connector each in their own try: one that cannot be read does not hide the rest
    try { $e = Invoke-XdrRestMethod -Uri "$base/v1/tenant_config/resolveDiscoveryUserWithAAD/" -ErrorAction Stop; if ($e -and $e -isnot [string] -and $e.value -is [bool]) { $data.UserEnrichment = $e.value } else { $data.UserEnrichmentNote = 'The portal did not return user enrichment in the expected form' } }
    catch { $data.UserEnrichmentNote = "Could not be read: $($_.Exception.Message)" }
    $allConnectors = $null
    try { $allConnectors = @((Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/" -Method POST -Body '{"limit":500}' -ContentType 'application/json' -ErrorAction Stop).data | Where-Object { $_ }) }
    catch { $data.M365Note = "Could not be read: $($_.Exception.Message)"; $data.AzureNote = $data.M365Note }
    if ($null -ne $allConnectors) {
        # Microsoft Azure (appId 12260): enabled when every Azure connector is enabled; connecting one needs consent in the portal
        $azure = @($allConnectors | Where-Object { "$($_.appId)" -eq '12260' })
        if (-not $azure.Count) { $data.AzureNote = 'No Microsoft Azure app connector: connect it in the portal (Settings > Cloud apps > App connectors)' }
        else { $data.AzureConnector = -not @($azure | Where-Object { -not $_.api.isEnabled }).Count }
    }
    if ($null -ne $allConnectors) { try {
        $connectors = @($allConnectors | Where-Object { "$($_.appId)" -eq '11161' })
        if (-not $connectors.Count) { $data.M365Note = 'No Microsoft 365 app connector: connect it in the portal (Settings > Cloud apps > App connectors)' }
        else {
            $config = Invoke-XdrRestMethod -Uri "$base/oauth/config/?appId=11161" -ErrorAction Stop
            $present = @($config.PSObject.Properties | Where-Object { $_.Name -like 'workloadSelectionStatus.*' })
            $known = 'workloadSelectionStatus.Entities', 'workloadSelectionStatus.AADEvents', 'workloadSelectionStatus.AADLoginsEvents', 'workloadSelectionStatus.Apps', 'workloadSelectionStatus.Events', 'workloadSelectionStatus.Files'
            $unknown = @($present | Where-Object { $known -notcontains $_.Name } | ForEach-Object { $_.Name })
            if (-not $present.Count) { $data.M365Note = 'The portal did not return the Microsoft 365 connector components' }
            elseif ($unknown.Count) { $data.M365Note = "The portal shows components the tool does not know ($($unknown -join ', ')): use the portal" }
            else { $data.M365Components = -not @($present | Where-Object { "$($_.Value)" -ne 'True' }).Count; $data.M365Off = @($present | Where-Object { "$($_.Value)" -ne 'True' } | ForEach-Object { $_.Name }) }
        }
    } catch { $data.M365Note = "Could not be read: $($_.Exception.Message)" } }
'@
    MdoAutomation = @'
    $c = Read-Air
    if ($c) { foreach ($name in 'EmailSimilarityClustersAutoRemediationEnabled', 'UrlSimilarityClustersAutoRemediationEnabled', 'FileSimilarityClustersAutoRemediationEnabled') { if ($c.PSObject.Properties[$name]) { $data[$name] = $c.$name } } }
'@
}
$script:BlExoReaders = @{
    MdoPolicies = @'
    foreach ($spec in @($Specs)) {
        if (-not (Get-Command "Get-$($spec.Noun)Policy" -ErrorAction SilentlyContinue)) { $data[$spec.Setting] = 'NotAvailable'; continue }
        $policy = @(& "Get-$($spec.Noun)Policy" -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $spec.Name })[0]
        if (-not $policy) { $data[$spec.Setting] = 'Missing'; continue }
        $match = @{}
        foreach ($level in 'Standard', 'Strict') {
            $match[$level] = $true
            foreach ($param in @($spec[$level].Keys)) { if ($policy.PSObject.Properties[$param] -and -not (Test-SameValue $spec[$level][$param] $policy.$param)) { $match[$level] = $false; break } }
        }
        $data[$spec.Setting] = if ($match.Standard -and $match.Strict) { 'Both' } elseif ($match.Standard) { 'Standard' } elseif ($match.Strict) { 'Strict' } else { 'Custom' }
    }
'@
    MdoTenant = @'
    if (Get-Command Get-AtpPolicyForO365 -ErrorAction SilentlyContinue) { $a = @(Get-AtpPolicyForO365 -ErrorAction Stop)[0]; if ($a -and $a.PSObject.Properties['EnableATPForSPOTeamsODB']) { $data.SafeAttachmentsForSpoTeamsOdb = [bool]$a.EnableATPForSPOTeamsODB } }
    if (Get-Command Get-EmailTenantSettings -ErrorAction SilentlyContinue) { $t = @(Get-EmailTenantSettings -ErrorAction Stop)[0]; if ($t -and $t.PSObject.Properties['EnablePriorityAccountProtection']) { $data.PriorityAccountProtection = [bool]$t.EnablePriorityAccountProtection } }
'@
    MdoTeams = @'
    if (Get-Command Get-TeamsProtectionPolicy -ErrorAction SilentlyContinue) {
        $p = @(Get-TeamsProtectionPolicy -ErrorAction Stop)[0]
        if ($p) { $data = @{ Policy = "$($p.Name)"; ZapEnabled = [bool]$p.ZapEnabled; MalwareQuarantineTag = "$($p.MalwareQuarantineTag)"; HighConfidencePhishQuarantineTag = "$($p.HighConfidencePhishQuarantineTag)" } }
    }
'@
    MdoReported = @'
    if (Get-Command Get-ReportSubmissionPolicy -ErrorAction SilentlyContinue) {
        $p = @(Get-ReportSubmissionPolicy -ErrorAction Stop)[0]
        if ($p) { $data = @{ Policy = $(if ("$($p.Name)") { "$($p.Name)" } else { 'DefaultReportSubmissionPolicy' }); TeamsReporting = [bool]$p.ReportChatMessageEnabled } }
    }
'@
}

# Turns what a reader returned into values (settable) and notes (why a setting cannot be compared or set)
function Add-BlAreaState {
    param([string]$Area, $Data, $State)
    $def = $script:BaselineAreas[$Area]
    $mdo = [bool]($script:ExoConnection -and $script:ExoConnection.Mdo)
    $empty = (-not $Data) -or (-not @($Data.PSObject.Properties).Count)
    foreach ($name in $def.Settings.Keys) {
        $key = "$Area|$name"
        $raw = if ($Data -and $Data.PSObject.Properties[$name]) { $Data.$name } else { $null }
        $value = $raw; $note = ''
        switch ($Area) {
            'PreviewFeatures'  { $value = if ("$raw" -eq 'Enabled') { $true } elseif ("$raw" -eq 'Disabled') { $false } else { $null }; if ($null -eq $value) { $note = "Unknown state ($raw)" } }
            'AdvancedFeatures' { if ($null -eq $raw) { $note = 'Not offered by this tenant' } elseif ($raw -isnot [bool]) { $note = "Cannot be set in this tenant ($raw)" } }
            'MdaSettings'      {
                if ($empty -or ($name -in 'FileMonitoring', 'EnforceAppAccess' -and $Data.SettingsMissing)) { $note = 'The portal did not return the Defender for Cloud Apps settings' }
                elseif ($name -eq 'EnforceAppAccess' -and $Data.MdeLicense -eq $false -and -not $raw) { $note = 'Needs Defender for Endpoint (not licensed, or not connected to Defender for Cloud Apps)' }
                elseif ($name -eq 'UserEnrichment' -and $Data.UserEnrichmentNote) { $note = "$($Data.UserEnrichmentNote)" }
                elseif ($name -eq 'M365Components' -and $Data.M365Note) { $note = "$($Data.M365Note)" }
                elseif ($name -eq 'AzureConnector' -and $Data.AzureNote) { $note = "$($Data.AzureNote)" }
            }
            'MdoTenant'        { if ($null -eq $raw -or ($name -eq 'SafeAttachmentsForSpoTeamsOdb' -and -not $mdo)) { $note = if ($name -eq 'PriorityAccountProtection') { 'Not available: needs Defender for Office 365 Plan 2' } else { 'Not available: needs Defender for Office 365' } } }
            'MdoTeams'         { if ($empty) { $note = 'No Teams protection policy: needs Defender for Office 365 Plan 2' } elseif ($def.Settings[$name].Type -eq 'Text' -and -not "$raw") { $value = 'AdminOnlyAccessPolicy' } }    # not set = Microsoft uses AdminOnlyAccessPolicy
            'MdoReported'      { if ($empty) { $note = 'No report submission policy yet: open Settings > Email & collaboration > User reported settings in the portal once' } }
            'MdoPolicies'      { if ("$raw" -eq 'NotAvailable') { $note = 'Not available: needs Defender for Office 365' } elseif (-not "$raw") { $note = 'Not read' } }
            'MdoAutomation'    { if ($empty) { $note = 'The portal did not return the automation settings' } }
            'MdeScope'         { if ($empty) { $note = 'The portal did not return the enforcement scope' } elseif ($null -eq $raw) { $note = 'Not reported by this tenant' } }
        }
        if (-not $note -and $def.Settings[$name].Type -eq 'Bool' -and $value -isnot [bool]) { $note = if ($null -eq $value) { 'Not reported by this tenant' } else { "Cannot be set in this tenant ($value)" } }
        if ($note) { $State.Notes[$key] = $note } else { $State.Values[$key] = $value }
    }
    if (-not $empty) {
        switch ($Area) {
            'MdoTeams'         { $State.Extra.TeamsPolicy = "$($Data.Policy)" }
            'MdoReported'      { $State.Extra.ReportPolicy = "$($Data.Policy)" }
            'MdiActionAccount' { $State.Extra.MdiAccounts = [int]$Data.Accounts }
        }
    }
}

# Reads every area of a blueprint. Areas whose sign-in is missing get a note instead of a value.
function Read-MenuBaselineState {
    param($Baseline, [string]$Status = 'Reading the tenant settings of this blueprint...')
    $state = @{ ReadAt = Get-Date; Values = @{}; Notes = @{}; Extra = @{}; Warnings = @(); Tenants = [ordered]@{} }
    $areas = @(@($Baseline.Settings | ForEach-Object { $_.Area }) | Select-Object -Unique)
    foreach ($session in 'Xdr', 'Exo') {
        $sessionAreas = @($areas | Where-Object { $script:BaselineAreas[$_].Session -eq $session })
        if (-not $sessionAreas.Count) { continue }
        if (-not (Test-BlSession $session)) {
            foreach ($setting in @($Baseline.Settings | Where-Object { $sessionAreas -contains $_.Area })) { $state.Notes["$($setting.Area)|$($setting.Name)"] = "Not read: sign in on the $($script:BlSessionNames[$session]) page first" }
            continue
        }
        $readers = if ($session -eq 'Exo') { $script:BlExoReaders } else { $script:BlXdrReaders }
        $code = if ($session -eq 'Exo') { $script:BlTestSameValue + "`n" } elseif ($sessionAreas -contains 'MdoAutomation') { $script:MdoAirReadWorker + "`n" } else { '' }
        foreach ($area in $sessionAreas) { $code += $script:BlAreaTemplate.Replace('#AREA#', $area).Replace('#BODY#', $readers[$area]) + "`n" }
        if ($session -eq 'Exo') {
            $specs = @(Get-BlPolicySpecs $Baseline)
            $result = Invoke-ExoAction -Status $Status -Params '$Specs' -Arguments @(, [object[]]$specs) -Body $code
            $state.Tenants['Exchange Online'] = $script:ExoConnection.TenantId
        } else {
            $result = Invoke-PortalAction -Status $Status -Body $code
            $state.Tenants['Defender portal'] = $script:Connection.TenantId
        }
        foreach ($area in $sessionAreas) {
            $item = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'BlArea' -and $_.Area -eq $area })[-1]
            if (-not $item -or $item.Error) {
                $message = if ($item) { "$($item.Error)" } elseif (@($result.Errors).Count) { "$(@($result.Errors)[0])" } else { 'no answer' }
                foreach ($setting in @($Baseline.Settings | Where-Object { $_.Area -eq $area })) { $state.Notes["$($setting.Area)|$($setting.Name)"] = "Could not be read: $message" }
                $state.Warnings += "$($script:BaselineAreas[$area].Label): $message"
                continue
            }
            $areaData = if ($item.Json) { ConvertFrom-Json -InputObject $item.Json } else { $null }
            $unread = @(); $partial = ''
            if ($areaData -and $areaData.PSObject.Properties['__Unread']) {
                $unread = @($areaData.__Unread | ForEach-Object { "$_" }); $partial = "$($areaData.__Warning)"
                $areaData.PSObject.Properties.Remove('__Unread'); $areaData.PSObject.Properties.Remove('__Warning')
            }
            Add-BlAreaState $area $areaData $state
            if ($partial) {
                $state.Warnings += "$($script:BaselineAreas[$area].Label): $partial"
                foreach ($setting in @($Baseline.Settings | Where-Object { $_.Area -eq $area -and $unread -contains $_.Name })) {
                    $key = "$($setting.Area)|$($setting.Name)"; [void]$state.Values.Remove($key); $state.Notes[$key] = 'Could not be read: the portal did not answer'
                }
            }
        }
    }
    # Intune policies: Microsoft Graph, read in this window
    if (@($areas | Where-Object { $script:BaselineAreas[$_].Session -eq 'Graph' }).Count) {
        if (-not (Test-BlSession 'Graph')) {
            foreach ($setting in @($Baseline.Settings | Where-Object { $script:BaselineAreas[$_.Area].Session -eq 'Graph' })) { $state.Notes["$($setting.Area)|$($setting.Name)"] = "Not read: sign in on the $($script:BlSessionNames.Graph) page first" }
        } else {
            Set-Busy $true $Status
            try { Read-BlIntuneState $Baseline $state } finally { Set-Busy $false }
            $state.Tenants['Microsoft Graph'] = Get-CuSessionTenant 'Graph'
        }
    }
    return $state
}

# ---------- compare ----------
# State: Match, Differs (can be applied), Manual (differs, but the tool does not change it), Unavailable, NotRead
function Compare-MenuBaseline {
    param($Baseline, $State)
    foreach ($setting in $Baseline.Settings) {
        $key = "$($setting.Area)|$($setting.Name)"
        $type = $script:BaselineAreas[$setting.Area].Settings[$setting.Name].Type
        $row = [ordered]@{ Key = $key; Area = $setting.Area; Name = $setting.Name; Baseline = $setting.Value; Current = $null; Reason = $setting.Reason; State = ''; Status = ''; CanApply = $false }
        if (-not $State) { $row.State = 'NotRead'; $row.Status = 'Not read yet' }
        elseif ($State.Notes.ContainsKey($key)) { $row.State = 'Unavailable'; $row.Status = $State.Notes[$key] }
        elseif (-not $State.Values.ContainsKey($key)) { $row.State = 'Unavailable'; $row.Status = 'Not read' }
        else {
            $current = $State.Values[$key]; $row.Current = $current
            if ($type -eq 'IntunePolicy') {
                $policyName = $script:BlIntunePolicies[$setting.Name].PolicyName
                $found = $State.Extra["Intune|$($setting.Name)"]
                if ($current -eq 'Missing') { $row.Current = 'Not in Intune'; $row.State = 'Differs'; $row.Status = "Missing: '$policyName' is created without an assignment"; $row.CanApply = $true }
                elseif ($current -eq 'Matches') { $row.Current = $setting.Value; $row.State = 'Match'; $row.Status = 'Matches the blueprint' + $(if ($found -and $found.Count -gt 1) { " ($($found.Count) policies have this name)" } else { '' }) }
                else {
                    $differences = @(if ($found) { $found.Differences })
                    $list = (@($differences | Select-Object -First 3) -join ', ') + $(if ($differences.Count -gt 3) { ", and $($differences.Count - 3) more" } else { '' })
                    $row.Current = "Other values ($($differences.Count) setting(s))"; $row.State = 'Manual'
                    $row.Status = "'$policyName' exists with other values ($list): change it in Intune"
                }
            }
            elseif ($type -eq 'Level') {
                $policyName = $script:MdoPages[$script:BlPolicyPages[$setting.Name]].DefaultName
                if ($current -eq 'Missing') { $row.State = 'Differs'; $row.Status = "Missing: '$policyName' is created"; $row.CanApply = $true }
                elseif ($current -eq 'Both' -or $current -eq $setting.Value) { $row.Current = $setting.Value; $row.State = 'Match'; $row.Status = 'Matches the blueprint' }
                elseif ($current -eq 'Custom') { $row.State = 'Manual'; $row.Status = "'$policyName' exists with other values: change it in the portal" }
                else { $row.State = 'Manual'; $row.Status = "'$policyName' exists with the $current values: change it in the portal" }
            }
            elseif ("$current" -eq "$($setting.Value)") { $row.State = 'Match'; $row.Status = 'Matches the blueprint' }
            else { $row.State = 'Differs'; $row.Status = 'Differs from the blueprint'; $row.CanApply = $true }
        }
        [PSCustomObject]$row
    }
}

# ---------- applying ----------
# Each writer gets $Changes (setting name -> blueprint value) and $Extra, and returns a 'BlSet' item with its errors.
# The requests are the ones the menu's own pages send.
$script:BlWriters = @{
    PreviewFeatures = @'
$map = @{ XdrAndMdi = 'EnableXdrAndMdi'; Mde = 'EnableMde'; Mda = 'EnableMda' }
$p = @{}; foreach ($key in @($Changes.Keys)) { $p[$map[$key]] = [bool]$Changes[$key] }
$e = @()
$null = Set-XdrConfigurationPreviewFeatures @p -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
    AdvancedFeatures = @'
$p = @{}; foreach ($key in @($Changes.Keys)) { $p[$key] = [bool]$Changes[$key] }
$e = @()
try { $null = Set-XdrEndpointAdvancedFeatures @p -Confirm:$false -ErrorAction Continue -ErrorVariable +e } catch { $e += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
    MdeScope = @'
# recorded from the portal: PUT apiproxy/mtp/siamApi/mdestatus with the whole object, read again in the same call.
# Off: every platform 0 and mdeEnabledWithSccm false, as the portal sends it. Turning on: platforms without a blueprint value
# get the portal's reset (all devices, domain controllers tagged) and mdeEnabledWithSccm false, as the portal does.
$errors = @()
try {
    $uri = 'https://security.microsoft.com/apiproxy/mtp/siamApi/mdestatus'
    $s = @(Invoke-XdrRestMethod -Uri $uri -ErrorAction Stop)[0]
    if (-not $s -or $s -is [string] -or $s.ascEnabled -isnot [bool]) { throw 'the portal did not return the enforcement scope in the expected form.' }
    $map = @{ 'Windows Client devices' = 'WindowsClient'; 'Windows Server devices' = 'WindowsServer'; 'Windows Server Domain Controller devices' = 'DomainControllers'; 'Linux devices' = 'Linux'; 'macOS devices' = 'MacOS' }
    $codes = @{ Off = 0; AllDevices = 1; TaggedDevices = 2 }
    $enabled = if ($Changes.ContainsKey('Enabled')) { [bool]$Changes['Enabled'] } else { [bool]$s.ascEnabled }
    $turningOn = $enabled -and -not $s.ascEnabled
    $families = @(foreach ($family in @($s.osFamilies | Where-Object { $_ })) {
        $key = $map["$($family.osFamily)"]
        $code = if (-not $enabled) { 0 }
                elseif ($key -and $Changes.ContainsKey($key)) { $codes["$($Changes[$key])"] }
                elseif ($turningOn) { if ($key -eq 'DomainControllers') { 2 } else { 1 } }
                else { [int]$family.mdeEnabled }
        [ordered]@{ osFamily = "$($family.osFamily)"; mdeEnabled = [int]$code }
    })
    $sccm = if ($enabled -and -not $turningOn) { [bool]$s.mdeEnabledWithSccm } else { $false }
    $body = ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ ascEnabled = $enabled; mdeEnabledWithSccm = $sccm; osFamilies = @($families) })
    [void](Invoke-XdrRestMethod -Uri $uri -Method PUT -Body $body -ContentType 'application/json' -ErrorAction Stop)
} catch { $errors += "Enforcement scope: $($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdiFeatures = @'
# one POST per switch, with only that field, as the portal does
$errors = @()
foreach ($key in @($Changes.Keys)) {
    try { [void](Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/aatp/api/defensor/defensorConfiguration' -Method POST -Body (ConvertTo-Json -InputObject @{ $key = [bool]$Changes[$key] } -Compress) -ContentType 'application/json' -ErrorAction Stop) }
    catch { $errors += "$($_.Exception.Message)"; break }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdiActionAccount = @'
$e = @()
$null = Set-XdrIdentityConfigurationRemediationActionAccount -UseLocalSystem ([bool]$Changes['UseLocalSystem']) -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
    MdaSettings = @'
$errors = @()
if ($Changes.ContainsKey('FileMonitoring')) {
    # the portal sends this setting as a multipart form with one field
    $boundary = '----DefenderConfigurator' + [guid]::NewGuid().ToString('N')
    $body = "--$boundary`r`nContent-Disposition: form-data; name=`"fileMonitoringEnabled`"`r`n`r`n$(ConvertTo-FormBool $Changes['FileMonitoring'])`r`n--$boundary--`r`n"
    try {
        $answer = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/settings/file_monitoring/' -Method POST -Body $body -ContentType "multipart/form-data; boundary=$boundary" -ErrorAction Stop
        if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['status'] -and "$($answer.status)" -ne 'success') { $errors += "File monitoring: the portal answered $($answer | ConvertTo-Json -Compress)" }
    } catch { $errors += "File monitoring: $($_.Exception.Message)" }
}
if ($Changes.ContainsKey('EnforceAppAccess')) {
    # the fields of the Defender for Endpoint page as the portal sends them, with the current values; only appControlEnabled changes
    try {
        $s = Read-MdaSettings
        $fields = [ordered]@{ blockAppsURL = "$($s.blockAppsURL)"; customWarnURL = "$($s.customWarnURL)" }
        if ($null -ne $s.mdatpGlobalSeverityLevel) { $fields.mdatpGlobalSeverityLevel = "$($s.mdatpGlobalSeverityLevel)" }
        $fields.generatingAlertsForUnsanctionedApps = ConvertTo-FormBool $s.generatingAlertsForUnsanctionedApps
        $fields.appControlEnabled = ConvertTo-FormBool $Changes['EnforceAppAccess']
        if (-not $Changes['EnforceAppAccess']) { $fields.deleteConfiguredDomains = 'true' }    # the portal adds this when enforcement is turned off
        [void](Send-MdaSettingsForm $fields)
    } catch { $errors += "Enforce app access: $($_.Exception.Message)" }
}
if ($Changes.ContainsKey('UserEnrichment')) {
    # recorded from the portal: POST v1/tenant_config/set_config/ {"pk":"resolveDiscoveryUserWithAAD","value":true}
    try {
        $answer = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/tenant_config/set_config/' -Method POST -Body (ConvertTo-Json -Compress -InputObject ([ordered]@{ pk = 'resolveDiscoveryUserWithAAD'; value = [bool]$Changes['UserEnrichment'] })) -ContentType 'application/json' -ErrorAction Stop
        if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['success'] -and -not $answer.success) { $errors += "User enrichment: the portal answered $($answer | ConvertTo-Json -Compress)" }
    } catch { $errors += "User enrichment: $($_.Exception.Message)" }
}
if ($Changes.ContainsKey('M365Components')) {
    # recorded from the portal (Microsoft 365 > Edit settings): POST app_connectors/set_app_settings/ with all six components "true".
    # Only switching on was recorded, so nothing is sent for false. Read again first: unknown components stop the change.
    try {
        if (-not $Changes['M365Components']) { throw 'turning components off is not supported; use the portal.' }
        $keys = 'workloadSelectionStatus.Entities', 'workloadSelectionStatus.AADEvents', 'workloadSelectionStatus.AADLoginsEvents', 'workloadSelectionStatus.Apps', 'workloadSelectionStatus.Events', 'workloadSelectionStatus.Files'
        $config = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/oauth/config/?appId=11161' -ErrorAction Stop
        $present = @($config.PSObject.Properties | Where-Object { $_.Name -like 'workloadSelectionStatus.*' })
        $unknown = @($present | Where-Object { $keys -notcontains $_.Name } | ForEach-Object { $_.Name })
        if (-not $present.Count -or $unknown.Count) { throw "the portal shows other components than the tool knows ($($unknown -join ', ')); nothing was sent." }
        if (@($present | Where-Object { "$($_.Value)" -ne 'True' }).Count) {
            $fields = [ordered]@{ appId = 11161 }; foreach ($key in $keys) { $fields[$key] = 'true' }
            [void](Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/app_connectors/set_app_settings/' -Method POST -Body (ConvertTo-Json -InputObject $fields -Compress) -ContentType 'application/json' -ErrorAction Stop)
        }
    } catch { $errors += "Microsoft 365 connector components: $($_.Exception.Message)" }
}
if ($Changes.ContainsKey('AzureConnector')) {
    # recorded from the portal: POST v1/app_connectors/<appId>/enable_app_connector/ {"saasId":12260,"appName":"Microsoft Azure","appInstanceName":null}.
    # Only enabling was recorded. Read again first: only Azure connectors that exist and are still disabled are enabled.
    try {
        if (-not $Changes['AzureConnector']) { throw 'disabling the connector is not supported; use the portal.' }
        $base = 'https://security.microsoft.com/apiproxy/mcas/cas/api'
        $azure = @((Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/" -Method POST -Body '{"limit":500}' -ContentType 'application/json' -ErrorAction Stop).data | Where-Object { $_ -and "$($_.appId)" -eq '12260' })
        if (-not $azure.Count) { throw 'there is no Microsoft Azure app connector; connect it in the portal.' }
        foreach ($connector in @($azure | Where-Object { -not $_.api.isEnabled })) {
            $instance = "$($connector.instanceName)"
            $body = ConvertTo-Json -Compress -InputObject ([ordered]@{ saasId = 12260; appName = "$($connector.name)"; appInstanceName = $(if ($instance) { $instance } else { $null }) })
            [void](Invoke-XdrRestMethod -Uri "$base/v1/app_connectors/12260/enable_app_connector/" -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop)
        }
    } catch { $errors += "Microsoft Azure app connector: $($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdoAutomation = @'
# read fresh in the same call (with its current _etag), change only these switches and, like the portal, record the
# signed-in account as the automation approver
$errors = @()
try {
    $config = Read-Air
    if (-not $config) { throw 'The portal returned no automation settings.' }
    foreach ($key in @($Changes.Keys)) { $config.$key = [bool]$Changes[$key] }
    $config.AutomationApproverUpn = $Extra.User
    $answer = Invoke-XdrRestMethod -Uri "https://security.microsoft.com/apiproxy/di/Save/AirConfiguration?tenantid=$ExpectedTenant" -Method POST -Body (ConvertTo-Json -InputObject $config -Depth 5 -Compress) -ContentType 'application/json' -ErrorAction Stop
    if ($answer -and $answer -isnot [string] -and $answer.PSObject.Properties['ResultCode'] -and "$($answer.ResultCode)" -and [int]$answer.ResultCode -ne 200) { $errors += "Result code $($answer.ResultCode): $($answer.ErrorData.ErrorMessage)" }
    elseif ($answer -and $answer -isnot [string] -and $answer.ErrorData -and "$($answer.ErrorData.ErrorMessage)") { $errors += "$($answer.ErrorData.ErrorMessage)" }
} catch { $errors += "$($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdoTenant = @'
$errors = @()
if ($Changes.ContainsKey('SafeAttachmentsForSpoTeamsOdb')) { try { Set-AtpPolicyForO365 -EnableATPForSPOTeamsODB:([bool]$Changes['SafeAttachmentsForSpoTeamsOdb']) -ErrorAction Stop } catch { $errors += "Set-AtpPolicyForO365: $($_.Exception.Message)" } }
if ($Changes.ContainsKey('PriorityAccountProtection')) { try { Set-EmailTenantSettings -EnablePriorityAccountProtection:([bool]$Changes['PriorityAccountProtection']) -ErrorAction Stop } catch { $errors += "Set-EmailTenantSettings: $($_.Exception.Message)" } }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdoTeams = @'
$errors = @()
$p = @{ Identity = $Extra.TeamsPolicy; ErrorAction = 'Stop' }
foreach ($key in @($Changes.Keys)) { $p[$key] = if ($key -eq 'ZapEnabled') { [bool]$Changes[$key] } else { "$($Changes[$key])" } }
try { Set-TeamsProtectionPolicy @p } catch { $errors += "Set-TeamsProtectionPolicy: $($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    MdoReported = @'
$errors = @()
try { Set-ReportSubmissionPolicy -Identity $Extra.ReportPolicy -ReportChatMessageEnabled:([bool]$Changes['TeamsReporting']) -ErrorAction Stop } catch { $errors += "Set-ReportSubmissionPolicy: $($_.Exception.Message)" }
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
}

# Creates the missing email policies of the blueprint, one policy page at a time (the policy pages' own create script)
function Invoke-BlMdoPolicies {
    param([hashtable]$Changes)
    $problems = @()
    foreach ($name in @($Changes.Keys)) {
        $pageKey = $script:BlPolicyPages[$name]; $title = $script:MdoPages[$pageKey].Title
        $parts = @(Get-BlMdoParts $pageKey $Changes[$name])
        $result = Invoke-ExoAction -Status "Creating the $($title.ToLower()) policy..." -Params '$Parts' -Arguments @(, [object[]]$parts) -Body $script:MdoCreateBody
        $exists = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'MdoExists' })[0]
        if ($exists) { $problems += "$title`: nothing was created, because the tenant already has $(@($exists.Items) -join ', ')."; continue }
        $outcomes = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'MdoResult' })
        if (-not $outcomes.Count) { $problems += "$title`: creating the policy failed. $(@($result.Errors | Select-Object -First 2) -join ' ')"; continue }
        foreach ($outcome in $outcomes) {
            if ("$($outcome.Status)" -notin 'Created', 'Set') { $problems += "$($outcome.Label): $($outcome.Status). $($outcome.Message)" }
            if (@($outcome.Differences).Count) { $problems += "$($outcome.Label): read back with a different value: $(@($outcome.Differences) -join '; ')" }
        }
    }
    return $problems
}

# Applies the changes of one area; returns the problems reported
function Set-BlArea {
    param([string]$Area, [hashtable]$Changes, $State)
    if ($Area -eq 'MdoPolicies') { return @(Invoke-BlMdoPolicies $Changes) }
    if ($Area -eq 'IntunePolicies') { return @(Invoke-BlIntunePolicies $Changes) }
    $def = $script:BaselineAreas[$Area]
    $extra = @{ User = "$(if ($script:Connection) { $script:Connection.UserName })"; TeamsPolicy = "$($State.Extra.TeamsPolicy)"; ReportPolicy = "$($State.Extra.ReportPolicy)" }
    $body = switch ($Area) { 'MdaSettings' { $script:MdaFormHelper + "`n" + $script:BlWriters[$Area] } 'MdoAutomation' { $script:MdoAirReadWorker + "`n" + $script:BlWriters[$Area] } default { $script:BlWriters[$Area] } }
    $status = "Applying the blueprint: $($def.Label.ToLower())..."
    $result = if ($def.Session -eq 'Exo') { Invoke-ExoAction -Status $status -Params '$Changes, $Extra' -Arguments @($Changes, $extra) -Body $body }
              else { Invoke-PortalAction -Status $status -Params '$Changes, $Extra' -Arguments @($Changes, $extra) -Body $body }
    $item = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'BlSet' })[-1]
    $problems = @(if ($item) { @($item.Errors) } else { 'No answer from the worker.' }) + @($result.Errors)
    return @($problems | Where-Object { $_ } | Select-Object -Unique)
}

# The tenant of every connected sign-in the settings need (session -> tenant)
function Get-BlSessionTenants($Settings) {
    $tenants = [ordered]@{}
    foreach ($session in $script:BlSessionOrder) { if ((Get-BlSessions $Settings) -contains $session) { $tenant = Get-CuSessionTenant $session; if ($tenant) { $tenants[$session] = $tenant } } }
    return $tenants
}

# Settings of the Defender portal, Exchange and Graph sessions together only go to one tenant
function Assert-BlSameTenant {
    param($Settings)
    $tenants = Get-BlSessionTenants $Settings
    if (@($tenants.Values | Select-Object -Unique).Count -gt 1) {
        throw "The sign-ins belong to different tenants ($(@($tenants.Keys | ForEach-Object { "$($script:BlSessionNames[$_]): $($tenants[$_])" }) -join ', ')). Sign in to the same customer on every page first."
    }
}

# What the confirmation must point out for the chosen settings
function Get-BlApplyNotes {
    param($Settings)
    $notes = @()
    foreach ($setting in $Settings) {
        switch ("$($setting.Area)|$($setting.Name)") {
            'MdiFeatures|IsAutoActivationEnabled' { if ($setting.Value) { $notes += 'Automatic sensor activation: every eligible server onboarded to Defender for Endpoint is activated with the Defender for Identity sensor v3.x, starting within about an hour.' } }
            'MdiActionAccount|UseLocalSystem'     { if (-not $setting.Value) { $notes += 'Dedicated action account: register the account (preferably a gMSA) under Settings > Identities > Manage action accounts, or response actions fail.' } }
            'MdeScope|Enabled'                    { if ($setting.Value) { $notes += 'Enforcement scope: Defender for Endpoint applies the endpoint security policies from Intune to the chosen platforms. It also needs the Microsoft Defender for Endpoint connector in Intune.' } else { $notes += 'Enforcement scope off: security settings management stops for every device, and the Configuration Manager setting is turned off too.' } }
            'MdaSettings|UserEnrichment'          { if ($setting.Value) { $notes += 'User enrichment: users from Cloud Discovery logs that were uploaded before can show up twice.' } }
            'MdaSettings|M365Components'          { $notes += 'Microsoft 365 connector components: all six are turned on, as Edit settings in the portal does. Defender for Cloud Apps then collects this data from Microsoft 365.' }
            'MdaSettings|AzureConnector'          { $notes += 'Microsoft Azure app connector: enabled with the connection set up before. If that connection no longer works, the connector stays disconnected: connect it again in the portal.' }
            'MdaSettings|EnforceAppAccess'        { if ($setting.Value) { $notes += 'Enforce app access: apps marked Unsanctioned are blocked on devices onboarded to Defender for Endpoint. Check which apps are marked Unsanctioned first.' } else { $notes += 'Enforce app access off: the portal also removes the blocked app domains it gave to Defender for Endpoint.' } }
        }
    }
    $scopeAll = @($Settings | Where-Object { $_.Area -eq 'MdeScope' -and "$($_.Value)" -eq 'AllDevices' } | ForEach-Object { $_.Name })
    if ($scopeAll.Count) { $notes += "Enforcement scope 'all devices' ($($scopeAll -join ', ')): the Intune endpoint security policies apply to every device of that platform, not only to devices tagged MDE-Management." }
    if (@($Settings | Where-Object { $_.Area -eq 'MdeScope' -and "$($_.Value)" -eq 'TaggedDevices' }).Count) { $notes += "Enforcement scope 'tagged devices': only devices with the tag MDE-Management get the Intune endpoint security policies." }
    if (@($Settings | Where-Object { $_.Area -eq 'MdoPolicies' }).Count) { $notes += "New email policies apply to all accepted domains ($(@($script:ExoConnection.Domains) -join ', ')) and are turned on immediately." }
    if (@($Settings | Where-Object { $_.Area -eq 'MdoAutomation' }).Count) { $notes += "MDO automation: like the portal, $($script:Connection.UserName) is recorded as the automation approver." }
    if (@($Settings | Where-Object { $_.Area -eq 'IntunePolicies' }).Count) { $notes += 'Intune policies are created without an assignment: no device gets them until you assign them to a group in the Intune admin center.' }
    if (@($Settings | Where-Object { $_.Area -eq 'IntunePolicies' -and $_.Name -eq 'ForgottenSettings' }).Count) { $notes += 'The forgotten Defender settings policy is a settings catalog policy (Devices > Configuration). A setting or value Intune does not offer is left out.' }
    return $notes
}

# ---------- page ----------
function Update-BlSessionText {
    if (-not $txtBlSessions) { return }
    if (-not $script:BlBaseline) { $txtBlSessions.Text = ''; return }
    $sessions = Get-BlSessions $script:BlBaseline.Settings
    $parts = @(); $allConnected = $true
    foreach ($session in $script:BlSessionOrder) {
        if ($sessions -notcontains $session) { continue }
        $connected = Test-BlSession $session
        if (-not $connected) { $allConnected = $false }
        $parts += "$($script:BlSessionNames[$session]): $(if ($connected) { "connected (tenant $(Get-CuSessionTenant $session))" } else { 'not connected' })"
    }
    $text = "Needs $($parts -join '   |   ')"
    $mismatch = @((Get-BlSessionTenants $script:BlBaseline.Settings).Values | Select-Object -Unique).Count -gt 1
    if ($mismatch) { $text += "`nWARNING: the sign-ins belong to different tenants." }
    $txtBlSessions.Text = $text
    $txtBlSessions.Foreground = if ($mismatch) { '#B10E1C' } elseif ($allConnected) { '#0E700E' } else { '#8A5A00' }
}

function Show-BlComparison {
    param([hashtable]$Results = @{})
    $baseline = $script:BlBaseline
    foreach ($button in $btnBlSelectDiff, $btnBlSelectNone, $btnBlApply, $btnBlReport) { $button.IsEnabled = $false }
    if (-not $baseline) { $dgBl.ItemsSource = $null; $script:BlTable = $null; $txtBlSummary.Text = ''; $btnBlRead.IsEnabled = $false; $btnBlWindow.IsEnabled = $false; return }
    $btnBlRead.IsEnabled = $true
    $rows = @(Compare-MenuBaseline $baseline $script:BlState)
    $table = New-Object System.Data.DataTable
    foreach ($column in 'Area', 'Setting', 'Baseline', 'Current', 'Status', 'State', 'Reason', 'Key') { [void]$table.Columns.Add($column, [string]) }
    [void]$table.Columns.Add('Selected', [bool]); [void]$table.Columns.Add('CanApply', [bool])
    foreach ($row in $rows) {
        $state = $row.State; $status = $row.Status
        if ($Results.ContainsKey($row.Key)) { if ($row.State -eq 'Match') { $state = 'Applied'; $status = 'Applied' } else { $state = 'Failed'; $status = "Not applied: $($row.Status)" } }
        $area = $script:BaselineAreas[$row.Area]
        $new = $table.NewRow()
        $new.Area = Get-BlAreaLabel $row.Area $baseline; $new.Setting = $area.Settings[$row.Name].Label
        $new.Baseline = Format-BlValue $row.Baseline; $new.Current = Format-BlValue $row.Current
        $new.Status = $status; $new.State = $state; $new.Reason = $row.Reason; $new.Key = $row.Key
        $new.CanApply = [bool]$row.CanApply; $new.Selected = $false
        $table.Rows.Add($new)
    }
    $script:BlTable = $table
    $dgBl.ItemsSource = $table.DefaultView
    $btnBlWindow.IsEnabled = ($table.Rows.Count -gt 0)
    if (-not $script:BlState) { $txtBlSummary.Text = "$($rows.Count) setting(s) in this blueprint. Read the tenant to compare them."; return }
    $count = @{}; foreach ($name in 'Match', 'Differs', 'Manual', 'Unavailable') { $count[$name] = @($rows | Where-Object { $_.State -eq $name }).Count }
    $summary = "$($count.Match) of $($rows.Count) settings match the blueprint '$($baseline.Name)', $($count.Differs) differ"
    if ($count.Manual) { $summary += ", $($count.Manual) need a change in the portal" }
    if ($count.Unavailable) { $summary += ", $($count.Unavailable) cannot be compared or set" }
    $summary += ".  Read at $($script:BlState.ReadAt.ToString('HH:mm:ss'))"
    if ($script:BlState.Tenants.Count) { $summary += " from " + (@($script:BlState.Tenants.Keys | ForEach-Object { "$_ (tenant $($script:BlState.Tenants[$_]))" }) -join ' and ') }
    $summary += '.'
    if (@($script:BlState.Warnings).Count) { $summary += "`nSome information could not be read: $(@($script:BlState.Warnings) -join '; ')" }
    $txtBlSummary.Text = $summary
    $btnBlSelectDiff.IsEnabled = ($count.Differs -gt 0); $btnBlSelectNone.IsEnabled = ($count.Differs -gt 0); $btnBlApply.IsEnabled = ($count.Differs -gt 0)
    $btnBlReport.IsEnabled = $true
}

# Forgets what was read (another tenant, signed out); the loaded blueprint stays
function Clear-BaselinesPage {
    $script:BlState = $null; $script:BlLastApply = $null
    if (-not $dgBl) { return }
    Show-BlComparison
    Update-BlSessionText
    $txtBlApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
}

# 'All menus': the blueprint of every menu (the file chosen for it in this session, or the default file), each with the
# chosen customer's overrides, as one list. Throws with the problems of every file that cannot be loaded.
function Import-AllBlueprints {
    $settings = @(); $files = @(); $problems = @(); $overrides = 0
    foreach ($menu in $script:BaselineMenus.Keys) {
        $path = if ($script:BlFiles.ContainsKey($menu)) { $script:BlFiles[$menu] } else { Join-Path $script:BaselineFolder $script:BaselineMenus[$menu].File }
        try {
            $one = Merge-CustomerOverrides (Import-MenuBaseline $path $menu)
            $settings += @($one.Settings); $files += $one.Path
            if ($one.PSObject.Properties['Overrides'] -and $one.Overrides) { $overrides += [int]$one.Overrides }
        } catch { $problems += "$($script:BaselineMenus[$menu].Title): $($_.Exception.Message)" }
    }
    if ($problems.Count) { throw "Not every blueprint could be loaded:`n - $($problems -join "`n - ")" }
    $all = [PSCustomObject]@{ Menu = 'All'; Name = 'All blueprints'; Version = ''; Description = "The blueprints of every menu together: $(@($script:BaselineMenus.Values | ForEach-Object { $_.Title }) -join ', ')."; Path = ($files -join '; '); Files = $files; Settings = $settings }
    if ($script:Customer) { $all | Add-Member -NotePropertyName Overrides -NotePropertyValue $overrides; $all | Add-Member -NotePropertyName Customer -NotePropertyValue $script:Customer.Name }
    return $all
}
function Get-BlAreaLabel([string]$Area, $Baseline) {
    $label = $script:BaselineAreas[$Area].Label
    if ($Baseline -and $Baseline.Menu -eq 'All') { return "$($script:BaselineMenus[$script:BaselineAreas[$Area].Menu].Title): $label" }    # 'Advanced features' exists in two menus
    return $label
}

function Set-BlMenu {
    param([string]$Menu, [string]$Path)
    $single = ($Menu -ne 'All')
    foreach ($button in $btnBlBrowse, $btnBlEdit) { $button.IsEnabled = $single }
    if (-not $single) {
        $script:BlMenu = 'All'; $script:BlPath = ''
        $script:BlBaseline = $null; $script:BlState = $null; $script:BlLastApply = $null
        try {
            $script:BlBaseline = Import-AllBlueprints
            $txtBlFile.Foreground = '#111827'
            $txtBlFile.Text = "All blueprints  -  $(@($script:BlBaseline.Settings).Count) setting(s).  $($script:BlBaseline.Description)`nFiles: $(@($script:BlBaseline.Files | ForEach-Object { Split-Path -Leaf $_ }) -join ', ') (folder $($script:BaselineFolder)). Choose one menu to use another file or to edit one."
            if ($script:Customer) {
                $txtBlFile.Text += "`nCustomer: $($script:Customer.Name) - " + $(if ($script:BlBaseline.Overrides) { "$($script:BlBaseline.Overrides) value(s) come from the customer file (marked 'Customer' in the reason)." } else { 'no overrides.' }) +
                    $(if ($script:Customer.TenantId) { " Applies only to tenant $($script:Customer.TenantId)." } else { '' })
            }
        }
        catch { $txtBlFile.Foreground = '#B10E1C'; $txtBlFile.Text = "$($_.Exception.Message)" }
        $txtBlApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
        Show-BlComparison
        Update-BlSessionText
        return
    }
    if (-not $Path) { $Path = if ($script:BlFiles.ContainsKey($Menu)) { $script:BlFiles[$Menu] } else { Join-Path $script:BaselineFolder $script:BaselineMenus[$Menu].File } }
    $script:BlMenu = $Menu; $script:BlPath = $Path
    $script:BlBaseline = $null; $script:BlState = $null; $script:BlLastApply = $null
    try {
        $script:BlBaseline = Merge-CustomerOverrides (Import-MenuBaseline $Path $Menu)
        $script:BlPath = $script:BlBaseline.Path
        $script:BlFiles[$Menu] = $script:BlBaseline.Path
        $version = if ($script:BlBaseline.Version) { " (version $($script:BlBaseline.Version))" } else { '' }
        $txtBlFile.Foreground = '#111827'
        $txtBlFile.Text = "$($script:BlBaseline.Name)$version  -  $(@($script:BlBaseline.Settings).Count) setting(s).  $($script:BlBaseline.Description)`nFile: $($script:BlBaseline.Path)"
        if ($script:Customer) {
            $txtBlFile.Text += "`nCustomer: $($script:Customer.Name) - " + $(if ($script:BlBaseline.PSObject.Properties['Overrides'] -and $script:BlBaseline.Overrides) { "$($script:BlBaseline.Overrides) value(s) of this blueprint come from the customer file (marked 'Customer' in the reason)." } else { 'no overrides for this menu.' }) +
                $(if ($script:Customer.TenantId) { " Applies only to tenant $($script:Customer.TenantId)." } else { '' })
        }
    }
    catch {
        $txtBlFile.Foreground = '#B10E1C'
        $txtBlFile.Text = "$($_.Exception.Message)`nFile: $Path"
    }
    $txtBlApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
    Show-BlComparison
    Update-BlSessionText
}

function Invoke-MenuBaselineApply {
    $baseline = $script:BlBaseline
    if (-not $baseline -or -not $script:BlState -or -not $script:BlTable) { throw 'Read the tenant first.' }
    $dgBl.CommitEdit() | Out-Null
    $selected = @($script:BlTable.Rows | Where-Object { $_.Selected -and $_.CanApply } | ForEach-Object { "$($_.Key)" })
    if (-not $selected.Count) { throw 'Tick at least one setting that differs from the blueprint.' }
    # the values come from the blueprint, never from the grid
    $wanted = @($baseline.Settings | Where-Object { $selected -contains "$($_.Area)|$($_.Name)" })
    Assert-BlSameTenant $wanted
    Assert-CustomerTenant (Get-BlSessions $wanted)
    if (@($wanted | Where-Object { $_.Area -eq 'MdoAutomation' }).Count -and -not "$($script:Connection.UserName)") { throw 'The name of the signed-in account is not known, and the portal records it as the MDO automation approver. Sign in again on the Defender Sign-in page.' }
    if (@($wanted | Where-Object { $_.Area -eq 'MdoPolicies' }).Count -and -not @($script:ExoConnection.Domains).Count) { throw 'No accepted domains were found in the Exchange session, so the email policies would apply to nobody. Sign in to Exchange again.' }

    $label = { param($s) "$(Get-BlAreaLabel $s.Area $baseline): $($script:BaselineAreas[$s.Area].Settings[$s.Name].Label)" }
    $lines = @($wanted | Select-Object -First 14 | ForEach-Object { " - $(& $label $_): $(Format-BlValue $script:BlState.Values["$($_.Area)|$($_.Name)"]) -> $(Format-BlValue $_.Value)" })
    if ($wanted.Count -gt 14) { $lines += " - ... and $($wanted.Count - 14) more" }
    $tenants = @((Get-BlSessions $wanted) | ForEach-Object { "$($script:BlSessionNames[$_] -replace ' Sign-in', ''): tenant $(Get-CuSessionTenant $_) as $(Get-BlSessionAccount $_)" })
    $notes = @(Get-BlApplyNotes $wanted)
    $question = "Apply $($wanted.Count) setting(s) of the blueprint '$($baseline.Name)'?`n`n$($tenants -join "`n")`n`n$($lines -join "`n")" +
        $(if ($notes.Count) { "`n`nPlease note:`n - " + ($notes -join "`n - ") } else { '' }) + "`n`nThe changes take effect immediately for the whole tenant."
    if ((Show-Message $question 'Apply Blueprint' 'Warning' 'YesNo') -ne 'Yes') { return }

    # read again right before writing: the tenant may have changed meanwhile
    $script:BlState = Read-MenuBaselineState $baseline 'Checking the tenant before the change...'
    $before = [ordered]@{}; $changes = [ordered]@{}
    foreach ($row in @(Compare-MenuBaseline $baseline $script:BlState)) {
        if ($selected -notcontains $row.Key -or -not $row.CanApply) { continue }
        $before[$row.Key] = $row.Current
        if (-not $changes.Contains($row.Area)) { $changes[$row.Area] = @{} }
        $changes[$row.Area][$row.Name] = $row.Baseline
    }
    if (-not $before.Count) { Show-BlComparison; Show-Message 'The selected settings already match the blueprint, or can no longer be set; nothing was changed.' 'Apply Blueprint' | Out-Null; return }

    $problems = @()
    foreach ($area in @($changes.Keys)) {
        try { $problems += @(Set-BlArea $area $changes[$area] $script:BlState | ForEach-Object { "$($script:BaselineAreas[$area].Label): $_" }) }
        catch { $problems += "$($script:BaselineAreas[$area].Label): $($_.Exception.Message)" }
    }
    $script:BlState = Read-MenuBaselineState $baseline 'Reading the tenant again to verify the change...'
    $after = @{}; foreach ($row in @(Compare-MenuBaseline $baseline $script:BlState)) { $after[$row.Key] = $row }
    $applied = @(foreach ($key in $before.Keys) {
        $area, $name = $key -split '\|', 2
        [PSCustomObject]@{ Area = $area; Name = $name; Before = $before[$key]; Wanted = $after[$key].Baseline; After = $after[$key].Current; Succeeded = ($after[$key].State -eq 'Match') }
    })
    $script:BlLastApply = [PSCustomObject]@{ At = Get-Date; Changes = $applied; Errors = @($problems | Select-Object -Unique) }
    $results = @{}; foreach ($change in $applied) { $results["$($change.Area)|$($change.Name)"] = $change.Succeeded }
    Show-BlComparison -Results $results

    $ok = @($applied | Where-Object { $_.Succeeded }).Count; $failed = $applied.Count - $ok
    $txtBlApplyInfo.Text = "$ok setting(s) applied" + $(if ($failed) { ", $failed not applied" } else { '' }) + ". Save the report for the customer file."
    $txtStatus.Text = "Blueprint '$($baseline.Name)': $ok setting(s) applied."
    if ($failed -or $problems.Count) {
        $text = "$ok setting(s) were applied, $failed were not.`n`nThe grid shows which ones still differ."
        if ($problems.Count) { $text += "`n`nMessages:`n - " + ((@($problems | Select-Object -Unique -First 6)) -join "`n - ") }
        Show-Message $text 'Apply Blueprint' 'Warning' | Out-Null
    } else { Show-Message "All $ok setting(s) were applied and verified." 'Apply Blueprint' | Out-Null }
}

function New-BlReportHtml {
    param($Baseline, $State, $LastApply)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $pill = { param($kind, $text) "<span class=`"pill $kind`">$(& $h $text)</span>" }
    $name = { param($area, $setting) "$($script:BaselineAreas[$area].Settings[$setting].Label)" }
    $rows = @(Compare-MenuBaseline $Baseline $State)
    $body = New-Object System.Text.StringBuilder
    [void]$body.Append('<section class="card"><h2>Summary</h2><table class="meta"><tbody>')
    $menuTitle = if ($Baseline.Menu -eq 'All') { 'All menus' } else { $script:BaselineMenus[$Baseline.Menu].Title }
    $facts = [ordered]@{ 'Menu' = $menuTitle; 'Blueprint' = "$($Baseline.Name)$(if ($Baseline.Version) { " (version $($Baseline.Version))" })"; $(if ($Baseline.Menu -eq 'All') { 'Blueprint files' } else { 'Blueprint file' }) = $Baseline.Path }
    if ($Baseline.PSObject.Properties['Overrides'] -and $Baseline.Overrides) { $facts['Customer overrides'] = "$($Baseline.Overrides) value(s) from the customer file of $($Baseline.Customer)" }
    foreach ($key in $State.Tenants.Keys) { $facts["Tenant ($key)"] = $State.Tenants[$key] }
    $facts['Read at'] = $State.ReadAt.ToString('yyyy-MM-dd HH:mm')
    $facts['Settings in the blueprint'] = $rows.Count
    $facts['Match the blueprint'] = @($rows | Where-Object { $_.State -eq 'Match' }).Count
    $facts['Differ from the blueprint'] = @($rows | Where-Object { $_.State -eq 'Differs' }).Count
    $facts['Need a change in the portal'] = @($rows | Where-Object { $_.State -eq 'Manual' }).Count
    $facts['Cannot be compared or set'] = @($rows | Where-Object { $_.State -eq 'Unavailable' }).Count
    foreach ($key in $facts.Keys) { [void]$body.Append("<tr><td>$(& $h $key)</td><td>$(& $h $facts[$key])</td></tr>") }
    [void]$body.Append('</tbody></table></section>')
    if ($LastApply) {
        [void]$body.Append("<section class=`"card`"><h2>Changes made</h2><p class=`"sub`">Applied on $(& $h $LastApply.At.ToString('yyyy-MM-dd HH:mm'))</p><table><thead><tr><th>Area</th><th>Setting</th><th>Before</th><th>After</th><th>Result</th></tr></thead><tbody>")
        foreach ($change in $LastApply.Changes) {
            [void]$body.Append("<tr><td>$(& $h (Get-BlAreaLabel $change.Area $Baseline))</td><td>$(& $h (& $name $change.Area $change.Name))</td><td>$(& $h (Format-BlValue $change.Before))</td><td>$(& $h (Format-BlValue $change.After))</td><td>$(if ($change.Succeeded) { & $pill 'good' 'Applied' } else { & $pill 'bad' 'Not applied' })</td></tr>")
        }
        [void]$body.Append('</tbody></table>')
        if (@($LastApply.Errors).Count) { [void]$body.Append('<p class="error">Messages:<br>' + ((@($LastApply.Errors) | ForEach-Object { & $h $_ }) -join '<br>') + '</p>') }
        [void]$body.Append('</section>')
    }
    [void]$body.Append('<section class="card"><h2>Blueprint compared with the tenant</h2><table><thead><tr><th>Area</th><th>Setting</th><th>Blueprint</th><th>Tenant</th><th>Status</th><th style="width:34%">Reason</th></tr></thead><tbody>')
    foreach ($row in $rows) {
        $status = switch ($row.State) { 'Match' { & $pill 'good' 'Matches' } 'Differs' { & $pill 'bad' 'Differs' } default { & $pill 'warn' $row.Status } }
        [void]$body.Append("<tr><td>$(& $h (Get-BlAreaLabel $row.Area $Baseline))</td><td>$(& $h (& $name $row.Area $row.Name))</td><td>$(& $h (Format-BlValue $row.Baseline))</td><td>$(& $h (Format-BlValue $row.Current))</td><td>$status</td><td class=`"desc`">$(& $h $row.Reason)</td></tr>")
    }
    [void]$body.Append('</tbody></table></section>')
    $title = if ($Baseline.Menu -eq 'All') { 'All blueprints report' } else { "$($script:BaselineMenus[$Baseline.Menu].Title) blueprint report" }
    return @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(& $h $title)</title>
<style>
  body { margin:0; font-family:"Segoe UI",Arial,sans-serif; font-size:14px; line-height:1.45; color:#111827; background:#F3F4F6; }
  header { background:#1B2A41; color:#fff; padding:28px 40px; } header h1 { margin:0 0 6px; font-size:26px; font-weight:600; } header p { margin:0; color:#C9D4E3; }
  main { max-width:1180px; margin:0 auto; padding:24px 40px 60px; }
  .card { background:#fff; border:1px solid #E1E4EA; border-bottom-width:2px; border-radius:8px; padding:20px 24px; margin-bottom:22px; }
  h2 { margin:0 0 10px; font-size:19px; font-weight:600; } .sub { color:#5B6472; margin:0 0 10px; }
  table { width:100%; border-collapse:collapse; } th { text-align:left; background:#EEF2F7; padding:7px 10px; font-size:12.5px; }
  td { padding:7px 10px; border-bottom:1px solid #EEF0F3; vertical-align:top; overflow-wrap:anywhere; } tr:last-child td { border-bottom:none; }
  table.meta { width:auto; } table.meta td { border:none; padding:2px 18px 2px 0; } table.meta td:first-child { color:#5B6472; white-space:nowrap; }
  td.desc { color:#5B6472; font-size:12.5px; }
  .pill { display:inline-block; padding:1px 10px; border-radius:10px; font-size:12px; }
  .pill.good { background:#DFF6DD; color:#0E700E; } .pill.bad { background:#FDE7E9; color:#B10E1C; } .pill.warn { background:#FFF4CE; color:#8A5A00; }
  .error { background:#FDE7E9; color:#B10E1C; padding:10px 12px; border-radius:6px; margin:12px 0 0; }
  footer { color:#5B6472; font-size:12px; text-align:center; padding:0 0 30px; }
  @media print { body { background:#fff; font-size:11px; } header { background:#fff; color:#000; padding:0 0 12px; border-bottom:2px solid #000; } header p { color:#333; } main { padding:12px 0; max-width:none; } .card { border:none; padding:0; } tr { page-break-inside:avoid; } }
</style></head>
<body>
<header><h1>$(& $h $title)</h1><p>Created $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p></header>
<main>
$($body.ToString())
</main>
<footer>Created with Defender Configurator v$ScriptVersion. The settings show the configuration at the moment they were read.</footer>
</body></html>
"@
}

# ---------- events ----------
foreach ($blMenuKey in $script:BaselineMenus.Keys) {
    $entry = New-Object System.Windows.Controls.ComboBoxItem
    $entry.Content = $script:BaselineMenus[$blMenuKey].Title; $entry.Tag = $blMenuKey
    [void]$cmbBlMenu.Items.Add($entry)
}
$entry = New-Object System.Windows.Controls.ComboBoxItem; $entry.Content = 'All menus'; $entry.Tag = 'All'; [void]$cmbBlMenu.Items.Add($entry)
$cmbBlMenu.Add_SelectionChanged({ if ($cmbBlMenu.SelectedItem) { Set-BlMenu "$($cmbBlMenu.SelectedItem.Tag)" } })
$btnMenuBaselines.Add_Click({ Update-BlSessionText })

$btnBlBrowse.Add_Click({
    try {
        if (-not $script:BlMenu) { return }
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Filter = 'Blueprint files (*.json)|*.json|All files (*.*)|*.*'
        $folder = if ($script:BlPath) { Split-Path -Parent $script:BlPath } else { $script:BaselineFolder }
        if (Test-Path -LiteralPath $folder) { $dialog.InitialDirectory = $folder }
        if (-not $dialog.ShowDialog($Form)) { return }
        [void](Import-MenuBaseline $dialog.FileName $script:BlMenu)    # check first, so a wrong file does not replace the loaded one
        Set-BlMenu $script:BlMenu $dialog.FileName
        $txtStatus.Text = "Blueprint '$($script:BlBaseline.Name)' loaded."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
})
$btnBlReload.Add_Click({ if ($script:BlMenu) { Set-BlMenu $script:BlMenu $script:BlPath; if ($script:BlBaseline) { $txtStatus.Text = "Blueprint '$($script:BlBaseline.Name)' reloaded." } } })
$btnBlEdit.Add_Click({
    try {
        if (-not $script:BlPath -or -not (Test-Path -LiteralPath $script:BlPath)) { throw "The blueprint file '$($script:BlPath)' does not exist." }
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$($script:BlPath)`""
        $txtStatus.Text = 'After saving the file, click Reload.'
    }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
})
$btnBlFolder.Add_Click({
    try {
        $folder = if ($script:BlPath -and (Test-Path -LiteralPath $script:BlPath)) { Split-Path -Parent $script:BlPath } else { $script:BaselineFolder }
        if (-not (Test-Path -LiteralPath $folder)) { throw "The folder '$folder' does not exist." }
        Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList "`"$folder`""
    }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprint' 'Error' | Out-Null }
})
$btnBlRead.Add_Click({
    try {
        if (-not $script:BlBaseline) { throw 'Load a blueprint first.' }
        $sessions = Get-BlSessions $script:BlBaseline.Settings
        if (-not @($sessions | Where-Object { Test-BlSession $_ }).Count) { throw "Sign in first on the $((@($sessions | ForEach-Object { $script:BlSessionNames[$_] })) -join ' and ') page." }
        $script:BlState = Read-MenuBaselineState $script:BlBaseline
        $script:BlLastApply = $null
        Show-BlComparison
        Update-BlSessionText
        $txtBlApplyInfo.Text = 'Tick the settings to change, then click Apply. Nothing is changed until you confirm.'
        $txtStatus.Text = 'Tenant settings read.'
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Blueprints' 'Error' | Out-Null } }
})
# A comparison in a large, resizable window. It shows the same rows (its own view, so its filter does not touch the
# page): a tick there is a tick on the page, and Apply on the page uses it. Used by Apply Blueprints and Customer Settings.
# Columns: @(@{ Header; Binding; Width; Status }) after the Apply column; Status = $true gets the coloured state style.
function New-ComparisonWindow {
    param([System.Data.DataTable]$Table, [string]$Title, [string]$Heading, [string]$Summary, [object[]]$Columns,
          [string]$DiffLabel = 'Select All Differences', [bool]$CanSelect, [string]$Hint, [string]$OnlyLabel = 'Show only settings that differ or need attention')
    if (-not $Table) { return $null }
    $h = { param($t) [System.Security.SecurityElement]::Escape("$t") }
    $columnXaml = foreach ($column in $Columns) {
        $width = if ($column.Width) { $column.Width } else { '*' }
        $minWidth = if ($width -match '\*') { ' MinWidth="200"' } else { '' }
        if ($column.Status) {
            @"
          <DataGridTextColumn Header="$(& $h $column.Header)" Binding="{Binding $($column.Binding)}" Width="$width"$minWidth IsReadOnly="True">
            <DataGridTextColumn.ElementStyle>
              <Style TargetType="TextBlock">
                <Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Margin" Value="4,4"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#5B6472"/>
                <Style.Triggers>
                  <DataTrigger Binding="{Binding State}" Value="Match"><Setter Property="Foreground" Value="#0E700E"/></DataTrigger>
                  <DataTrigger Binding="{Binding State}" Value="Differs"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                  <DataTrigger Binding="{Binding State}" Value="Manual"><Setter Property="Foreground" Value="#8A5A00"/></DataTrigger>
                  <DataTrigger Binding="{Binding State}" Value="Extra"><Setter Property="FontWeight" Value="Normal"/></DataTrigger>
                  <DataTrigger Binding="{Binding State}" Value="Applied"><Setter Property="Foreground" Value="#0F6CBD"/></DataTrigger>
                  <DataTrigger Binding="{Binding State}" Value="Failed"><Setter Property="Foreground" Value="#B10E1C"/></DataTrigger>
                </Style.Triggers>
              </Style>
            </DataGridTextColumn.ElementStyle>
          </DataGridTextColumn>
"@
        } else {
            $colour = if ($column.Muted) { '<Setter Property="Foreground" Value="#374151"/>' } else { '' }
            @"
          <DataGridTextColumn Header="$(& $h $column.Header)" Binding="{Binding $($column.Binding)}" Width="$width"$minWidth IsReadOnly="True">
            <DataGridTextColumn.ElementStyle><Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Margin" Value="4,4"/>$colour</Style></DataGridTextColumn.ElementStyle>
          </DataGridTextColumn>
"@
        }
    }
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="1500" Height="850" MinWidth="900" MinHeight="400" WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI">
  <DockPanel Margin="14">
    <StackPanel DockPanel.Dock="Top" Margin="0,0,0,10">
      <TextBlock Name="txtTitle" FontSize="18" FontWeight="SemiBold" Foreground="#111827"/>
      <TextBlock Name="txtSummary" Margin="0,4,0,0" TextWrapping="Wrap" Foreground="#5B6472"/>
    </StackPanel>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,10,0,0" LastChildFill="False">
      <Button DockPanel.Dock="Left" Name="btnDiff" Content="$(& $h $DiffLabel)" Width="180" Padding="8,5" Margin="0,0,8,0"/>
      <Button DockPanel.Dock="Left" Name="btnNone" Content="Select None" Width="120" Padding="8,5" Margin="0,0,16,0"/>
      <CheckBox DockPanel.Dock="Left" Name="chkOnly" Content="$(& $h $OnlyLabel)" VerticalAlignment="Center"/>
      <Button DockPanel.Dock="Right" Content="Close" Width="110" Padding="8,5" IsCancel="True" IsDefault="True"/>
      <TextBlock DockPanel.Dock="Right" VerticalAlignment="Center" Margin="0,0,14,0" Foreground="#5B6472" Text="$(& $h $Hint)"/>
    </DockPanel>
    <Border Background="White" BorderBrush="#E1E4EA" BorderThickness="1" CornerRadius="6">
      <DataGrid Name="dgWin" AutoGenerateColumns="False" BorderThickness="0" SelectionMode="Single" CanUserSortColumns="True" CanUserAddRows="False" CanUserDeleteRows="False"
                HeadersVisibility="Column" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#E5E7EB" AlternatingRowBackground="#F8FAFC" FontSize="13">
        <DataGrid.ColumnHeaderStyle>
          <Style TargetType="DataGridColumnHeader"><Setter Property="Background" Value="#EEF2F7"/><Setter Property="FontWeight" Value="Bold"/><Setter Property="Padding" Value="8,6"/></Style>
        </DataGrid.ColumnHeaderStyle>
        <DataGrid.Columns>
          <DataGridTemplateColumn Header="Apply" Width="60">
            <DataGridTemplateColumn.CellTemplate>
              <DataTemplate><CheckBox IsChecked="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsEnabled="{Binding CanApply}" HorizontalAlignment="Center" VerticalAlignment="Center"/></DataTemplate>
            </DataGridTemplateColumn.CellTemplate>
          </DataGridTemplateColumn>
$($columnXaml -join "`n")
        </DataGrid.Columns>
      </DataGrid>
    </Border>
  </DockPanel>
</Window>
"@
    $window = [Windows.Markup.XamlReader]::Parse($xaml)
    if ($Form.IsVisible) { $window.Owner = $Form }
    $window.Title = $Title
    $window.FindName('txtTitle').Text = $Heading
    $window.FindName('txtSummary').Text = $Summary
    $view = New-Object System.Data.DataView($Table)    # its own view over the same rows
    $grid = $window.FindName('dgWin'); $grid.ItemsSource = $view
    $window.Tag = @{ View = $view; Grid = $grid; Table = $Table }
    $window.FindName('chkOnly').Add_Click({ param($src, $e) $w = [System.Windows.Window]::GetWindow($src); $w.Tag.View.RowFilter = if ($src.IsChecked) { "State <> 'Match' AND State <> 'Extra'" } else { '' } })
    $window.FindName('btnDiff').Add_Click({ param($src, $e) $w = [System.Windows.Window]::GetWindow($src); foreach ($row in $w.Tag.Table.Rows) { $row.Selected = [bool]$row.CanApply } })
    $window.FindName('btnNone').Add_Click({ param($src, $e) $w = [System.Windows.Window]::GetWindow($src); foreach ($row in $w.Tag.Table.Rows) { $row.Selected = $false } })
    $window.FindName('btnDiff').IsEnabled = $CanSelect; $window.FindName('btnNone').IsEnabled = $CanSelect
    $window.Add_Closing({ param($src, $e) $src.Tag.Grid.CommitEdit() | Out-Null })
    return $window
}

function Show-BlComparisonWindow {
    $window = New-BlComparisonWindow
    if (-not $window) { return }
    [void]$window.ShowDialog()
    $dgBl.Items.Refresh()
}
function New-BlComparisonWindow {
    if (-not $script:BlTable) { return $null }
    $dgBl.CommitEdit() | Out-Null
    $name = if ($script:BlBaseline) { "$($script:BlBaseline.Name)" } else { 'Blueprint' }
    New-ComparisonWindow -Table $script:BlTable -Title "Compare: $name" -Heading "$name compared with the tenant" -Summary $txtBlSummary.Text -CanSelect $btnBlSelectDiff.IsEnabled `
        -Hint 'Ticks are kept on the page; apply them there with Apply Selected Settings.' -Columns @(
            @{ Header = 'Area'; Binding = 'Area'; Width = '230' }
            @{ Header = 'Setting'; Binding = 'Setting'; Width = '2*' }
            @{ Header = 'Blueprint'; Binding = 'Baseline'; Width = '140' }
            @{ Header = 'Tenant'; Binding = 'Current'; Width = '140' }
            @{ Header = 'Status'; Binding = 'Status'; Width = '1.5*'; Status = $true }
            @{ Header = 'Reason'; Binding = 'Reason'; Width = '3*'; Muted = $true })
}
$btnBlWindow.Add_Click({
    try { Show-BlComparisonWindow }
    catch { Show-Message "$($_.Exception.Message)" 'Blueprints' 'Error' | Out-Null }
})

$btnBlSelectDiff.Add_Click({ if ($script:BlTable) { foreach ($row in $script:BlTable.Rows) { $row.Selected = [bool]$row.CanApply } } })
$btnBlSelectNone.Add_Click({ if ($script:BlTable) { foreach ($row in $script:BlTable.Rows) { $row.Selected = $false } } })
$btnBlApply.Add_Click({
    try { Invoke-MenuBaselineApply }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Apply Blueprint' 'Error' | Out-Null } }
})
$btnBlReport.Add_Click({
    try {
        if (-not $script:BlState -or -not $script:BlBaseline) { throw 'Read the tenant first.' }
        $tenant = @($script:BlState.Tenants.Values)[0]
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'HTML report (*.html)|*.html'
        $dialog.FileName = "Blueprint-$($script:BlBaseline.Menu)_$($tenant)_$(Get-Date -Format 'yyyyMMdd_HHmm').html"
        if (-not $dialog.ShowDialog($Form)) { return }
        [IO.File]::WriteAllText($dialog.FileName, (New-BlReportHtml $script:BlBaseline $script:BlState $script:BlLastApply), (New-Object Text.UTF8Encoding($true)))
        $txtStatus.Text = "Report saved: $($dialog.FileName)"
        Start-Process $dialog.FileName
    }
    catch { Show-Message "$($_.Exception.Message)" 'Report' 'Error' | Out-Null }
})

# ==================== CUSTOMER SETTINGS ====================
# One JSON file per customer in the Customers folder, made from Customers\_Template.json. It holds what only this customer
# gets and the blueprint values this customer wants differently. Apply only adds what is missing; nothing in the tenant is
# removed or replaced, except the user reported destination, which is a single setting. Every write uses the request of
# the page that owns the item, checks the item again in the same call, and is read back afterwards.
$script:CustomerFolder = Join-Path $PSScriptRoot 'Customers'
$script:CustomerTemplate = Join-Path $script:CustomerFolder '_Template.json'
$script:Customer = $null        # the chosen customer; its overrides are also used on the Apply Blueprints page
$script:CuState = $null
$script:CuTable = $null
$script:CuLastApply = $null
$script:CuSessionNames = @{ Xdr = 'Defender Sign-in'; Exo = 'Exchange Sign-in'; Graph = 'Graph Sign-in' }
$script:CuCategoryIds = [ordered]@{ Corporate = 1; Administrative = 2; Risky = 3; VPN = 4; 'Cloud provider' = 5; Other = 6 }
$script:CuRbacScopes = @('/', 'Mde', 'Mdo', 'Mdi', 'Mda', 'Mdc')
$script:CuGuid = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
$script:CuDomain = '^(?=.{1,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}$'

function Get-CuProp { param($Object, [string]$Name) if ($null -ne $Object -and $Object -isnot [string] -and $Object -isnot [ValueType] -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }; return $null }
function ConvertTo-CuList { param($Value) return @(@($Value) | Where-Object { $null -ne $_ -and "$_".Trim() } | ForEach-Object { "$_".Trim() } | Select-Object -Unique) }
function Get-CuAddress { param([string]$Entry) return ($Entry -split ';')[-1].Trim().ToLowerInvariant() }

# Reads and checks a customer file. Throws with a message that names every problem found.
function Import-Customer {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The customer file '$Path' does not exist." }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop } catch { throw "The customer file is not valid JSON: $($_.Exception.Message)" }
    if ($json -is [array] -or $null -eq $json) { throw 'The customer file must be one JSON object.' }
    if ((Get-CuProp $json 'type') -and "$($json.type)" -ne 'DefenderConfigurator.Customer') { throw "This is not a customer file (type '$($json.type)')." }
    $p = [System.Collections.Generic.List[string]]::new()
    $name = "$(Get-CuProp $json 'customer')".Trim()
    if (-not $name) { $p.Add("'customer': enter the name of the customer.") }
    $tenant = "$(Get-CuProp $json 'tenantId')".Trim()
    if ($tenant -and $tenant -notmatch $script:CuGuid) { $p.Add("'tenantId': enter the tenant ID of the customer (a GUID), or leave it empty.") }

    # blueprint overrides: the same areas, names and value types as the blueprint files.
    # 'baselineOverrides' is the name in files made before the rename to blueprints; it is still read.
    $overridesKey = 'blueprintOverrides'
    $newItems = @(Get-CuProp $json 'blueprintOverrides' | Where-Object { $null -ne $_ })
    $oldItems = @(Get-CuProp $json 'baselineOverrides' | Where-Object { $null -ne $_ })
    if ($newItems.Count -and $oldItems.Count) { $p.Add("'blueprintOverrides' and 'baselineOverrides': use only blueprintOverrides (baselineOverrides is the old name).") }
    elseif ($oldItems.Count) { $newItems = $oldItems; $overridesKey = 'baselineOverrides' }
    $overrides = @(); $seen = @{}; $n = 0
    foreach ($item in $newItems) {
        $n++; $where = "$overridesKey $n"
        $areaKey = @($script:BaselineAreas.Keys | Where-Object { $_ -eq "$(Get-CuProp $item 'area')" })[0]
        if (-not $areaKey) { $p.Add("$where`: unknown area '$(Get-CuProp $item 'area')' (see Blueprint\README.md)."); continue }
        $area = $script:BaselineAreas[$areaKey]
        $settingName = @($area.Settings.Keys | Where-Object { $_ -eq "$(Get-CuProp $item 'name')" })[0]
        if (-not $settingName) { $p.Add("$where`: '$(Get-CuProp $item 'name')' is not a known setting in $areaKey."); continue }
        $value = Get-CuProp $item 'value'
        switch ($area.Settings[$settingName].Type) {
            'Bool'  { if ($value -isnot [bool]) { $p.Add("$where ($settingName): the value must be true or false."); $value = $null } elseif ($area.Settings[$settingName].OnlyOn -and -not $value) { $p.Add("$where ($settingName): only true is supported; turning this off is done in the portal."); $value = $null } }
            'Level' { $level = @('Standard', 'Strict' | Where-Object { $_ -eq "$value" })[0]; if ($level) { $value = $level } else { $p.Add("$where ($settingName): the value must be Standard or Strict."); $value = $null } }
            'Text'  { if ($value -isnot [string] -or $value -notmatch '^[\w .\-]{1,100}$') { $p.Add("$where ($settingName): the value must be a name."); $value = $null } }
            'Choice' { $choice = @($area.Settings[$settingName].Choices | Where-Object { $_ -eq "$value" })[0]; if ($value -is [string] -and $choice) { $value = $choice } else { $p.Add("$where ($settingName): the value must be one of $($area.Settings[$settingName].Choices -join ', ')."); $value = $null } }
            'IntunePolicy' { $checked = ConvertTo-BlIntuneValue $settingName $value; if ($checked.Problem) { $p.Add("$where ($settingName): $($checked.Problem)"); $value = $null } else { $value = $checked.Value } }
        }
        if ($null -eq $value) { continue }
        if ($seen.ContainsKey("$areaKey|$settingName")) { $p.Add("$where ($settingName): listed more than once."); continue }
        $seen["$areaKey|$settingName"] = $true
        $overrides += [PSCustomObject]@{ Menu = $area.Menu; Area = $areaKey; Name = $settingName; Value = $value; Reason = "$(Get-CuProp $item 'reason')" }
    }

    # endpoints
    $endpoints = Get-CuProp $json 'endpoints'
    $groups = @(); $groupNames = @{}
    foreach ($group in @(Get-CuProp $endpoints 'deviceGroups' | Where-Object { $null -ne $_ })) {
        if ($group -is [string] -or -not "$(Get-CuProp $group 'Name')".Trim()) { $p.Add('endpoints.deviceGroups: every group needs a Name. Export the groups of a configured tenant on the Device Groups page and paste them here.'); continue }
        if (Get-CuProp $group 'IsUnassignedMachineGroup') { continue }    # every tenant has its own Ungrouped devices
        $key = "$($group.Name)".Trim().ToLowerInvariant()
        if ($groupNames.ContainsKey($key)) { $p.Add("endpoints.deviceGroups: '$($group.Name)' is listed more than once."); continue }
        $groupNames[$key] = $true; $groups += $group
    }
    $tags = @()
    foreach ($entry in @(Get-CuProp $endpoints 'deviceTags' | Where-Object { $null -ne $_ })) {
        $tag = "$(Get-CuProp $entry 'tag')".Trim(); $devices = @(ConvertTo-CuList (Get-CuProp $entry 'devices'))
        if (-not $tag -or $tag.Length -gt 200 -or $tag -match '[,;]') { $p.Add("endpoints.deviceTags: '$tag' is not a valid tag (1 to 200 characters, no comma or semicolon)."); continue }
        if (-not $devices.Count) { $p.Add("endpoints.deviceTags: the tag '$tag' lists no devices."); continue }
        $tags += [PSCustomObject]@{ Tag = $tag; Devices = $devices }
    }
    # rule-based tags: the same properties, operators and value types as the Device Tag Rules page
    $tagRules = @()
    foreach ($entry in @(Get-CuProp $endpoints 'deviceTagRules' | Where-Object { $null -ne $_ })) {
        $ruleName = "$(Get-CuProp $entry 'name')".Trim(); $ruleTag = "$(Get-CuProp $entry 'tag')".Trim()
        $where = "endpoints.deviceTagRules '$ruleName'"
        if (-not $ruleName -or $ruleName.Length -gt 100) { $p.Add('endpoints.deviceTagRules: every rule needs a name of at most 100 characters.'); continue }
        if (-not $ruleTag -or $ruleTag.Length -gt 200 -or $ruleTag -match '[,;]') { $p.Add("$where`: 'tag' must have 1 to 200 characters, without comma or semicolon."); continue }
        $matchText = "$(Get-CuProp $entry 'match')".Trim(); if (-not $matchText) { $matchText = 'AND' }
        $logic = @('AND', 'OR' | Where-Object { $_ -eq $matchText })[0]
        if (-not $logic) { $p.Add("$where`: 'match' must be AND or OR."); continue }
        $conditions = @(); $bad = $false; $n = 0
        foreach ($condition in @(Get-CuProp $entry 'conditions' | Where-Object { $null -ne $_ })) {
            $n++
            $prop = @($script:TagRuleProps.Keys | Where-Object { $_ -eq "$(Get-CuProp $condition 'property')" })[0]
            if (-not $prop) { $p.Add("$where condition $n`: unknown property '$(Get-CuProp $condition 'property')' (use $(@($script:TagRuleProps.Keys) -join ', '))."); $bad = $true; continue }
            $def = $script:TagRuleProps[$prop]
            $operator = @($def.Ops | Where-Object { $_ -eq "$(Get-CuProp $condition 'operator')" })[0]
            if (-not $operator) { $p.Add("$where condition $n ($prop): the operator must be $($def.Ops -join ' or ')."); $bad = $true; continue }
            $raw = Get-CuProp $condition 'value'; $value = $null
            switch ($def.Kind) {
                'Text' { if ($raw -is [string] -and $raw.Trim()) { $value = $raw.Trim() } else { $p.Add("$where condition $n ($prop): the value must be text.") } }
                'Bool' { if ($raw -is [bool]) { $value = $raw } else { $p.Add("$where condition $n ($prop): the value must be true or false, without quotes.") } }
                'List' {
                    $values = @(ConvertTo-CuList $raw)
                    if (-not $values.Count) { $p.Add("$where condition $n ($prop): enter one or more values, as a list.") }
                    elseif ($def.ContainsKey('Values')) {
                        $allowed = @($def['Values']); $wrong = @($values | Where-Object { $allowed -notcontains $_ })
                        if ($wrong.Count) { $p.Add("$where condition $n ($prop): use $($allowed -join ', ') (not: $($wrong -join ', '))") } else { $value = @($values | ForEach-Object { $v = $_; @($allowed | Where-Object { $_ -eq $v })[0] }) }
                    } else { $value = $values }
                }
            }
            if ($null -eq $value) { $bad = $true; continue }
            $conditions += [ordered]@{ conditionType = 'Simple'; predicate = [ordered]@{ property = $prop; operator = $operator; value = $value } }
        }
        if (-not $n) { $p.Add("$where`: add at least one condition."); continue }
        if ($bad) { continue }
        if (@($tagRules | Where-Object { $_.Name -ieq $ruleName }).Count) { $p.Add("endpoints.deviceTagRules: '$ruleName' is listed more than once."); continue }
        $definition = [ordered]@{ logicalOperator = $logic; conditions = @($conditions); conditionType = 'Operational' }
        $tagRules += [PSCustomObject]@{ Name = $ruleName; Tag = $ruleTag; Definition = $definition; Summary = (Format-TagRuleCondition (ConvertTo-Json -InputObject $definition -Depth 20 | ConvertFrom-Json)) }
    }

    # identities
    $accounts = @()
    foreach ($entry in @(Get-CuProp (Get-CuProp $json 'identities') 'directoryServicesAccounts' | Where-Object { $null -ne $_ })) {
        $account = "$(Get-CuProp $entry 'accountName')".Trim(); $domain = "$(Get-CuProp $entry 'domain')".Trim().TrimEnd('.')
        if ($account -notmatch '^[A-Za-z0-9_.\-]{1,64}$') { $p.Add("identities.directoryServicesAccounts: '$account' is not a gMSA name (letters, digits, _ . -, without the domain and without the `$ at the end)."); continue }
        if ($domain -notmatch '^[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*$') { $p.Add("identities.directoryServicesAccounts: '$domain' is not the DNS name of an Active Directory domain."); continue }
        $accounts += [PSCustomObject]@{ Account = $account; Domain = $domain; Id = "$account@$domain".ToLowerInvariant() }
    }

    # Defender RBAC
    $roles = @()
    foreach ($entry in @(Get-CuProp (Get-CuProp $json 'rbac') 'roles' | Where-Object { $null -ne $_ })) {
        $roleName = "$(Get-CuProp $entry 'name')".Trim()
        $permissions = @(ConvertTo-CuList (Get-CuProp $entry 'permissions'))
        $bad = @($permissions | Where-Object { $_ -notmatch '^microsoft\.xdr/[a-z0-9/._-]+$' })
        $scopes = @(ConvertTo-CuList (Get-CuProp $entry 'scopes')); if (-not $scopes.Count) { $scopes = @('/') }
        $scopes = @($scopes | ForEach-Object { $s = $_; $known = @($script:CuRbacScopes | Where-Object { $_ -eq $s })[0]; if ($known) { $known } else { $p.Add("rbac.roles '$roleName': unknown scope '$s' (use $($script:CuRbacScopes -join ', '))."); $null } } | Where-Object { $_ })
        if (-not $roleName -or $roleName.Length -gt 100) { $p.Add('rbac.roles: every role needs a name of at most 100 characters.'); continue }
        if (-not $permissions.Count) { $p.Add("rbac.roles '$roleName': no permissions."); continue }
        if ($bad.Count) { $p.Add("rbac.roles '$roleName': not a Defender permission name: $($bad -join ', ')"); continue }
        if (@($roles | Where-Object { $_.Name -eq $roleName }).Count) { $p.Add("rbac.roles: '$roleName' is listed more than once."); continue }
        $roles += [PSCustomObject]@{ Name = $roleName; Description = "$(Get-CuProp $entry 'description')"; Permissions = $permissions; Groups = @(ConvertTo-CuList (Get-CuProp $entry 'groups')); Scopes = $scopes }
    }

    # cloud apps
    $cloud = Get-CuProp $json 'cloudApps'
    $domains = @(ConvertTo-CuList (Get-CuProp $cloud 'managedDomains') | ForEach-Object { $_.ToLowerInvariant().TrimEnd('.') } | Select-Object -Unique)
    foreach ($domain in @($domains | Where-Object { $_ -notmatch $script:CuDomain })) { $p.Add("cloudApps.managedDomains: '$domain' is not a domain name.") }
    $ranges = @()
    foreach ($entry in @(Get-CuProp $cloud 'ipRanges' | Where-Object { $null -ne $_ })) {
        $rangeName = "$(Get-CuProp $entry 'name')".Trim()
        if (-not $rangeName -or $rangeName.Length -gt 100 -or $rangeName -match '[<>"\\]') { $p.Add("cloudApps.ipRanges: '$rangeName' is not a valid name (1 to 100 characters, no < > `" \)."); continue }
        $categoryText = "$(Get-CuProp $entry 'category')".Trim()
        $category = if ($categoryText -match '^[1-6]$') { [int]$categoryText } else { $c = @($script:CuCategoryIds.Keys | Where-Object { $_ -eq $categoryText })[0]; if ($c) { $script:CuCategoryIds[$c] } else { 0 } }
        if (-not $category) { $p.Add("cloudApps.ipRanges '$rangeName': the category must be one of $(@($script:CuCategoryIds.Keys) -join ', ')."); continue }
        $subnets = @(); $wrong = @()
        foreach ($text in @(ConvertTo-CuList (Get-CuProp $entry 'subnets'))) { $s = ConvertTo-MdaSubnet $text; if ($s) { $subnets += $s } else { $wrong += $text } }
        if ($wrong.Count -or -not $subnets.Count) { $p.Add("cloudApps.ipRanges '$rangeName': $(if ($wrong.Count) { "not an IP address or range in CIDR notation: $($wrong -join ', ')" } else { 'no subnets' })."); continue }
        if (@($ranges | Where-Object { $_.Name -ieq $rangeName }).Count) { $p.Add("cloudApps.ipRanges: '$rangeName' is listed more than once."); continue }
        $ranges += [PSCustomObject]@{ Name = $rangeName; Category = $category; Subnets = @($subnets | Select-Object -Unique); Tags = @(ConvertTo-CuList (Get-CuProp $entry 'tags')) }
    }

    # email
    $email = Get-CuProp $json 'email'
    $reported = $null
    $reportedEntry = Get-CuProp $email 'reportedMessages'
    if ($reportedEntry) {
        $destination = @('Microsoft', 'Both', 'Mailbox' | Where-Object { $_ -eq "$(Get-CuProp $reportedEntry 'destination')" })[0]
        $mailbox = "$(Get-CuProp $reportedEntry 'mailbox')".Trim()
        if (-not $destination) { $p.Add("email.reportedMessages.destination: use Microsoft, Both (Microsoft and the reporting mailbox) or Mailbox.") }
        elseif ($destination -ne 'Microsoft' -and -not (Test-MailAddress $mailbox)) { $p.Add('email.reportedMessages.mailbox: enter the address of the reporting mailbox (a user or shared mailbox of the tenant).') }
        else { $reported = [PSCustomObject]@{ Destination = $destination; Mailbox = $(if ($destination -eq 'Microsoft') { '' } else { $mailbox }) } }
    }
    $priority = @(ConvertTo-CuList (Get-CuProp $email 'priorityAccounts'))
    foreach ($user in @($priority | Where-Object { -not (Test-MailAddress $_) })) { $p.Add("email.priorityAccounts: '$user' is not an email address or user principal name.") }
    if ($priority.Count -gt $script:MdoPriorityLimit) { $p.Add("email.priorityAccounts: at most $($script:MdoPriorityLimit) priority accounts are allowed.") }
    $impersonation = Get-CuProp $email 'impersonationProtection'
    $phishUsers = @(ConvertTo-CuList (Get-CuProp $impersonation 'users') | ForEach-Object { if ($_ -match ';') { $_ } else { "$_;$_" } })
    foreach ($user in @($phishUsers | Where-Object { $_ -match ',' -or -not (Test-MailAddress (Get-CuAddress $_)) })) { $p.Add("email.impersonationProtection.users: '$user' must be 'Name;address' (no comma in the name).") }
    if ($phishUsers.Count -gt 350) { $p.Add('email.impersonationProtection.users: Microsoft allows at most 350 users.') }
    $phishDomains = @(ConvertTo-CuList (Get-CuProp $impersonation 'domains') | ForEach-Object { $_.ToLowerInvariant().TrimEnd('.') } | Select-Object -Unique)
    foreach ($domain in @($phishDomains | Where-Object { $_ -notmatch $script:CuDomain })) { $p.Add("email.impersonationProtection.domains: '$domain' is not a domain name.") }
    $noRewrite = @(ConvertTo-CuList (Get-CuProp $email 'safeLinksDoNotRewrite'))
    foreach ($url in @($noRewrite | Where-Object { $_ -match '[,\s]' })) { $p.Add("email.safeLinksDoNotRewrite: '$url' cannot contain a comma or a space.") }
    $malwareAdmin = "$(Get-CuProp $email 'malwareAdminNotification')".Trim()
    if ($malwareAdmin -and -not (Test-MailAddress $malwareAdmin)) { $p.Add("email.malwareAdminNotification: '$malwareAdmin' is not an email address.") }

    if ($p.Count) { throw "The customer file has $($p.Count) problem(s):`n - " + ($p -join "`n - ") }
    return [PSCustomObject]@{
        Name = $name; TenantId = $tenant.ToLowerInvariant(); Description = "$(Get-CuProp $json 'description')"; Path = (Resolve-Path -LiteralPath $Path).Path
        Overrides = $overrides; Groups = $groups; Tags = $tags; TagRules = $tagRules; Accounts = $accounts; Roles = $roles; Domains = $domains; Ranges = $ranges
        Reported = $reported; Priority = $priority; PhishUsers = $phishUsers; PhishDomains = $phishDomains; NoRewrite = $noRewrite; MalwareAdmin = $malwareAdmin
    }
}

# The blueprint with the chosen customer's values for its menu; Source 'Customer' marks a value from the customer file
function Merge-CustomerOverrides {
    param($Baseline)
    $customer = $script:Customer
    if (-not $customer -or -not $Baseline) { return $Baseline }
    $mine = @($customer.Overrides | Where-Object { $_.Menu -eq $Baseline.Menu })
    if (-not $mine.Count) { return $Baseline }
    $reason = { param($o) "Customer $($customer.Name): $(if ($o.Reason) { $o.Reason } else { 'value from the customer file' })" }
    $settings = @(foreach ($setting in $Baseline.Settings) {
        $override = @($mine | Where-Object { $_.Area -eq $setting.Area -and $_.Name -eq $setting.Name })[0]
        if ($override) { [PSCustomObject]@{ Area = $setting.Area; Name = $setting.Name; Value = $override.Value; Reason = (& $reason $override); Source = 'Customer' } } else { $setting }
    })
    foreach ($override in $mine) {
        if (-not @($Baseline.Settings | Where-Object { $_.Area -eq $override.Area -and $_.Name -eq $override.Name }).Count) { $settings += [PSCustomObject]@{ Area = $override.Area; Name = $override.Name; Value = $override.Value; Reason = (& $reason $override); Source = 'Customer' } }
    }
    $merged = $Baseline.PSObject.Copy()
    $merged.Settings = $settings
    $merged | Add-Member -NotePropertyName Overrides -NotePropertyValue $mine.Count -Force
    $merged | Add-Member -NotePropertyName Customer -NotePropertyValue $customer.Name -Force
    return $merged
}

function Get-CuSessionTenant([string]$Session) {
    switch ($Session) {
        'Xdr'   { return "$(if ($script:Connection) { $script:Connection.TenantId })".ToLowerInvariant() }
        'Exo'   { return "$(if ($script:ExoConnection) { $script:ExoConnection.TenantId })".ToLowerInvariant() }
        'Graph' { if (-not $script:Graph) { return '' }; return "$(if ($script:Graph.Claims -and $script:Graph.Claims.tid) { $script:Graph.Claims.tid } else { $script:Graph.Tenant })".ToLowerInvariant() }
    }
    return ''
}

# A customer file with a tenant ID is only applied to that tenant
function Assert-CustomerTenant {
    param([string[]]$Sessions)
    $customer = $script:Customer
    if (-not $customer -or -not $customer.TenantId) { return }
    foreach ($session in @($Sessions)) {
        $tenant = Get-CuSessionTenant $session
        if ($tenant -match $script:CuGuid -and $tenant -ne $customer.TenantId) {
            throw "The customer file of $($customer.Name) is for tenant $($customer.TenantId), but the $($script:CuSessionNames[$session]) session belongs to tenant $tenant. Nothing was changed. Choose the right customer on the Customer Settings page, or sign in to the right tenant."
        }
    }
}

function Test-CuSession([string]$Session) { switch ($Session) { 'Xdr' { return [bool]$script:Connection } 'Exo' { return [bool]$script:ExoConnection } 'Graph' { return [bool]$script:Graph } }; return $false }
function Get-CuSessions($Customer) {
    $sessions = @()
    if (@($Customer.Groups).Count -or @($Customer.Tags).Count -or @($Customer.TagRules).Count -or @($Customer.Accounts).Count -or @($Customer.Domains).Count -or @($Customer.Ranges).Count) { $sessions += 'Xdr' }
    if ($Customer.Reported -or @($Customer.Priority).Count -or @($Customer.PhishUsers).Count -or @($Customer.PhishDomains).Count -or @($Customer.NoRewrite).Count -or $Customer.MalwareAdmin) { $sessions += 'Exo' }
    if (@($Customer.Roles).Count) { $sessions += 'Graph' }
    return $sessions
}

# ---------- reading ----------
$script:CuXdrReaders = @{
    CuGroups = @'
    $data = @{ Names = @(Get-XdrEndpointDeviceRbacGroup -Force -ErrorAction Stop | Where-Object { $_ -and -not ($_.PSObject.Properties['IsUnassignedMachineGroup'] -and $_.IsUnassignedMachineGroup) } | ForEach-Object { "$($_.Name)" }) }
'@
    CuTags = @'
    $devices = @()
    foreach ($name in @($TagDevices)) {
        $found = @(Get-XdrEndpointDevice -MachineSearchPrefix $name -PageSize 100 -ErrorAction Stop | Where-Object { $_ } | ForEach-Object {
            $device = $_
            $deviceName = @('ComputerDnsName', 'ComputerName', 'MachineName', 'DeviceName', 'Name' | ForEach-Object { "$($device.$_)" } | Where-Object { $_ })[0]
            $id = @('SenseMachineId', 'MachineId', 'DeviceId', 'Id' | ForEach-Object { "$($device.$_)" } | Where-Object { $_ -match '^[0-9a-fA-F]{40}$' })[0]
            [PSCustomObject]@{ Name = "$deviceName"; Id = "$id" }
        } | Where-Object { $_.Id -and ($_.Name -ieq $name -or $_.Name.StartsWith("$name.", 'OrdinalIgnoreCase')) })
        $tags = @(); $problem = ''
        if ($found.Count -eq 1) { try { $t = Get-XdrEndpointDeviceTag -DeviceId $found[0].Id -Force -ErrorAction Stop; $tags = @($t.UserDefinedTags | Where-Object { $_ } | ForEach-Object { "$_" }) } catch { $problem = "$($_.Exception.Message)" } }
        $devices += @{ Name = $name; Matches = $found.Count; Id = $(if ($found.Count -eq 1) { $found[0].Id } else { '' }); Tags = $tags; Error = $problem }
    }
    $data = @{ Devices = $devices }
'@
    CuMdi = $script:MdiDirectoryReadWorker + @'

    $data = @{ Ids = @($all | ForEach-Object { "$($_.Id)".ToLowerInvariant() }) }
'@
    CuTagRules = @'
    $r = @(Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mtp/ndr/rulesengine/rules' -ErrorAction Stop)[0]
    if (-not $r -or $r -is [string] -or $null -eq $r.PSObject.Properties['rules']) { throw 'The portal did not return the device tag rules in the expected form.' }
    $data = @{ Rules = @($r.rules | Where-Object { $_ } | ForEach-Object { @{ Name = "$($_.ruleName)"; Tags = @($_.actions | Where-Object { $_ -and "$($_.actionType)" -eq 'TaggingAction' -and -not $_.isDeleted } | ForEach-Object { "$($_.value)" }); Disabled = [bool]$_.isDisabled; Definition = $_.ruleDefinition } }) }
'@
    CuMda = @'
    $s = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/settings/' -ErrorAction Stop
    if ($s -is [string] -or -not $s.PSObject.Properties['domains']) { throw 'The portal did not return the Defender for Cloud Apps settings in the expected form.' }
    $data = @{ Domains = @($s.domains | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
               Ranges = @(Read-Ranges | Where-Object { -not $_.builtIn } | ForEach-Object { @{ Name = "$($_.name)"; Category = $_.category; Subnets = @($_.subnets | ForEach-Object { if ("$($_.originalString)") { "$($_.originalString)" } else { "$($_.address)/$($_.mask)" } }) } }) }
'@
}
$script:CuExoReader = @'
    $data = @{}
    if ($Need.Reported -and (Get-Command Get-ReportSubmissionPolicy -ErrorAction SilentlyContinue)) {
        $p = @(Get-ReportSubmissionPolicy -ErrorAction Stop)[0]
        if ($p) {
            $data.Reported = @{ EnableReportToMicrosoft = [bool]$p.EnableReportToMicrosoft; EnableThirdPartyAddress = [bool]$p.EnableThirdPartyAddress; ThirdPartyReportAddresses = @($p.ThirdPartyReportAddresses | ForEach-Object { "$_" })
                ReportJunkToCustomizedAddress = [bool]$p.ReportJunkToCustomizedAddress; ReportNotJunkToCustomizedAddress = [bool]$p.ReportNotJunkToCustomizedAddress; ReportPhishToCustomizedAddress = [bool]$p.ReportPhishToCustomizedAddress
                ReportPhishAddresses = @($p.ReportPhishAddresses | ForEach-Object { "$_" })
                Rules = @(Get-ReportSubmissionRule -ErrorAction Stop | Where-Object { $_ } | ForEach-Object { @{ State = "$($_.State)"; SentTo = @($_.SentTo | ForEach-Object { "$_" }) } }) }
        }
    }
    if ($Need.Priority) {
        $vip = @(Get-User -IsVIP -ResultSize Unlimited -ErrorAction Stop)
        $data.Priority = @{ Count = $vip.Count; Users = @($vip | ForEach-Object { @{ Upn = "$($_.UserPrincipalName)".ToLowerInvariant(); Mail = "$($_.WindowsEmailAddress)".ToLowerInvariant() } }) }
    }
    foreach ($kind in 'AntiPhish', 'SafeLinks', 'MalwareFilter') {
        if (-not $Need[$kind]) { continue }
        if (-not (Get-Command "Get-$($kind)Policy" -ErrorAction SilentlyContinue)) { $data[$kind] = @{ Available = $false }; continue }
        $policy = @(& "Get-$($kind)Policy" -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $Names[$kind] })[0]
        if (-not $policy) { $data[$kind] = @{ Available = $true; Exists = $false }; continue }
        $data[$kind] = @{ Available = $true; Exists = $true; Users = @($policy.TargetedUsersToProtect | ForEach-Object { "$_" }); Domains = @($policy.TargetedDomainsToProtect | ForEach-Object { "$_" })
            Urls = @($policy.DoNotRewriteUrls | ForEach-Object { "$_" }); AdminAddress = "$($policy.InternalSenderAdminAddress)"; AdminNotify = [bool]$policy.EnableInternalSenderAdminNotifications }
    }
'@
$script:CuPolicyNames = @{ AntiPhish = $script:MdoPages.Phish.DefaultName; SafeLinks = $script:MdoPages.SafeLinks.DefaultName; MalwareFilter = $script:MdoPages.Malware.DefaultName }

function New-CuRow {
    param([string]$Key, [string]$Section, [string]$Item, [string]$Wanted, [string]$Current, [string]$State, [string]$Status, [string]$Kind = '', $Data = $null)
    return [PSCustomObject]@{ Key = $Key; Section = $Section; Item = $Item; Wanted = $Wanted; Current = $Current; State = $State; Status = $Status; Kind = $Kind; Data = $Data; CanApply = ($State -eq 'Differs' -and [bool]$Kind) }
}

# Reads the tenant and compares it with the customer file. Returns @{ ReadAt; Rows; Warnings; Tenants }.
function Read-CustomerState {
    param($Customer, [string]$Status = 'Reading the customer settings in the tenant...')
    $rows = [System.Collections.Generic.List[object]]::new()
    $state = @{ ReadAt = Get-Date; Rows = $rows; Warnings = @(); Tenants = [ordered]@{} }
    $unavailable = { param([string]$Prefix, [string]$Section, [string[]]$Items, [string]$Message) foreach ($i in $Items) { $rows.Add((New-CuRow "$Prefix|$i" $Section $i '' '-' 'Unavailable' $Message)) } }
    $notSignedIn = { param($Session) "Not read: sign in on the $($script:CuSessionNames[$Session]) page first" }

    # ----- Defender portal: device groups and tags, MDI accounts, managed domains and IP ranges
    $xdrAreas = @(); if (@($Customer.Groups).Count) { $xdrAreas += 'CuGroups' }; if (@($Customer.Tags).Count) { $xdrAreas += 'CuTags' }; if (@($Customer.TagRules).Count) { $xdrAreas += 'CuTagRules' }; if (@($Customer.Accounts).Count) { $xdrAreas += 'CuMdi' }; if (@($Customer.Domains).Count -or @($Customer.Ranges).Count) { $xdrAreas += 'CuMda' }
    $xdr = @{}
    if ($xdrAreas.Count) {
        if (-not $script:Connection) { foreach ($a in $xdrAreas) { $xdr[$a] = @{ Error = (& $notSignedIn 'Xdr') } } }
        else {
            $code = $script:MdaRangesReadWorker + "`n"
            foreach ($area in $xdrAreas) { $code += $script:BlAreaTemplate.Replace('#AREA#', $area).Replace('#BODY#', $script:CuXdrReaders[$area]) + "`n" }
            $tagDevices = [string[]]@($Customer.Tags | ForEach-Object { $_.Devices } | Select-Object -Unique)
            $result = Invoke-PortalAction -Status $Status -Params '$TagDevices' -Arguments @(, $tagDevices) -Body $code
            $state.Tenants['Defender portal'] = $script:Connection.TenantId
            foreach ($area in $xdrAreas) {
                $item = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'BlArea' -and $_.Area -eq $area })[-1]
                if (-not $item -or $item.Error) { $message = if ($item) { "$($item.Error)" } elseif (@($result.Errors).Count) { "$(@($result.Errors)[0])" } else { 'no answer' }; $xdr[$area] = @{ Error = "Could not be read: $message" }; $state.Warnings += $message }
                else { $xdr[$area] = @{ Data = (ConvertFrom-Json -InputObject $item.Json) } }
            }
        }
    }
    if (@($Customer.Groups).Count) {
        $section = 'Device groups'
        if ($xdr.CuGroups.Error) { & $unavailable 'Group' $section @($Customer.Groups | ForEach-Object { "$($_.Name)" }) $xdr.CuGroups.Error }
        else {
            $names = @($xdr.CuGroups.Data.Names | ForEach-Object { "$_" })
            foreach ($group in $Customer.Groups) {
                $present = @($names | Where-Object { $_ -ieq "$($group.Name)" }).Count -gt 0
                $rows.Add((New-CuRow "Group|$($group.Name)" $section "$($group.Name)" 'Group' $(if ($present) { 'Group' } else { '-' }) $(if ($present) { 'Match' } else { 'Differs' }) $(if ($present) { 'Exists (not compared field by field)' } else { 'Missing: the group is added above Ungrouped devices' }) 'AddGroup' $group))
            }
            foreach ($name in @($names | Where-Object { $n = $_; -not @($Customer.Groups | Where-Object { "$($_.Name)" -ieq $n }).Count })) { $rows.Add((New-CuRow "Extra|Group|$name" $section $name '-' 'Group' 'Extra' 'In the tenant, not in the customer file (left as it is)')) }
        }
    }
    if (@($Customer.Tags).Count) {
        $section = 'Device tags'
        foreach ($entry in $Customer.Tags) {
            foreach ($deviceName in $entry.Devices) {
                $key = "Tag|$($entry.Tag)|$deviceName"; $item = "$deviceName : $($entry.Tag)"
                if ($xdr.CuTags.Error) { $rows.Add((New-CuRow $key $section $item $entry.Tag '-' 'Unavailable' $xdr.CuTags.Error)); continue }
                $device = @($xdr.CuTags.Data.Devices | Where-Object { "$($_.Name)" -eq $deviceName })[0]
                if (-not $device -or [int]$device.Matches -eq 0) { $rows.Add((New-CuRow $key $section $item $entry.Tag '-' 'Unavailable' 'No Defender for Endpoint device with this name')); continue }
                if ([int]$device.Matches -gt 1) { $rows.Add((New-CuRow $key $section $item $entry.Tag '-' 'Unavailable' "$($device.Matches) devices match this name: use the full name")); continue }
                if ($device.Error) { $rows.Add((New-CuRow $key $section $item $entry.Tag '-' 'Unavailable' "The tags could not be read: $($device.Error)")); continue }
                $tags = @($device.Tags | ForEach-Object { "$_" })
                $has = @($tags | Where-Object { $_ -ieq $entry.Tag }).Count -gt 0
                $rows.Add((New-CuRow $key $section $item $entry.Tag $(if ($tags.Count) { $tags -join ', ' } else { '(no tags)' }) $(if ($has) { 'Match' } else { 'Differs' }) $(if ($has) { 'The device has the tag' } else { 'Missing: the tag is added' }) 'AddTag' @{ Id = "$($device.Id)"; Tag = $entry.Tag; Device = $deviceName }))
            }
        }
    }
    if (@($Customer.TagRules).Count) {
        $section = 'Device tag rules'
        if ($xdr.CuTagRules.Error) { & $unavailable 'TagRule' $section @($Customer.TagRules | ForEach-Object { $_.Name }) $xdr.CuTagRules.Error }
        else {
            $current = @($xdr.CuTagRules.Data.Rules)
            foreach ($rule in $Customer.TagRules) {
                $wanted = "$($rule.Tag) when $($rule.Summary)"
                $existing = @($current | Where-Object { "$($_.Name)" -ieq $rule.Name })[0]
                if (-not $existing) { $rows.Add((New-CuRow "TagRule|$($rule.Name)" $section $rule.Name $wanted '-' 'Differs' 'Missing: the rule is created' 'AddTagRule' $rule)); continue }
                $tags = @($existing.Tags | ForEach-Object { "$_" })
                $summary = Format-TagRuleCondition $existing.Definition
                $currentText = "$($tags -join ', ') when $summary$(if ($existing.Disabled) { ' (off)' })"
                $same = ($tags.Count -eq 1 -and $tags[0] -ieq $rule.Tag -and $summary -eq $rule.Summary)
                $rows.Add((New-CuRow "TagRule|$($rule.Name)" $section $rule.Name $wanted $currentText $(if ($same -and -not $existing.Disabled) { 'Match' } else { 'Manual' }) $(if ($same -and $existing.Disabled) { 'Exists but is turned off: turn it on on the Device Tag Rules page' } elseif ($same) { 'Exists with this tag and these conditions' } else { 'Exists with another tag or other conditions: change it on the Device Tag Rules page or in the portal' })))
            }
            foreach ($rule in @($current | Where-Object { $n = "$($_.Name)"; -not @($Customer.TagRules | Where-Object { $_.Name -ieq $n }).Count })) { $rows.Add((New-CuRow "Extra|TagRule|$($rule.Name)" $section "$($rule.Name)" '-' "$(@($rule.Tags) -join ', ')" 'Extra' 'In the tenant, not in the customer file (left as it is)')) }
        }
    }
    if (@($Customer.Accounts).Count) {
        $section = 'MDI directory accounts'
        if ($xdr.CuMdi.Error) { & $unavailable 'Mdi' $section @($Customer.Accounts | ForEach-Object { "$($_.Account) ($($_.Domain))" }) $xdr.CuMdi.Error }
        else {
            $ids = @($xdr.CuMdi.Data.Ids | ForEach-Object { "$_" })
            foreach ($account in $Customer.Accounts) {
                $present = $ids -contains $account.Id
                $rows.Add((New-CuRow "Mdi|$($account.Id)" $section "$($account.Account) ($($account.Domain))" 'gMSA' $(if ($present) { 'gMSA' } else { '-' }) $(if ($present) { 'Match' } else { 'Differs' }) $(if ($present) { 'Registered' } else { 'Missing: the gMSA is registered' }) 'AddMdi' $account))
            }
        }
    }
    if (@($Customer.Domains).Count) {
        $section = 'Managed domains'
        if ($xdr.CuMda.Error) { & $unavailable 'Domain' $section $Customer.Domains $xdr.CuMda.Error }
        else {
            $current = @($xdr.CuMda.Data.Domains | ForEach-Object { "$_" })
            foreach ($domain in $Customer.Domains) { $present = $current -contains $domain; $rows.Add((New-CuRow "Domain|$domain" $section $domain 'Managed' $(if ($present) { 'Managed' } else { '-' }) $(if ($present) { 'Match' } else { 'Differs' }) $(if ($present) { 'Managed domain' } else { 'Missing: the domain is added' }) 'AddDomain' $domain)) }
            foreach ($domain in @($current | Where-Object { $Customer.Domains -notcontains $_ })) { $rows.Add((New-CuRow "Extra|Domain|$domain" $section $domain '-' 'Managed' 'Extra' 'In the tenant, not in the customer file (left as it is)')) }
        }
    }
    if (@($Customer.Ranges).Count) {
        $section = 'IP address ranges'
        if ($xdr.CuMda.Error) { & $unavailable 'Range' $section @($Customer.Ranges | ForEach-Object { $_.Name }) $xdr.CuMda.Error }
        else {
            $current = @($xdr.CuMda.Data.Ranges)
            foreach ($range in $Customer.Ranges) {
                $wanted = "$($script:MdaCategories[$range.Category]): $($range.Subnets -join ', ')"
                $existing = @($current | Where-Object { "$($_.Name)" -ieq $range.Name })[0]
                if (-not $existing) { $rows.Add((New-CuRow "Range|$($range.Name)" $section $range.Name $wanted '-' 'Differs' 'Missing: the range is added' 'AddRange' $range)); continue }
                $subnets = @($existing.Subnets | ForEach-Object { ConvertTo-MdaSubnet "$_" } | Where-Object { $_ } | Sort-Object -Unique)
                $category = [int]$existing.Category
                $currentText = "$(if ($script:MdaCategories.ContainsKey($category)) { $script:MdaCategories[$category] } else { $category }): $($subnets -join ', ')"
                $same = $category -eq $range.Category -and (($subnets -join ',') -eq (@($range.Subnets | Sort-Object -Unique) -join ','))
                $rows.Add((New-CuRow "Range|$($range.Name)" $section $range.Name $wanted $currentText $(if ($same) { 'Match' } else { 'Manual' }) $(if ($same) { 'Exists with these ranges' } else { 'Exists with other ranges or another category: change it on the IP Address Ranges page' })))
            }
            foreach ($range in @($current | Where-Object { $n = "$($_.Name)"; -not @($Customer.Ranges | Where-Object { $_.Name -ieq $n }).Count })) { $rows.Add((New-CuRow "Extra|Range|$($range.Name)" $section "$($range.Name)" '-' 'Range' 'Extra' 'In the tenant, not in the customer file (left as it is)')) }
        }
    }

    # ----- Microsoft Graph: Defender roles
    if (@($Customer.Roles).Count) {
        $section = 'Defender roles'
        if (-not $script:Graph) { & $unavailable 'Role' $section @($Customer.Roles | ForEach-Object { $_.Name }) (& $notSignedIn 'Graph') }
        else {
            $definitions = $null; $graphError = ''
            Set-Busy $true 'Reading the Defender roles...'
            try { [void](Get-GraphAccessToken); $definitions = @(Get-IntuneGraphPaged "$($script:RbacBase)/roleDefinitions") } catch { $graphError = "$($_.Exception.Message)" } finally { Set-Busy $false }
            $state.Tenants['Microsoft Graph'] = Get-CuSessionTenant 'Graph'
            if ($graphError) { & $unavailable 'Role' $section @($Customer.Roles | ForEach-Object { $_.Name }) "Could not be read: $graphError"; $state.Warnings += $graphError }
            else {
                foreach ($role in $Customer.Roles) {
                    $existing = @($definitions | Where-Object { "$($_.displayName)" -eq $role.Name })[0]
                    $wanted = "$($role.Permissions.Count) permission(s)$(if ($role.Groups.Count) { ", $($role.Groups.Count) group(s)" })"
                    if ($existing) {
                        $now = @($existing.rolePermissions | ForEach-Object { $_.allowedResourceActions } | Where-Object { $_ })
                        $missing = @($role.Permissions | Where-Object { $now -notcontains $_ })
                        $rows.Add((New-CuRow "Role|$($role.Name)" $section $role.Name $wanted "$($now.Count) permission(s)" $(if ($missing.Count) { 'Manual' } else { 'Match' }) $(if ($missing.Count) { "Exists without $($missing -join ', '): change it in the Defender portal (the tool never changes a role)" } else { 'Exists (the assignment is not compared)' })))
                        continue
                    }
                    # groups by object ID or by display name; a name must match exactly one group
                    $groupIds = @(); $groupProblem = ''
                    foreach ($group in $role.Groups) {
                        if ($group -match $script:CuGuid) { $groupIds += $group; continue }
                        try {
                            $filter = [uri]::EscapeDataString("displayName eq '$($group.Replace("'", "''"))'")
                            $found = @((Invoke-IntuneGraph -Path "groups?`$filter=$filter&`$select=id,displayName").value)
                            if ($found.Count -eq 1) { $groupIds += "$($found[0].id)" } else { $groupProblem = "$($found.Count) Entra ID groups are named '$group': use its object ID"; break }
                        } catch { $groupProblem = "The group '$group' could not be looked up: $($_.Exception.Message)"; break }
                    }
                    if ($groupProblem) { $rows.Add((New-CuRow "Role|$($role.Name)" $section $role.Name $wanted '-' 'Unavailable' $groupProblem)); continue }
                    $rows.Add((New-CuRow "Role|$($role.Name)" $section $role.Name $wanted '-' 'Differs' "Missing: the role is created$(if ($groupIds.Count) { " and assigned for $(Format-RbacScopes $role.Scopes)" })" 'AddRole' @{ Role = $role; GroupIds = $groupIds }))
                }
            }
        }
    }

    # ----- Exchange Online: user reported settings, priority accounts, additions to the blueprint email policies
    $need = @{ Reported = [bool]$Customer.Reported; Priority = [bool]@($Customer.Priority).Count; AntiPhish = [bool](@($Customer.PhishUsers).Count + @($Customer.PhishDomains).Count); SafeLinks = [bool]@($Customer.NoRewrite).Count; MalwareFilter = [bool]$Customer.MalwareAdmin }
    if (@($need.Values | Where-Object { $_ }).Count) {
        $exo = $null; $exoError = ''
        if (-not $script:ExoConnection) { $exoError = & $notSignedIn 'Exo' }
        else {
            $result = Invoke-ExoAction -Status $Status -Params '$Need, $Names' -Arguments @($need, $script:CuPolicyNames) -Body $script:BlAreaTemplate.Replace('#AREA#', 'CuEmail').Replace('#BODY#', $script:CuExoReader)
            $state.Tenants['Exchange Online'] = $script:ExoConnection.TenantId
            $item = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'BlArea' })[-1]
            if (-not $item -or $item.Error) { $exoError = "Could not be read: $(if ($item) { $item.Error } elseif (@($result.Errors).Count) { @($result.Errors)[0] } else { 'no answer' })"; $state.Warnings += $exoError }
            else { $exo = ConvertFrom-Json -InputObject $item.Json }
        }
        if ($Customer.Reported) {
            $section = 'User reported settings'; $wanted = $script:MdoReportedDestinations[$Customer.Reported.Destination] + $(if ($Customer.Reported.Mailbox) { " ($($Customer.Reported.Mailbox))" })
            if ($exoError) { $rows.Add((New-CuRow 'Reported' $section 'Outlook: reported messages go to' $wanted '-' 'Unavailable' $exoError)) }
            elseif (-not (Get-CuProp $exo 'Reported')) { $rows.Add((New-CuRow 'Reported' $section 'Outlook: reported messages go to' $wanted '-' 'Unavailable' 'No report submission policy yet: open Settings > Email & collaboration > User reported settings in the portal once')) }
            else {
                $policy = $exo.Reported
                $destination = Get-MdoReportedDestination $policy
                $address = "$(@($policy.ReportPhishAddresses)[0])"
                $sentTo = @($policy.Rules | ForEach-Object { @($_.SentTo) } | ForEach-Object { "$_" })
                $match = $destination -eq $Customer.Reported.Destination -and $(if ($destination -eq 'Microsoft') { -not @($policy.Rules).Count } else { $address -ieq $Customer.Reported.Mailbox -and @($sentTo | Where-Object { $_ -ieq $Customer.Reported.Mailbox }).Count })
                $rows.Add((New-CuRow 'Reported' $section 'Outlook: reported messages go to' $wanted ($script:MdoReportedDestinations[$destination] + $(if ($address -and $destination -in 'Both', 'Mailbox') { " ($address)" })) $(if ($match) { 'Match' } else { 'Differs' }) $(if ($match) { 'Matches the customer file' } else { 'Differs: the destination and the report submission rule are set' }) 'SetReported' $Customer.Reported))
            }
        }
        if (@($Customer.Priority).Count) {
            $section = 'Priority accounts'
            if ($exoError) { & $unavailable 'Priority' $section $Customer.Priority $exoError }
            else {
                $vip = @($exo.Priority.Users)
                $known = @($vip | ForEach-Object { "$($_.Upn)"; "$($_.Mail)" } | Where-Object { $_ })
                foreach ($user in $Customer.Priority) { $present = $known -contains $user.ToLowerInvariant(); $rows.Add((New-CuRow "Priority|$user" $section $user 'Priority account' $(if ($present) { 'Priority account' } else { '-' }) $(if ($present) { 'Match' } else { 'Differs' }) $(if ($present) { 'Tagged as priority account' } else { 'Missing: the user is tagged' }) 'AddPriority' $user)) }
                foreach ($user in @($vip | Where-Object { $u = $_; -not @($Customer.Priority | Where-Object { $_.ToLowerInvariant() -in "$($u.Upn)", "$($u.Mail)" }).Count })) { $rows.Add((New-CuRow "Extra|Priority|$($user.Upn)" $section "$($user.Upn)" '-' 'Priority account' 'Extra' 'In the tenant, not in the customer file (left as it is)')) }
            }
        }
        # additions to a blueprint email policy: only when that policy exists (otherwise Apply Blueprints creates it with these values)
        $policyRows = @(
            @{ Kind = 'AntiPhish'; Prefix = 'PhishUser'; Section = 'Impersonation: users'; Items = @($Customer.PhishUsers); Apply = 'AddPhishUser'; Have = { param($p) @($p.Users | ForEach-Object { Get-CuAddress "$_" }) }; Id = { param($i) Get-CuAddress $i } }
            @{ Kind = 'AntiPhish'; Prefix = 'PhishDomain'; Section = 'Impersonation: domains'; Items = @($Customer.PhishDomains); Apply = 'AddPhishDomain'; Have = { param($p) @($p.Domains | ForEach-Object { "$_".ToLowerInvariant() }) }; Id = { param($i) $i.ToLowerInvariant() } }
            @{ Kind = 'SafeLinks'; Prefix = 'NoRewrite'; Section = 'Safe Links: do not rewrite'; Items = @($Customer.NoRewrite); Apply = 'AddNoRewrite'; Have = { param($p) @($p.Urls | ForEach-Object { "$_".ToLowerInvariant() }) }; Id = { param($i) $i.ToLowerInvariant() } }
        )
        foreach ($spec in $policyRows) {
            if (-not $spec.Items.Count) { continue }
            $policyName = $script:CuPolicyNames[$spec.Kind]
            $info = if ($exo) { Get-CuProp $exo $spec.Kind } else { $null }
            $problem = if ($exoError) { $exoError } elseif (-not $info -or -not $info.Available) { 'Not available: needs Defender for Office 365' } elseif (-not $info.Exists) { "'$policyName' does not exist yet: Apply Blueprints creates it with these values" } else { '' }
            if ($problem) { & $unavailable $spec.Prefix $spec.Section $spec.Items $problem; continue }
            $have = @(& $spec.Have $info)
            foreach ($entry in $spec.Items) {
                $present = $have -contains (& $spec.Id $entry)
                $rows.Add((New-CuRow "$($spec.Prefix)|$entry" $spec.Section $entry "In '$policyName'" $(if ($present) { "In '$policyName'" } else { '-' }) $(if ($present) { 'Match' } else { 'Differs' }) $(if ($present) { 'In the policy' } else { "Missing: added to '$policyName'" }) $spec.Apply $entry))
            }
        }
        if ($Customer.MalwareAdmin) {
            $section = 'Anti-malware notification'; $policyName = $script:CuPolicyNames.MalwareFilter
            $info = if ($exo) { Get-CuProp $exo 'MalwareFilter' } else { $null }
            if ($exoError) { $rows.Add((New-CuRow 'MalwareAdmin' $section 'Admin notified about malware from internal senders' $Customer.MalwareAdmin '-' 'Unavailable' $exoError)) }
            elseif (-not $info -or -not $info.Exists) { $rows.Add((New-CuRow 'MalwareAdmin' $section 'Admin notified about malware from internal senders' $Customer.MalwareAdmin '-' 'Unavailable' "'$policyName' does not exist yet: Apply Blueprints creates it with this value")) }
            else {
                $match = $info.AdminNotify -and "$($info.AdminAddress)" -ieq $Customer.MalwareAdmin
                $rows.Add((New-CuRow 'MalwareAdmin' $section 'Admin notified about malware from internal senders' $Customer.MalwareAdmin $(if ($info.AdminNotify -and $info.AdminAddress) { "$($info.AdminAddress)" } else { '(none)' }) $(if ($match) { 'Match' } else { 'Differs' }) $(if ($match) { "Set in '$policyName'" } else { "Differs: set in '$policyName'" }) 'SetMalwareAdmin' $Customer.MalwareAdmin))
            }
        }
    }
    return $state
}

# ---------- applying ----------
$script:CuWriters = @{
    AddGroup = @'
# read the list in the same call, add only groups whose name is not there yet, keep Ungrouped devices last
$current = @(Get-XdrEndpointDeviceRbacGroup -Force -ErrorAction Stop | Where-Object { $null -ne $_ })
$isUngrouped = { param($g) [bool]($g.PSObject.Properties['IsUnassignedMachineGroup'] -and $g.IsUnassignedMachineGroup) }
$names = @($current | ForEach-Object { "$($_.Name)".ToLowerInvariant() })
$add = @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ } | Where-Object { $names -notcontains "$($_.Name)".ToLowerInvariant() })
if (-not $add.Count) { [PSCustomObject]@{ Kind = 'BlSet'; Errors = @() }; return }
$custom = @($current | Where-Object { -not (& $isUngrouped $_) }); $ungrouped = @($current | Where-Object { & $isUngrouped $_ })
$priorities = @($custom | ForEach-Object { $_.Priority } | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
$next = if ($priorities.Count) { [int](($priorities | Measure-Object -Maximum).Maximum + 1) } else { 0 }    # a whole number: the portal refuses 3.0
foreach ($group in $add) {
    foreach ($name in @($group.PSObject.Properties.Name)) { if ($name -in 'MachineGroupId', 'Id', 'id', 'LastUpdated', 'LastUpdatedBy') { $group.PSObject.Properties.Remove($name) } }
    $group | Add-Member -NotePropertyName MachineGroupId -NotePropertyValue -1 -Force    # a new group, as the portal sends it (recorded)
    if ($group.PSObject.Properties['IsUnassignedMachineGroup']) { $group.IsUnassignedMachineGroup = $false }
    if ($group.PSObject.Properties['Priority']) { $group.Priority = $next } else { $group | Add-Member -NotePropertyName Priority -NotePropertyValue $next }
    $next++
}
$e = @()
$null = Set-XdrEndpointDeviceRbacGroup -GroupObject (@($custom) + @($add) + @($ungrouped)) -Confirm:$false -ErrorAction Continue -ErrorVariable +e
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($e | ForEach-Object { "$_" }) }
'@
    AddTag = @'
$errors = @()
foreach ($group in @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ })) {
    $e = @()
    $null = Set-XdrEndpointDeviceTag -DeviceId ([string[]]@($group.Ids)) -Add @("$($group.Tag)") -Confirm:$false -ErrorAction Continue -ErrorVariable +e
    $errors += @($e | ForEach-Object { "Tag $($group.Tag): $_" })
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    AddTagRule = @'
# recorded from the portal (asset rule management): the rules are read again in the same call and a rule is only created when
# no rule has its name; the device count preview runs first, as in the portal, so a condition the portal refuses creates nothing
$base = 'https://security.microsoft.com/apiproxy/mtp/ndr/rulesengine/rules'
$errors = @()
$names = @(@(Invoke-XdrRestMethod -Uri $base -ErrorAction Stop)[0].rules | Where-Object { $_ } | ForEach-Object { "$($_.ruleName)".ToLowerInvariant() })
foreach ($rule in @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ })) {
    if ($names -contains "$($rule.Name)".ToLowerInvariant()) { continue }
    try {
        [void](Invoke-XdrRestMethod -Uri "$base/preview/devices/count" -Method POST -Body (ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ Condition = $rule.Definition })) -ContentType 'application/json' -ErrorAction Stop)
        $body = ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ ruleId = ''; ruleName = "$($rule.Name)"; ruleDescription = ''; ruleDefinition = $rule.Definition; isDisabled = $false; actions = @([ordered]@{ actionType = 'TaggingAction'; value = "$($rule.Tag)" }); ruleType = 'Other' })
        [void](Invoke-XdrRestMethod -Uri $base -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop)
    } catch { $errors += "$($rule.Name): $($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    AddMdi = $script:MdiDirectoryReadWorker + @'

# checked again in the same call: an account that exists already is not added again; the exact body the portal sends for a gMSA
$errors = @()
foreach ($account in @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ })) {
    if (@($all | Where-Object { "$($_.Id)".ToLowerInvariant() -eq "$($account.Id)" }).Count) { continue }
    $body = [ordered]@{ Id = ''; AccountName = "$($account.Account)"; DomainDnsName = "$($account.Domain)"; AccountPassword = $null; IsGroupManagedServiceAccount = $true; IsSingleLabelAccountDomainName = (-not "$($account.Domain)".Contains('.')) } | ConvertTo-Json -Compress
    try { [void](Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/aatp/odata/directoryServices' -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop) }
    catch { $errors += "$($account.Account): $($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    AddDomain = @'
# the fields of the Organization details page as the portal sends them; the domains read in this same call plus the new ones
$s = Read-MdaSettings
$now = @($s.domains | Where-Object { $_ } | ForEach-Object { "$_" })
$add = @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { "$_" } | Where-Object { $d = $_; -not @($now | Where-Object { $_ -ieq $d }).Count })
$errors = @()
if ($add.Count) {
    $fields = [ordered]@{ environmentName = "$($s.environmentName)"; orgDisplayName = "$($s.orgDisplayName)"; domains = (@($now) + @($add)) -join ',' }
    try { [void](Send-MdaSettingsForm $fields) } catch { $errors += "$($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    AddRange = $script:MdaRangesReadWorker + @'

# checked again in the same call: never a second custom range with the same name; the body the portal sends
$current = @(Read-Ranges)
$errors = @()
foreach ($range in @(ConvertFrom-Json -InputObject $Json -NoEnumerate | ForEach-Object { $_ })) {
    if (@($current | Where-Object { -not $_.builtIn -and "$($_.name)" -ieq "$($range.Name)" }).Count) { continue }
    $body = [ordered]@{ tags = @($range.Tags | ForEach-Object { "$_" }); subnets = @($range.Subnets | ForEach-Object { "$_" }); overrideOrganization = $false; overrideLocation = $false; name = "$($range.Name)"; category = [int]$range.Category } | ConvertTo-Json -Compress
    try { [void](Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/subnet/create_rule/' -Method POST -Body $body -ContentType 'application/json' -ErrorAction Stop) }
    catch { $errors += "$($range.Name): $($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
    Policies = @'
# adds the customer's entries to the blueprint email policies; the current lists are read in this same call and kept
$errors = @()
$c = ConvertFrom-Json -InputObject $Json
$missing = @(foreach ($pair in @(@('Set-AntiPhishPolicy', (@($c.PhishUsers).Count -or @($c.PhishDomains).Count)), @('Set-SafeLinksPolicy', [bool]@($c.NoRewrite).Count), @('Set-MalwareFilterPolicy', [bool]"$($c.MalwareAdmin)"))) {
    if ($pair[1] -and -not (Get-Command $pair[0] -ErrorAction SilentlyContinue)) { $pair[0] }
})
foreach ($name in $missing) { $errors += "$name is not available in this Exchange session: sign in to Exchange again on the Exchange Sign-in page (a session started before this tool version does not load it)." }
if ((@($c.PhishUsers).Count -or @($c.PhishDomains).Count) -and $missing -notcontains 'Set-AntiPhishPolicy') {
    try {
        $policy = @(Get-AntiPhishPolicy -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $Names.AntiPhish })[0]
        if (-not $policy) { throw "the policy '$($Names.AntiPhish)' does not exist" }
        $p = @{ Identity = $Names.AntiPhish; ErrorAction = 'Stop' }
        if (@($c.PhishUsers).Count) {
            $now = @($policy.TargetedUsersToProtect | ForEach-Object { "$_" } | Where-Object { $_ })
            $known = @($now | ForEach-Object { ($_ -split ';')[-1].Trim().ToLowerInvariant() })
            $p.TargetedUsersToProtect = [string[]](@($now) + @($c.PhishUsers | ForEach-Object { "$_" } | Where-Object { $known -notcontains ($_ -split ';')[-1].Trim().ToLowerInvariant() }))
            $p.EnableTargetedUserProtection = $true
            if (-not "$($policy.TargetedUserProtectionAction)" -or "$($policy.TargetedUserProtectionAction)" -eq 'NoAction') { $p.TargetedUserProtectionAction = 'Quarantine'; $p.TargetedUserQuarantineTag = 'DefaultFullAccessWithNotificationPolicy' }
        }
        if (@($c.PhishDomains).Count) {
            $now = @($policy.TargetedDomainsToProtect | ForEach-Object { "$_" } | Where-Object { $_ })
            $p.TargetedDomainsToProtect = [string[]](@($now) + @($c.PhishDomains | ForEach-Object { "$_" } | Where-Object { $d = $_; -not @($now | Where-Object { $_ -ieq $d }).Count }))
            $p.EnableTargetedDomainsProtection = $true
        }
        Set-AntiPhishPolicy @p
    } catch { $errors += "Anti-phishing: $($_.Exception.Message)" }
}
if (@($c.NoRewrite).Count -and $missing -notcontains 'Set-SafeLinksPolicy') {
    try {
        $policy = @(Get-SafeLinksPolicy -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $Names.SafeLinks })[0]
        if (-not $policy) { throw "the policy '$($Names.SafeLinks)' does not exist" }
        $now = @($policy.DoNotRewriteUrls | ForEach-Object { "$_" } | Where-Object { $_ })
        Set-SafeLinksPolicy -Identity $Names.SafeLinks -DoNotRewriteUrls ([string[]](@($now) + @($c.NoRewrite | ForEach-Object { "$_" } | Where-Object { $u = $_; -not @($now | Where-Object { $_ -ieq $u }).Count }))) -ErrorAction Stop
    } catch { $errors += "Safe Links: $($_.Exception.Message)" }
}
if ("$($c.MalwareAdmin)" -and $missing -notcontains 'Set-MalwareFilterPolicy') {
    try { Set-MalwareFilterPolicy -Identity $Names.MalwareFilter -EnableInternalSenderAdminNotifications $true -InternalSenderAdminAddress "$($c.MalwareAdmin)" -ErrorAction Stop }
    catch { $errors += "Anti-malware: $($_.Exception.Message)" }
}
[PSCustomObject]@{ Kind = 'BlSet'; Errors = @($errors) }
'@
}

# Runs one writer in the Defender portal or Exchange session; returns the problems reported
function Invoke-CuWriter {
    param([string]$Session, [string]$Status, [string]$Body, [string]$Json, [string]$Prefix = '')
    $code = $Prefix + "`n" + $Body
    $result = if ($Session -eq 'Exo') { Invoke-ExoAction -Status $Status -Params '$Json, $Names' -Arguments @($Json, $script:CuPolicyNames) -Body $code }
              else { Invoke-PortalAction -Status $Status -Params '$Json' -Arguments @($Json) -Body $code }
    $item = @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq 'BlSet' })[-1]
    return @(@(if ($item) { @($item.Errors) } else { 'No answer from the worker.' }) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
}

# Applies the selected rows; returns the problems reported, each prefixed with its section
function Invoke-CuChanges {
    param($Rows)
    $problems = [System.Collections.Generic.List[string]]::new()
    $byKind = @{}; foreach ($row in $Rows) { if (-not $byKind.ContainsKey($row.Kind)) { $byKind[$row.Kind] = @() }; $byKind[$row.Kind] += $row }
    $run = { param([string]$Label, [scriptblock]$Action) try { foreach ($message in @(& $Action | Where-Object { $_ })) { $problems.Add("$Label`: $message") } } catch { $problems.Add("$Label`: $($_.Exception.Message)") } }
    if ($byKind.AddGroup) { & $run 'Device groups' { Invoke-CuWriter 'Xdr' 'Adding the device groups...' $script:CuWriters.AddGroup (ConvertTo-Json -InputObject @($byKind.AddGroup | ForEach-Object { $_.Data }) -Depth 20 -Compress) } }
    if ($byKind.AddTag) {
        $groups = @($byKind.AddTag | Group-Object { $_.Data.Tag } | ForEach-Object { @{ Tag = $_.Name; Ids = @($_.Group | ForEach-Object { $_.Data.Id } | Select-Object -Unique) } })
        & $run 'Device tags' { Invoke-CuWriter 'Xdr' 'Adding the device tags...' $script:CuWriters.AddTag (ConvertTo-Json -InputObject @($groups) -Depth 5 -Compress) }
    }
    if ($byKind.AddTagRule) { & $run 'Device tag rules' { Invoke-CuWriter 'Xdr' 'Creating the device tag rules...' $script:CuWriters.AddTagRule (ConvertTo-Json -InputObject @($byKind.AddTagRule | ForEach-Object { [ordered]@{ Name = $_.Data.Name; Tag = $_.Data.Tag; Definition = $_.Data.Definition } }) -Depth 20 -Compress) } }
    if ($byKind.AddMdi) { & $run 'MDI directory accounts' { Invoke-CuWriter 'Xdr' 'Registering the directory services accounts...' $script:CuWriters.AddMdi (ConvertTo-Json -InputObject @($byKind.AddMdi | ForEach-Object { $_.Data }) -Depth 5 -Compress) } }
    if ($byKind.AddDomain) { & $run 'Managed domains' { Invoke-CuWriter 'Xdr' 'Adding the managed domains...' $script:CuWriters.AddDomain (ConvertTo-Json -InputObject @($byKind.AddDomain | ForEach-Object { "$($_.Data)" }) -Compress) $script:MdaFormHelper } }
    if ($byKind.AddRange) { & $run 'IP address ranges' { Invoke-CuWriter 'Xdr' 'Adding the IP address ranges...' $script:CuWriters.AddRange (ConvertTo-Json -InputObject @($byKind.AddRange | ForEach-Object { $_.Data }) -Depth 5 -Compress) } }
    foreach ($row in @(@($byKind.AddRole) | Where-Object { $_ })) {
        & $run "Defender role '$($row.Data.Role.Name)'" {
            Set-Busy $true "Creating the role '$($row.Data.Role.Name)'..."
            try { $outcome = New-RbacRole -Name $row.Data.Role.Name -Description $row.Data.Role.Description -Permissions $row.Data.Role.Permissions -Groups $row.Data.GroupIds -Scopes $(if (@($row.Data.GroupIds).Count) { $row.Data.Role.Scopes } else { @() }) }
            finally { Set-Busy $false }
            if ($outcome.Status -ne 'Created') { "$($outcome.Status): $($outcome.Message)" }
            foreach ($difference in @($outcome.Differences | Where-Object { $_ })) { "read back: $difference" }
        }
    }
    if ($byKind.SetReported) {
        $reported = $byKind.SetReported[0].Data
        & $run 'User reported settings' {
            $result = Invoke-ExoAction -Status 'Saving the user reported settings...' -Params '$Dest, $Mailbox, $TeamsJson' -Arguments @($reported.Destination, "$($reported.Mailbox)", '') -Body $script:MdoReportedApplyWorker
            $outcome = Get-MdoWorkerItem $result 'MdoReportedSet' 'Saving the user reported settings'
            @(@($outcome.Errors) + @($result.Errors) | Where-Object { $_ } | Select-Object -Unique)
        }
    }
    if ($byKind.AddPriority) {
        $users = [string[]]@($byKind.AddPriority | ForEach-Object { "$($_.Data)" })
        & $run 'Priority accounts' {
            $result = Invoke-ExoAction -Status 'Adding priority accounts...' -Params '$Users, $Vip, $Limit' -Arguments (@(, $users) + @($true, $script:MdoPriorityLimit)) -Body $script:MdoPriorityUsersWorker
            $outcome = Get-MdoWorkerItem $result 'MdoPriorityUsers' 'Adding priority accounts'
            @(ConvertFrom-JsonArray $outcome.Results | Where-Object { $_.Status -notin 'Added', 'Already a priority account' } | ForEach-Object { "$($_.User): $($_.Status)$(if ($_.Message) { " ($($_.Message))" })" }) + @($result.Errors)
        }
    }
    $values = { param($Kind) @(@($byKind[$Kind]) | Where-Object { $_ } | ForEach-Object { "$($_.Data)" } | Where-Object { $_ }) }    # nothing selected = an empty list, never one empty entry
    $policy = @{ PhishUsers = @(& $values 'AddPhishUser'); PhishDomains = @(& $values 'AddPhishDomain'); NoRewrite = @(& $values 'AddNoRewrite'); MalwareAdmin = "$(@(& $values 'SetMalwareAdmin')[0])" }
    if ($policy.PhishUsers.Count -or $policy.PhishDomains.Count -or $policy.NoRewrite.Count -or $policy.MalwareAdmin) { & $run 'Email policies' { Invoke-CuWriter 'Exo' 'Adding the customer values to the email policies...' $script:CuWriters.Policies (ConvertTo-Json -InputObject $policy -Compress) } }
    return @($problems)
}

# ---------- page ----------
function Update-CuSessionText {
    if (-not $txtCuSessions) { return }
    $customer = $script:Customer
    if (-not $customer) { $txtCuSessions.Text = ''; return }
    $sessions = @(Get-CuSessions $customer)
    if (-not $sessions.Count) { $txtCuSessions.Text = 'This customer file has no customer items yet (only blueprint overrides, which are used on the Apply Blueprints page).'; $txtCuSessions.Foreground = '#5B6472'; return }
    $parts = @(); $allConnected = $true; $mismatch = @()
    foreach ($session in $sessions) {
        $tenant = Get-CuSessionTenant $session
        if (-not (Test-CuSession $session)) { $allConnected = $false; $parts += "$($script:CuSessionNames[$session]): not connected"; continue }
        $parts += "$($script:CuSessionNames[$session]): connected (tenant $tenant)"
        if ($customer.TenantId -and $tenant -match $script:CuGuid -and $tenant -ne $customer.TenantId) { $mismatch += $script:CuSessionNames[$session] }
    }
    $text = "Needs $($parts -join '   |   ')"
    if ($mismatch.Count) { $text += "`nWARNING: $($mismatch -join ' and ') $(if ($mismatch.Count -gt 1) { 'are' } else { 'is' }) signed in to another tenant than the one in the customer file ($($customer.TenantId))." }
    $txtCuSessions.Text = $text
    $txtCuSessions.Foreground = if ($mismatch.Count) { '#B10E1C' } elseif ($allConnected) { '#0E700E' } else { '#8A5A00' }
}

function Show-CuComparison {
    param([hashtable]$Results = @{})
    foreach ($button in $btnCuSelectDiff, $btnCuSelectNone, $btnCuApply, $btnCuReport) { $button.IsEnabled = $false }
    $customer = $script:Customer
    $btnCuRead.IsEnabled = [bool]($customer -and @(Get-CuSessions $customer).Count)
    $btnCuWindow.IsEnabled = $false
    if (-not $customer -or -not $script:CuState) { $dgCu.ItemsSource = $null; $script:CuTable = $null; $txtCuSummary.Text = $(if ($customer -and @(Get-CuSessions $customer).Count) { 'Read the tenant to compare it with the customer file.' } else { '' }); return }
    $table = New-Object System.Data.DataTable
    foreach ($column in 'Section', 'Item', 'Wanted', 'Current', 'Status', 'State', 'Key') { [void]$table.Columns.Add($column, [string]) }
    [void]$table.Columns.Add('Selected', [bool]); [void]$table.Columns.Add('CanApply', [bool])
    foreach ($row in $script:CuState.Rows) {
        $state = $row.State; $status = $row.Status
        if ($Results.ContainsKey($row.Key)) { if ($row.State -eq 'Match') { $state = 'Applied'; $status = 'Applied' } else { $state = 'Failed'; $status = "Not applied: $($row.Status)" } }
        $new = $table.NewRow()
        $new.Section = $row.Section; $new.Item = $row.Item; $new.Wanted = $row.Wanted; $new.Current = $row.Current
        $new.Status = $status; $new.State = $state; $new.Key = $row.Key; $new.CanApply = [bool]$row.CanApply; $new.Selected = $false
        $table.Rows.Add($new)
    }
    $script:CuTable = $table
    $dgCu.ItemsSource = $table.DefaultView
    $btnCuWindow.IsEnabled = ($table.Rows.Count -gt 0)
    $rows = @($script:CuState.Rows)
    $count = @{}; foreach ($name in 'Match', 'Differs', 'Manual', 'Unavailable', 'Extra') { $count[$name] = @($rows | Where-Object { $_.State -eq $name }).Count }
    $inFile = $rows.Count - $count.Extra
    $summary = "$($count.Match) of $inFile item(s) of $($customer.Name) are in place, $($count.Differs) missing"
    if ($count.Manual) { $summary += ", $($count.Manual) exist with other values (change them on their page or in the portal)" }
    if ($count.Unavailable) { $summary += ", $($count.Unavailable) cannot be compared or added" }
    if ($count.Extra) { $summary += ". $($count.Extra) item(s) in the tenant are not in the customer file; they are left as they are" }
    $summary += ".  Read at $($script:CuState.ReadAt.ToString('HH:mm:ss'))"
    if ($script:CuState.Tenants.Count) { $summary += " from " + (@($script:CuState.Tenants.Keys | ForEach-Object { "$_ (tenant $($script:CuState.Tenants[$_]))" }) -join ', ') }
    $summary += '.'
    if (@($script:CuState.Warnings).Count) { $summary += "`nSome information could not be read: $(@($script:CuState.Warnings | Select-Object -Unique) -join '; ')" }
    $txtCuSummary.Text = $summary
    $btnCuSelectDiff.IsEnabled = ($count.Differs -gt 0); $btnCuSelectNone.IsEnabled = ($count.Differs -gt 0); $btnCuApply.IsEnabled = ($count.Differs -gt 0)
    $btnCuReport.IsEnabled = $true
}

function Clear-CustomerPage {
    $script:CuState = $null; $script:CuLastApply = $null
    if (-not $dgCu) { return }
    Show-CuComparison
    Update-CuSessionText
    $txtCuApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
}

# Lists the customer files in the folder (the template, whose name starts with _, is not a customer)
function Update-CuList {
    param([string]$Select)
    $script:CuListing = $true
    try {
        $cmbCustomer.Items.Clear()
        $none = New-Object System.Windows.Controls.ComboBoxItem; $none.Content = '(no customer)'; $none.Tag = ''
        [void]$cmbCustomer.Items.Add($none)
        $selected = $none
        if (Test-Path -LiteralPath $script:CustomerFolder) {
            foreach ($file in @(Get-ChildItem -LiteralPath $script:CustomerFolder -Filter '*.json' -File | Where-Object { -not $_.Name.StartsWith('_') } | Sort-Object Name)) {
                $entry = New-Object System.Windows.Controls.ComboBoxItem; $entry.Content = $file.BaseName; $entry.Tag = $file.FullName
                [void]$cmbCustomer.Items.Add($entry)
                if ($Select -and $file.FullName -eq $Select) { $selected = $entry }
            }
        }
        $cmbCustomer.SelectedItem = $selected
    } finally { $script:CuListing = $false }
}

function Set-ActiveCustomer {
    param([string]$Path)
    $script:Customer = $null
    $script:CuState = $null; $script:CuLastApply = $null
    if ($Path) {
        try {
            $script:Customer = Import-Customer $Path
            $c = $script:Customer
            $parts = @()
            foreach ($pair in @(@('blueprint override(s)', @($c.Overrides).Count), @('device group(s)', @($c.Groups).Count), @('device tag(s)', @($c.Tags).Count), @('device tag rule(s)', @($c.TagRules).Count), @('MDI account(s)', @($c.Accounts).Count), @('Defender role(s)', @($c.Roles).Count),
                                @('managed domain(s)', @($c.Domains).Count), @('IP range(s)', @($c.Ranges).Count), @('priority account(s)', @($c.Priority).Count), @('user(s) to protect', @($c.PhishUsers).Count),
                                @('partner domain(s) to protect', @($c.PhishDomains).Count), @('URL(s) not to rewrite', @($c.NoRewrite).Count))) { if ($pair[1]) { $parts += "$($pair[1]) $($pair[0])" } }
            if ($c.Reported) { $parts += 'user reported destination' }
            if ($c.MalwareAdmin) { $parts += 'malware admin notification' }
            $txtCuFile.Foreground = '#111827'
            $txtCuFile.Text = "$($c.Name)$(if ($c.TenantId) { "  -  tenant $($c.TenantId)" } else { '  -  no tenant ID in the file (add it, so the file cannot be applied to another tenant)' })`n" +
                $(if ($parts.Count) { $parts -join ', ' } else { 'The file is empty: fill it in with Open in Editor, then Reload.' }) + $(if ($c.Description) { "`n$($c.Description)" } else { '' }) + "`nFile: $($c.Path)"
        }
        catch {
            $txtCuFile.Foreground = '#B10E1C'
            $txtCuFile.Text = "$($_.Exception.Message)`nFile: $Path"
        }
    } else { $txtCuFile.Foreground = '#5B6472'; $txtCuFile.Text = 'No customer chosen: the Apply Blueprints page uses the blueprints as they are. Choose a customer, or make one with New from Template.' }
    $script:CuPath = $Path
    $txtCuApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
    Show-CuComparison
    Update-CuSessionText
    if ($script:BlMenu) { Set-BlMenu $script:BlMenu $script:BlPath }    # the blueprints with (or without) this customer's overrides
}

# A small dialog that asks for one line of text; returns $null when cancelled
function Read-TextInput {
    param([string]$Title, [string]$Prompt, [string]$Default = '')
    $window = New-Object System.Windows.Window -Property @{ Title = $Title; Width = 460; SizeToContent = 'Height'; WindowStartupLocation = 'CenterOwner'; Owner = $Form; ResizeMode = 'NoResize'; Background = '#F3F4F6' }
    $panel = New-Object System.Windows.Controls.StackPanel -Property @{ Margin = (New-Object System.Windows.Thickness(14)) }
    [void]$panel.Children.Add((New-Object System.Windows.Controls.TextBlock -Property @{ Text = $Prompt; TextWrapping = 'Wrap'; FontFamily = 'Segoe UI'; Margin = (New-Object System.Windows.Thickness(0, 0, 0, 8)) }))
    $box = New-Object System.Windows.Controls.TextBox -Property @{ FontFamily = 'Segoe UI'; Padding = (New-Object System.Windows.Thickness(4, 3, 4, 3)); Text = $Default }
    [void]$panel.Children.Add($box)
    $buttons = New-Object System.Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; HorizontalAlignment = 'Right'; Margin = (New-Object System.Windows.Thickness(0, 12, 0, 0)) }
    $ok = New-Object System.Windows.Controls.Button -Property @{ Content = 'OK'; Width = 100; IsDefault = $true; Margin = (New-Object System.Windows.Thickness(0, 0, 8, 0)); Padding = (New-Object System.Windows.Thickness(8, 4, 8, 4)) }
    $cancel = New-Object System.Windows.Controls.Button -Property @{ Content = 'Cancel'; Width = 100; IsCancel = $true; Padding = (New-Object System.Windows.Thickness(8, 4, 8, 4)) }
    [void]$buttons.Children.Add($ok); [void]$buttons.Children.Add($cancel); [void]$panel.Children.Add($buttons)
    $window.Content = $panel
    $ok.Add_Click({ param($src, $e) ([System.Windows.Window]::GetWindow($src)).DialogResult = $true })
    $window.Add_ContentRendered({ param($src, $e) $box.Focus() | Out-Null })
    if ($window.ShowDialog()) { return $box.Text.Trim() }
    return $null
}

# Makes Customers\<name>.json from the template, with the customer's name filled in
function New-CustomerFile {
    param([string]$Name)
    if (-not $Name) { throw 'Enter the name of the customer.' }
    if (-not (Test-Path -LiteralPath $script:CustomerTemplate)) { throw "The template '$($script:CustomerTemplate)' does not exist." }
    $fileName = (($Name -replace '[\\/:*?"<>|]', '') -replace '\s+', ' ').Trim().TrimStart('_', '.')
    if (-not $fileName) { throw 'Use a name with letters or digits.' }
    $path = Join-Path $script:CustomerFolder "$fileName.json"
    if (Test-Path -LiteralPath $path) { throw "A customer file named '$fileName.json' already exists." }
    $json = Get-Content -LiteralPath $script:CustomerTemplate -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $json.customer = $Name
    [IO.File]::WriteAllText($path, ($json | ConvertTo-Json -Depth 30), (New-Object Text.UTF8Encoding($false)))
    return $path
}

function Invoke-CustomerApply {
    $customer = $script:Customer
    if (-not $customer -or -not $script:CuState -or -not $script:CuTable) { throw 'Read the tenant first.' }
    $dgCu.CommitEdit() | Out-Null
    $selected = @($script:CuTable.Rows | Where-Object { $_.Selected -and $_.CanApply } | ForEach-Object { "$($_.Key)" })
    if (-not $selected.Count) { throw 'Tick at least one missing item.' }
    $chosen = @($script:CuState.Rows | Where-Object { $selected -contains $_.Key })
    $sessions = @(@($chosen | ForEach-Object { switch -Wildcard ($_.Kind) { 'AddRole' { 'Graph' } 'SetReported' { 'Exo' } 'AddPriority' { 'Exo' } 'AddPhish*' { 'Exo' } 'AddNoRewrite' { 'Exo' } 'SetMalwareAdmin' { 'Exo' } default { 'Xdr' } } }) | Select-Object -Unique)
    Assert-CustomerTenant $sessions
    $tenants = @($sessions | ForEach-Object { Get-CuSessionTenant $_ } | Where-Object { $_ -match $script:CuGuid } | Select-Object -Unique)
    if ($tenants.Count -gt 1) { throw "The sign-ins needed for these items belong to different tenants ($($tenants -join ', ')). Sign in to the same customer everywhere first." }
    if (@($chosen | Where-Object { $_.Kind -eq 'AddPriority' }).Count) {
        $vipNow = @($script:CuState.Rows | Where-Object { $_.Section -eq 'Priority accounts' -and $_.State -in 'Match', 'Extra' }).Count
        if ($vipNow + @($chosen | Where-Object { $_.Kind -eq 'AddPriority' }).Count -gt $script:MdoPriorityLimit) { throw "Adding these priority accounts would exceed the maximum of $($script:MdoPriorityLimit)." }
    }

    $lines = @($chosen | Select-Object -First 16 | ForEach-Object { " - $($_.Section): $($_.Item)$(if ($_.Kind -like 'Set*') { " -> $($_.Wanted)" })" })
    if ($chosen.Count -gt 16) { $lines += " - ... and $($chosen.Count - 16) more" }
    $notes = @()
    if (@($chosen | Where-Object { $_.Kind -eq 'AddGroup' }).Count) { $notes += 'Device groups: the whole list is sent with the new groups above Ungrouped devices; membership and analyst access are recalculated, which can take a while.' }
    if (@($chosen | Where-Object { $_.Kind -eq 'AddTagRule' }).Count) { $notes += 'Device tag rules: each rule adds its tag to the devices that match now, and to devices that match later. The device count preview runs first; a condition the portal refuses creates nothing.' }
    if (@($chosen | Where-Object { $_.Kind -eq 'AddMdi' }).Count) { $notes += 'MDI accounts: the gMSA must exist in Active Directory and the sensors must be allowed to retrieve its password.' }
    if (@($chosen | Where-Object { $_.Kind -eq 'AddPriority' }).Count) { $notes += 'Priority accounts: it can take up to eight hours before the tag applies everywhere.' }
    if (@($chosen | Where-Object { $_.Kind -in 'AddPhishUser', 'AddPhishDomain', 'AddNoRewrite', 'SetMalwareAdmin' }).Count) { $notes += 'Email policies: the entries are added to the existing blueprint policies; what is in them already is kept.' }
    if (@($chosen | Where-Object { $_.Kind -eq 'AddRole' }).Count) { $notes += 'Defender roles: an existing role is never changed; when the assignment fails, the new role is removed again.' }
    $who = @($sessions | ForEach-Object { "$($script:CuSessionNames[$_] -replace ' Sign-in', ''): tenant $(Get-CuSessionTenant $_)" })
    $question = "Add $($chosen.Count) item(s) of $($customer.Name)?`n`n$($who -join "`n")`n`n$($lines -join "`n")" + $(if ($notes.Count) { "`n`nPlease note:`n - " + ($notes -join "`n - ") } else { '' })
    if ((Show-Message $question 'Customer Settings' 'Warning' 'YesNo') -ne 'Yes') { return }

    # read again right before writing: only what is still missing is sent
    $script:CuState = Read-CustomerState $customer 'Checking the tenant before the change...'
    $rows = @($script:CuState.Rows | Where-Object { $selected -contains $_.Key -and $_.CanApply })
    if (-not $rows.Count) { Show-CuComparison; Show-Message 'The selected items are in place already, or can no longer be added; nothing was changed.' 'Customer Settings' | Out-Null; return }
    $before = @{}; foreach ($row in $rows) { $before[$row.Key] = $row.Current }
    $problems = @(Invoke-CuChanges $rows)
    $script:CuState = Read-CustomerState $customer 'Reading the tenant again to verify the change...'
    $after = @{}; foreach ($row in $script:CuState.Rows) { $after[$row.Key] = $row }
    $applied = @(foreach ($row in $rows) { [PSCustomObject]@{ Section = $row.Section; Item = $row.Item; Wanted = $row.Wanted; Before = $before[$row.Key]; After = "$($after[$row.Key].Current)"; Succeeded = ($after[$row.Key] -and $after[$row.Key].State -eq 'Match') } })
    $script:CuLastApply = [PSCustomObject]@{ At = Get-Date; Changes = $applied; Errors = @($problems | Select-Object -Unique) }
    $results = @{}; foreach ($row in $rows) { $results[$row.Key] = $true }
    Show-CuComparison -Results $results
    $ok = @($applied | Where-Object { $_.Succeeded }).Count; $failed = $applied.Count - $ok
    $txtCuApplyInfo.Text = "$ok item(s) added" + $(if ($failed) { ", $failed not" } else { '' }) + '. Save the report for the customer file.'
    $txtStatus.Text = "$($customer.Name): $ok item(s) added."
    if ($failed -or $problems.Count) {
        $text = "$ok item(s) were added, $failed were not (or not visible yet).`n`nThe grid shows what the tenant has now."
        if ($problems.Count) { $text += "`n`nMessages:`n - " + ((@($problems | Select-Object -Unique -First 6)) -join "`n - ") }
        Show-Message $text 'Customer Settings' 'Warning' | Out-Null
    } else { Show-Message "All $ok item(s) were added and verified." 'Customer Settings' | Out-Null }
}

function New-CuReportHtml {
    param($Customer, $State, $LastApply)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $pill = { param($kind, $text) "<span class=`"pill $kind`">$(& $h $text)</span>" }
    $rows = @($State.Rows)
    $body = New-Object System.Text.StringBuilder
    $facts = [ordered]@{ 'Customer' = $Customer.Name; 'Customer file' = $Customer.Path }
    if ($Customer.TenantId) { $facts['Tenant in the customer file'] = $Customer.TenantId }
    foreach ($key in $State.Tenants.Keys) { $facts["Tenant ($key)"] = $State.Tenants[$key] }
    $facts['Read at'] = $State.ReadAt.ToString('yyyy-MM-dd HH:mm')
    $facts['In place'] = @($rows | Where-Object { $_.State -eq 'Match' }).Count
    $facts['Missing'] = @($rows | Where-Object { $_.State -eq 'Differs' }).Count
    $facts['Exist with other values'] = @($rows | Where-Object { $_.State -eq 'Manual' }).Count
    $facts['Cannot be compared or added'] = @($rows | Where-Object { $_.State -eq 'Unavailable' }).Count
    $facts['In the tenant, not in the file'] = @($rows | Where-Object { $_.State -eq 'Extra' }).Count
    $facts['Blueprint overrides in the file'] = @($Customer.Overrides).Count
    [void]$body.Append('<section class="card"><h2>Summary</h2><table class="meta"><tbody>')
    foreach ($key in $facts.Keys) { [void]$body.Append("<tr><td>$(& $h $key)</td><td>$(& $h $facts[$key])</td></tr>") }
    [void]$body.Append('</tbody></table></section>')
    if ($LastApply) {
        [void]$body.Append("<section class=`"card`"><h2>Items added</h2><p class=`"sub`">On $(& $h $LastApply.At.ToString('yyyy-MM-dd HH:mm'))</p><table><thead><tr><th>Section</th><th>Item</th><th>Before</th><th>After</th><th>Result</th></tr></thead><tbody>")
        foreach ($change in $LastApply.Changes) { [void]$body.Append("<tr><td>$(& $h $change.Section)</td><td>$(& $h $change.Item)</td><td>$(& $h $change.Before)</td><td>$(& $h $change.After)</td><td>$(if ($change.Succeeded) { & $pill 'good' 'Added' } else { & $pill 'bad' 'Not added' })</td></tr>") }
        [void]$body.Append('</tbody></table>')
        if (@($LastApply.Errors).Count) { [void]$body.Append('<p class="error">Messages:<br>' + ((@($LastApply.Errors) | ForEach-Object { & $h $_ }) -join '<br>') + '</p>') }
        [void]$body.Append('</section>')
    }
    [void]$body.Append('<section class="card"><h2>Customer file compared with the tenant</h2><table><thead><tr><th>Section</th><th>Item</th><th>Customer file</th><th>Tenant</th><th>Status</th></tr></thead><tbody>')
    foreach ($row in $rows) {
        $status = switch ($row.State) { 'Match' { & $pill 'good' 'In place' } 'Differs' { & $pill 'bad' 'Missing' } 'Extra' { & $h $row.Status } default { & $pill 'warn' $row.Status } }
        [void]$body.Append("<tr><td>$(& $h $row.Section)</td><td>$(& $h $row.Item)</td><td>$(& $h $row.Wanted)</td><td>$(& $h $row.Current)</td><td>$status</td></tr>")
    }
    [void]$body.Append('</tbody></table></section>')
    if (@($Customer.Overrides).Count) {
        [void]$body.Append('<section class="card"><h2>Blueprint overrides</h2><p class="sub">Used on the Apply Blueprints page while this customer is chosen.</p><table><thead><tr><th>Menu</th><th>Setting</th><th>Value</th><th>Reason</th></tr></thead><tbody>')
        foreach ($o in $Customer.Overrides) { [void]$body.Append("<tr><td>$(& $h $script:BaselineMenus[$o.Menu].Title)</td><td>$(& $h $script:BaselineAreas[$o.Area].Settings[$o.Name].Label)</td><td>$(& $h (Format-BlValue $o.Value))</td><td class=`"desc`">$(& $h $o.Reason)</td></tr>") }
        [void]$body.Append('</tbody></table></section>')
    }
    # the page layout of the blueprint report
    $template = New-BlReportHtml ([PSCustomObject]@{ Menu = 'Endpoints'; Name = ''; Version = ''; Path = ''; Settings = @() }) @{ ReadAt = Get-Date; Values = @{}; Notes = @{}; Tenants = [ordered]@{} } $null
    $start = $template.IndexOf('<main>') + 6; $end = $template.IndexOf('</main>')
    $html = $template.Substring(0, $start) + "`n" + $body.ToString() + "`n" + $template.Substring($end)
    $title = [System.Net.WebUtility]::HtmlEncode("Customer settings report - $($Customer.Name)")
    return [regex]::Replace([regex]::Replace($html, '<title>.*?</title>', "<title>$title</title>"), '<h1>.*?</h1>', "<h1>$title</h1>")
}

# ---------- events ----------
$cmbCustomer.Add_SelectionChanged({ if (-not $script:CuListing -and $cmbCustomer.SelectedItem) { Set-ActiveCustomer "$($cmbCustomer.SelectedItem.Tag)" } })
$btnMenuCustomer.Add_Click({ Update-CuSessionText })
$btnCuNew.Add_Click({
    try {
        $name = Read-TextInput 'New Customer' 'Name of the customer (the file is saved as Customers\<name>.json):'
        if ($null -eq $name) { return }
        $path = New-CustomerFile $name
        Update-CuList -Select $path
        Set-ActiveCustomer $path
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$path`""
        $txtStatus.Text = "Customer file made: $path. Fill it in, save it, then click Reload."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null }
})
$btnCuReload.Add_Click({ $current = $script:CuPath; Update-CuList -Select $current; Set-ActiveCustomer $current })
$btnCuEdit.Add_Click({
    try {
        if (-not $script:CuPath -or -not (Test-Path -LiteralPath $script:CuPath)) { throw 'Choose a customer first, or make one with New from Template.' }
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$($script:CuPath)`""
        $txtStatus.Text = 'After saving the file, click Reload.'
    }
    catch { Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null }
})
$btnCuFolder.Add_Click({
    try {
        if (-not (Test-Path -LiteralPath $script:CustomerFolder)) { throw "The folder '$($script:CustomerFolder)' does not exist." }
        Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList "`"$($script:CustomerFolder)`""
    }
    catch { Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null }
})
$btnCuRead.Add_Click({
    try {
        $customer = $script:Customer
        if (-not $customer) { throw 'Choose a customer first.' }
        $sessions = @(Get-CuSessions $customer)
        if (-not @($sessions | Where-Object { Test-CuSession $_ }).Count) { throw "Sign in first on the $((@($sessions | ForEach-Object { $script:CuSessionNames[$_] })) -join ' or ') page." }
        Assert-CustomerTenant $sessions
        $script:CuState = Read-CustomerState $customer
        $script:CuLastApply = $null
        Show-CuComparison
        Update-CuSessionText
        $txtCuApplyInfo.Text = 'Tick the items to add, then click Apply. Nothing is changed until you confirm.'
        $txtStatus.Text = 'Customer settings read.'
    }
    catch { if (-not $script:Closing) { Set-Busy $false; Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null } }
})
function New-CuComparisonWindow {
    if (-not $script:CuTable -or -not $script:Customer) { return $null }
    $dgCu.CommitEdit() | Out-Null
    $name = "$($script:Customer.Name)"
    New-ComparisonWindow -Table $script:CuTable -Title "Compare: customer $name" -Heading "Customer file of $name compared with the tenant" -Summary $txtCuSummary.Text `
        -CanSelect $btnCuSelectDiff.IsEnabled -DiffLabel 'Select All Missing' -OnlyLabel 'Show only items that are missing or need attention' `
        -Hint 'Ticks are kept on the page; apply them there with Apply Selected Items.' -Columns @(
            @{ Header = 'Section'; Binding = 'Section'; Width = '200' }
            @{ Header = 'Item'; Binding = 'Item'; Width = '2*' }
            @{ Header = 'Customer file'; Binding = 'Wanted'; Width = '1.2*' }
            @{ Header = 'Tenant'; Binding = 'Current'; Width = '1.2*' }
            @{ Header = 'Status'; Binding = 'Status'; Width = '3*'; Status = $true })
}
$btnCuWindow.Add_Click({
    try {
        $window = New-CuComparisonWindow
        if (-not $window) { return }
        [void]$window.ShowDialog()
        $dgCu.Items.Refresh()
    }
    catch { Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null }
})
$btnCuSelectDiff.Add_Click({ if ($script:CuTable) { foreach ($row in $script:CuTable.Rows) { $row.Selected = [bool]$row.CanApply } } })
$btnCuSelectNone.Add_Click({ if ($script:CuTable) { foreach ($row in $script:CuTable.Rows) { $row.Selected = $false } } })
$btnCuApply.Add_Click({
    try { Invoke-CustomerApply }
    catch { if (-not $script:Closing) { Set-Busy $false; Show-Message "$($_.Exception.Message)" 'Customer Settings' 'Error' | Out-Null } }
})
$btnCuReport.Add_Click({
    try {
        if (-not $script:CuState -or -not $script:Customer) { throw 'Read the tenant first.' }
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'HTML report (*.html)|*.html'
        $dialog.FileName = "Customer-$(($script:Customer.Name -replace '[\\/:*?"<>|\s]', '-'))_$(Get-Date -Format 'yyyyMMdd_HHmm').html"
        if (-not $dialog.ShowDialog($Form)) { return }
        [IO.File]::WriteAllText($dialog.FileName, (New-CuReportHtml $script:Customer $script:CuState $script:CuLastApply), (New-Object Text.UTF8Encoding($true)))
        $txtStatus.Text = "Report saved: $($dialog.FileName)"
        Start-Process $dialog.FileName
    }
    catch { Show-Message "$($_.Exception.Message)" 'Report' 'Error' | Out-Null }
})

# ==================== START ====================
Update-ModuleStatus
Update-ConnectionStatus
Update-ExoModuleStatus
Update-ExoStatus
$startBaseline = if ($BlueprintPath) { $BlueprintPath } else { Join-Path $PSScriptRoot 'Blueprint\Endpoints.json' }
try { Set-BaselineFile $startBaseline }
catch { $txtBaselinePath.Text = $startBaseline; $txtBaselineInfo.Text = "$($_.Exception.Message)"; $txtBaselineInfo.Foreground = '#B10E1C' }
Update-CuList
Set-ActiveCustomer ''
$cmbBlMenu.SelectedIndex = 0    # loads the first menu blueprint on the Blueprints page

$Form.ShowDialog() | Out-Null
