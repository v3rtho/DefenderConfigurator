#Requires -Version 7.0
<#
.SYNOPSIS
    Defender Configurator: sets a baseline on a new customer tenant: Defender portal settings and Intune Defender policies.

.DESCRIPTION
    Built for onboarding new customer tenants. The tool signs in to the Defender portal, reads the tenant settings,
    shows them next to a baseline (a JSON file), applies the settings you select and writes a before/after report.

    It uses the community module XDRInternals, which talks to the internal APIs of the Defender portal.
    Those APIs are not documented or supported by Microsoft and can change without notice.

    The Intune pages create Defender policies in Intune (antivirus, forgotten Defender settings, attack surface
    reduction) and document them, through Microsoft Graph with their own sign-in.

.PARAMETER BaselinePath
    Baseline file to load at start. Default: baselines\default.json next to this script.

.PARAMETER ModulePath
    Path of an XDRInternals module manifest (.psd1) to use instead of the installed, pinned version.

.NOTES
    Author : Thomas Verheyden (vertho.tech)
    Disclaimer: provided as is, use at your own risk.
#>
[CmdletBinding()]
param(
    [string]$BaselinePath,
    [string]$ModulePath
)

$ScriptVersion       = '0.2.0'
$PinnedModuleVersion = '1.0.29'    # the XDRInternals version this tool was built and tested against
$ProgressPreference  = 'SilentlyContinue'

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data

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
                    <TextBlock Text="DEFENDER PORTAL" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuConnect" Content="&#x1F511;  1. Connect" Style="{StaticResource MenuButtonActive}"/>
                    <Button Name="btnMenuBaseline" Content="&#x1F4C4;  2. Baseline" Style="{StaticResource MenuButton}"/>
                    <Button Name="btnMenuCompare" Content="&#x2696;  3. Compare and Apply" Style="{StaticResource MenuButton}"/>
                    <Button Name="btnMenuTenant" Content="&#x1F3E2;  Tenant Overview" Style="{StaticResource MenuButton}"/>
                    <Border Height="1" Background="#2F4160" Margin="20,10,20,0"/>
                    <TextBlock Text="INTUNE POLICIES" FontSize="10" FontWeight="Bold" Foreground="#8FA0B8" FontFamily="Segoe UI" Margin="20,14,0,6"/>
                    <Button Name="btnMenuAuth" Content="&#x1F511;  Intune Sign-in" Style="{StaticResource MenuButton}" ToolTip="Sign in to Microsoft Graph for the Intune pages"/>
                    <Button Name="btnMenuIntune" Content="&#x1F6E1;  Defender AV" Style="{StaticResource MenuButton}" ToolTip="Create a Defender Antivirus policy in Intune"/>
                    <Button Name="btnMenuIntuneForgotten" Content="&#x1F9E9;  Forgotten Settings" Style="{StaticResource MenuButton}" ToolTip="Create a settings catalog policy with Defender settings that are often forgotten"/>
                    <Button Name="btnMenuIntuneAsr" Content="&#x1F6A8;  Attack Surface Reduction" Style="{StaticResource MenuButton}" ToolTip="Create attack surface reduction policies in Intune"/>
                    <Button Name="btnMenuIntuneDocs" Content="&#x1F4C4;  Documentation" Style="{StaticResource MenuButton}" ToolTip="Document the endpoint security policies of the tenant"/>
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
                    <Label Name="lblPageTitle" Content="Connect" FontSize="18" FontWeight="SemiBold" FontFamily="Segoe UI" Foreground="#111827"/>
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

                <!-- Page: Baseline -->
                <Grid Name="panelBaseline" Visibility="Collapsed" Margin="10">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <Border Grid.Row="0" Style="{StaticResource SectionBorder}">
                        <StackPanel>
                            <Label Content="Baseline file" Style="{StaticResource SectionTitle}"/>
                            <TextBlock Style="{StaticResource Note}" Margin="0,0,0,10" Text="The baseline is a JSON file with the value each setting should have and the reason for it. Keep one file per customer type, or change a copy for a customer with special needs."/>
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
                                <DataGridTextColumn Header="Baseline value" Binding="{Binding Value}" Width="110"/>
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
                            <TextBlock Name="txtCompareSummary" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#111827" Text="Connect to a tenant, then read its settings to compare them with the baseline."/>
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
                                <DataGridTextColumn Header="Baseline" Binding="{Binding Baseline}" Width="80" IsReadOnly="True"/>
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
                            <Button DockPanel.Dock="Right" Name="btnSaveAsBaseline" Content="Save Tenant as Baseline..." Style="{StaticResource ActionButton}" Width="210" IsEnabled="False" ToolTip="Write the current settings of this tenant to a new baseline file"/>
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
                        <TextBlock Name="txtTenantInfo" Style="{StaticResource Note}" Text="Read the tenant on the Compare and Apply page to see its workloads and device groups here. This page only shows information; device groups are not changed by this tool."/>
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

                <!-- ==================== INTUNE POLICY PAGES ==================== -->
                <!-- Panel: Intune (create a Defender Antivirus policy under Endpoint security) -->
                <ScrollViewer Name="panelIntune" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnIntuneGoToAuth" Content="Open Authentication" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtIntuneConnection" Text="Not connected. Sign in on the Authentication page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#C50F1F"/>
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
                                <TextBlock Text="List the Endpoint security antivirus policies that already exist in the tenant, or open the Antivirus blade in the Intune admin center." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
                                <WrapPanel>
                                    <Button Name="btnIntuneListPolicies" Content="Show Antivirus Policies" Style="{StaticResource ActionButton}" Width="210"/>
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
                                <Button DockPanel.Dock="Right" Name="btnForgottenGoToAuth" Content="Open Authentication" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtForgottenConnection" Text="Not connected. Sign in on the Authentication page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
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

                <!-- Panel: Intune attack surface reduction policies -->
                <ScrollViewer Name="panelIntuneAsr" VerticalScrollBarVisibility="Auto" Visibility="Collapsed">
                    <StackPanel Margin="10">
                        <Border Style="{StaticResource SectionBorder}">
                            <DockPanel>
                                <Button DockPanel.Dock="Right" Name="btnAsrGoToAuth" Content="Open Authentication" Style="{StaticResource ActionButton}" Width="190"/>
                                <Button DockPanel.Dock="Right" Name="btnAsrListPolicies" Content="Show Existing Policies" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtAsrConnection" Text="Not connected. Sign in on the Authentication page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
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
                                <Button DockPanel.Dock="Right" Name="btnDocsGoToAuth" Content="Open Authentication" Style="{StaticResource ActionButton}" Width="190"/>
                                <StackPanel VerticalAlignment="Center">
                                    <Label Content="Microsoft Graph connection" FontSize="15" FontWeight="SemiBold" Foreground="#111827"/>
                                    <TextBlock Name="txtDocsConnection" Text="Not connected. Sign in on the Authentication page first." TextWrapping="Wrap" Margin="5,0,0,0" FontFamily="Segoe UI" Foreground="#B10E1C"/>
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
                                <TextBlock Text="Needed for the Intune policy pages only. Tokens and secrets are kept in memory while this tool is open and are never written to disk." TextWrapping="Wrap" Margin="0,0,0,15" FontFamily="Segoe UI" Foreground="#666"/>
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
                                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                                    <Label Grid.Row="0" Grid.Column="0" Content="Status:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="0" Grid.Column="1" Name="lblGraphStatus" Content="Not connected" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="0" Content="Signed in as:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="1" Grid.Column="1" Name="lblGraphAccount" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="0" Content="Tenant ID:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="2" Grid.Column="1" Name="lblGraphTenant" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="0" Content="Intune permission:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="3" Grid.Column="1" Name="lblGraphPermission" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="0" Content="Token valid until:" Style="{StaticResource HeaderLabel}"/>
                                    <Label Grid.Row="4" Grid.Column="1" Name="lblGraphExpires" Content="N/A" Style="{StaticResource ValueLabel}"/>
                                </Grid>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource SectionBorder}">
                            <StackPanel>
                                <Label Content="Required permissions" FontSize="15" FontWeight="SemiBold" Foreground="#111827" Margin="0,0,0,10"/>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#444" Margin="0,0,0,8"><Run FontWeight="SemiBold" Text="User sign-in: "/><Run Text="the delegated Graph permission DeviceManagementConfiguration.ReadWrite.All (consent is asked at the first sign-in), plus an Intune role that may create endpoint security policies, such as Endpoint Security Manager or Intune Administrator."/></TextBlock>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#444" Margin="0,0,0,8"><Run FontWeight="SemiBold" Text="Service principal: "/><Run Text="an app registration with the Microsoft Graph application permission DeviceManagementConfiguration.ReadWrite.All and admin consent granted. No Intune role is needed."/></TextBlock>
                                <TextBlock TextWrapping="Wrap" FontFamily="Segoe UI" Foreground="#6B7280" FontStyle="Italic" Text="Certificates are preferred over client secrets. Give the app registration no more than this one permission."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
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
# Names as XDRInternals uses them. A baseline may only contain these, so a typing error is caught when the file is loaded.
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

$script:Baseline   = $null     # the loaded baseline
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
# Reads and checks a baseline file. Throws with a message that names every problem found.
function Import-Baseline {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The baseline file '$Path' does not exist." }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The baseline file is not valid JSON: $($_.Exception.Message)" }

    $problems = @()
    $settings = @()
    $seen = @{}
    $number = 0
    foreach ($item in @($json.settings)) {
        $number++
        $area = "$($item.area)"; $name = "$($item.name)"
        if (-not $script:KnownSettings.ContainsKey($area)) { $problems += "Setting $number`: unknown area '$area' (use AdvancedFeatures or PreviewFeatures)."; continue }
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
    if ($problems.Count) { throw "The baseline file has $($problems.Count) problem(s):`n - " + ($problems -join "`n - ") }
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
            elseif ($row.Current -eq $setting.Value)   { $row.State = 'Match';   $row.Status = 'Matches the baseline' }
            else                                       { $row.State = 'Differs'; $row.Status = 'Differs from the baseline' }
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

function Reset-Worker {
    if ($script:Worker) { try { $script:Worker.Dispose() } catch { } }
    $script:Worker = $null
    $script:WorkerReady = $false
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
    param([string]$Status, [string]$Script, [object[]]$Arguments = @(), [switch]$AllowCancel)
    if ($script:Busy) { throw 'Another action is still running.' }
    if (-not $script:Worker) {
        $script:Worker = [runspacefactory]::CreateRunspace()
        $script:Worker.Open()
    }
    $script:CancelRequested = $false
    $orphaned = $false
    Set-Busy $true $Status ([bool]$AllowCancel)
    $shell = [powershell]::Create()
    $shell.Runspace = $script:Worker
    try {
        if (-not $script:WorkerReady) {
            $manifest = Get-ModuleManifestPath
            if (-not $manifest) { throw "XDRInternals $PinnedModuleVersion is not installed. Install it on the Connect page first." }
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
                [void]$script:Orphans.Add(@{ Shell = $shell; Runspace = $script:Worker; Handle = $handle })
                $script:Worker = $null
                $script:WorkerReady = $false
                $orphaned = $true
                throw 'Cancelled.'
            }
            $Form.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
            Start-Sleep -Milliseconds 30
        }
        $output = @($shell.EndInvoke($handle))
        $script:WorkerReady = $true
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
foreach ($getter in 'Get-XdrEndpointConfigurationAdvancedFeatures', 'Get-XdrEndpointConfigurationIntuneConnection', 'Get-XdrEndpointConfigurationLiveResponse',
                    'Get-XdrEndpointConfigurationPotentiallyUnwantedApplications', 'Get-XdrEndpointConfigurationPreviewFeature',
                    'Get-XdrEndpointConfigurationPurviewSharing', 'Get-XdrEndpointConfigurationAuthenticatedTelemetry') {
    try { $null = & $getter -Force -ErrorAction Stop } catch { $warnings += "$getter`: $($_.Exception.Message)" }
}
$context  = Get-XdrTenantContext -Force -ErrorAction Stop
$auth     = @($context | Where-Object { $_ -and $_ -isnot [string] -and $_.PSObject.Properties['AuthInfo'] } | ForEach-Object { $_.AuthInfo })[0]
$tenantId = if ($auth -and $auth.TenantId) { "$($auth.TenantId)" } else {
    $module = (Get-Command Get-XdrTenantContext -ErrorAction SilentlyContinue).Module    # the loaded XDRInternals module
    try { & $module { if ($script:headers -and $script:headers['x-tid']) { "$($script:headers['x-tid'])" } else { try { "$((Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction Stop).Value)" } catch { '' } } } } catch { '' }
}
$userName = if ($auth -and $auth.UserName) { "$($auth.UserName)" } else { '' }
$advanced = @(Get-XdrEndpointAdvancedFeatures -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = "$($_.Name)"; Value = $_.Value; Description = "$($_.Description)" } })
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

$menuButtons = [ordered]@{ Connect = $btnMenuConnect; Baseline = $btnMenuBaseline; Compare = $btnMenuCompare; Tenant = $btnMenuTenant; Auth = $btnMenuAuth; Intune = $btnMenuIntune; IntuneForgotten = $btnMenuIntuneForgotten; IntuneAsr = $btnMenuIntuneAsr; IntuneDocs = $btnMenuIntuneDocs }
$panels      = @{ Connect = $panelConnect; Baseline = $panelBaseline; Compare = $panelCompare; Tenant = $panelTenant; Auth = $panelAuth; Intune = $panelIntune; IntuneForgotten = $panelIntuneForgotten; IntuneAsr = $panelIntuneAsr; IntuneDocs = $panelIntuneDocs }
$pageTitles  = @{ Connect = 'Connect'; Baseline = 'Baseline'; Compare = 'Compare and Apply'; Tenant = 'Tenant Overview'; Auth = 'Intune Sign-in (Microsoft Graph)'; Intune = 'Intune: Defender Antivirus'; IntuneForgotten = 'Intune: Forgotten Defender Settings'; IntuneAsr = 'Intune: Attack Surface Reduction'; IntuneDocs = 'Intune: Policy Documentation' }
function Switch-Panel {
    param([Alias('PanelName')][string]$Name)
    foreach ($key in $panels.Keys) { $panels[$key].Visibility = 'Collapsed'; $menuButtons[$key].Style = $Form.FindResource('MenuButton') }
    $panels[$Name].Visibility = 'Visible'
    $menuButtons[$Name].Style = $Form.FindResource('MenuButtonActive')
    $lblPageTitle.Content = $pageTitles[$Name]
}
$btnMenuConnect.Add_Click({ Switch-Panel 'Connect' })
$btnMenuBaseline.Add_Click({ Switch-Panel 'Baseline' })
$btnMenuCompare.Add_Click({ Switch-Panel 'Compare' })
$btnMenuTenant.Add_Click({ Switch-Panel 'Tenant' })
$btnMenuAuth.Add_Click({ Switch-Panel 'Auth' })
$btnMenuIntune.Add_Click({ Switch-Panel 'Intune' })
$btnMenuIntuneForgotten.Add_Click({ Switch-Panel 'IntuneForgotten' })
$btnMenuIntuneAsr.Add_Click({ Switch-Panel 'IntuneAsr' })
$btnMenuIntuneDocs.Add_Click({ Switch-Panel 'IntuneDocs' })
$btnCancel.Add_Click({ $script:CancelRequested = $true })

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
    $txtCompareSummary.Text = 'Connect to a tenant, then read its settings to compare them with the baseline.'
    $txtApplyInfo.Text = 'Nothing is changed until you click Apply and confirm.'
}

function Show-Baseline {
    $baseline = $script:Baseline
    if (-not $baseline) { $dgBaseline.ItemsSource = $null; $txtBaselineInfo.Text = 'No baseline is loaded.'; return }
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
    $script:Baseline = Import-Baseline $Path    # throws when the file is not usable; the previous baseline then stays loaded
    Show-Baseline
    if ($script:State) { Show-Comparison }      # the comparison on screen must match the loaded baseline
}

# Fills the Compare grid from the loaded baseline and the last tenant read. $Results: optional 'Area|Name' -> outcome of the last Apply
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
    $summary = "$(@($rows | Where-Object { $_.State -eq 'Match' }).Count) of $($rows.Count) settings match the baseline '$($script:Baseline.Name)', $differs differ"
    if ($unavailable) { $summary += ", $unavailable cannot be set in this tenant" }
    $summary += ".  Read at $($script:State.ReadAt.ToString('HH:mm:ss'))."
    if ($script:State.Warnings.Count) { $summary += "  Some information could not be read: $($script:State.Warnings -join '; ')" }
    $txtCompareSummary.Text = $summary
    $btnSelectDiff.IsEnabled = ($differs -gt 0); $btnSelectNone.IsEnabled = ($differs -gt 0)
    $btnApply.IsEnabled = ($differs -gt 0)
    $btnReport.IsEnabled = $true; $btnSaveAsBaseline.IsEnabled = $true

    $dgWorkloads.ItemsSource = @(ConvertTo-FlatRows $script:State.Workloads)
    $dgDeviceGroups.ItemsSource = @(ConvertTo-FlatRows $script:State.Groups)
    $txtTenantInfo.Text = "Tenant $($script:State.TenantId), read at $($script:State.ReadAt.ToString('yyyy-MM-dd HH:mm')).  $(@($script:State.Groups).Count) device group(s).  This page only shows information; device groups are not changed by this tool."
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
        'Baseline' = "$($Baseline.Name)$(if ($Baseline.Version) { " (version $($Baseline.Version))" })"; 'Baseline file' = $Baseline.Path
        'Settings in the baseline' = $rows.Count
        'Match the baseline' = @($rows | Where-Object { $_.State -eq 'Match' }).Count
        'Differ from the baseline' = @($rows | Where-Object { $_.State -eq 'Differs' }).Count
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

    [void]$body.Append('<section class="card"><h2>Baseline compared with the tenant</h2><table><thead><tr><th>Area</th><th>Setting</th><th>Baseline</th><th>Tenant</th><th>Status</th><th style="width:36%">Reason</th></tr></thead><tbody>')
    foreach ($row in $rows) {
        $status = switch ($row.State) { 'Match' { & $pill 'good' 'Matches' } 'Differs' { & $pill 'bad' 'Differs' } default { & $pill 'warn' $row.Status } }
        $current = if ($null -eq $row.Current) { '-' } else { Format-SettingValue $row.Current }
        [void]$body.Append("<tr><td>$(& $h $script:AreaNames[$row.Area])</td><td>$(& $h (Get-SettingDisplayName $row.Area $row.Name))</td><td>$(& $h (Format-SettingValue $row.Baseline))</td><td>$(& $h $current)</td><td>$status</td><td class=`"desc`">$(& $h $row.Reason)</td></tr>")
    }
    [void]$body.Append('</tbody></table></section>')

    # settings of the tenant that the baseline does not mention, so the report is a complete record
    $inBaseline = @($Baseline.Settings | ForEach-Object { "$($_.Area)|$($_.Name)" })
    $others = @($State.Values.Keys | Where-Object { $inBaseline -notcontains $_ } | Sort-Object)
    if ($others.Count) {
        [void]$body.Append('<section class="card"><h2>Other tenant settings</h2><p class="sub">Not part of the baseline; shown for the record.</p><table><thead><tr><th>Area</th><th>Setting</th><th>Tenant</th></tr></thead><tbody>')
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
<title>Defender baseline report - $(& $h $State.TenantId)</title>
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
<header><h1>Defender XDR baseline report</h1><p>Tenant $(& $h $State.TenantId)  |  created $now</p></header>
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
            $answer = Show-Message "You are connected to tenant $($script:Connection.TenantId).`n`nDisconnect from it and sign in again?" 'Connect' 'Question' 'YesNo'
            if ($answer -ne 'Yes') { return }
        }
        # a new connection always starts from a clean worker, so nothing of the previous tenant is left in memory
        Reset-Worker
        $script:Connection = $null
        Clear-TenantData
        Update-ConnectionStatus

        $method = if ($rbSignInSso.IsChecked) { 'SSO' } else { 'Browser' }
        $private = [bool]$chkSignInPrivate.IsChecked
        # Without a private session XDRInternals always uses the same browser profile. When a window with that profile is
        # still open (an earlier sign-in), the browser hands the new sign-in to that window and the started process exits,
        # which XDRInternals reports as "the browser window was closed". So such a window is closed first, after asking.
        if ($method -eq 'Browser' -and -not $private) {
            $leftover = @(Get-XdrSignInBrowserProcess)
            if ($leftover.Count) {
                $answer = Show-Message ("A browser window from an earlier sign-in is still open. It uses the separate XDRInternals sign-in profile " +
                    "($script:XdrBrowserProfile), not your normal browser profile.`n`nThe sign-in only works when that window is closed first. Close it now?") 'Connect' 'Question' 'YesNo'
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
        if ($message -match 'browser window was closed' -and @(Get-XdrSignInBrowserProcess).Count) {
            $message += "`n`nA sign-in window with the XDRInternals profile is still running. The next Connect offers to close it."
        }
        if (-not $script:Closing) { Show-Message $message 'Connect' 'Error' | Out-Null }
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
    $dialog.Filter = 'Baseline files (*.json)|*.json|All files (*.*)|*.*'
    if ($script:Baseline) { $dialog.InitialDirectory = Split-Path -Parent $script:Baseline.Path }
    if ($dialog.ShowDialog($Form)) {
        try { Set-BaselineFile $dialog.FileName; $txtStatus.Text = "Baseline '$($script:Baseline.Name)' loaded." }
        catch { Show-Message "$($_.Exception.Message)" 'Baseline' 'Error' | Out-Null }
    }
})

$btnBaselineReload.Add_Click({
    try {
        if (-not $txtBaselinePath.Text) { throw 'No baseline file is chosen yet.' }
        Set-BaselineFile $txtBaselinePath.Text
        $txtStatus.Text = "Baseline '$($script:Baseline.Name)' reloaded."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Baseline' 'Error' | Out-Null }
})

$btnBaselineEdit.Add_Click({
    try {
        if (-not $txtBaselinePath.Text) { throw 'No baseline file is chosen yet.' }
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$($txtBaselinePath.Text)`""
        $txtStatus.Text = "After saving the file, click Reload."
    }
    catch { Show-Message "$($_.Exception.Message)" 'Baseline' 'Error' | Out-Null }
})

$btnCompare.Add_Click({
    try {
        if (-not $script:Connection) { throw 'Connect to a tenant on the Connect page first.' }
        if (-not $script:Baseline) { throw 'Load a baseline on the Baseline page first.' }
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
        if ($selectedKeys.Count -eq 0) { throw 'Tick at least one setting that differs from the baseline.' }

        # the values come from the baseline, never from the grid
        $wanted = @($script:Baseline.Settings | Where-Object { $selectedKeys -contains "$($_.Area)|$($_.Name)" })
        $lines = @($wanted | Select-Object -First 14 | ForEach-Object { " - $(Get-SettingDisplayName $_.Area $_.Name): $(Format-SettingValue $script:State.Values["$($_.Area)|$($_.Name)"]) -> $(Format-SettingValue $_.Value)" })
        if ($wanted.Count -gt 14) { $lines += " - ... and $($wanted.Count - 14) more" }
        $question = "Change $($wanted.Count) setting(s) in this tenant?`n`nTenant: $($script:Connection.TenantId)`nSigned in as: $($script:Connection.UserName)`n`n" + ($lines -join "`n") + "`n`nThe changes take effect immediately for the whole tenant."
        if ((Show-Message $question 'Apply Baseline' 'Warning' 'YesNo') -ne 'Yes') { return }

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
        if ($before.Count -eq 0) { Show-Comparison; Show-Message 'The selected settings already match the baseline; nothing was changed.' 'Apply Baseline' | Out-Null; return }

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
            Show-Message $text 'Apply Baseline' 'Warning' | Out-Null
        } else { Show-Message "All $ok setting(s) were applied and verified." 'Apply Baseline' | Out-Null }
    }
    catch { if (-not $script:Closing) { Show-Message "$($_.Exception.Message)" 'Apply Baseline' 'Error' | Out-Null } }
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

# The settable settings of a tenant as baseline JSON (used to turn a well-configured tenant into a baseline)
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
        $dialog.Filter = 'Baseline files (*.json)|*.json'
        $dialog.FileName = "baseline-from-$($script:State.TenantId).json"
        if ($script:Baseline) { $dialog.InitialDirectory = Split-Path -Parent $script:Baseline.Path }
        if (-not $dialog.ShowDialog($Form)) { return }
        [IO.File]::WriteAllText($dialog.FileName, (ConvertTo-BaselineJson $script:State ([IO.Path]::GetFileNameWithoutExtension($dialog.FileName))), (New-Object Text.UTF8Encoding($false)))
        $txtStatus.Text = "Baseline saved: $($dialog.FileName)"
    }
    catch { Show-Message "$($_.Exception.Message)" 'Save Tenant as Baseline' 'Error' | Out-Null }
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
$script:GraphPublicClient  = '14d82eec-204b-4c2f-b7e8-296a70dab67e'    # "Microsoft Graph Command Line Tools", Microsoft's public client for user sign-in
$script:GraphNotConnected  = 'Not connected to Microsoft Graph. Sign in on the Authentication page first.'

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
Function Request-UserToken {
    param([string]$Tenant, [string]$ClientId)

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
    $scope     = "https://graph.microsoft.com/$($script:GraphPermission) offline_access openid profile"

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
            if ($Interactive) { $response = Request-UserToken -Tenant $Session.Tenant -ClientId $Session.ClientId }
            elseif ($Session.RefreshToken) {
                $response = Invoke-TokenRequest -Tenant $Session.Tenant -Body @{
                    client_id = $Session.ClientId; grant_type = 'refresh_token'; refresh_token = $Session.RefreshToken
                    scope = "https://graph.microsoft.com/$($script:GraphPermission) offline_access openid profile"
                }
            }
            else { throw 'The sign-in has expired. Sign in again on the Authentication page.' }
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
    if (-not $script:Graph -or -not $script:Graph.Claims) { return $null }    # unknown
    $granted = @("$($script:Graph.Claims.scp)" -split ' ') + @($script:Graph.Claims.roles)
    return ($granted -contains $script:GraphPermission)
}

# Shows the connection on the Authentication page and on the Intune page
Function Update-GraphStatus {
    $session = $script:Graph
    if (-not $session) {
        Set-Value $lblGraphStatus 'Not connected' 'Muted'
        foreach ($label in $lblGraphAccount, $lblGraphTenant, $lblGraphPermission, $lblGraphExpires) { Set-Value $label 'N/A' 'Muted' }
        $txtIntuneConnection.Text = 'Not connected. Sign in on the Authentication page first.'
        $txtIntuneConnection.Foreground = $script:StateColor['Bad']
        foreach ($banner in $txtAsrConnection, $txtDocsConnection, $txtForgottenConnection) { $banner.Text = $txtIntuneConnection.Text; $banner.Foreground = $txtIntuneConnection.Foreground }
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
    foreach ($banner in $txtAsrConnection, $txtDocsConnection, $txtForgottenConnection) { $banner.Text = $txtIntuneConnection.Text; $banner.Foreground = $txtIntuneConnection.Foreground }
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
            [System.Windows.MessageBox]::Show("The sign-in worked, but the token does not contain the permission $($script:GraphPermission).`n`nCreating a policy will fail until that permission is granted (see 'Required permissions').", 'Microsoft Graph', 'OK', 'Warning')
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

# The baseline with the choices from the Intune page applied. Throws when an input is not valid.
Function Get-IntuneAvBaseline {
    $timeText = $txtIntuneQuickScanTime.Text.Trim()
    if ($timeText -notmatch '^([01]?\d|2[0-3]):([0-5]\d)$') { throw 'Enter the quick scan time as HH:mm, for example 12:00.' }
    $scanHour = [int]$Matches[1]; $scanMinute = [int]$Matches[2]
    $scanMinutes = $scanHour * 60 + $scanMinute
    $cpu = 0
    if (-not [int]::TryParse($txtIntuneCpuLimit.Text.Trim(), [ref]$cpu) -or $cpu -lt 5 -or $cpu -gt 100) { throw 'Enter the CPU limit as a number from 5 to 100.' }
    $combos = @{ CloudBlockLevel = $cmbIntuneCloudBlockLevel; Samples = $cmbIntuneSamples; NetworkProtection = $cmbIntuneNetworkProtection; Pua = $cmbIntunePua }

    foreach ($definition in $script:AvBaseline) {
        $row = $definition.Clone()
        switch ("$($row.Key)") {
            'QuickScanTime'   { $row.Number = $scanMinutes; $row.Text = '{0:d2}:{1:d2}' -f $scanHour, $scanMinute }
            'CpuLimit'        { $row.Number = $cpu; $row.Text = "$cpu %" }
            'LocalAdminMerge' { if (-not $chkIntuneDisableLocalAdminMerge.IsChecked) { $row = $null } }
            { $combos.ContainsKey($_) } {
                $selected  = $combos[$_].SelectedItem
                $row.Value = "$($selected.Tag)"
                $row.Text  = ("$($selected.Content)" -replace '\s*\(.*\)$', '')
                if ($_ -eq 'NetworkProtection') { $row.Text = if ($row.Value -eq '_1') { 'Enabled (block mode)' } else { 'Enabled (audit mode)' } }
                if ($_ -eq 'Pua')               { $row.Text = if ($row.Value -eq '_1') { 'PUA Protection on (block)' } else { 'Audit mode' } }
            }
        }
        if ($row) { [PSCustomObject]$row }
    }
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
    param([string]$Title, [string]$Subtitle, $Rows)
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
                  AlternatingRowBackground="#F8FAFC" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#E5E7EB" HeadersVisibility="Column"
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
                </Style>
            </DataGrid.RowStyle>
        </DataGrid>
    </Grid>
</Window>
"@
    $intuneReader = (New-Object System.Xml.XmlNodeReader ([xml]$intuneXaml))
    $intuneWindow = [Windows.Markup.XamlReader]::Load($intuneReader)
    $intuneWindow.Owner = $Form
    $intuneWindow.Title = $Title
    $intuneWindow.FindName('txtIntuneGridTitle').Text = $Title
    $intuneWindow.FindName('txtIntuneGridSubtitle').Text = $Subtitle
    Add-ExportButton $intuneWindow
    $intuneWindow.FindName('dgIntune').ItemsSource = @($Rows)
    $intuneWindow.ShowDialog() | Out-Null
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

Function Get-AsrRulesRows {
    $mode = "$($cmbAsrRulesMode.SelectedItem.Tag)"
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
    $cfa = "$($cmbAsrCfa.SelectedItem.Tag)"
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
            $subtitle = 'Planned settings. Sign in on the Authentication page to compare them with the Intune template.'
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
            $subtitle = 'Planned settings. Sign in on the Authentication page to compare them with the Intune template.'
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
            $subtitle = 'Planned settings. Sign in on the Authentication page to check them against Intune.'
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
$Form.Add_Closed({ $script:OrphanTimer.Stop(); Reset-Worker })

# ==================== START ====================
Update-ModuleStatus
Update-ConnectionStatus
$startBaseline = if ($BaselinePath) { $BaselinePath } else { Join-Path $PSScriptRoot 'baselines\default.json' }
try { Set-BaselineFile $startBaseline }
catch { $txtBaselinePath.Text = $startBaseline; $txtBaselineInfo.Text = "$($_.Exception.Message)"; $txtBaselineInfo.Foreground = '#B10E1C' }

$Form.ShowDialog() | Out-Null
