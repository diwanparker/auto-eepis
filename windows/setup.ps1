<#
.SYNOPSIS
    Install, inspect, or uninstall the Windows auto-login task for eepiswlan.
.DESCRIPTION
    Stores portal credentials encrypted with Windows DPAPI under %LOCALAPPDATA%\auto-eepis,
    copies eepis-login.ps1 into the protected user data folder, and registers a Task Scheduler
    event trigger on WLAN AutoConfig Event ID 8001 filtered for the target SSID plus a logon trigger.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [ValidatePattern('^[A-Za-z0-9 _.-]+$')]
    [string]$TaskName = 'AutoEEPISLogin',

    [ValidatePattern("^[^'""<>\r\n\t]+$")]
    [string]$ExpectedSsid = 'eepiswlan',

    [ValidateNotNullOrEmpty()]
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'auto-eepis'),

    [Parameter(ParameterSetName = 'Install')]
    [switch]$KeepCredential,

    [Parameter(Mandatory = $true, ParameterSetName = 'Status')]
    [switch]$Status,

    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$PurgeData,

    [Parameter(Mandatory = $true, ParameterSetName = 'ExportTaskXml')]
    [switch]$ExportTaskXml
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:SourceScript = Join-Path $PSScriptRoot 'eepis-login.ps1'
$Script:SourceLauncher = Join-Path $PSScriptRoot 'run-hidden.vbs'
$Script:InstalledScript = Join-Path $DataDir 'eepis-login.ps1'
$Script:InstalledLauncher = Join-Path $DataDir 'run-hidden.vbs'
$Script:CredentialPath = Join-Path $DataDir 'cred.xml'
$Script:LogPath = Join-Path $DataDir 'login.log'
$Script:LogonDelay = 'PT5S'
$Script:ExecutionLimit = 'PT2M'

function Build-ScheduledTaskXml {
    param(
        [Parameter(Mandatory = $true)][string]$LauncherPath,
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string]$Ssid,
        [Parameter(Mandatory = $true)][string]$UserId
    )

    $escapedSsid = [System.Security.SecurityElement]::Escape($Ssid)
    $escapedUser = [System.Security.SecurityElement]::Escape($UserId)
    $wlanSubRaw = "<QueryList><Query Id=`"0`" Path=`"Microsoft-Windows-WLAN-AutoConfig/Operational`"><Select Path=`"Microsoft-Windows-WLAN-AutoConfig/Operational`">*[System[Provider[@Name='Microsoft-Windows-WLAN-AutoConfig'] and EventID=8001]] and *[EventData[Data[@Name='SSID']='$escapedSsid']]</Select></Query></QueryList>"
    $escapedWlanSub = [System.Security.SecurityElement]::Escape($wlanSubRaw)
    $ncsiSubRaw = "<QueryList><Query Id=`"0`" Path=`"Microsoft-Windows-NCSI/Operational`"><Select Path=`"Microsoft-Windows-NCSI/Operational`">*[System[Provider[@Name='Microsoft-Windows-NCSI'] and EventID=4038]]</Select></Query></QueryList>"
    $escapedNcsiSub = [System.Security.SecurityElement]::Escape($ncsiSubRaw)
    # Launch PowerShell via GUI-subsystem wscript.exe to eliminate console window flash.
    $wscriptExe = Join-Path $env:WINDIR 'System32\wscript.exe'
    $escapedExe = [System.Security.SecurityElement]::Escape($wscriptExe)
    $argsRaw = "//B //Nologo `"$LauncherPath`" `"$ScriptPath`" `"$Ssid`""
    $escapedArgs = [System.Security.SecurityElement]::Escape($argsRaw)

    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Auto-login to $escapedSsid captive portal on Wi-Fi connect (Event 8001), captive portal detection (NCSI Event 4038), and user logon.</Description>
  </RegistrationInfo>
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$escapedWlanSub</Subscription>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$escapedNcsiSub</Subscription>
    </EventTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$escapedUser</UserId>
      <Delay>$Script:LogonDelay</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$escapedUser</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>$Script:ExecutionLimit</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escapedExe</Command>
      <Arguments>$escapedArgs</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

function Set-PrivateDirectoryAcl {
    param([Parameter(Mandatory = $true)][string]$Path)

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    # Scope strictly to Access (DACL) so non-admin users do not trigger SeSecurityPrivilege (SACL).
    $acl = [System.IO.Directory]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
    $acl.SetAccessRuleProtection($true, $false)

    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        $null = $acl.RemoveAccessRule($existing)
    }

    $flags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, 'FullControl', $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $flags, $prop, $allow)))

    [System.IO.Directory]::SetAccessControl($Path, $acl)
}

function Save-PortalCredential {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Ssid
    )

    Write-Host "Enter your EEPIS WLAN ($Ssid) portal credentials." -ForegroundColor Cyan
    Write-Host "Credentials will be encrypted with Windows DPAPI (current user + this PC only)." -ForegroundColor DarkGray

    $username = Read-Host -Prompt 'Username (email/NRP)'
    if ([string]::IsNullOrWhiteSpace($username)) {
        throw 'Username cannot be empty.'
    }
    $securePass = Read-Host -Prompt 'Password' -AsSecureString
    if ($securePass.Length -eq 0) {
        throw 'Password cannot be empty.'
    }
    $confirmPass = Read-Host -Prompt 'Confirm Password' -AsSecureString

    $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePass)
    $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirmPass)
    try {
        $p1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
        $p2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
        if ($p1 -cne $p2) {
            throw 'Passwords do not match. Please re-run setup.ps1.'
        }
    } finally {
        $p1 = $null
        $p2 = $null
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)
    }

    $cred = New-Object System.Management.Automation.PSCredential($username.Trim(), $securePass)
    $cred | Export-Clixml -LiteralPath $Path
    $rejectedMarker = "$Path.rejected"
    if (Test-Path -LiteralPath $rejectedMarker) {
        Remove-Item -LiteralPath $rejectedMarker -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Saved encrypted credentials for '$($username.Trim())' to '$Path'." -ForegroundColor Green
}

function Show-SetupStatus {
    Write-Host "=== Auto-EEPIS Windows Status ===" -ForegroundColor Cyan
    Write-Host "Data dir      : $DataDir"
    Write-Host "Script exists : $(Test-Path -LiteralPath $Script:InstalledScript)"
    Write-Host "Cred exists   : $(Test-Path -LiteralPath $Script:CredentialPath)"

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        Write-Host "Task state    : $($task.State)"
        Write-Host "Last run      : $($info.LastRunTime)"
        Write-Host "Last result   : $($info.LastTaskResult)"
    } else {
        Write-Host "Task state    : Not installed"
    }

    if (Test-Path -LiteralPath $Script:LogPath) {
        Write-Host "`n--- Recent Log ($Script:LogPath) ---" -ForegroundColor Cyan
        Get-Content -LiteralPath $Script:LogPath -Tail 10
    } else {
        Write-Host "Log           : (none yet)"
    }
}

function Uninstall-AutoLogin {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
    } else {
        Write-Host "Scheduled task '$TaskName' was not found." -ForegroundColor Yellow
    }

    if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Write-Host "Removed data directory '$DataDir'." -ForegroundColor Green
    }
}

function Install-AutoLogin {
    if (-not (Test-Path -LiteralPath $Script:SourceScript)) {
        throw "Source script not found at '$Script:SourceScript'."
    }
    if (-not (Test-Path -LiteralPath $Script:SourceLauncher)) {
        throw "Hidden launcher not found at '$Script:SourceLauncher'."
    }

    if (-not (Test-Path -LiteralPath $DataDir)) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    Set-PrivateDirectoryAcl -Path $DataDir
    Copy-Item -LiteralPath $Script:SourceScript -Destination $Script:InstalledScript -Force
    Copy-Item -LiteralPath $Script:SourceLauncher -Destination $Script:InstalledLauncher -Force

    if ($KeepCredential -and (Test-Path -LiteralPath $Script:CredentialPath)) {
        Write-Host "Kept existing encrypted credentials at '$Script:CredentialPath'." -ForegroundColor DarkGray
    } else {
        Save-PortalCredential -Path $Script:CredentialPath -Ssid $ExpectedSsid
    }

    $currentUserId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $taskXml = Build-ScheduledTaskXml -LauncherPath $Script:InstalledLauncher -ScriptPath $Script:InstalledScript -Ssid $ExpectedSsid -UserId $currentUserId
    Register-ScheduledTask -TaskName $TaskName -Xml $taskXml -Force | Out-Null

    Write-Host ""
    Write-Host "Installed scheduled task '$TaskName' successfully!" -ForegroundColor Green
    Write-Host "Triggers: WLAN 8001 (SSID = $ExpectedSsid) + NCSI 4038 (Hotspot) + User Logon (+5s)"
    Write-Host "Script  : $Script:InstalledScript"
    Write-Host "Log     : $Script:LogPath"
    Write-Host ""
    Write-Host "Tip: Run '.\setup.ps1 -Status' to inspect status/logs, or test manually with:" -ForegroundColor Cyan
    Write-Host "     powershell -ExecutionPolicy Bypass -File `"$Script:InstalledScript`" -Verbose"
}

switch ($PSCmdlet.ParameterSetName) {
    'ExportTaskXml' {
        $uid = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Write-Output (Build-ScheduledTaskXml -LauncherPath $Script:InstalledLauncher -ScriptPath $Script:InstalledScript -Ssid $ExpectedSsid -UserId $uid)
    }
    'Status'    { Show-SetupStatus }
    'Uninstall' { Uninstall-AutoLogin }
    'Install'   { Install-AutoLogin }
}
