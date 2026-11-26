<#
.SYNOPSIS
    Automatic captive portal login for EEPIS WLAN (eepiswlan) on Windows.
.DESCRIPTION
    Native Windows port of auto-eepis. Uses Windows DPAPI encrypted credentials,
    strict TLS verification, SSID guard, network readiness check, and captive
    portal pre/post connectivity verification.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$PortalUrl = 'https://iac2.pens.ac.id:8003/index.php?zone=eepiswlan',

    [ValidateNotNullOrEmpty()]
    [string]$ProbeUrl = 'http://www.msftconnecttest.com/connecttest.txt',

    [ValidateNotNullOrEmpty()]
    [string]$ExpectedSsid = 'eepiswlan',

    [ValidateNotNullOrEmpty()]
    [string]$CredentialPath = (Join-Path $env:LOCALAPPDATA 'auto-eepis\cred.xml'),

    [ValidateNotNullOrEmpty()]
    [string]$LogPath = (Join-Path $env:LOCALAPPDATA 'auto-eepis\login.log'),

    [ValidateRange(1, 300)]
    [int]$NetworkWaitSeconds = 15,

    [ValidateRange(1, 120)]
    [int]$RequestTimeoutSeconds = 10,

    [switch]$Force,
    [switch]$SkipSsidCheck,
    [switch]$SkipNetworkWait
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Named constants & exit codes (no magic numbers).
$Script:ExitCode = @{
    Success            = 0
    InvalidInput       = 1
    NetworkUnavailable = 2
    MissingCredential  = 3
    InvalidCredential  = 4
    PortalPostFailed   = 5
    AuthRejected       = 6
    StillCaptive       = 7
}
$Script:MutexName = 'Local\AutoEEPISLogin'
$Script:ExpectedProbeBody = 'Microsoft Connect Test'
$Script:PostVerifyAttempts = 3
$Script:LogTrimThreshold = 250
$Script:LogKeepLines = 200
$Script:AuthRejectionCooldownSeconds = 600
$Script:AuthRejectionPattern = 'Invalid credentials|Authentication failed|invalid username|invalid password'

# Ensure TLS 1.2 is enabled on Windows PowerShell 5.1 without weakening certificate validation.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Write-LoginLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$timestamp] [$Level] $Message"
    Write-Verbose $line

    try {
        $dir = Split-Path -Path $LogPath -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8

        $existing = @(Get-Content -LiteralPath $LogPath -ErrorAction SilentlyContinue)
        if ($existing.Count -gt $Script:LogTrimThreshold) {
            $existing | Select-Object -Last $Script:LogKeepLines | Set-Content -LiteralPath $LogPath -Encoding UTF8
        }
    } catch {
        Write-Verbose "Log write skipped: $($_.Exception.Message)"
    }
}

function Resolve-ValidatedUri {
    param(
        [Parameter(Mandatory = $true)][string]$RawUrl,
        [Parameter(Mandatory = $true)][bool]$RequireHttpsExceptLoopback
    )

    $parsed = $null
    if (-not [System.Uri]::TryCreate($RawUrl, [System.UriKind]::Absolute, [ref]$parsed)) {
        throw "Invalid absolute URL: '$RawUrl'."
    }
    if ($parsed.Scheme -notin @('http', 'https')) {
        throw "Unsupported URL scheme '$($parsed.Scheme)' in '$RawUrl'."
    }
    if ($RequireHttpsExceptLoopback -and $parsed.Scheme -ne 'https' -and -not $parsed.IsLoopback) {
        throw "PortalUrl must use HTTPS for non-loopback hosts (refused '$($parsed.GetLeftPart([System.UriPartial]::Authority))')."
    }
    return $parsed
}

function Get-ActiveWifiSsids {
    $output = & netsh.exe wlan show interfaces 2>&1
    $ssids = @()
    foreach ($line in $output) {
        if ($line -match '^\s*SSID\s*:\s*(.+?)\s*$') {
            $val = $Matches[1].Trim()
            if ($val) {
                $ssids += $val
            }
        }
    }
    return $ssids
}

function Test-HasNonLoopbackIpv4 {
    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object {
                $_.IPAddress -notlike '127.*' -and
                $_.IPAddress -notlike '169.254.*' -and
                $_.PrefixOrigin -ne 'WellKnown'
            }
        return [bool]($ips)
    } catch {
        Write-Verbose "Get-NetIPAddress unavailable ($($_.Exception.Message)); falling back to DNS probe."
        return $true
    }
}

function Wait-ForNetworkReady {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-HasNonLoopbackIpv4) {
            try {
                $resolved = [System.Net.Dns]::GetHostAddresses($TargetHost)
                if ($resolved -and $resolved.Count -gt 0) {
                    return $true
                }
            } catch [System.Net.Sockets.SocketException] {
                Write-Verbose "DNS not ready for '$TargetHost': $($_.Exception.Message)"
            }
        }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Test-InternetOnline {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    try {
        $resp = Invoke-WebRequest -Uri $Url -Method Get -UseBasicParsing -MaximumRedirection 0 -TimeoutSec $TimeoutSeconds -ErrorAction Stop
        return ($resp.StatusCode -eq 200 -and $resp.Content -and $resp.Content.Trim() -eq $Script:ExpectedProbeBody)
    } catch {
        Write-Verbose "Connectivity probe returned non-online state: $($_.Exception.Message)"
        return $false
    }
}

function Wait-ForInternetOnline {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds,
        [Parameter(Mandatory = $true)][int]$MaxAttempts
    )

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        if (Test-InternetOnline -Url $Url -TimeoutSeconds $TimeoutSeconds) {
            return $true
        }
        if ($attempt -lt $MaxAttempts) {
            Start-Sleep -Seconds 1
        }
    }
    return $false
}

function Read-PortalCredential {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{
            Ok       = $false
            ExitCode = $Script:ExitCode.MissingCredential
            Error    = "Credential file not found at '$Path'. Run setup.ps1 first."
            Value    = $null
        }
    }

    try {
        $cred = Import-Clixml -LiteralPath $Path
    } catch {
        return [pscustomobject]@{
            Ok       = $false
            ExitCode = $Script:ExitCode.InvalidCredential
            Error    = "Failed to decrypt credential file '$Path': $($_.Exception.Message)"
            Value    = $null
        }
    }

    if (-not ($cred -is [System.Management.Automation.PSCredential]) -or [string]::IsNullOrWhiteSpace($cred.UserName)) {
        return [pscustomobject]@{
            Ok       = $false
            ExitCode = $Script:ExitCode.InvalidCredential
            Error    = "Invalid credential object in '$Path'. Re-run setup.ps1."
            Value    = $null
        }
    }

    return [pscustomobject]@{
        Ok       = $true
        ExitCode = $Script:ExitCode.Success
        Error    = $null
        Value    = $cred
    }
}

function Get-PortalDiagnostics {
    param([string]$Html)

    if ([string]::IsNullOrWhiteSpace($Html)) {
        return [pscustomobject]@{ ErrorMessage = ''; FormAction = ''; FieldNames = @() }
    }

    $errMsg = ''
    if ($Html -match '(?is)id\s*=\s*["'']error-message["''][^>]*>(.*?)</[a-z0-9]+>') {
        $errMsg = ([regex]::Replace($Matches[1], '<[^>]+>', ' ') -replace '\s+', ' ').Trim()
        if ($errMsg.Length -gt 200) {
            $errMsg = $errMsg.Substring(0, 200)
        }
    }

    $formAction = ''
    if ($Html -match '(?is)<form[^>]*\baction\s*=\s*["'']([^"'']*)["'']') {
        $formAction = $Matches[1].Trim()
    }

    $fieldNames = @()
    foreach ($m in [regex]::Matches($Html, '(?is)<(?:input|select|button)\b[^>]*\bname\s*=\s*["'']([^"'']+)["'']')) {
        $name = $m.Groups[1].Value.Trim()
        if ($name -and ($fieldNames -notcontains $name)) {
            $fieldNames += $name
        }
    }

    return [pscustomobject]@{
        ErrorMessage = $errMsg
        FormAction   = $formAction
        FieldNames   = $fieldNames
    }
}

function Get-RejectionMarkerPath {
    param([Parameter(Mandatory = $true)][string]$CredPath)
    return "$CredPath.rejected"
}

function Test-AuthRejectionCooldown {
    param([Parameter(Mandatory = $true)][string]$CredPath)

    $markerPath = Get-RejectionMarkerPath -CredPath $CredPath
    if (-not (Test-Path -LiteralPath $markerPath) -or -not (Test-Path -LiteralPath $CredPath)) {
        return $false
    }
    try {
        $marker = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
        $credStamp = (Get-Item -LiteralPath $CredPath).LastWriteTimeUtc.ToString('o')
        if ($marker.cred_mtime -ne $credStamp) {
            return $false
        }
        $rejectedAt = [datetime]::Parse($marker.rejected_at, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
        $elapsed = ((Get-Date).ToUniversalTime() - $rejectedAt.ToUniversalTime()).TotalSeconds
        return ($elapsed -ge 0 -and $elapsed -lt $Script:AuthRejectionCooldownSeconds)
    } catch {
        Write-Verbose "Ignoring malformed rejection marker: $($_.Exception.Message)"
        return $false
    }
}

function Set-AuthRejectionCooldown {
    param([Parameter(Mandatory = $true)][string]$CredPath)
    try {
        $credStamp = (Get-Item -LiteralPath $CredPath).LastWriteTimeUtc.ToString('o')
        $payload = @{
            cred_mtime  = $credStamp
            rejected_at = (Get-Date).ToUniversalTime().ToString('o')
        } | ConvertTo-Json -Compress
        Set-Content -LiteralPath (Get-RejectionMarkerPath -CredPath $CredPath) -Value $payload -Encoding UTF8
    } catch {
        Write-Verbose "Failed to persist rejection cooldown marker: $($_.Exception.Message)"
    }
}

function Clear-AuthRejectionCooldown {
    param([Parameter(Mandatory = $true)][string]$CredPath)
    $markerPath = Get-RejectionMarkerPath -CredPath $CredPath
    if (Test-Path -LiteralPath $markerPath) {
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-PortalLogin {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$RedirectUrl,
        [Parameter(Mandatory = $true)][System.Management.Automation.PSCredential]$Credential,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
    $plainPass = $null
    try {
        $plainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $encodedPairs = @(
            ('auth_user=' + [System.Uri]::EscapeDataString($Credential.UserName))
            ('auth_pass=' + [System.Uri]::EscapeDataString($plainPass))
            ('redirurl=' + [System.Uri]::EscapeDataString($RedirectUrl))
            'accept=Login'
        )
        $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($encodedPairs -join '&')
        $headers = @{ 'User-Agent' = 'Mozilla/5.0' }
        $resp = Invoke-WebRequest -Uri $Url -Method Post -Headers $headers -Body $bodyBytes `
            -ContentType 'application/x-www-form-urlencoded; charset=UTF-8' -UseBasicParsing `
            -TimeoutSec $TimeoutSeconds -ErrorAction Stop
        return [pscustomobject]@{
            StatusCode = $resp.StatusCode
            Content    = $resp.Content
        }
    } finally {
        $plainPass = $null
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Invoke-LoginFlow {
    # 0. Boundary validation (fail fast before touching network or credentials).
    try {
        $portalUri = Resolve-ValidatedUri -RawUrl $PortalUrl -RequireHttpsExceptLoopback $true
        $null = Resolve-ValidatedUri -RawUrl $ProbeUrl -RequireHttpsExceptLoopback $false
    } catch {
        Write-LoginLog -Level 'ERROR' -Message "Boundary validation failed: $($_.Exception.Message)"
        return $Script:ExitCode.InvalidInput
    }

    # 1. SSID guard.
    if (-not $SkipSsidCheck) {
        $activeSsids = @(Get-ActiveWifiSsids)
        if ($activeSsids -notcontains $ExpectedSsid) {
            Write-LoginLog -Message "Active SSID ($($activeSsids -join ', ')) does not match '$ExpectedSsid'; skipping."
            return $Script:ExitCode.Success
        }
    }

    # 2. Wait for DHCP IPv4 and portal DNS.
    if (-not $SkipNetworkWait) {
        if (-not (Wait-ForNetworkReady -TargetHost $portalUri.Host -TimeoutSeconds $NetworkWaitSeconds)) {
            Write-LoginLog -Level 'WARN' -Message "Network or DNS for '$($portalUri.Host)' not ready after ${NetworkWaitSeconds}s."
            return $Script:ExitCode.NetworkUnavailable
        }
    }

    # 3. Skip credential submission if already online (unless -Force).
    if (-not $Force -and (Test-InternetOnline -Url $ProbeUrl -TimeoutSeconds $RequestTimeoutSeconds)) {
        Write-LoginLog -Message 'Already online (captive portal not active); skipped login.'
        return $Script:ExitCode.Success
    }

    # 4. Load DPAPI-encrypted credential (respect anti-lockout cooldown unless -Force).
    if (-not $Force -and (Test-AuthRejectionCooldown -CredPath $CredentialPath)) {
        Write-LoginLog -Level 'WARN' -Message 'Skipped login: current credentials were recently rejected (cooldown active). Re-run setup.ps1 to update or pass -Force.'
        return $Script:ExitCode.AuthRejected
    }

    $credResult = Read-PortalCredential -Path $CredentialPath
    if (-not $credResult.Ok) {
        Write-LoginLog -Level 'ERROR' -Message $credResult.Error
        return $credResult.ExitCode
    }
    $cred = $credResult.Value

    # 5. Submit login over verified TLS.
    Write-LoginLog -Message "Submitting captive portal login for user '$($cred.UserName)' to '$($portalUri.GetLeftPart([System.UriPartial]::Authority))'."
    try {
        $postResult = Invoke-PortalLogin -Url $PortalUrl -RedirectUrl $ProbeUrl -Credential $cred -TimeoutSeconds $RequestTimeoutSeconds
    } catch {
        Write-LoginLog -Level 'ERROR' -Message "Portal POST failed: $($_.Exception.Message)"
        return $Script:ExitCode.PortalPostFailed
    }

    # 6. Check for immediate portal rejection before waiting on connectivity retries.
    $diag = Get-PortalDiagnostics -Html $postResult.Content
    $diagParts = @()
    if ($diag.ErrorMessage) { $diagParts += "portal_error='$($diag.ErrorMessage)'" }
    if ($diag.FormAction)   { $diagParts += "form_action='$($diag.FormAction)'" }
    if ($diag.FieldNames.Count -gt 0) { $diagParts += "form_fields=[$($diag.FieldNames -join ',')]" }
    $diagSummary = if ($diagParts.Count -gt 0) { ' (' + ($diagParts -join '; ') + ')' } else { '' }

    if ($diag.ErrorMessage -or ($postResult.Content -match $Script:AuthRejectionPattern)) {
        Set-AuthRejectionCooldown -CredPath $CredentialPath
        Write-LoginLog -Level 'ERROR' -Message "Portal rejected login (HTTP $($postResult.StatusCode))$diagSummary."
        return $Script:ExitCode.AuthRejected
    }

    # 7. Verify internet connectivity after POST.
    if (Wait-ForInternetOnline -Url $ProbeUrl -TimeoutSeconds $RequestTimeoutSeconds -MaxAttempts $Script:PostVerifyAttempts) {
        Clear-AuthRejectionCooldown -CredPath $CredentialPath
        Write-LoginLog -Message "Login succeeded (HTTP $($postResult.StatusCode)); internet connectivity verified."
        return $Script:ExitCode.Success
    }

    Write-LoginLog -Level 'WARN' -Message "Portal responded HTTP $($postResult.StatusCode), but internet connectivity probe still failed$diagSummary."
    return $Script:ExitCode.StillCaptive
}

$mutex = New-Object System.Threading.Mutex($false, $Script:MutexName)
$acquired = $false
try {
    try {
        $acquired = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $acquired = $true
    }

    if (-not $acquired) {
        Write-LoginLog -Message 'Another login instance is already running; skipping duplicate trigger.'
        exit $Script:ExitCode.Success
    }

    exit (Invoke-LoginFlow)
} finally {
    if ($acquired) {
        try {
            $mutex.ReleaseMutex()
        } catch [System.ApplicationException] {
            Write-Verbose "Mutex already released: $($_.Exception.Message)"
        }
    }
    $mutex.Dispose()
}
