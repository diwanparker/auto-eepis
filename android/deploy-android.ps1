<#
.SYNOPSIS
    Deploy, inspect, test, or uninstall Auto-EEPIS WLAN on a rooted Android device via ADB (KernelSU/Magisk).
.DESCRIPTION
    Streams credentials directly from the Windows DPAPI store into root-only storage
    (/data/adb/auto-eepis/cred.env, mode 600) with zero plaintext temp files on PC or /sdcard,
    bundles verified Let's Encrypt ISRG CA certificates for strict TLS validation on Android,
    and installs a zero-polling KernelSU netlink hook in /data/adb/service.d/90-auto-eepis.sh.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [ValidatePattern('^[A-Za-z0-9._:-]+$')]
    [string]$Serial,

    [ValidateNotNullOrEmpty()]
    [string]$CredentialPath = (Join-Path $env:LOCALAPPDATA 'auto-eepis\cred.xml'),

    [Parameter(ParameterSetName = 'Install')]
    [switch]$KeepCredential,

    [Parameter(Mandatory = $true, ParameterSetName = 'Status')]
    [switch]$Status,

    [Parameter(Mandatory = $true, ParameterSetName = 'TestLogin')]
    [switch]$TestLogin,

    [Parameter(ParameterSetName = 'TestLogin')]
    [switch]$Force,

    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:AndroidDir = $PSScriptRoot
$Script:LocalLoginScript = Join-Path $Script:AndroidDir 'eepis-login.sh'
$Script:LocalServiceScript = Join-Path $Script:AndroidDir '90-auto-eepis.sh'
$Script:RemoteBase = '/data/adb/auto-eepis'
$Script:RemoteService = '/data/adb/service.d/90-auto-eepis.sh'

function Resolve-AdbExe {
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe'
    if (Test-Path -LiteralPath $fallback) { return $fallback }
    throw 'adb.exe not found on PATH or Android SDK platform-tools.'
}

function Resolve-TargetSerial {
    param([Parameter(Mandatory = $true)][string]$AdbExe)

    if ($Serial) { return $Serial }
    $lines = & $AdbExe devices 2>&1
    $ready = @()
    foreach ($line in $lines) {
        if ($line -match '^(\S+)\s+device$') {
            $ready += $Matches[1]
        }
    }
    if ($ready.Count -eq 0) {
        throw 'No authorized Android device connected via ADB.'
    }
    if ($ready.Count -gt 1) {
        throw "Multiple ADB devices connected ($($ready -join ', ')). Specify -Serial explicitly."
    }
    return $ready[0]
}

function Invoke-AdbRootScript {
    param(
        [Parameter(Mandatory = $true)][string]$AdbExe,
        [Parameter(Mandatory = $true)][string]$DeviceSerial,
        [Parameter(Mandatory = $true)][string]$ShellCommand,
        [byte[]]$StdinBytes = $null
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $AdbExe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    if ($null -ne $StdinBytes) {
        $psi.Arguments = "-s $DeviceSerial shell `"su -c '$ShellCommand'`""
    } else {
        $psi.Arguments = "-s $DeviceSerial shell su"
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    if ($null -ne $StdinBytes) {
        $proc.StandardInput.BaseStream.Write($StdinBytes, 0, $StdinBytes.Length)
    } else {
        $normalized = ($ShellCommand -replace "`r`n", "`n") + "`nexit`n"
        $cmdBytes = $utf8NoBom.GetBytes($normalized)
        $proc.StandardInput.BaseStream.Write($cmdBytes, 0, $cmdBytes.Length)
    }
    $proc.StandardInput.BaseStream.Flush()
    $proc.StandardInput.Close()

    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $code = $proc.ExitCode
    $proc.Dispose()

    return [pscustomobject]@{
        ExitCode = $code
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function ConvertTo-Pem {
    param([Parameter(Mandatory = $true)][byte[]]$RawData)
    $b64 = [Convert]::ToBase64String($RawData, [Base64FormattingOptions]::InsertLineBreaks)
    return "-----BEGIN CERTIFICATE-----`n$($b64 -replace "`r`n", "`n")`n-----END CERTIFICATE-----`n"
}

function Build-VerifiedCaBundlePem {
    $seen = @{}
    $pemParts = New-Object System.Collections.Generic.List[string]

    # 1. Include ISRG Root CA certificates from Windows Trusted Root store.
    $roots = Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -match 'ISRG Root' }
    foreach ($c in $roots) {
        if (-not $seen.ContainsKey($c.Thumbprint)) {
            $seen[$c.Thumbprint] = $true
            $pemParts.Add((ConvertTo-Pem -RawData $c.RawData))
        }
    }

    # 2. Include verified CA/intermediate certificates from iac2.pens.ac.id:8003 (handles cross-signed intermediates like Root YR).
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $tcp.Connect('iac2.pens.ac.id', 8003)
        $captured = New-Object System.Collections.Generic.List[object]
        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($s, $cert, $chain, $sslErrors)
            if ($sslErrors -ne [System.Net.Security.SslPolicyErrors]::None) {
                return $false
            }
            # Skip index 0 (leaf cert); retain verified issuer/root chain elements only.
            for ($i = 1; $i -lt $chain.ChainElements.Count; $i++) {
                $elCert = $chain.ChainElements[$i].Certificate
                $captured.Add([pscustomobject]@{
                    Thumbprint = $elCert.Thumbprint
                    RawData    = $elCert.RawData
                })
            }
            return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        try {
            $ssl.AuthenticateAsClient('iac2.pens.ac.id')
        } finally {
            $ssl.Close()
            $tcp.Close()
        }
        foreach ($c in $captured) {
            if (-not $seen.ContainsKey($c.Thumbprint)) {
                $seen[$c.Thumbprint] = $true
                $pemParts.Add((ConvertTo-Pem -RawData $c.RawData))
            }
        }
    } catch {
        Write-Warning "Could not query live issuer chain from iac2.pens.ac.id:8003 ($($_.Exception.Message)); using Windows ISRG Root store only."
    }

    if ($pemParts.Count -eq 0) {
        throw 'No ISRG Root CA certificates found in Windows trust store.'
    }
    return ($pemParts -join "`n")
}

function Stream-RemoteFile {
    param(
        [Parameter(Mandatory = $true)][string]$AdbExe,
        [Parameter(Mandatory = $true)][string]$DeviceSerial,
        [Parameter(Mandatory = $true)][string]$RemotePath,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][byte[]]$ContentBytes
    )

    $cmd = "umask 077; cat > $RemotePath && chmod $Mode $RemotePath && chown root:root $RemotePath"
    $res = Invoke-AdbRootScript -AdbExe $AdbExe -DeviceSerial $DeviceSerial -ShellCommand $cmd -StdinBytes $ContentBytes
    if ($res.ExitCode -ne 0) {
        throw "Failed writing '$RemotePath' (exit=$($res.ExitCode)): $($res.StdErr)"
    }
}

$adbExe = Resolve-AdbExe
$deviceSerial = Resolve-TargetSerial -AdbExe $adbExe

# Verify root access first (fail fast).
$idCheck = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand 'id'
if ($idCheck.ExitCode -ne 0 -or $idCheck.StdOut -notmatch 'uid=0\(root\)') {
    throw "Root access ('su') unavailable on device '$deviceSerial': $($idCheck.StdOut) $($idCheck.StdErr)"
}

switch ($PSCmdlet.ParameterSetName) {
    'Status' {
        $cmd = @"
echo "=== Auto-EEPIS Android Status ($deviceSerial) ==="
ls -la $Script:RemoteBase $Script:RemoteService 2>&1
echo "--- Monitor Process ---"
if [ -f "$Script:RemoteBase/monitor.pid" ]; then
    pid=`$(cat "$Script:RemoteBase/monitor.pid")
    if kill -0 "`$pid" 2>/dev/null; then
        echo "Monitor PID `$pid: RUNNING"
    else
        echo "Monitor PID `$pid: STOPPED"
    fi
else
    echo "Monitor PID: not started"
fi
ps -A -o PID,PPID,NAME,ARGS 2>/dev/null | grep -E "ip -4 monitor|90-auto-eepis" | grep -v grep || true
echo "--- Recent Log ---"
if [ -f "$Script:RemoteBase/login.log" ]; then
    tail -n 15 "$Script:RemoteBase/login.log"
else
    echo "(none yet)"
fi
"@
        $res = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand $cmd
        Write-Output $res.StdOut
        exit $res.ExitCode
    }

    'TestLogin' {
        $flag = if ($Force) { '--force' } else { '' }
        $cmd = @"
/system/bin/sh $Script:RemoteBase/eepis-login.sh $flag
rc=`$?
echo "ExitCode=`$rc"
echo "--- Latest Log ---"
tail -n 5 "$Script:RemoteBase/login.log" 2>/dev/null || true
exit `$rc
"@
        $res = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand $cmd
        Write-Output $res.StdOut
        exit $res.ExitCode
    }

    'Uninstall' {
        $cmd = @"
if [ -f "$Script:RemoteBase/monitor.pid" ]; then
    pid=`$(cat "$Script:RemoteBase/monitor.pid")
    kill "`$pid" 2>/dev/null || true
fi
pkill -f "90-auto-eepis.sh" 2>/dev/null || true
pkill -f "ip -4 monitor addr dev wlan0" 2>/dev/null || true
rm -f "$Script:RemoteService"
rm -rf "$Script:RemoteBase"
echo "Uninstalled Auto-EEPIS from Android device '$deviceSerial'."
"@
        $res = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand $cmd
        Write-Output $res.StdOut
        exit $res.ExitCode
    }

    'Install' {
        if (-not (Test-Path -LiteralPath $Script:LocalLoginScript) -or -not (Test-Path -LiteralPath $Script:LocalServiceScript)) {
            throw "Android scripts not found under '$Script:AndroidDir'."
        }

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

        # 1. Create root-only directory on device.
        $prep = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand "mkdir -p $Script:RemoteBase /data/adb/service.d && chmod 700 $Script:RemoteBase && chown root:root $Script:RemoteBase"
        if ($prep.ExitCode -ne 0) {
            throw "Failed preparing remote directory: $($prep.StdErr)"
        }

        # 2. Stream verified CA bundle PEM (strict TLS without -k).
        $caPem = Build-VerifiedCaBundlePem
        Stream-RemoteFile -AdbExe $adbExe -DeviceSerial $deviceSerial -RemotePath "$Script:RemoteBase/cacert.pem" -Mode '644' -ContentBytes $utf8NoBom.GetBytes($caPem)
        Write-Host "Installed verified ISRG CA bundle to $Script:RemoteBase/cacert.pem" -ForegroundColor Green

        # 3. Stream login script & KernelSU service hook (LF normalized).
        $loginText = (Get-Content -LiteralPath $Script:LocalLoginScript -Raw) -replace "`r`n", "`n"
        Stream-RemoteFile -AdbExe $adbExe -DeviceSerial $deviceSerial -RemotePath "$Script:RemoteBase/eepis-login.sh" -Mode '700' -ContentBytes $utf8NoBom.GetBytes($loginText)

        $serviceText = (Get-Content -LiteralPath $Script:LocalServiceScript -Raw) -replace "`r`n", "`n"
        Stream-RemoteFile -AdbExe $adbExe -DeviceSerial $deviceSerial -RemotePath $Script:RemoteService -Mode '755' -ContentBytes $utf8NoBom.GetBytes($serviceText)
        Write-Host "Installed scripts to $Script:RemoteBase/eepis-login.sh and $Script:RemoteService" -ForegroundColor Green

        # 4. Stream credentials from Windows DPAPI store directly to root-only cred.env (never touches PC disk or /sdcard).
        if (-not $KeepCredential) {
            if (-not (Test-Path -LiteralPath $CredentialPath)) {
                throw "Windows DPAPI credential not found at '$CredentialPath'. Run setup.ps1 first."
            }
            $cred = Import-Clixml -LiteralPath $CredentialPath
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred.Password)
            $plainPass = $null
            $credBytes = $null
            try {
                $plainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                $credText = "AUTH_USER=$($cred.UserName)`nAUTH_PASS=$plainPass`n"
                $credBytes = $utf8NoBom.GetBytes($credText)
                Stream-RemoteFile -AdbExe $adbExe -DeviceSerial $deviceSerial -RemotePath "$Script:RemoteBase/cred.env" -Mode '600' -ContentBytes $credBytes
            } finally {
                $plainPass = $null
                if ($null -ne $credBytes) { [Array]::Clear($credBytes, 0, $credBytes.Length) }
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
            $null = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand "rm -f $Script:RemoteBase/cred.env.rejected"
            Write-Host "Streamed credentials for '$($cred.UserName)' to $Script:RemoteBase/cred.env (mode 600, root-only)" -ForegroundColor Green
        }

        # 5. Restart netlink monitor cleanly and run TLS + dry-run verification.
        $verifyCmd = @"
if [ -f "$Script:RemoteBase/monitor.pid" ]; then
    old=`$(cat "$Script:RemoteBase/monitor.pid")
    kill "`$old" 2>/dev/null || true
    rm -f "$Script:RemoteBase/monitor.pid"
fi
pkill -f "90-auto-eepis.sh" 2>/dev/null || true
pkill -f "ip -4 monitor addr dev wlan0" 2>/dev/null || true
sleep 1
/system/bin/sh "$Script:RemoteService"
sleep 2
echo "=== TLS VERIFY ==="
/system/bin/curl -sS --cacert "$Script:RemoteBase/cacert.pem" --max-time 8 -o /dev/null -w "http=%{http_code} ssl_verify=%{ssl_verify_result}\n" "https://iac2.pens.ac.id:8003/index.php?zone=eepiswlan"
echo "=== MONITOR STATUS ==="
pid=`$(cat "$Script:RemoteBase/monitor.pid" 2>/dev/null || echo "")
if [ -n "`$pid" ] && kill -0 "`$pid" 2>/dev/null; then
    echo "Monitor PID `$pid: RUNNING"
else
    echo "Monitor: NOT RUNNING"
fi
echo "=== RECENT LOG ==="
tail -n 5 "$Script:RemoteBase/login.log" 2>/dev/null || true
"@
        $ver = Invoke-AdbRootScript -AdbExe $adbExe -DeviceSerial $deviceSerial -ShellCommand $verifyCmd
        Write-Output $ver.StdOut
        if ($ver.StdErr) { Write-Warning $ver.StdErr }
    }
}
