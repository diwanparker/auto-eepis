<#
.SYNOPSIS
    Deterministic verification suite for eepis-login.ps1 and setup.ps1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$loginScript = Join-Path $PSScriptRoot 'eepis-login.ps1'
$setupScript = Join-Path $PSScriptRoot 'setup.ps1'
$psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

$tempRoot = Join-Path $env:TEMP ("auto-eepis-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Name, [string]$Detail = '')
    if ($Condition) {
        $script:passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } else {
        $script:failed++
        Write-Host "[FAIL] $Name $(if ($Detail) { "- $Detail" })" -ForegroundColor Red
    }
}

function Invoke-ScriptProcess {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [string[]]$Arguments = @()
    )

    $allArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $Arguments
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = (& $psExe @allArgs 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output   = $output
    }
}

function ConvertFrom-FormBody {
    param([string]$Body)
    $parsed = @{}
    foreach ($pair in ($Body -split '&')) {
        if ($pair -match '^([^=]+)=(.*)$') {
            $k = [System.Uri]::UnescapeDataString($Matches[1].Replace('+', ' '))
            $v = [System.Uri]::UnescapeDataString($Matches[2].Replace('+', ' '))
            $parsed[$k] = $v
        }
    }
    return $parsed
}

function Start-MockPortalServer {
    param(
        [int]$Port,
        [bool]$StartOnline,
        [bool]$SucceedOnLogin
    )

    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs

    $state = [hashtable]::Synchronized(@{
        Online     = $StartOnline
        Succeed    = $SucceedOnLogin
        PostCount  = 0
        LastBody   = ''
        LastUA     = ''
        ProbeCount = 0
        Ready      = $false
        Stop       = $false
        Error      = ''
    })

    $null = $ps.AddScript({
        param($Port, $State)
        $listener = New-Object System.Net.HttpListener
        $listener.Prefixes.Add("http://127.0.0.1:$Port/")
        try {
            $listener.Start()
            $State.Ready = $true
            while (-not $State.Stop) {
                $async = $listener.BeginGetContext($null, $null)
                while (-not $async.AsyncWaitHandle.WaitOne(100)) {
                    if ($State.Stop) { break }
                }
                if ($State.Stop) { break }

                $ctx = $listener.EndGetContext($async)
                $req = $ctx.Request
                $res = $ctx.Response

                if ($req.Url.AbsolutePath -eq '/connecttest.txt') {
                    $State.ProbeCount++
                    if ($State.Online) {
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes('Microsoft Connect Test')
                        $res.StatusCode = 200
                        $res.ContentType = 'text/plain'
                        $res.OutputStream.Write($bytes, 0, $bytes.Length)
                    } else {
                        $res.StatusCode = 302
                        $res.RedirectLocation = "http://127.0.0.1:$Port/index.php?zone=eepiswlan"
                    }
                } elseif ($req.Url.AbsolutePath -eq '/index.php' -and $req.HttpMethod -eq 'POST') {
                    $State.PostCount++
                    $State.LastUA = $req.UserAgent
                    $reader = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                    $State.LastBody = $reader.ReadToEnd()
                    $reader.Close()

                    $html = if ($State.Succeed) {
                        $State.Online = $true
                        '<html><body>Authenticated</body></html>'
                    } else {
                        '<html><body><div id="error-message">Invalid credentials specified</div><form method="post" action="https://iac2.pens.ac.id:8003/index.php?zone=eepiswlan"><input name="auth_user" type="text"/><input name="auth_pass" type="password"/><input name="redirurl" type="hidden"/><input name="accept" type="submit" value="Login"/></form></body></html>'
                    }
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($html)
                    $res.StatusCode = 200
                    $res.ContentType = 'text/html'
                    $res.OutputStream.Write($bytes, 0, $bytes.Length)
                } else {
                    $res.StatusCode = 404
                }
                $res.OutputStream.Close()
            }
        } catch {
            $State.Error = $_.Exception.Message
        } finally {
            if ($listener.IsListening) { $listener.Stop() }
            $listener.Close()
        }
    }).AddArgument($Port).AddArgument($state)

    $handle = $ps.BeginInvoke()
    $deadline = (Get-Date).AddSeconds(5)
    while (-not $state.Ready -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 50
    }
    return [pscustomobject]@{
        State    = $state
        PS       = $ps
        Runspace = $rs
        Handle   = $handle
    }
}

function Stop-MockPortalServer {
    param($Server)
    $Server.State.Stop = $true
    try { $null = $Server.PS.EndInvoke($Server.Handle) } catch { Write-Verbose $_.Exception.Message }
    $Server.PS.Dispose()
    $Server.Runspace.Close()
    $Server.Runspace.Dispose()
}

function Get-FreeTcpPort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
    $l.Stop()
    return $p
}

try {
    $testUser = 'tester@pens.ac.id'
    $testPass = 'p@ss&w=rd+100%#!'
    $secPass = ConvertTo-SecureString $testPass -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($testUser, $secPass)
    $credFile = Join-Path $tempRoot 'cred.xml'
    $cred | Export-Clixml -LiteralPath $credFile

    # --- Test 1: Already online -> skips POST ---
    $port1 = Get-FreeTcpPort
    $srv1 = Start-MockPortalServer -Port $port1 -StartOnline $true -SucceedOnLogin $true
    $log1 = Join-Path $tempRoot 'test1.log'
    try {
        $r1 = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
            '-PortalUrl', "http://127.0.0.1:$port1/index.php?zone=eepiswlan",
            '-ProbeUrl', "http://127.0.0.1:$port1/connecttest.txt",
            '-CredentialPath', $credFile, '-LogPath', $log1, '-SkipSsidCheck', '-SkipNetworkWait'
        )
        Assert-True ($r1.ExitCode -eq 0) 'Test 1a: Already-online exits 0' "exit=$($r1.ExitCode)"
        Assert-True ($srv1.State.PostCount -eq 0) 'Test 1b: Already-online sends 0 POST requests' "posts=$($srv1.State.PostCount)"
    } finally {
        Stop-MockPortalServer $srv1
    }

    # --- Test 2: Captive portal active -> DPAPI decrypt + URL-encode + POST + verify online + no password leak ---
    $port2 = Get-FreeTcpPort
    $srv2 = Start-MockPortalServer -Port $port2 -StartOnline $false -SucceedOnLogin $true
    $log2 = Join-Path $tempRoot 'test2.log'
    try {
        $r2 = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
            '-PortalUrl', "http://127.0.0.1:$port2/index.php?zone=eepiswlan",
            '-ProbeUrl', "http://127.0.0.1:$port2/connecttest.txt",
            '-CredentialPath', $credFile, '-LogPath', $log2, '-SkipSsidCheck', '-SkipNetworkWait'
        )
        $parsed = ConvertFrom-FormBody -Body $srv2.State.LastBody
        $log2Text = Get-Content -LiteralPath $log2 -Raw

        Assert-True ($r2.ExitCode -eq 0) 'Test 2a: Captive login exits 0' "exit=$($r2.ExitCode)"
        Assert-True ($srv2.State.PostCount -eq 1) 'Test 2b: Sends exactly 1 POST' "posts=$($srv2.State.PostCount)"
        Assert-True ($parsed['auth_user'] -eq $testUser) 'Test 2c: auth_user round-trip exact' "got=$($parsed['auth_user'])"
        Assert-True ($parsed['auth_pass'] -eq $testPass) 'Test 2d: auth_pass special chars URL-encoded & decoded exact' "raw=$($srv2.State.LastBody)"
        Assert-True ($parsed['accept'] -eq 'Login') 'Test 2e: accept=Login sent' "got=$($parsed['accept'])"
        Assert-True ($parsed['redirurl'] -eq "http://127.0.0.1:$port2/connecttest.txt") 'Test 2f: redirurl carries probe URL like browser' "got=$($parsed['redirurl'])"
        Assert-True ($srv2.State.LastUA -eq 'Mozilla/5.0') 'Test 2g: User-Agent Mozilla/5.0 preserved' "got=$($srv2.State.LastUA)"
        Assert-True ($log2Text -notmatch [regex]::Escape($testPass)) 'Test 2h: Log contains zero plaintext password'
    } finally {
        Stop-MockPortalServer $srv2
    }

    # --- Test 3: Rejected credentials -> exit 6 + diagnostics + anti-lockout cooldown ---
    $port3 = Get-FreeTcpPort
    $srv3 = Start-MockPortalServer -Port $port3 -StartOnline $false -SucceedOnLogin $false
    $log3 = Join-Path $tempRoot 'test3.log'
    try {
        $r3 = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
            '-PortalUrl', "http://127.0.0.1:$port3/index.php?zone=eepiswlan",
            '-ProbeUrl', "http://127.0.0.1:$port3/connecttest.txt",
            '-CredentialPath', $credFile, '-LogPath', $log3, '-SkipSsidCheck', '-SkipNetworkWait'
        )
        $log3Text = Get-Content -LiteralPath $log3 -Raw
        Assert-True ($r3.ExitCode -eq 6) 'Test 3a: Rejected credentials returns exit code 6' "exit=$($r3.ExitCode)"
        Assert-True ($log3Text -notmatch [regex]::Escape($testPass)) 'Test 3b: Error log contains zero plaintext password'
        Assert-True ($log3Text -match "portal_error='Invalid credentials specified'" -and $log3Text -match 'form_fields=\[auth_user,auth_pass,redirurl,accept\]') 'Test 3c: Error log captures portal #error-message and form field names' $log3Text

        # Second attempt with unchanged cred.xml must be blocked by cooldown (0 extra POSTs)
        $r3b = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
            '-PortalUrl', "http://127.0.0.1:$port3/index.php?zone=eepiswlan",
            '-ProbeUrl', "http://127.0.0.1:$port3/connecttest.txt",
            '-CredentialPath', $credFile, '-LogPath', $log3, '-SkipSsidCheck', '-SkipNetworkWait'
        )
        Assert-True ($r3b.ExitCode -eq 6 -and $srv3.State.PostCount -eq 1) 'Test 3d: Cooldown prevents repeated POST spam after rejection' "exit=$($r3b.ExitCode) posts=$($srv3.State.PostCount)"
    } finally {
        Stop-MockPortalServer $srv3
    }

    # --- Test 4: SSID mismatch guard ---
    $log4 = Join-Path $tempRoot 'test4.log'
    $r4 = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
        '-ExpectedSsid', '__NON_EXISTENT_TEST_SSID__',
        '-CredentialPath', $credFile, '-LogPath', $log4, '-SkipNetworkWait'
    )
    $log4Text = Get-Content -LiteralPath $log4 -Raw
    Assert-True ($r4.ExitCode -eq 0 -and $log4Text -match 'does not match') 'Test 4: SSID guard skips non-matching Wi-Fi' "exit=$($r4.ExitCode)"

    # --- Test 5: Task Scheduler XML structure from setup.ps1 ---
    $r5 = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-ExportTaskXml')
    $xmlDoc = [xml]$r5.Output
    $ns = New-Object System.Xml.XmlNamespaceManager($xmlDoc.NameTable)
    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    $subs = @($xmlDoc.SelectNodes('//t:EventTrigger/t:Subscription', $ns) | ForEach-Object { $_.InnerText })
    $subText = $subs -join "`n"
    $logonEnabled = $xmlDoc.SelectSingleNode('//t:LogonTrigger/t:Enabled', $ns).InnerText
    $logonDelay = $xmlDoc.SelectSingleNode('//t:LogonTrigger/t:Delay', $ns).InnerText
    $batDisallow = $xmlDoc.SelectSingleNode('//t:Settings/t:DisallowStartIfOnBatteries', $ns).InnerText
    $multi = $xmlDoc.SelectSingleNode('//t:Settings/t:MultipleInstancesPolicy', $ns).InnerText
    $runLevel = $xmlDoc.SelectSingleNode('//t:Principal/t:RunLevel', $ns).InnerText
    $execCmd = $xmlDoc.SelectSingleNode('//t:Actions/t:Exec/t:Command', $ns).InnerText
    $execArgs = $xmlDoc.SelectSingleNode('//t:Actions/t:Exec/t:Arguments', $ns).InnerText

    Assert-True ($subText -match 'EventID=8001' -and $subText -match "Data\[@Name='SSID'\]='eepiswlan'") 'Test 5a: Task XML filters EventID 8001 & SSID eepiswlan' $subText
    Assert-True ($subText -match 'Microsoft-Windows-NCSI' -and $subText -match 'EventID=4038') 'Test 5b: Task XML includes NCSI EventID 4038 (Hotspot detected)' $subText
    Assert-True ($logonEnabled -eq 'true' -and $logonDelay -eq 'PT5S') 'Test 5c: Task XML includes LogonTrigger (Enabled=true, Delay=PT5S)' "enabled=$logonEnabled delay=$logonDelay"
    Assert-True ($batDisallow -eq 'false') 'Test 5d: Task XML allows running on laptop battery' "got=$batDisallow"
    Assert-True ($multi -eq 'IgnoreNew') 'Test 5e: Task XML sets MultipleInstancesPolicy=IgnoreNew' "got=$multi"
    Assert-True ($runLevel -eq 'LeastPrivilege') 'Test 5f: Task XML runs with LeastPrivilege (no UAC needed)' "got=$runLevel"
    Assert-True ($execCmd -match 'wscript\.exe$' -and $execArgs -match '//B //Nologo' -and $execArgs -match 'run-hidden\.vbs') 'Test 5g: Task XML launches via wscript.exe + run-hidden.vbs (zero console flash)' "$execCmd $execArgs"

    # --- Test 6: End-to-end setup.ps1 install (ACL + copy + task) and uninstall without admin ---
    $e2eDir = Join-Path $tempRoot 'e2e-data'
    New-Item -ItemType Directory -Path $e2eDir -Force | Out-Null
    Copy-Item -LiteralPath $credFile -Destination (Join-Path $e2eDir 'cred.xml')
    $e2eTask = 'AutoEEPISLogin_E2ETest'
    try {
        $r6i = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-TaskName', $e2eTask, '-DataDir', $e2eDir, '-KeepCredential')
        $aclCheck = [System.IO.Directory]::GetAccessControl($e2eDir, [System.Security.AccessControl.AccessControlSections]::Access)
        $rules = @($aclCheck.GetAccessRules($true, $true, [System.Security.Principal.NTAccount]))
        $taskObj = Get-ScheduledTask -TaskName $e2eTask -ErrorAction SilentlyContinue

        Assert-True ($r6i.ExitCode -eq 0) 'Test 6a: setup.ps1 install succeeds without SeSecurityPrivilege' "exit=$($r6i.ExitCode)"
        Assert-True ($aclCheck.AreAccessRulesProtected -and $rules.Count -eq 2) 'Test 6b: DataDir ACL protected with exactly 2 rules (user + SYSTEM)' "protected=$($aclCheck.AreAccessRulesProtected) count=$($rules.Count)"
        Assert-True ($null -ne $taskObj -and $taskObj.Triggers.Count -eq 3) 'Test 6c: Scheduled task registered with 3 triggers'
        Assert-True ((Test-Path -LiteralPath (Join-Path $e2eDir 'eepis-login.ps1')) -and (Test-Path -LiteralPath (Join-Path $e2eDir 'run-hidden.vbs'))) 'Test 6d: eepis-login.ps1 and run-hidden.vbs copied to DataDir'

        $r6u = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-TaskName', $e2eTask, '-DataDir', $e2eDir, '-Uninstall', '-PurgeData')
        $taskAfter = Get-ScheduledTask -TaskName $e2eTask -ErrorAction SilentlyContinue
        Assert-True ($r6u.ExitCode -eq 0 -and $null -eq $taskAfter -and -not (Test-Path -LiteralPath $e2eDir)) 'Test 6e: setup.ps1 -Uninstall -PurgeData cleans task and DataDir' "exit=$($r6u.ExitCode)"
    } finally {
        if (Get-ScheduledTask -TaskName $e2eTask -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $e2eTask -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    # --- Test 7: Boundary security validation (CC-SEC-001 / CC-ERR-003) ---
    $log7 = Join-Path $tempRoot 'test7.log'
    $r7a = Invoke-ScriptProcess -ScriptPath $loginScript -Arguments @(
        '-PortalUrl', 'http://iac2.pens.ac.id:8003/index.php?zone=eepiswlan',
        '-CredentialPath', $credFile, '-LogPath', $log7, '-SkipSsidCheck', '-SkipNetworkWait'
    )
    Assert-True ($r7a.ExitCode -eq 1) 'Test 7a: Non-HTTPS non-loopback PortalUrl rejected fail-fast (exit 1)' "exit=$($r7a.ExitCode)"

    $r7b = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-ExportTaskXml', '-ExpectedSsid', "eepis' or '1'='1")
    Assert-True ($r7b.ExitCode -ne 0) 'Test 7b: XPath injection quote in ExpectedSsid rejected at boundary' "exit=$($r7b.ExitCode)"

    $r7c = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-Status', '-Uninstall')
    Assert-True ($r7c.ExitCode -ne 0) 'Test 7c: Mutually exclusive -Status -Uninstall rejected at boundary' "exit=$($r7c.ExitCode)"

    $r7d = Invoke-ScriptProcess -ScriptPath $setupScript -Arguments @('-ExportTaskXml', '-ExpectedSsid', 'MyCampusNet')
    $xml7d = [xml]$r7d.Output
    $sub7d = $xml7d.SelectSingleNode('//t:EventTrigger/t:Subscription', $ns).InnerText
    $args7d = $xml7d.SelectSingleNode('//t:Actions/t:Exec/t:Arguments', $ns).InnerText
    Assert-True ($sub7d -match "SSID'\]='MyCampusNet'" -and $args7d -match '"MyCampusNet"$') 'Test 7d: Custom ExpectedSsid propagated to both EventTrigger and launcher Arguments' "args=$args7d"

    Write-Host "`nSummary: $passed passed, $failed failed." -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
    if ($failed -gt 0) { exit 1 }
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
