#Requires -RunAsAdministrator
# CyberShield X agent for Windows: sends logons and open SSH sessions, applies block / unblock
# Run once with -Install to start automatically with Windows (-Uninstall removes it)
param([switch]$Install, [switch]$Uninstall)

$Server   = 'http://192.168.72.1:8000'
$TargetIP = '192.168.50.30'
$Never    = @('192.168.50.1', $TargetIP)

$TaskName  = 'CyberShield Agent'
# Program Files: only administrators can change the script that runs as SYSTEM
$Dir       = Join-Path $env:ProgramFiles 'CyberShield'
$AgentPath = Join-Path $Dir 'agent.ps1'
$KeyFile   = Join-Path $Dir 'agent.key'
$LogFile   = Join-Path $Dir 'agent.log'
$AsService = $PSCommandPath -eq $AgentPath

function Read-Key {
    $secure = Read-Host 'API Key' -AsSecureString
    (New-Object System.Net.NetworkCredential('', $secure)).Password
}

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
    Write-Host 'Agent removed (existing block rules are kept)'
    return
}

if ($Install) {
    $ErrorActionPreference = 'Stop'
    $key = Read-Key
    if ($key -notmatch '^[A-Za-z0-9_-]+$') { throw 'Key: English letters, numbers, - or _ only' }
    # test the key before saving it
    try {
        Invoke-RestMethod -Uri "$Server/stats" -Headers @{ 'X-API-Key' = $key } -TimeoutSec 5 | Out-Null
    } catch {
        throw "Cannot use this key with $Server (is the backend running?): $($_.Exception.Message)"
    }

    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    # only SYSTEM and Administrators can read this folder (set before the key is written)
    icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the agent folder' }
    Copy-Item $PSCommandPath $AgentPath -Force
    Set-Content -Path $KeyFile -Value $key -Encoding Ascii
    Remove-Item $LogFile -ErrorAction SilentlyContinue

    $taskAction = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$AgentPath`""
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger `
        -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName

    Start-Sleep -Seconds 8
    Write-Host "Task state: $((Get-ScheduledTask -TaskName $TaskName).State)"
    if (Test-Path $LogFile) { Get-Content $LogFile -Tail 5 } else { Write-Warning 'No log yet' }
    return
}

if ($AsService) {
    $key = "$(Get-Content $KeyFile -TotalCount 1)".Trim()
} else {
    # two running agents would send every failed logon twice
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task -and "$($task.State)" -eq 'Running') {
        Write-Warning 'The agent is already running as a scheduled task'
        return
    }
    $key = Read-Key
}
$headers = @{ 'X-API-Key' = $key }

# the scheduled task has no window, so it also writes to a log file
function Write-Log($text) {
    Write-Host $text
    if ($AsService) {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) {
            Move-Item $LogFile "$LogFile.old" -Force
        }
        Add-Content -Path $LogFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $text"
    }
}

function Send-Json($path, $body) {
    Invoke-RestMethod -Uri "$Server$path" -Method Post -Headers $headers -TimeoutSec 5 `
        -ContentType 'application/json; charset=utf-8' `
        -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 4)))
}

function Set-Block($action, $ip) {
    if ($ip -notmatch '^192\.168\.50\.\d{1,3}$' -or $Never -contains $ip) { return $false }
    $name = "CyberShield-Block-$ip"
    try {
        $rule = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        if ($action -eq 'block') {
            if (-not $rule) {
                New-NetFirewallRule -DisplayName $name -Direction Inbound -RemoteAddress $ip `
                    -Action Block -ErrorAction Stop | Out-Null
            }
        } elseif ($action -eq 'unblock') {
            if ($rule) { Remove-NetFirewallRule -DisplayName $name -ErrorAction Stop }
        } else { return $false }
        return $true
    } catch {
        Write-Log "Firewall error: $_"
        return $false
    }
}

# ---------- SSH (OpenSSH Server writes its logins to its own log, with the IP) ----------
$SshLog    = 'OpenSSH/Operational'
$SshLine   = '^sshd: (Accepted \S+|Failed password) for (?:invalid user )?(.*) from (\d+\.\d+\.\d+\.\d+) port (\d+) ssh2(?::.*)?\s*$'
$sshKnown  = @{}   # "ip port" -> user, login time, not sent yet

function Read-SshLine($ev) {
    $m = [regex]::Match("$($ev.Message)".Trim(), $SshLine)
    if (-not $m.Success) { return $null }
    $accepted = $m.Groups[1].Value.StartsWith('Accepted')
    $user = $m.Groups[2].Value
    @{ accepted = $accepted; user = $user; ip = $m.Groups[3].Value
       port = [int]$m.Groups[4].Value; time = $ev.TimeCreated; procId = $ev.ProcessId }
}

# Ends one SSH session: the sshd process that serves it (and what it started).
# Never the sshd service itself, and only a connection that is open now.
function Close-Session($ip, $port, $live) {
    if ($ip -notmatch '^192\.168\.50\.\d{1,3}$' -or $ip -eq $TargetIP) { return }
    $name = "$ip $port"
    $s = $sshKnown[$name]
    if (-not $s -or -not $s.procId -or -not $live.ContainsKey($name)) { return }
    $listener = @(Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue |
        ForEach-Object { $_.OwningProcess })
    $p = Get-Process -Id $s.procId -ErrorAction SilentlyContinue
    if (-not $p -or $p.ProcessName -ne 'sshd' -or $listener -contains $s.procId) {
        Write-Log "Close $name skipped: the process of this session was not found"
        return
    }
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$($s.procId)" |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $s.procId -Force
    Write-Log "Closed SSH session $name"
}

# the login line says who it is; the open connections say whether it is still there
function Send-Sessions {
    $live = @{}
    Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { $_.LocalPort -eq 22 -and "$($_.State)" -eq 'Established' } |
        ForEach-Object {
            $address = "$($_.RemoteAddress)" -replace '^::ffff:', ''
            $live["$address $($_.RemotePort)"] = $true
        }
    $found = @()
    $sent = @()
    foreach ($name in @($sshKnown.Keys)) {
        $s = $sshKnown[$name]
        # a new session is sent once even if it is already closed
        if ($live.ContainsKey($name) -or $s.new) {
            $age = [math]::Max(((Get-Date) - $s.time).TotalSeconds, 0)
            $found += @{ source_ip = $s.ip; source_port = $s.port; username = $s.user; age = $age }
            $sent += $name
        } else {
            $sshKnown.Remove($name)
        }
    }
    $reply = Send-Json '/sessions' @{ target_ip = $TargetIP; sessions = @($found) }
    foreach ($name in $sent) { $sshKnown[$name].new = $false }
    foreach ($item in @($reply.close)) {
        if ($item) { Close-Session "$($item.source_ip)" ([int]$item.source_port) $live }
    }
}

# record logons (the GUID is the "Logon" audit subcategory)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
if (Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }) {
    Write-Log 'WARNING: Windows Firewall is off for a profile: blocking may not work'
}

# only logons that happen from now on
$newest    = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue
$lastId    = if ($newest) { $newest.RecordId } else { 0 }
$newest    = Get-WinEvent -LogName $SshLog -MaxEvents 1 -ErrorAction SilentlyContinue
$lastSshId = if ($newest) { $newest.RecordId } else { 0 }
# sessions that were already open when the agent started (newest first)
foreach ($ev in @(Get-WinEvent -LogName $SshLog -MaxEvents 500 -ErrorAction SilentlyContinue)) {
    $line = Read-SshLine $ev
    if ($line -and $line.accepted) {
        $name = "$($line.ip) $($line.port)"
        if (-not $sshKnown.ContainsKey($name)) {
            $sshKnown[$name] = @{ ip = $line.ip; port = $line.port; user = $line.user
                time = $line.time; new = $false; procId = $line.procId }
        }
    }
}
$lastError = ''
$sessionError = ''
$connected = $false
Write-Log 'Agent is watching Windows logons...'

while ($true) {
    try {
        # the log filters by record number, so old successful logons are not read again
        $query = "*[System[(EventID=4624 or EventID=4625) and EventRecordID>$lastId]]"
        $events = Get-WinEvent -LogName Security -FilterXPath $query -Oldest -MaxEvents 200 `
            -ErrorAction SilentlyContinue
        foreach ($ev in $events) {
            $data = @{}
            foreach ($d in ([xml]$ev.ToXml()).Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
            $ip = "$($data['IpAddress'])" -replace '^::ffff:', ''
            $user = "$($data['TargetUserName'])"
            $kind = if ($ev.Id -eq 4625) { 'windows_failed' } else { 'windows_success' }
            # successful: only network (3) and remote desktop (10) logons of real users
            $wanted = $ev.Id -eq 4625 -or (@('3', '10') -contains "$($data['LogonType'])" -and
                $user -ne 'ANONYMOUS LOGON' -and -not $user.EndsWith('$'))
            if ($wanted -and $ip -match '^192\.168\.50\.\d{1,3}$') {
                $reply = Send-Json '/events' @{ source_ip = $ip; target_ip = $TargetIP
                    event_type = $kind; username = $user }
                Write-Log "$ip $kind saved, new_alert=$($reply.new_alert)"
            }
            $lastId = $ev.RecordId
        }

        $query = "*[System[EventRecordID>$lastSshId]]"
        $sshEvents = Get-WinEvent -LogName $SshLog -FilterXPath $query -Oldest -MaxEvents 200 `
            -ErrorAction SilentlyContinue
        foreach ($ev in $sshEvents) {
            $line = Read-SshLine $ev
            if ($line) {
                if ($line.accepted) {
                    $sshKnown["$($line.ip) $($line.port)"] = @{ ip = $line.ip; port = $line.port
                        user = $line.user; time = $line.time; new = $true; procId = $line.procId }
                }
                if ($line.ip -match '^192\.168\.50\.\d{1,3}$') {
                    $kind = if ($line.accepted) { 'ssh_success' } else { 'ssh_failed' }
                    $reply = Send-Json '/events' @{ source_ip = $line.ip; target_ip = $TargetIP
                        event_type = $kind; username = $line.user }
                    Write-Log "$($line.ip) $kind saved, new_alert=$($reply.new_alert)"
                }
            }
            $lastSshId = $ev.RecordId
        }

        $pending = Invoke-RestMethod -Uri "$Server/actions/pending?target_ip=$TargetIP" `
            -Headers $headers -TimeoutSec 5
        if (-not $connected) {
            Write-Log 'Connected to backend'
            $connected = $true
            $lastError = ''
        }
        foreach ($item in $pending) {
            $status = if (Set-Block $item.action $item.source_ip) { 'done' } else { 'failed' }
            Write-Log "$($item.action) $($item.source_ip) $status"
            Send-Json "/actions/$($item.id)/result" @{ status = $status } | Out-Null
        }

        # last and on its own, so that a problem here cannot stop blocking
        try {
            Send-Sessions
            $sessionError = ''
        } catch {
            if ($_.Exception.Message -ne $sessionError) {
                $sessionError = $_.Exception.Message
                Write-Log "Session report failed: $sessionError"
            }
        }
    } catch {
        # log an error once, not every 3 seconds
        if ($_.Exception.Message -ne $lastError) {
            $lastError = $_.Exception.Message
            Write-Log "Error: $lastError"
        }
        $connected = $false
    }
    Start-Sleep -Seconds 3
}
