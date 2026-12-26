# Tries the fixes for Windows on the computer it runs on, as an administrator in Windows PowerShell 5.1. It changes the
# settings of that computer, so it is for one that is thrown away: .github/workflows/fixlab-windows.yml starts it.
param([Parameter(Mandatory = $true)][string]$Kyuu)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$work = Join-Path $env:TEMP "kyuu-fixlab-$PID"
$null = New-Item -ItemType Directory "$work\host"
Set-Content -Encoding Ascii "$work\kyuu.yaml" "version: 1`ntargets:`n  - {id: win, type: fixture, fixture_path: host}"

function Assert($what, $ok) { if (-not $ok) { throw "failed: $what" } }

# Start-Script runs a script in a new Windows PowerShell and keeps what it prints.
function Start-Script($file, $out) {
    $p = Start-Process powershell.exe -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError "$work\errors.txt" `
        -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`""
    if ($p.ExitCode) { throw "exit status $($p.ExitCode) of $file`n$(Get-Content -Raw $file)`n$(Get-Content -Raw "$work\errors.txt")" }
}

# Get-Problem audits this computer. Over SSH kyuu runs the same collector.
function Get-Problem($setup) {
    Start-Script (Join-Path $PSScriptRoot '..\collectors\windows_collect.ps1') "$work\host\collector_output.txt"
    Push-Location $work
    try { $raw = & $Kyuu audit --no-llm --json | Out-String } finally { Pop-Location }
    if ($LASTEXITCODE) { throw "kyuu audit: $raw" }
    (ConvertFrom-Json $raw).findings | Where-Object { $_.rule_id -eq $setup.Rule -and $_.asset.id -eq $setup.Asset }
}

# Enter-Commands types commands at the prompt of an administrator.
function Enter-Commands($commands) {
    foreach ($c in $commands) {
        Set-Content -Encoding UTF8 "$work\typed.ps1" $c
        Start-Script "$work\typed.ps1" "$work\typed.txt"
    }
}

function Get-Undo { Get-ScheduledTask | Where-Object TaskName -like 'kyuu-undo-*' }

function Test-Setup($setup) {
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block
    & $setup.Make
    $start = & $setup.State
    $found = @(Get-Problem $setup)
    Assert 'kyuu audit reports the problem' ($found.Count -eq 1)
    $plan = $found[0].remediation
    Write-Host (@($plan.commands) + @($plan.confirm) + @('# undo') + @($plan.undo) | Out-String)
    Assert 'the plan has commands' $plan.commands
    Assert 'the plan waits for a confirmation' ([bool]$plan.confirm -eq [bool]$setup.Guarded)
    if ($setup.Attack) { Assert 'the problem can be used' (& $setup.Attack) }

    Enter-Commands $plan.commands
    if ($plan.confirm) {
        Assert 'the change will undo itself' (@(Get-Undo).Count -eq 1)
        Enter-Commands $plan.confirm
        Assert 'a confirmed change stays' (-not (Get-Undo))
    }
    $fixed = & $setup.State
    Assert 'the audit reports the problem no more' (-not (Get-Problem $setup))
    if ($setup.Attack) { Assert 'the problem cannot be used' (-not (& $setup.Attack)) }
    if ($setup.Works) { & $setup.Works }

    Enter-Commands $plan.commands
    Enter-Commands $plan.confirm
    Assert 'the second time changes nothing' ((& $setup.State) -eq $fixed)
    Enter-Commands $plan.undo
    Assert 'the undo brings back the start' ((& $setup.State) -eq $start)

    if ($plan.confirm) {
        Enter-Commands $plan.commands
        if (-not $setup.Patient) { Get-Undo | Start-ScheduledTask }
        $until = (Get-Date).AddMinutes(13)
        while (Get-Undo) {
            Assert 'the change undoes itself in time' ((Get-Date) -lt $until)
            Start-Sleep 5
        }
        Assert 'the change undoes itself when nobody confirms it' ((& $setup.State) -eq $start)
    }
}

# ---------------------------------------------------------------------------
# Setups
# ---------------------------------------------------------------------------

$terminal = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
function Enable-RemoteDesktop($nla) {
    Set-ItemProperty $terminal fDenyTSConnections 0
    Set-ItemProperty "$terminal\WinStations\RDP-Tcp" UserAuthentication $nla
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' | Enable-NetFirewallRule # the name of the group depends on the language
    Start-Service TermService
}

function Enable-SSH {
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { $null = Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' }
    Start-Service sshd
    Open-Port 22
}

function Open-Port($port) {
    if (-not (Get-NetFirewallRule -Name "fixlab-$port" -ErrorAction SilentlyContinue)) {
        $null = New-NetFirewallRule -Name "fixlab-$port" -DisplayName "fixlab-$port" -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow
    }
}

# Connect-Port fails unless something answers on this computer.
function Connect-Port($port) { (New-Object Net.Sockets.TcpClient '127.0.0.1', $port).Close() }

function Get-Firewall {
    (Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | ConvertTo-Json) +
    (Get-NetFirewallRule -Name 'kyuu-*' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object Name, Action, Enabled | ConvertTo-Json)
}

# New-Program compiles a program in C#.
function New-Program($file, $class) {
    $null = New-Item -ItemType Directory -Force (Split-Path $file)
    Add-Type -OutputAssembly $file -OutputType ConsoleApplication -TypeDefinition $class -ReferencedAssemblies 'System.ServiceProcess'
}

# New-LabService makes a service of LocalSystem. Its command line is the one that an installer wrote.
function New-LabService($name, $file, $commandLine) {
    New-Program $file 'class Agent : System.ServiceProcess.ServiceBase { static void Main() { Run(new Agent()); } }'
    $null = New-Service -Name $name -BinaryPathName $commandLine -StartupType Automatic
    Start-Service $name
}

$word = [guid]::NewGuid().ToString() + 'aA'
$visitor = New-Object Management.Automation.PSCredential 'visitor', (ConvertTo-SecureString $word -AsPlainText -Force)
$null = New-LocalUser $visitor.UserName -Password $visitor.Password
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $visitor.UserName

# Test-Visitor says whether an ordinary account can write a file.
function Test-Visitor($file) {
    Start-Process cmd.exe -Credential $visitor -WorkingDirectory 'C:\' -WindowStyle Hidden -Wait -ArgumentList "/c echo x > `"$file`""
    $written = Test-Path $file
    if ($written) { Remove-Item $file }
    $written
}

$setups = @(
    @{
        Name = 'ZT-02/close-port: a database that everybody can reach'; Rule = 'zt02.public_database'; Asset = 'win:tcp:6379'
        Make = {
            New-Program "$work\redis-server.exe" 'class Redis { static void Main() { var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Any, 6379); l.Start(); while (true) l.AcceptTcpClient().Close(); } }'
            Start-Process "$work\redis-server.exe" -WindowStyle Hidden
            Open-Port 6379
        }
        State = { Get-Firewall }; Works = { Connect-Port 6379 }
    },
    @{
        Name = 'ZT-02/close-port: Remote Desktop, and SSH as another way in'; Rule = 'zt02.public_rdp'; Asset = 'win:tcp:3389'; Guarded = $true
        Make = { Enable-RemoteDesktop 1; Enable-SSH }
        State = { Get-Firewall }; Works = { Connect-Port 3389; Connect-Port 22 }
    },
    @{
        Name = 'WIN-02/enable-firewall-profile: the firewall is off'; Rule = 'zt02.windows_firewall_disabled'; Asset = 'win:firewall'; Guarded = $true
        Make = { Set-NetFirewallProfile -Profile Private, Public -Enabled False }
        State = { Get-Firewall }
    },
    @{
        Name = 'WIN-05/require-rdp-nla: a sign-in without a password before the desktop'; Rule = 'zt05.windows_rdp_without_nla'; Asset = 'win:rdp'; Guarded = $true; Patient = $true
        Make = { Enable-RemoteDesktop 0 }
        State = { Get-ItemProperty "$terminal\WinStations\RDP-Tcp" | Select-Object UserAuthentication, SecurityLayer | ConvertTo-Json }; Works = { Connect-Port 3389 }
    },
    @{
        Name = 'WIN-06/disable-smb1: file sharing with SMB 1'; Rule = 'zt05.windows_smb1_enabled'; Asset = 'win:smb1'
        Missing = { (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State -ne 'Enabled' } # installing it takes a restart
        Make = { Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force }
        State = { (Get-SmbServerConfiguration).EnableSMB1Protocol }
    },
    @{
        Name = 'WIN-07/enable-defender-realtime: the virus scanner is off'; Rule = 'zt06.windows_defender_realtime_off'; Asset = 'win:defender'
        Make = { Set-MpPreference -DisableRealtimeMonitoring $true; Start-Sleep 10 }
        State = { (Get-MpPreference).DisableRealtimeMonitoring }; Works = { Start-Sleep 10; Assert 'the scanner runs' (Get-MpComputerStatus).RealTimeProtectionEnabled }
    },
    @{
        Name = 'WIN-08/restrict-autostart-acl: everybody can change the program of a service'; Rule = 'zt06.windows_user_writable_autostart'; Asset = 'win:service:fixlabfolder'
        Make = {
            New-LabService 'FixLabFolder' 'C:\Program Files\Fix Lab\Folder\agent.exe' '"C:\Program Files\Fix Lab\Folder\agent.exe"'
            $null = icacls 'C:\Program Files\Fix Lab\Folder' /grant '*S-1-5-32-545:(OI)(CI)(M)' /T
        }
        State = { icacls 'C:\Program Files\Fix Lab\Folder' /T | Out-String }; Attack = { Test-Visitor 'C:\Program Files\Fix Lab\Folder\visitor.dll' }; Works = { Restart-Service FixLabFolder }
    },
    @{
        Name = 'WIN-08/restrict-autostart-acl: a path with a space and no quotation marks'; Rule = 'zt06.windows_user_writable_autostart'; Asset = 'win:service:fixlabpath'
        Make = {
            New-LabService 'FixLabPath' 'C:\fixlab\My Agent\agent.exe' 'C:\fixlab\My Agent\agent.exe'
            $null = icacls 'C:\fixlab' /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-545:(RX,WD)'
        }
        State = { (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\FixLabPath').GetValue('ImagePath') }; Works = { Restart-Service FixLabPath }
    }
)

$failed = 0
$summary = "| Fix | $((Get-CimInstance Win32_OperatingSystem).Caption) |`n| --- | --- |`n"
foreach ($setup in $setups) {
    Write-Host "=== $($setup.Name)"
    try {
        if ($setup.Missing -and (& $setup.Missing)) { $outcome = 'n/a, this system comes without it' } else { Test-Setup $setup; $outcome = 'pass' }
    } catch { $failed++; $outcome = 'fail'; Write-Host ($_ | Out-String) }
    Write-Host "--- $outcome"
    $summary += "| $($setup.Name) | $outcome |`n"
}
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Encoding UTF8 $env:GITHUB_STEP_SUMMARY $summary }
exit $failed
