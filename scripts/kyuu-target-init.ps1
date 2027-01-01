<#
.SYNOPSIS
Sets up the KYUU read-only audit account on a Windows host running OpenSSH Server.

.DESCRIPTION
Creates the local user kyuu-ro with a random password that is never shown, writes the
KYUU public key to %ProgramData%\KYUU\authorized_keys and adds a "Match User kyuu-ro"
block to %ProgramData%\ssh\sshd_config (checked with sshd -t; the original is kept as
sshd_config.kyuu-backup). Running it again replaces the previous KYUU settings.
Run in an elevated PowerShell. -WhatIf lists the changes without making them.

.PARAMETER Access
Standard: kyuu-ro is a regular user. Collection is partial: owners and paths of other
users' processes, credential files in other profiles, scheduled tasks hidden from
non-administrators, SMB server configuration, WinRM service settings, Defender
exclusions and some file ACLs.
Administrator: kyuu-ro is a member of Administrators. Collection is complete; the key
carries administrator rights on this host.

.PARAMETER Transport
Stream: KYUU sends the collector over stdin on each run. Nothing else is installed; the
key can run any command as kyuu-ro.
ForceCommand: sshd runs only the collector installed in %ProgramData%\KYUU, whatever the
client sends. Run this script again after a KYUU update to refresh the collector.

.PARAMETER PublicKey
The KYUU SSH public key, one line (ssh-ed25519 AAAA... comment).

.PARAMETER AllowFrom
Optional from="..." pattern list for the key, e.g. 100.64.0.0/10,192.0.2.10.

.PARAMETER CollectorPath
kyuu-windows-collect.ps1 to install for ForceCommand. Default: next to this script.

.EXAMPLE
powershell.exe -ExecutionPolicy Bypass -File .\kyuu-target-init.ps1 -Access Standard -Transport ForceCommand -PublicKey "ssh-ed25519 AAAA... kyuu"

.NOTES
SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Standard', 'Administrator')]
    [string]$Access,

    [Parameter(Mandatory = $true)]
    [ValidateSet('Stream', 'ForceCommand')]
    [string]$Transport,

    [Parameter(Mandatory = $true)]
    [string]$PublicKey,

    [string]$AllowFrom = '',

    [string]$CollectorPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($PSVersionTable['PSEdition'] -ne 'Desktop') {
    throw 'Run this script with Windows PowerShell 5.1 (powershell.exe).'
}
if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -eq 2) {
    throw 'Domain controllers are not supported.'
}

$UserName = 'kyuu-ro'
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$KyuuDir = Join-Path $env:ProgramData 'KYUU'
$KeysFile = Join-Path $KyuuDir 'authorized_keys'
$CollectorDest = Join-Path $KyuuDir 'kyuu-windows-collect.ps1'
$SshDir = Join-Path $env:ProgramData 'ssh'
$SshdConfig = Join-Path $SshDir 'sshd_config'
$RestartDelaySeconds = 10
$Utf8 = New-Object System.Text.UTF8Encoding($false)

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

$key = $PublicKey.Trim()
$keyRe = '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( [\x20-\x7E]*)?\z'
if ($key -cnotmatch $keyRe) {
    throw '-PublicKey must be a single OpenSSH public key line, e.g. "ssh-ed25519 AAAA... comment".'
}
$AllowFrom = $AllowFrom.Trim()
if ($AllowFrom -ne '' -and $AllowFrom -cnotmatch '^[0-9A-Za-z.:/*?!,_-]{1,512}\z') {
    throw '-AllowFrom must be a comma-separated list of addresses, CIDR ranges or host patterns.'
}

$principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator) -and -not $WhatIfPreference) {
    throw 'Run this script in an elevated PowerShell, or add -WhatIf.'
}

$sshdService = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
if ($null -eq $sshdService) {
    throw 'OpenSSH Server is not installed (service sshd not found).'
}
$sshdExe = ''
$servicePath = [string]$sshdService.PathName
if ($servicePath -match '^\s*"([^"]+)"') {
    $sshdExe = $Matches[1]
} elseif ($servicePath -match '^\s*(.+?\.exe)') {
    $sshdExe = $Matches[1]
}
if ($sshdExe -eq '' -or -not (Test-Path -LiteralPath $sshdExe -PathType Leaf)) {
    throw ('sshd.exe not found (service path: ' + $servicePath + ').')
}
if (-not (Test-Path -LiteralPath $SshdConfig -PathType Leaf)) {
    throw ('sshd_config not found: ' + $SshdConfig + '. Start the sshd service once to create it.')
}

if ($Transport -eq 'ForceCommand') {
    if ($CollectorPath -eq '') {
        if ([string]::IsNullOrEmpty($PSScriptRoot)) {
            throw 'Pass -CollectorPath with the path of kyuu-windows-collect.ps1.'
        }
        $CollectorPath = Join-Path $PSScriptRoot 'kyuu-windows-collect.ps1'
    }
    if (-not (Test-Path -LiteralPath $CollectorPath -PathType Leaf)) {
        throw ('Collector not found: ' + $CollectorPath)
    }
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function New-KyuuPassword {
    $bytes = New-Object byte[] 48
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $secure = New-Object System.Security.SecureString
    foreach ($c in ('Kq7!' + [Convert]::ToBase64String($bytes)).ToCharArray()) { $secure.AppendChar($c) }
    [Array]::Clear($bytes, 0, $bytes.Length)
    $secure.MakeReadOnly()
    return $secure
}

# New-KyuuAcl returns a protected ACL owned by Administrators: SYSTEM and Administrators
# full control, kyuu-ro the given rights.
function New-KyuuAcl {
    param([bool]$Container, [string]$UserSid, [string]$UserRights)
    if ($Container) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($SidAdmins)))
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $grants = @(
        @($SidSystem, [System.Security.AccessControl.FileSystemRights]::FullControl),
        @($SidAdmins, [System.Security.AccessControl.FileSystemRights]::FullControl)
    )
    if ($UserSid -ne '') {
        $grants += , @($UserSid, [System.Security.AccessControl.FileSystemRights]$UserRights)
    }
    foreach ($g in $grants) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($g[0])
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $g[1], $inherit, $none, $allow)))
    }
    return $acl
}

# Get-KyuuSshdConfig returns the sshd_config text with the previous KYUU block removed and a
# "Match User" block for $UserName inserted before the first Match block, or appended.
function Get-KyuuSshdConfig {
    param([string]$Original, [string]$UserName, [string]$Transport, [string]$CollectorDest)
    $BlockBegin = '# BEGIN KYUU kyuu-ro (kyuu-target-init.ps1)'
    $BlockEnd = '# END KYUU kyuu-ro'
    $nl = "`n"
    if ($Original.Contains("`r`n")) { $nl = "`r`n" }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $inBlock = $false
    $afterBlock = $false
    foreach ($line in ($Original -split '\r?\n')) {
        $t = $line.Trim()
        if ($t -ceq $BlockBegin) { $inBlock = $true; continue }
        if ($inBlock) {
            if ($t -ceq $BlockEnd) { $inBlock = $false; $afterBlock = $true }
            continue
        }
        if ($afterBlock) {
            $afterBlock = $false
            if ($t -eq '') { continue }
        }
        $lines.Add($line)
    }
    while ($lines.Count -gt 0 -and $lines[$lines.Count - 1].Trim() -eq '') { $lines.RemoveAt($lines.Count - 1) }

    $block = New-Object 'System.Collections.Generic.List[string]'
    $block.Add($BlockBegin)
    $block.Add('Match User ' + $UserName)
    $block.Add('    AuthorizedKeysFile __PROGRAMDATA__/KYUU/authorized_keys')
    $block.Add('    AuthenticationMethods publickey')
    $block.Add('    PubkeyAuthentication yes')
    $block.Add('    PasswordAuthentication no')
    $block.Add('    AllowTcpForwarding no')
    $block.Add('    AllowAgentForwarding no')
    $block.Add('    X11Forwarding no')
    $block.Add('    PermitTunnel no')
    $block.Add('    PermitTTY no')
    if ($Transport -eq 'ForceCommand') {
        $scriptArg = $CollectorDest
        if ($scriptArg.Contains(' ')) { $scriptArg = '"' + $scriptArg + '"' }
        $block.Add('    ForceCommand powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $scriptArg)
    }
    $block.Add($BlockEnd)

    $firstMatch = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*Match\s') { $firstMatch = $i; break }
        if ($lines[$i] -match '^\s*(AllowUsers|AllowGroups|DenyUsers|DenyGroups)\s') {
            Write-Warning ('sshd_config sets ' + $Matches[1] + '; it also applies to ' + $UserName + '.')
        }
    }
    if ($firstMatch -ge 0) {
        $block.Add('')
        $lines.InsertRange($firstMatch, $block)
    } else {
        if ($lines.Count -gt 0) { $lines.Add('') }
        $lines.AddRange($block)
    }
    return (($lines -join $nl) + $nl)
}

# Register-KyuuSshdRestart restarts sshd from a one-time task that runs as SYSTEM, outside the
# SSH session running this script. The task is deleted once it expires.
function Register-KyuuSshdRestart {
    param([int]$DelaySeconds)
    $at = (Get-Date).AddSeconds($DelaySeconds)
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $exe -Argument '-NoProfile -NonInteractive -Command "Restart-Service -Name sshd"'
    $trigger = New-ScheduledTaskTrigger -Once -At $at
    $trigger.EndBoundary = $at.AddMinutes(5).ToString('s')
    $runAs = New-ScheduledTaskPrincipal -UserId $SidSystem -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DeleteExpiredTaskAfter (New-TimeSpan -Seconds 1) -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    [void](Register-ScheduledTask -TaskName 'KYUU sshd restart' -Action $action -Trigger $trigger -Principal $runAs -Settings $settings -Force)
}

# ---------------------------------------------------------------------------
# 1. Local user
# ---------------------------------------------------------------------------

$user = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
$userExisted = $null -ne $user
if (-not $userExisted) {
    if ($PSCmdlet.ShouldProcess($UserName, 'Create local user with a random password')) {
        $user = New-LocalUser -Name $UserName -Password (New-KyuuPassword) -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -FullName 'KYUU read-only audit' -Description 'KYUU read-only audit over SSH'
    }
} elseif ($PSCmdlet.ShouldProcess($UserName, 'Enable user; password and account never expire')) {
    Set-LocalUser -Name $UserName -PasswordNeverExpires $true -UserMayChangePassword $false -AccountNeverExpires
    Enable-LocalUser -Name $UserName
}
$userSid = ''
if ($null -ne $user) { $userSid = $user.SID.Value }

if ($Access -eq 'Administrator') {
    if ($PSCmdlet.ShouldProcess($UserName, 'Add to the local Administrators group')) {
        try {
            Add-LocalGroupMember -SID $SidAdmins -Member $UserName -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
        }
    }
} elseif ($userExisted) {
    if ($PSCmdlet.ShouldProcess($UserName, 'Remove from the local Administrators group if present')) {
        try {
            Remove-LocalGroupMember -SID $SidAdmins -Member $UserName -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'MemberNotFound*') { throw }
        }
    }
}

# ---------------------------------------------------------------------------
# 2. Key and collector in %ProgramData%\KYUU
# ---------------------------------------------------------------------------

if ($PSCmdlet.ShouldProcess($KyuuDir, 'Create directory; access for SYSTEM, Administrators and ' + $UserName + ' (read)')) {
    if (-not (Test-Path -LiteralPath $KyuuDir -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $KyuuDir)
    }
    Set-Acl -LiteralPath $KyuuDir -AclObject (New-KyuuAcl -Container $true -UserSid $userSid -UserRights 'ReadAndExecute')
}

$keyOptions = 'restrict'
if ($AllowFrom -ne '') { $keyOptions = 'restrict,from="' + $AllowFrom + '"' }
if ($PSCmdlet.ShouldProcess($KeysFile, 'Write the KYUU public key with options ' + $keyOptions)) {
    [System.IO.File]::WriteAllText($KeysFile, $keyOptions + ' ' + $key + "`n", $Utf8)
    Set-Acl -LiteralPath $KeysFile -AclObject (New-KyuuAcl -Container $false -UserSid $userSid -UserRights 'Read')
}

if ($Transport -eq 'ForceCommand') {
    if ($PSCmdlet.ShouldProcess($CollectorDest, 'Install the collector from ' + $CollectorPath)) {
        [System.IO.File]::WriteAllBytes($CollectorDest, [System.IO.File]::ReadAllBytes($CollectorPath))
        Set-Acl -LiteralPath $CollectorDest -AclObject (New-KyuuAcl -Container $false -UserSid $userSid -UserRights 'ReadAndExecute')
    }
} elseif (Test-Path -LiteralPath $CollectorDest -PathType Leaf) {
    if ($PSCmdlet.ShouldProcess($CollectorDest, 'Remove the collector installed for ForceCommand')) {
        Remove-Item -LiteralPath $CollectorDest -Force
    }
}

# ---------------------------------------------------------------------------
# 3. sshd_config: "Match User kyuu-ro" before the first Match block
# ---------------------------------------------------------------------------

$original = [System.IO.File]::ReadAllText($SshdConfig)
$updated = Get-KyuuSshdConfig -Original $original -UserName $UserName -Transport $Transport -CollectorDest $CollectorDest
$sshdRestartQueued = $false

if ($updated -cne $original -and $PSCmdlet.ShouldProcess($SshdConfig, 'Write the Match User ' + $UserName + ' block and restart sshd')) {
    $candidate = $SshdConfig + '.kyuu-new'
    [System.IO.File]::WriteAllText($candidate, $updated, $Utf8)
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $check = & $sshdExe -t -f $candidate 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($code -ne 0) {
            throw ('sshd -t rejected the new configuration: ' + (($check | Out-String).Trim()))
        }
        $backup = $SshdConfig + '.kyuu-backup'
        if (-not (Test-Path -LiteralPath $backup)) {
            [System.IO.File]::WriteAllText($backup, $original, $Utf8)
        }
        [System.IO.File]::WriteAllText($SshdConfig, $updated, $Utf8)
    } finally {
        Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    }
    if ((Get-Service -Name sshd).Status -ne 'Running') {
        Write-Warning 'sshd is not running; the change applies when it starts.'
    } elseif ([string]::IsNullOrEmpty($env:SSH_CONNECTION) -and [string]::IsNullOrEmpty($env:SSH_CLIENT)) {
        Restart-Service -Name sshd
    } else {
        Register-KyuuSshdRestart -DelaySeconds $RestartDelaySeconds
        $sshdRestartQueued = $true
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

Write-Output ''
Write-Output ('KYUU account ' + $UserName + ': access ' + $Access + ', transport ' + $Transport + '.')
$hostKeyPub = Join-Path $SshDir 'ssh_host_ed25519_key.pub'
if (Test-Path -LiteralPath $hostKeyPub -PathType Leaf) {
    try {
        $parts = ([System.IO.File]::ReadAllText($hostKeyPub)).Trim().Split(' ')
        if ($parts.Length -ge 2) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $fp = [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($parts[1]))).TrimEnd('=')
            Write-Output ('Host key: ' + $parts[0] + ' SHA256:' + $fp)
            Write-Output ('known_hosts line: <address> ' + $parts[0] + ' ' + $parts[1])
        }
    } catch {
        Write-Warning ('Could not read ' + $hostKeyPub + '.')
    }
}
Write-Output 'kyuu.yaml target:'
Write-Output ('  - id: ' + $env:COMPUTERNAME.ToLowerInvariant())
Write-Output '    type: ssh'
Write-Output '    host: <address>'
Write-Output ('    ssh_user: ' + $UserName)
Write-Output '    platform: windows'
Write-Output '    private_key_vault_ref: <vault key>'
Write-Output '    known_hosts_path: <known_hosts file>'
if ($sshdRestartQueued) {
    Write-Output ''
    Write-Output ('sshd restarts in ' + $RestartDelaySeconds + ' seconds; reconnect after that.')
}
