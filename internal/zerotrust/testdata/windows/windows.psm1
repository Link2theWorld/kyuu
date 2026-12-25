# Stand-ins for the cmdlets and programs of Windows that the fixes use, with the parameters of Microsoft's reference.
# What they set is kept in files under $env:STATE. $env:REFUSE names one that fails, as a cmdlet of a module does:
# it writes an error and goes on.

function Set-State([string]$Kind, [string]$Name, [string]$Value) {
    $dir = Join-Path $env:STATE $Kind
    [void](New-Item -ItemType Directory -Force -Path $dir)
    [IO.File]::WriteAllText((Join-Path $dir ($Name -replace '[^A-Za-z0-9.-]', '_')), $Value)
}
function Get-State([string]$Kind, [string]$Name) {
    $file = Join-Path (Join-Path $env:STATE $Kind) ($Name -replace '[^A-Za-z0-9.-]', '_')
    if ([IO.File]::Exists($file)) { [IO.File]::ReadAllText($file) }
}
function Remove-State([string]$Kind, [string]$Name) { [IO.File]::Delete((Join-Path (Join-Path $env:STATE $Kind) ($Name -replace '[^A-Za-z0-9.-]', '_'))) }

function New-ScheduledTaskAction { [CmdletBinding()] param([Parameter(Mandatory)][string]$Execute, [string]$Argument) "$Execute $Argument" }
function New-ScheduledTaskTrigger {
    [CmdletBinding()] param([switch]$Once, [DateTime]$At, [switch]$AtStartup)
    if ($AtStartup) { 'startup' } else { 'in ' + [Math]::Round(($At - (Get-Date)).TotalMinutes) }
}
function New-ScheduledTaskSettingsSet { [CmdletBinding()] param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable) 'settings' }
function Register-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName, [object[]]$Action, [object[]]$Trigger, [object]$Settings, [string]$User, [ValidateSet('Limited', 'Highest')][string]$RunLevel, [switch]$Force)
    if ($env:REFUSE -ceq 'Register-ScheduledTask') { Write-Error 'Access is denied.'; return }
    if (-not $Force -and $null -ne (Get-State task $TaskName)) { Write-Error 'Cannot create a file when that file already exists.'; return }
    Set-State task $TaskName "$User|$RunLevel|$($Trigger -join ',')|$Action"
    'the task'
}
function Unregister-ScheduledTask {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([string]$TaskName)
    if ($null -eq (Get-State task $TaskName)) { Write-Error 'No MSFT_ScheduledTask objects found.'; return }
    if ($PSCmdlet.ShouldProcess($TaskName)) { Remove-State task $TaskName }
}
function Set-TaskState([string]$TaskPath, [string]$TaskName, [string]$Value) { Set-State service ($TaskPath + $TaskName) $Value; 'the task' }
function Disable-ScheduledTask { [CmdletBinding()] param([string]$TaskName, [string]$TaskPath) Set-TaskState $TaskPath $TaskName 'Disabled' }
function Enable-ScheduledTask { [CmdletBinding()] param([string]$TaskName, [string]$TaskPath) Set-TaskState $TaskPath $TaskName 'Ready' }

function New-NetFirewallRule {
    [CmdletBinding()] param([string]$Name, [string]$DisplayName, [ValidateSet('Inbound', 'Outbound')][string]$Direction, [string]$Protocol,
        [string[]]$LocalPort, [string[]]$RemoteAddress, [ValidateSet('NotConfigured', 'Allow', 'Block')][string]$Action)
    if ($env:REFUSE -ceq 'New-NetFirewallRule') { Write-Error 'Access is denied.'; return }
    if ($null -ne (Get-State rule $Name)) { Write-Error 'Cannot create a file when that file already exists.'; return }
    Set-State rule $Name "$Direction $Action $Protocol $LocalPort $($RemoteAddress.Count)"
    'the rule'
}
function Remove-NetFirewallRule {
    [CmdletBinding()] param([string]$Name)
    if ($null -eq (Get-State rule $Name)) { Write-Error 'No MSFT_NetFirewallRule objects found.'; return }
    Remove-State rule $Name
}
function Set-NetFirewallProfile {
    [CmdletBinding()] param([string[]]$Profile, [ValidateSet('False', 'True', 'NotConfigured')][string]$Enabled, [ValidateSet('NotConfigured', 'Allow', 'Block')][string]$DefaultInboundAction)
    foreach ($p in $Profile) {
        if ($Enabled) { Set-State profile $p $Enabled }
        if ($DefaultInboundAction) { Set-State inbound $p $DefaultInboundAction }
    }
}
function Set-SmbServerConfiguration { [CmdletBinding()] param([bool]$EnableSMB1Protocol, [switch]$Force) Set-State value smb1 $EnableSMB1Protocol }
function Set-MpPreference { [CmdletBinding()] param([bool]$DisableRealtimeMonitoring) Set-State value realtime (-not $DisableRealtimeMonitoring) }
function Set-Service { [CmdletBinding()] param([string]$Name, [ValidateSet('Automatic', 'Manual', 'Disabled')][string]$StartupType) Set-State service $Name $StartupType }

# The registry, which PowerShell has only on Windows.
function Set-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name, [ValidateSet('DWord', 'ExpandString')][string]$Type, $Value) Set-State ('registry' + ($LiteralPath -replace '[^A-Za-z0-9]', '_')) $Name $Value }
function Get-Item {
    [CmdletBinding()] param([string]$LiteralPath)
    $key = 'registry' + ($LiteralPath -replace '[^A-Za-z0-9]', '_')
    New-Object PSObject | Add-Member -PassThru -MemberType ScriptMethod -Name GetValue -Value ({ param($Name, $Default, $Options) Get-State $key $Name }.GetNewClosure())
}

# Of icacls: the permissions of a folder are one line of text here.
function icacls {
    $global:LASTEXITCODE = 0
    $target = [string]$args[0]
    if ($env:REFUSE -ceq 'icacls') { 'Access is denied.'; $global:LASTEXITCODE = 5; return }
    switch -CaseSensitive ($args[1]) {
        '/save' { [IO.File]::WriteAllText(($args[2] -replace '\\', '/'), (Get-State folder $target)) }
        '/restore' { Set-State folder ($target + 'agent') ([IO.File]::ReadAllText(($args[2] -replace '\\', '/'))) }
        '/inheritance:d' { Set-State folder $target ((Get-State folder $target) + ' own') }
        default { Set-State folder $target ((Get-State folder $target) + ' ' + (($args | Select-Object -Skip 1) -join ' ')) }
    }
}

Export-ModuleMember -Function *
