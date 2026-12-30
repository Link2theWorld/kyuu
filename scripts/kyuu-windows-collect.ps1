<#
KYUU read-only Windows collector, output format kyuu-windows/1.

Prints ===KYUU_META===, ===KYUU_SECTION:<name>=== and ===KYUU_END=== blocks to stdout.
Each record is one line of "|"-separated fields. Field bytes outside printable ASCII,
"%" and "|" are percent-encoded (UTF-8), so no collected value can span lines.

The collector reads only. It writes no files and changes no settings. Credential files
are reported as key names, line numbers and truncated SHA-256 fingerprints computed here;
values never leave this host.

  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File kyuu-windows-collect.ps1
  pwsh -NoProfile -NonInteractive -File kyuu-windows-collect.ps1 -FixtureRoot <dir>

Windows PowerShell 5.1 compatible. Keep the credential analyzer in sync with
internal/secrets/credfile (analyze.go, discover.go, windows.go).
#>
[CmdletBinding()]
param(
    [string]$FixtureRoot = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
if ([System.IO.Path]::DirectorySeparatorChar -eq [char]92) { $env:PSModuleAnalysisCachePath = 'nul' }

$script:Fixture = ($FixtureRoot -ne '')
$script:Root = $FixtureRoot
$script:Buf = New-Object System.Text.StringBuilder
$script:SectionState = 'ok'
$script:SectionDetail = ''
$script:Latin1 = [System.Text.Encoding]::GetEncoding(28591)
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Sha = [System.Security.Cryptography.SHA256]::Create()
$script:SpaceTab = [char[]]@([char]32, [char]9)
$script:Elevated = $false
$script:ComputerName = ''
$script:MachineSid = ''
$script:AclPaths = New-Object 'System.Collections.Generic.List[string]'
$script:AclSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:AclDropped = $false
$script:CommandUnchecked = $false
$script:SidCache = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)

$script:MaxParseBytes = 4194304
$script:MaxEntriesPerFile = 64
$script:MaxKeyNameLen = 160
$script:MaxComponentLen = 64
$script:MaxFiles = 256
$script:MaxHomes = 256
$script:MaxRecords = 4000
$script:MaxAclPaths = 2000

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

function Add-KyuuLine {
    param([string]$Line)
    [void]$script:Buf.Append($Line)
    [void]$script:Buf.Append([char]10)
}

function Send-KyuuOutput {
    if ($script:Buf.Length -gt 0) {
        [Console]::Out.Write($script:Buf.ToString())
        [Console]::Out.Flush()
        [void]$script:Buf.Clear()
    }
}

function ConvertTo-KyuuField {
    param([AllowNull()][object]$Value, [int]$Max = 1024)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    if ([regex]::IsMatch($s, '^[\x21-\x24\x26-\x7B\x7D\x7E]*\z')) { return $s }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $script:Utf8.GetBytes($s)) {
        if ($b -ge 0x21 -and $b -le 0x7E -and $b -ne 0x25 -and $b -ne 0x7C) {
            [void]$sb.Append([char]$b)
        } else {
            [void]$sb.Append('%')
            [void]$sb.Append(([int]$b).ToString('X2'))
        }
    }
    return $sb.ToString()
}

function Write-KyuuRecord {
    param([string]$Tag, [object[]]$Fields)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $parts.Add($Tag)
    if ($null -ne $Fields) {
        foreach ($f in $Fields) { $parts.Add((ConvertTo-KyuuField $f)) }
    }
    Add-KyuuLine ([string]::Join('|', $parts.ToArray()))
}

function Write-KyuuMetaPair {
    param([string]$Key, [AllowNull()][object]$Value)
    Add-KyuuLine ($Key + '=' + (ConvertTo-KyuuField $Value))
}

function Join-KyuuList {
    param([object[]]$Items)
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $Items) {
        foreach ($i in $Items) {
            if ($null -eq $i) { continue }
            $s = ([string]$i).Replace(';', ',')
            if ($s.Length -gt 0) { $out.Add($s) }
        }
    }
    return [string]::Join(';', $out.ToArray())
}

function Format-KyuuTime {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    try {
        $d = [DateTime]$Value
        if ($d.Year -lt 1971) { return '' }
        return $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    } catch {
        return ''
    }
}

function Format-KyuuBool {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [string]$Value
}

function Get-KyuuErrorKind {
    param($Err)
    $e = $Err.Exception
    if ($null -eq $e) { return 'error' }
    # A .NET method called from PowerShell reports its exception wrapped.
    if ($e -is [System.Management.Automation.MethodInvocationException] -and $null -ne $e.InnerException) { $e = $e.InnerException }
    if ($e -is [System.UnauthorizedAccessException]) { return 'denied' }
    if ($e.HResult -eq -2147024891) { return 'denied' }
    if ($null -ne $Err.CategoryInfo) {
        $cat = [string]$Err.CategoryInfo.Category
        if ($cat -ceq 'PermissionDenied') { return 'denied' }
        if ($cat -ceq 'ObjectNotFound') { return 'unavailable' }
    }
    if ($e.GetType().FullName -ceq 'Microsoft.Management.Infrastructure.CimException') {
        if ([string]$e.NativeErrorCode -ceq 'AccessDenied') { return 'denied' }
        if ([string]$e.NativeErrorCode -ceq 'InvalidNamespace' -or [string]$e.NativeErrorCode -ceq 'InvalidClass') { return 'unavailable' }
    }
    if ($e -is [System.Management.Automation.CommandNotFoundException]) { return 'unavailable' }
    return 'error'
}

function Set-KyuuPartial {
    param([string]$Detail)
    if ($script:SectionState -ceq 'ok') { $script:SectionState = 'partial' }
    if ($script:SectionDetail.Length -eq 0) {
        $script:SectionDetail = $Detail
    } elseif ($script:SectionDetail.Length -lt 200 -and -not $script:SectionDetail.Contains($Detail)) {
        $script:SectionDetail = $script:SectionDetail + ';' + $Detail
    }
}

function Add-KyuuAclPath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or $script:AclSeen.Contains($Path)) { return }
    # win_acl reports itself truncated when paths are left out.
    if ($script:AclPaths.Count -ge $script:MaxAclPaths) { $script:AclDropped = $true; return }
    [void]$script:AclSeen.Add($Path)
    $script:AclPaths.Add($Path)
}

function Invoke-KyuuSection {
    param([string]$Name, [scriptblock]$Body)
    Add-KyuuLine ('===KYUU_SECTION:' + $Name + '===')
    $script:SectionState = 'ok'
    $script:SectionDetail = ''
    try {
        if ($script:Fixture -and $Name -cne 'win_credential_files') {
            Write-KyuuFixtureSection $Name
        } else {
            & $Body
        }
    } catch {
        $script:SectionState = Get-KyuuErrorKind $_
        $script:SectionDetail = $_.Exception.GetType().Name
    }
    Write-KyuuRecord 'status' @($script:SectionState, $script:SectionDetail)
    Send-KyuuOutput
}

# ---------------------------------------------------------------------------
# Fixture mode: <root>\kyuu-fixture\<section>.tsv holds one record per line, fields
# separated by tabs, tag first. Blank lines and lines starting with "#" are skipped; a
# "status" record sets the section status. meta.tsv holds key<TAB>value lines.
# ---------------------------------------------------------------------------

$script:TokenRe = New-Object System.Text.RegularExpressions.Regex('^[a-z][a-z0-9_]{0,47}\z')

function Read-KyuuFixtureRecords {
    param([string]$Name)
    $p = Join-Path (Join-Path $script:Root 'kyuu-fixture') ($Name + '.tsv')
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($line in [System.IO.File]::ReadAllText($p, $script:Utf8).Split([char]10)) {
        $l = $line.TrimEnd([char]13)
        if ($l.Length -eq 0 -or $l.StartsWith('#', [System.StringComparison]::Ordinal)) { continue }
        $out.Add($l.Split([char]9))
    }
    return ,$out.ToArray()
}

function Write-KyuuFixtureSection {
    param([string]$Name)
    $records = Read-KyuuFixtureRecords $Name
    if ($null -eq $records) {
        $script:SectionState = 'unavailable'
        $script:SectionDetail = 'fixture'
        return
    }
    foreach ($arr in $records) {
        $tag = [string]$arr[0]
        if (-not $script:TokenRe.IsMatch($tag)) { continue }
        $fields = New-Object 'System.Collections.Generic.List[object]'
        for ($i = 1; $i -lt $arr.Count; $i++) { $fields.Add($arr[$i]) }
        # Trailing empty fields are dropped, so trimming trailing tabs leaves a record unchanged.
        while ($fields.Count -gt 0 -and ([string]$fields[$fields.Count - 1]).Length -eq 0) { $fields.RemoveAt($fields.Count - 1) }
        if ($tag -ceq 'status') {
            if ($fields.Count -ge 1 -and $script:TokenRe.IsMatch([string]$fields[0])) {
                $script:SectionState = [string]$fields[0]
                if ($fields.Count -ge 2) { $script:SectionDetail = [string]$fields[1] }
            }
            continue
        }
        Write-KyuuRecord $tag $fields.ToArray()
    }
}

# ---------------------------------------------------------------------------
# Accounts and paths
# ---------------------------------------------------------------------------

function Resolve-KyuuAccountSid {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    $n = $Name.Trim()
    if ($n.Length -eq 0) { return '' }
    if ($script:SidCache.ContainsKey($n)) { return $script:SidCache[$n] }
    $lower = $n.ToLowerInvariant()
    $sid = ''
    if ($lower -ceq 'localsystem' -or $lower -ceq 'system' -or $lower -ceq 'nt authority\system') {
        $sid = 'S-1-5-18'
    } elseif ($lower -ceq 'localservice' -or $lower -ceq 'nt authority\localservice' -or $lower -ceq 'nt authority\local service') {
        $sid = 'S-1-5-19'
    } elseif ($lower -ceq 'networkservice' -or $lower -ceq 'nt authority\networkservice' -or $lower -ceq 'nt authority\network service') {
        $sid = 'S-1-5-20'
    } elseif ($lower.StartsWith('s-1-', [System.StringComparison]::Ordinal)) {
        $sid = $n.ToUpperInvariant()
    } else {
        $acct = $n
        if ($acct.StartsWith('.\', [System.StringComparison]::Ordinal)) { $acct = $script:ComputerName + '\' + $acct.Substring(2) }
        try {
            $sid = ([System.Security.Principal.NTAccount]::new($acct)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            $sid = ''
        }
    }
    $script:SidCache[$n] = $sid
    return $sid
}

function Resolve-KyuuSidName {
    param([string]$Sid)
    if ([string]::IsNullOrEmpty($Sid)) { return '' }
    try {
        return ([System.Security.Principal.SecurityIdentifier]::new($Sid)).Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        return ''
    }
}

function Expand-KyuuPath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim())
    if ($p.StartsWith('\??\', [System.StringComparison]::Ordinal)) { $p = $p.Substring(4) }
    if ($p.StartsWith('\SystemRoot\', [System.StringComparison]::OrdinalIgnoreCase)) { $p = $env:SystemRoot + $p.Substring(11) }
    return $p
}

function Get-KyuuFileAttributes {
    param([string]$Path)
    return [System.IO.File]::GetAttributes($Path)
}

# Get-KyuuPathFailure returns why Get-KyuuFileAttributes failed: 'missing' for a path that does
# not exist or cannot be opened as written (invalid characters, too long), otherwise 'denied' or
# 'error'.
function Get-KyuuPathFailure {
    param($Err)
    $e = $Err.Exception
    if ($e -is [System.Management.Automation.MethodInvocationException] -and $null -ne $e.InnerException) { $e = $e.InnerException }
    foreach ($t in @([System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException], [System.IO.DriveNotFoundException], [System.IO.PathTooLongException], [System.ArgumentException], [System.NotSupportedException])) {
        if ($e -is $t) { return 'missing' }
    }
    # ERROR_INVALID_NAME and ERROR_BAD_PATHNAME, as .NET on Windows reports invalid characters.
    if ($e.HResult -eq -2147024773 -or $e.HResult -eq -2147024735) { return 'missing' }
    return (Get-KyuuErrorKind $Err)
}

# Get-KyuuPathKind returns 'file', 'dir' or 'missing', or why the path could not be checked
# ('denied', 'error'), which File.Exists and Directory.Exists report as missing.
function Get-KyuuPathKind {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return 'missing' }
    try {
        $attr = Get-KyuuFileAttributes $Path
    } catch {
        return (Get-KyuuPathFailure $_)
    }
    if (([int]$attr -band [int][System.IO.FileAttributes]::Directory) -ne 0) { return 'dir' }
    return 'file'
}

# Test-KyuuPath reports whether Path exists as Kind ('file' or 'dir'). A path that could not be
# checked makes the section partial.
function Test-KyuuPath {
    param([string]$Path, [string]$Kind)
    $k = Get-KyuuPathKind $Path
    if ($k -ceq $Kind) { return $true }
    if ($k -cne 'missing' -and $k -cne 'file' -and $k -cne 'dir') { Set-KyuuPartial $k }
    return $false
}

# Test-KyuuFile checks the files that services and tasks run: $true for an existing file, $false
# for a missing one or a directory, $null when the path could not be checked. win_acl reports
# unchecked paths ('unchecked'); the calling section stays complete.
function Test-KyuuFile {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    $k = Get-KyuuPathKind $Path
    if ($k -ceq 'file') { return $true }
    if ($k -ceq 'missing' -or $k -ceq 'dir') { return $false }
    $script:CommandUnchecked = $true
    return $null
}

function Find-KyuuOnPath {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Contains('\') -or $Name.Contains('/')) { return '' }
    $leaf = $Name
    if (-not $leaf.Contains('.')) { $leaf = $leaf + '.exe' }
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $dirs.Add([Environment]::SystemDirectory)
    $dirs.Add($env:SystemRoot)
    foreach ($d in ([string]$env:Path).Split(';')) { if ($d.Length -gt 0) { $dirs.Add($d) } }
    foreach ($d in $dirs) {
        try {
            $cand = [System.IO.Path]::Combine($d, $leaf)
            if (Test-KyuuFile $cand) { return $cand }
        } catch { }
    }
    return ''
}

# Resolve-KyuuCommand returns @(exe, quoted, exists, args, plantDirs) for a service PathName or
# a task action. Unquoted paths with spaces are resolved like CreateProcess: the first prefix
# that names an existing file wins; directories of the earlier prefixes are plant locations.
function Resolve-KyuuCommand {
    param([string]$Command, [string]$Arguments)
    $s = Expand-KyuuPath $Command
    $exe = ''
    $quoted = $false
    $rest = ''
    $plant = New-Object 'System.Collections.Generic.List[string]'
    if ($s.StartsWith('"', [System.StringComparison]::Ordinal)) {
        $quoted = $true
        $end = $s.IndexOf('"', 1)
        if ($end -lt 0) { $exe = $s.Substring(1); $rest = '' } else { $exe = $s.Substring(1, $end - 1); $rest = $s.Substring($end + 1).Trim() }
    } elseif ($s.IndexOf(' ') -lt 0) {
        $exe = $s
    } else {
        $parts = $s.Split(' ')
        $found = -1
        for ($k = 1; $k -le $parts.Count; $k++) {
            $cand = [string]::Join(' ', $parts, 0, $k)
            if ((Test-KyuuFile $cand) -or (Test-KyuuFile ($cand + '.exe'))) { $found = $k; break }
        }
        if ($found -lt 0) {
            $idx = $s.IndexOf('.exe', [System.StringComparison]::OrdinalIgnoreCase)
            if ($idx -gt 0) { $exe = $s.Substring(0, $idx + 4); $rest = $s.Substring($idx + 4).Trim() } else { $exe = $parts[0]; $rest = $s.Substring($parts[0].Length).Trim() }
        } else {
            $exe = [string]::Join(' ', $parts, 0, $found)
            if ($found -lt $parts.Count) { $rest = [string]::Join(' ', $parts, $found, $parts.Count - $found) }
            for ($k = 1; $k -lt $found; $k++) {
                $cand = [string]::Join(' ', $parts, 0, $k)
                try {
                    $dir = [System.IO.Path]::GetDirectoryName($cand)
                    if (-not [string]::IsNullOrEmpty($dir)) { $plant.Add($dir) }
                } catch { }
            }
        }
    }
    if (-not [string]::IsNullOrEmpty($Arguments)) {
        if ($rest.Length -gt 0) { $rest = $rest + ' ' + $Arguments } else { $rest = $Arguments }
    }
    if ($exe.Length -gt 0 -and -not ($exe.Contains('\') -or $exe.Contains('/'))) {
        $onPath = Find-KyuuOnPath $exe
        if ($onPath.Length -gt 0) { $exe = $onPath }
    }
    $exists = Test-KyuuFile $exe
    if (-not $exists -and $exe.Length -gt 0 -and -not $exe.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
        if (Test-KyuuFile ($exe + '.exe')) { $exe = $exe + '.exe'; $exists = $true }
    }
    return ,@($exe, $quoted, $exists, $rest, $plant.ToArray())
}

$script:Interpreters = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($x in @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'python.exe', 'pythonw.exe', 'py.exe', 'node.exe', 'java.exe', 'javaw.exe', 'bash.exe', 'wsl.exe')) { [void]$script:Interpreters.Add($x) }
$script:PayloadExt = @('.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.py', '.dll', '.jar', '.sh')

# Get-KyuuPayload returns the script or library an interpreter runs, or ''.
function Get-KyuuPayload {
    param([string]$Exe, [string]$Arguments)
    if ([string]::IsNullOrEmpty($Exe) -or [string]::IsNullOrEmpty($Arguments)) { return '' }
    if (-not $script:Interpreters.Contains([System.IO.Path]::GetFileName($Exe))) { return '' }
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    $cur = New-Object System.Text.StringBuilder
    $inQ = $false
    foreach ($ch in $Arguments.ToCharArray()) {
        if ($ch -eq [char]34) { $inQ = -not $inQ; continue }
        if (($ch -eq [char]32 -or $ch -eq [char]9) -and -not $inQ) {
            if ($cur.Length -gt 0) { $tokens.Add($cur.ToString()); [void]$cur.Clear() }
            continue
        }
        [void]$cur.Append($ch)
    }
    if ($cur.Length -gt 0) { $tokens.Add($cur.ToString()) }
    foreach ($t in $tokens) {
        $c = $t
        $comma = $c.IndexOf(',')
        if ($comma -gt 0) { $c = $c.Substring(0, $comma) }
        foreach ($ext in $script:PayloadExt) {
            if ($c.EndsWith($ext, [System.StringComparison]::OrdinalIgnoreCase)) {
                $p = Expand-KyuuPath $c
                if ($p.Length -ge 3 -and ($p[1] -eq [char]58 -or $p.StartsWith('\\', [System.StringComparison]::Ordinal))) { return $p }
                return ''
            }
        }
    }
    return ''
}

function Register-KyuuExecutable {
    param([string]$Exe, [string]$Payload, [string[]]$Plant)
    foreach ($p in @($Exe, $Payload)) {
        if ([string]::IsNullOrEmpty($p)) { continue }
        Add-KyuuAclPath $p
        try {
            $dir = [System.IO.Path]::GetDirectoryName($p)
            if (-not [string]::IsNullOrEmpty($dir)) { Add-KyuuAclPath $dir }
        } catch { }
    }
    if ($null -ne $Plant) { foreach ($d in $Plant) { Add-KyuuAclPath $d } }
}

function Format-KyuuAcl {
    param($Acl)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in $Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }
        $t = 'A'
        if ([string]$r.AccessControlType -ceq 'Deny') { $t = 'D' }
        $mask = '{0:X8}' -f ([int]$r.FileSystemRights)
        $parts.Add($t + ',' + $r.IdentityReference.Value + ',' + $mask)
    }
    return [string]::Join(';', $parts.ToArray())
}

# Get-KyuuAclFields returns @(owner sid, aces, state) for a file or directory.
function Get-KyuuAclFields {
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = ''
        try { $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { $owner = '' }
        return ,@($owner, (Format-KyuuAcl $acl), 'ok')
    } catch {
        $kind = Get-KyuuErrorKind $_
        return ,@('', '', $kind)
    }
}

# ---------------------------------------------------------------------------
# META
# ---------------------------------------------------------------------------

function Write-KyuuMeta {
    Add-KyuuLine '===KYUU_META==='
    if ($script:Fixture) {
        Write-KyuuMetaPair 'format' 'kyuu-windows/1'
        Write-KyuuMetaPair 'mode' 'fixture'
        $records = Read-KyuuFixtureRecords 'meta'
        if ($null -ne $records) {
            foreach ($arr in $records) {
                if ($arr.Count -lt 2) { continue }
                $key = [string]$arr[0]
                if ($key -ceq 'format' -or $key -ceq 'mode' -or -not $script:TokenRe.IsMatch($key)) { continue }
                Write-KyuuMetaPair $key $arr[1]
            }
        }
        Send-KyuuOutput
        return
    }
    $script:ComputerName = [string]$env:COMPUTERNAME
    $identity = $null
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        $script:Elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { $script:Elevated = $false }
    $os = $null
    $cs = $null
    $cv = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { }
    try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch { }
    try { $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop } catch { }
    try {
        $lu = @(Get-LocalUser -ErrorAction Stop)
        if ($lu.Count -gt 0) { $script:MachineSid = $lu[0].SID.AccountDomainSid.Value }
    } catch { }
    if ($script:MachineSid.Length -eq 0 -and $null -ne $identity) {
        try { $script:MachineSid = $identity.User.AccountDomainSid.Value } catch { }
    }
    $build = ''
    $display = ''
    $edition = ''
    $product = ''
    if ($null -ne $cv) {
        $build = [string]$cv.CurrentBuildNumber
        if ($null -ne $cv.UBR) { $build = $build + '.' + [string]$cv.UBR }
        $display = [string]$cv.DisplayVersion
        if ($display.Length -eq 0) { $display = [string]$cv.ReleaseId }
        $edition = [string]$cv.EditionID
        $product = [string]$cv.ProductName
    }
    $osName = $product
    $osVersion = ''
    $productType = ''
    if ($null -ne $os) {
        if (([string]$os.Caption).Length -gt 0) { $osName = [string]$os.Caption }
        $osVersion = [string]$os.Version
        $productType = [string]$os.ProductType
    }
    Write-KyuuMetaPair 'format' 'kyuu-windows/1'
    Write-KyuuMetaPair 'mode' 'live'
    Write-KyuuMetaPair 'host' $script:ComputerName
    Write-KyuuMetaPair 'collected_at' (Format-KyuuTime ([DateTime]::UtcNow))
    Write-KyuuMetaPair 'os_id' 'windows'
    Write-KyuuMetaPair 'os_name' $osName
    Write-KyuuMetaPair 'os_version' $osVersion
    Write-KyuuMetaPair 'os_build' $build
    Write-KyuuMetaPair 'os_edition' $edition
    Write-KyuuMetaPair 'os_display_version' $display
    Write-KyuuMetaPair 'product_type' $productType
    if ($null -ne $cs) {
        Write-KyuuMetaPair 'domain_joined' (Format-KyuuBool $cs.PartOfDomain)
        Write-KyuuMetaPair 'domain' ([string]$cs.Domain)
    }
    Write-KyuuMetaPair 'machine_sid' $script:MachineSid
    if ($null -ne $identity) {
        Write-KyuuMetaPair 'collector_user' $identity.Name
        Write-KyuuMetaPair 'collector_sid' $identity.User.Value
    }
    Write-KyuuMetaPair 'elevated' (Format-KyuuBool $script:Elevated)
    Write-KyuuMetaPair 'ps_version' ([string]$PSVersionTable.PSVersion)
    Write-KyuuMetaPair 'system_root' $env:SystemRoot
    Write-KyuuMetaPair 'system_drive' $env:SystemDrive
    Write-KyuuMetaPair 'program_files' $env:ProgramFiles
    Write-KyuuMetaPair 'program_files_x86' ${env:ProgramFiles(x86)}
    Write-KyuuMetaPair 'program_data' $env:ProgramData
    Send-KyuuOutput
}

# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

# Get-KyuuServicesByPid maps process IDs to their services. When the services cannot be read
# the calling section is partial: service names and owners are missing from its records.
function Get-KyuuServicesByPid {
    $map = @{}
    try {
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $id = [int]$s.ProcessId
            if ($id -le 0) { continue }
            if (-not $map.ContainsKey($id)) { $map[$id] = New-Object 'System.Collections.Generic.List[object]' }
            $map[$id].Add($s)
        }
    } catch {
        Set-KyuuPartial 'services'
    }
    return $map
}

function Write-KyuuListening {
    $svcByPid = Get-KyuuServicesByPid
    $procs = @{}
    try {
        if ($script:Elevated) {
            foreach ($p in @(Get-Process -IncludeUserName -ErrorAction Stop)) { $procs[[int]$p.Id] = $p }
        } else {
            foreach ($p in @(Get-Process -ErrorAction Stop)) { $procs[[int]$p.Id] = $p }
        }
    } catch {
        Set-KyuuPartial 'process'
    }
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $listening = @{}
    foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
        $entries.Add(@('tcp', [string]$c.LocalAddress, [int]$c.LocalPort, [int]$c.OwningProcess))
        $listening[[int]$c.LocalPort] = $true
    }
    try {
        foreach ($c in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            $entries.Add(@('udp', [string]$c.LocalAddress, [int]$c.LocalPort, [int]$c.OwningProcess))
        }
    } catch {
        Set-KyuuPartial 'udp'
    }
    $n = 0
    foreach ($e in $entries) {
        if ($n -ge $script:MaxRecords) { Set-KyuuPartial 'truncated'; break }
        $n++
        $procId = [int]$e[3]
        $name = ''
        $path = ''
        $owner = ''
        if ($procId -eq 4) { $name = 'System' }
        if ($procs.ContainsKey($procId)) {
            $p = $procs[$procId]
            $name = [string]$p.ProcessName
            try { $path = [string]$p.Path } catch { $path = '' }
            if ($script:Elevated) { try { $owner = [string]$p.UserName } catch { $owner = '' } }
        }
        $svcNames = New-Object 'System.Collections.Generic.List[string]'
        if ($svcByPid.ContainsKey($procId)) {
            foreach ($s in $svcByPid[$procId]) {
                $svcNames.Add([string]$s.Name)
                if ($owner.Length -eq 0) { $owner = [string]$s.StartName }
            }
        }
        if ($procId -eq 4 -and $owner.Length -eq 0) { $owner = 'NT AUTHORITY\SYSTEM' }
        $ownerSid = Resolve-KyuuAccountSid $owner
        Write-KyuuRecord 'sock' @($e[0], $e[1], $e[2], $procId, $name, $path, $owner, $ownerSid, (Join-KyuuList $svcNames.ToArray()))
    }
    # Who is connected is only shown. Get-NetTCPConnection fails when nobody is.
    $seen = @{}
    foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
        if (-not $listening.ContainsKey([int]$c.LocalPort)) { continue }
        $key = [string]$c.LocalAddress + ' ' + [string]$c.LocalPort + ' ' + [string]$c.RemoteAddress
        if ($seen.ContainsKey($key) -or $seen.Count -ge $script:MaxRecords) { continue }
        $seen[$key] = $true
        Write-KyuuRecord 'conn' @([string]$c.LocalAddress, [int]$c.LocalPort, [string]$c.RemoteAddress)
    }
}

function Write-KyuuNetwork {
    foreach ($p in @(Get-NetConnectionProfile -ErrorAction Stop)) {
        Write-KyuuRecord 'iface' @([int]$p.InterfaceIndex, [string]$p.InterfaceAlias, [string]$p.NetworkCategory, [string]$p.IPv4Connectivity, [string]$p.IPv6Connectivity)
    }
    try {
        foreach ($a in @(Get-NetIPAddress -ErrorAction Stop)) {
            Write-KyuuRecord 'addr' @([int]$a.InterfaceIndex, [string]$a.IPAddress, [int]$a.PrefixLength)
        }
    } catch {
        Set-KyuuPartial 'addresses'
    }
    try {
        foreach ($a in @(Get-NetAdapter -ErrorAction Stop)) {
            Write-KyuuRecord 'adapter' @([int]$a.InterfaceIndex, [string]$a.Name, [string]$a.InterfaceDescription, [string]$a.Status)
        }
    } catch {
        Set-KyuuPartial 'adapters'
    }
    # client address, client port, address of this computer, port
    $login = ([string]$env:SSH_CONNECTION).Split(' ')
    if ($login.Count -ge 3) { Write-KyuuKv 'login' $login[2] }
}

# Get-KyuuProfilePaths returns @(map, complete): profile directories by SID, and whether every
# profile could be read.
function Get-KyuuProfilePaths {
    $map = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = Get-KyuuRegSubkeys 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $complete = ($list[0] -ceq 'ok' -or $list[0] -ceq 'missing')
    foreach ($k in $list[1]) {
        $v = Get-KyuuRegValues $k.PSPath
        if ($v[0] -ceq 'ok') {
            $img = [string](Get-KyuuRegValue $v[1] 'ProfileImagePath')
            if ($img.Length -gt 0) { $map[[string]$k.PSChildName] = [Environment]::ExpandEnvironmentVariables($img) }
        } elseif ($v[0] -cne 'missing') {
            $complete = $false
        }
    }
    return ,@($map, $complete)
}

function Write-KyuuUsers {
    # Profile directories are only shown; a missing one hides no finding.
    $profiles = (Get-KyuuProfilePaths)[0]
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        $sid = [string]$u.SID.Value
        # Local accounts are told apart by the machine SID in the metadata.
        if (-not $sid.StartsWith($script:MachineSid + '-', [System.StringComparison]::OrdinalIgnoreCase)) { Set-KyuuPartial 'machine_sid' }
        $prof = ''
        if ($profiles.ContainsKey($sid)) { $prof = $profiles[$sid] }
        Write-KyuuRecord 'user' @([string]$u.Name, $sid, (Format-KyuuBool $u.Enabled), (Format-KyuuTime $u.LastLogon), (Format-KyuuBool $u.PasswordRequired), (Format-KyuuTime $u.PasswordLastSet), [string]$u.PrincipalSource, $prof)
    }
    foreach ($gsid in @('S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580')) {
        try {
            foreach ($m in @(Get-LocalGroupMember -SID $gsid -ErrorAction Stop)) {
                Write-KyuuRecord 'member' @($gsid, [string]$m.Name, [string]$m.SID.Value, [string]$m.ObjectClass, [string]$m.PrincipalSource)
            }
        } catch {
            if (-not (Write-KyuuGroupMembersAdsi $gsid)) { Set-KyuuPartial ('group:' + $gsid) }
        }
    }
}

function Write-KyuuGroupMembersAdsi {
    param([string]$GroupSid)
    try {
        $full = Resolve-KyuuSidName $GroupSid
        if ($full.Length -eq 0) { return $false }
        $leaf = $full.Substring($full.LastIndexOf('\') + 1)
        $group = [ADSI]('WinNT://./' + $leaf + ',group')
        foreach ($m in @($group.psbase.Invoke('Members'))) {
            $t = $m.GetType()
            $bytes = $t.InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $msid = (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
            $cls = [string]$t.InvokeMember('Class', 'GetProperty', $null, $m, $null)
            $mname = Resolve-KyuuSidName $msid
            if ($mname.Length -eq 0) { $mname = [string]$t.InvokeMember('Name', 'GetProperty', $null, $m, $null) }
            Write-KyuuRecord 'member' @($GroupSid, $mname, $msid, $cls, 'adsi')
        }
        return $true
    } catch {
        return $false
    }
}

function Write-KyuuServices {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        $r = Resolve-KyuuCommand ([string]$s.PathName) ''
        $payload = Get-KyuuPayload $r[0] $r[3]
        Register-KyuuExecutable $r[0] $payload $r[4]
        $startSid = Resolve-KyuuAccountSid ([string]$s.StartName)
        Write-KyuuRecord 'svc' @([string]$s.Name, [string]$s.DisplayName, [string]$s.StartMode, [string]$s.State, (Format-KyuuBool $s.DelayedAutoStart), [string]$s.StartName, $startSid, [int]$s.ProcessId, [string]$s.PathName, $r[0], (Format-KyuuBool $r[1]), (Format-KyuuBool $r[2]), $payload, (Join-KyuuList $r[4]))
    }
}

# Test-KyuuSystemPath reports paths under the Windows, Program Files or ProgramData\Microsoft
# directories (and empty paths).
function Test-KyuuSystemPath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $true }
    foreach ($root in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, ($env:ProgramData + '\Microsoft'))) {
        if ([string]::IsNullOrEmpty($root) -or $root -ceq '\Microsoft') { continue }
        if ($Path.StartsWith($root.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Write-KyuuTasks {
    # Tasks whose security descriptor does not let the collector read them are not listed.
    if (-not $script:Elevated) { Set-KyuuPartial 'requires_admin' }
    $n = 0
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        $tp = [string]$t.TaskPath
        $resolved = New-Object 'System.Collections.Generic.List[object]'
        $outside = $false
        foreach ($a in @($t.Actions)) {
            if ($null -eq $a) { continue }
            $cn = [string]$a.CimClass.CimClassName
            $r = $null
            $payload = ''
            if ($cn -ceq 'MSFT_TaskExecAction') {
                $r = Resolve-KyuuCommand ([string]$a.Execute) ([string]$a.Arguments)
                $payload = Get-KyuuPayload $r[0] $r[3]
                if (-not (Test-KyuuSystemPath $r[0]) -or -not (Test-KyuuSystemPath $payload)) { $outside = $true }
            }
            $resolved.Add(@($a, $cn, $r, $payload))
        }
        # Built-in tasks are reported only when an action runs code outside system directories.
        if ($tp.StartsWith('\Microsoft\', [System.StringComparison]::OrdinalIgnoreCase) -and -not $outside) { continue }
        if ($n -ge $script:MaxRecords) { Set-KyuuPartial 'truncated'; break }
        $n++
        $pr = $t.Principal
        $userId = [string]$pr.UserId
        $groupId = [string]$pr.GroupId
        $triggers = New-Object 'System.Collections.Generic.List[string]'
        foreach ($tr in @($t.Triggers)) {
            if ($null -eq $tr) { continue }
            $cn = [string]$tr.CimClass.CimClassName
            if ($cn.StartsWith('MSFT_Task', [System.StringComparison]::Ordinal)) { $cn = $cn.Substring(9) }
            if ($cn.EndsWith('Trigger', [System.StringComparison]::Ordinal)) { $cn = $cn.Substring(0, $cn.Length - 7) }
            $triggers.Add($cn)
        }
        Write-KyuuRecord 'task' @($tp, [string]$t.TaskName, [string]$t.State, [string]$t.Author, $userId, (Resolve-KyuuAccountSid $userId), $groupId, (Resolve-KyuuAccountSid $groupId), [string]$pr.RunLevel, [string]$pr.LogonType, (Join-KyuuList $triggers.ToArray()))
        $i = 0
        foreach ($x in $resolved) {
            $a = $x[0]
            $cn = $x[1]
            if ($cn -ceq 'MSFT_TaskExecAction') {
                $r = $x[2]
                $payload = $x[3]
                Register-KyuuExecutable $r[0] $payload $r[4]
                Write-KyuuRecord 'action' @($tp, [string]$t.TaskName, $i, 'exec', [string]$a.Execute, [string]$a.Arguments, [string]$a.WorkingDirectory, $r[0], (Format-KyuuBool $r[2]), $payload, (Join-KyuuList $r[4]))
            } elseif ($cn -ceq 'MSFT_TaskComHandlerAction') {
                Write-KyuuRecord 'action' @($tp, [string]$t.TaskName, $i, 'com', [string]$a.ClassId, '', '', '', '', '', '')
            } else {
                Write-KyuuRecord 'action' @($tp, [string]$t.TaskName, $i, 'other', $cn, '', '', '', '', '', '')
            }
            $i++
        }
    }
}

function Write-KyuuSoftwareKey {
    param([string]$Scope, [string]$Path)
    $list = Get-KyuuRegSubkeys $Path
    if ($list[0] -cne 'ok' -and $list[0] -cne 'missing') { Set-KyuuPartial 'key' }
    foreach ($k in $list[1]) {
        try {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop
            $name = [string](Get-KyuuRegValue $p 'DisplayName')
            if ($name.Length -eq 0) { continue }
            $sys = '0'
            if ([string](Get-KyuuRegValue $p 'SystemComponent') -ceq '1') { $sys = '1' }
            Write-KyuuRecord 'pkg' @($Scope, $name, [string](Get-KyuuRegValue $p 'DisplayVersion'), [string](Get-KyuuRegValue $p 'Publisher'), [string](Get-KyuuRegValue $p 'InstallLocation'), [string]$k.PSChildName, $sys)
        } catch {
            Set-KyuuPartial 'key'
        }
    }
}

function Write-KyuuSoftware {
    Write-KyuuSoftwareKey 'machine64' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    Write-KyuuSoftwareKey 'machine32' 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    $hives = @()
    try { $hives = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop) } catch { Set-KyuuPartial 'users' }
    foreach ($h in $hives) {
        $sid = [string]$h.PSChildName
        if (-not $sid.StartsWith('S-1-5-21-', [System.StringComparison]::Ordinal) -or $sid.EndsWith('_Classes', [System.StringComparison]::Ordinal)) { continue }
        Write-KyuuSoftwareKey ('user:' + $sid) ('Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall')
    }
    if (-not $script:Elevated) { Set-KyuuPartial 'user_hives' }
}

function Write-KyuuFirewall {
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        Write-KyuuRecord 'profile' @([string]$p.Name, [string]$p.Enabled, [string]$p.DefaultInboundAction, [string]$p.DefaultOutboundAction, [string]$p.AllowInboundRules, [string]$p.AllowLocalFirewallRules)
    }
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction Stop)) {
            Write-KyuuRecord 'policy' @([string]$p.Name, [string]$p.Enabled, [string]$p.DefaultInboundAction)
        }
    } catch {
        Set-KyuuPartial 'policy'
    }
    $ports = @{}
    $addrs = @{}
    $apps = @{}
    $svcs = @{}
    foreach ($f in @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore -ErrorAction Stop)) { $ports[[string]$f.InstanceID] = $f }
    try { foreach ($f in @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore -ErrorAction Stop)) { $addrs[[string]$f.InstanceID] = $f } } catch { Set-KyuuPartial 'address_filter' }
    try { foreach ($f in @(Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore -ErrorAction Stop)) { $apps[[string]$f.InstanceID] = $f } } catch { Set-KyuuPartial 'application_filter' }
    try { foreach ($f in @(Get-NetFirewallServiceFilter -All -PolicyStore ActiveStore -ErrorAction Stop)) { $svcs[[string]$f.InstanceID] = $f } } catch { Set-KyuuPartial 'service_filter' }
    $n = 0
    foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop)) {
        if ($n -ge $script:MaxRecords) { Set-KyuuPartial 'truncated'; break }
        $n++
        $id = [string]$r.InstanceID
        $proto = ''
        $lports = ''
        $raddr = ''
        $prog = ''
        $svc = ''
        if ($ports.ContainsKey($id)) { $proto = [string]$ports[$id].Protocol; $lports = Join-KyuuList @($ports[$id].LocalPort) }
        if ($addrs.ContainsKey($id)) { $raddr = Join-KyuuList @($addrs[$id].RemoteAddress) }
        if ($apps.ContainsKey($id)) { $prog = [string]$apps[$id].Program }
        if ($svcs.ContainsKey($id)) { $svc = [string]$svcs[$id].Service }
        Write-KyuuRecord 'rule' @($id, [string]$r.DisplayName, [string]$r.Action, [string]$r.Profile, $proto, $lports, $raddr, $prog, $svc, [string]$r.EdgeTraversalPolicy)
    }
}

# Get-KyuuRegValues returns @(state, values) for a registry key. state is 'ok', 'missing' when the
# key does not exist, or why the key could not be read ('denied', 'error', 'unavailable').
function Get-KyuuRegValues {
    param([string]$Path)
    try {
        return ,@('ok', (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop))
    } catch [System.Management.Automation.ItemNotFoundException] {
        return ,@('missing', $null)
    } catch {
        return ,@((Get-KyuuErrorKind $_), $null)
    }
}

# Write-KyuuRegState reports a key read by Get-KyuuRegValues that could not be read as kv
# <Name>_state, and makes the section partial: what the key holds is unknown.
function Write-KyuuRegState {
    param($Key, [string]$Name)
    if ($Key[0] -cne 'ok' -and $Key[0] -cne 'missing') {
        Write-KyuuKv ($Name + '_state') $Key[0]
        Set-KyuuPartial $Name
    }
}

function Read-KyuuRegKey {
    param([string]$Path, [string]$Name)
    $r = Get-KyuuRegValues $Path
    Write-KyuuRegState $r $Name
    return ,$r
}

# Get-KyuuRegValue returns one value of a key read by Get-KyuuRegValues, or $null.
function Get-KyuuRegValue {
    param($Values, [string]$Name)
    if ($null -eq $Values) { return $null }
    $p = $Values.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# Get-KyuuRegSubkeys returns @(state, subkeys) for a registry key. state is 'ok', 'missing' when
# the key does not exist, or why the key or one of its subkeys could not be read.
function Get-KyuuRegSubkeys {
    param([string]$Path)
    $errs = $null
    $keys = @(Get-ChildItem -LiteralPath $Path -ErrorAction SilentlyContinue -ErrorVariable errs)
    $state = 'ok'
    foreach ($e in $errs) {
        if ($e.Exception -is [System.Management.Automation.ItemNotFoundException]) {
            if ($keys.Count -eq 0) { $state = 'missing' }
            continue
        }
        return ,@((Get-KyuuErrorKind $e), $keys)
    }
    return ,@($state, $keys)
}

function Write-KyuuKv {
    param([string]$Key, [AllowNull()][object]$Value)
    if ($null -eq $Value) { return }
    Write-KyuuRecord 'kv' @($Key, [string]$Value)
}

function Write-KyuuRdp {
    $ts = Get-KyuuRegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tcp = Get-KyuuRegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    if ($ts[0] -cne 'ok' -and $tcp[0] -cne 'ok') {
        # Nothing is known about RDP: unavailable when its keys do not exist.
        $script:SectionState = 'unavailable'
        if ($ts[0] -cne 'missing') { $script:SectionState = $ts[0] } elseif ($tcp[0] -cne 'missing') { $script:SectionState = $tcp[0] }
        return
    }
    Write-KyuuRegState $ts 'terminal_server'
    Write-KyuuRegState $tcp 'rdp_tcp'
    $pol = Read-KyuuRegKey 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'policy'
    if ($ts[0] -ceq 'ok') { Write-KyuuKv 'deny_connections' (Get-KyuuRegValue $ts[1] 'fDenyTSConnections') }
    if ($tcp[0] -ceq 'ok') {
        Write-KyuuKv 'nla' (Get-KyuuRegValue $tcp[1] 'UserAuthentication')
        Write-KyuuKv 'security_layer' (Get-KyuuRegValue $tcp[1] 'SecurityLayer')
        Write-KyuuKv 'port' (Get-KyuuRegValue $tcp[1] 'PortNumber')
        Write-KyuuKv 'min_encryption' (Get-KyuuRegValue $tcp[1] 'MinEncryptionLevel')
    }
    if ($pol[0] -ceq 'ok') {
        Write-KyuuKv 'policy_deny_connections' (Get-KyuuRegValue $pol[1] 'fDenyTSConnections')
        Write-KyuuKv 'policy_nla' (Get-KyuuRegValue $pol[1] 'UserAuthentication')
        Write-KyuuKv 'policy_security_layer' (Get-KyuuRegValue $pol[1] 'SecurityLayer')
    }
}

function Write-KyuuSmb {
    try {
        $cfg = Get-SmbServerConfiguration -ErrorAction Stop
        Write-KyuuKv 'cfg_state' 'ok'
        Write-KyuuKv 'smb1_server_cfg' $cfg.EnableSMB1Protocol
        Write-KyuuKv 'smb2_server_cfg' $cfg.EnableSMB2Protocol
        Write-KyuuKv 'signing_required_cfg' $cfg.RequireSecuritySignature
        Write-KyuuKv 'encrypt_cfg' $cfg.EncryptData
    } catch {
        Write-KyuuKv 'cfg_state' (Get-KyuuErrorKind $_)
        Set-KyuuPartial 'server_configuration'
    }
    $lp = Read-KyuuRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'lanman_parameters'
    if ($lp[0] -ceq 'ok') {
        Write-KyuuKv 'smb1_registry' (Get-KyuuRegValue $lp[1] 'SMB1')
        Write-KyuuKv 'smb2_registry' (Get-KyuuRegValue $lp[1] 'SMB2')
        Write-KyuuKv 'signing_required_registry' (Get-KyuuRegValue $lp[1] 'RequireSecuritySignature')
    }
    $srv = Read-KyuuRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services\srv' 'srv'
    if ($srv[0] -ceq 'ok') {
        Write-KyuuKv 'smb1_driver_present' 'True'
        Write-KyuuKv 'smb1_driver_start' (Get-KyuuRegValue $srv[1] 'Start')
    } elseif ($srv[0] -ceq 'missing') {
        Write-KyuuKv 'smb1_driver_present' 'False'
    }
    $mrx = Read-KyuuRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'mrxsmb10'
    if ($mrx[0] -ceq 'ok') { Write-KyuuKv 'smb1_client_driver_start' (Get-KyuuRegValue $mrx[1] 'Start') }
}

function Write-KyuuWinRm {
    $pol = Read-KyuuRegKey 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'policy'
    if ($pol[0] -ceq 'ok') {
        Write-KyuuKv 'policy_allow_basic' (Get-KyuuRegValue $pol[1] 'AllowBasic')
        Write-KyuuKv 'policy_allow_unencrypted' (Get-KyuuRegValue $pol[1] 'AllowUnencryptedTraffic')
        Write-KyuuKv 'policy_allow_autoconfig' (Get-KyuuRegValue $pol[1] 'AllowAutoConfig')
        Write-KyuuKv 'policy_ipv4_filter' (Get-KyuuRegValue $pol[1] 'IPv4Filter')
        Write-KyuuKv 'policy_ipv6_filter' (Get-KyuuRegValue $pol[1] 'IPv6Filter')
    }
    $list = Get-KyuuRegSubkeys 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
    if ($list[0] -cne 'ok' -and $list[0] -cne 'missing') { Set-KyuuPartial 'listeners' }
    foreach ($k in $list[1]) {
        $name = [string]$k.PSChildName
        $plus = $name.LastIndexOf('+')
        $addr = $name
        $transport = ''
        if ($plus -ge 0) { $addr = $name.Substring(0, $plus); $transport = $name.Substring($plus + 1) }
        $v = Get-KyuuRegValues $k.PSPath
        $port = ''
        $enabled = ''
        $hostName = ''
        if ($v[0] -ceq 'ok') {
            $port = [string](Get-KyuuRegValue $v[1] 'Port')
            $enabled = [string](Get-KyuuRegValue $v[1] 'enabled')
            $hostName = [string](Get-KyuuRegValue $v[1] 'hostname')
        } elseif ($v[0] -cne 'missing') {
            Set-KyuuPartial 'listeners'
        }
        Write-KyuuRecord 'listener' @($addr, $transport, $port, $enabled, $hostName, 'registry')
    }
    if ($script:Elevated) {
        try {
            Write-KyuuKv 'service_allow_unencrypted' (Get-Item -LiteralPath 'WSMan:\localhost\Service\AllowUnencrypted' -ErrorAction Stop).Value
            Write-KyuuKv 'service_auth_basic' (Get-Item -LiteralPath 'WSMan:\localhost\Service\Auth\Basic' -ErrorAction Stop).Value
        } catch {
            Set-KyuuPartial 'wsman'
        }
    } else {
        Set-KyuuPartial 'wsman_requires_admin'
    }
}

# Test-KyuuDefenderAbsent reports whether the Microsoft Defender Antivirus service is not
# registered (Windows Server can remove Defender). $false when its key cannot be read.
function Test-KyuuDefenderAbsent {
    try {
        [void](Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' -ErrorAction Stop)
    } catch {
        return ($_.Exception -is [System.Management.Automation.ItemNotFoundException])
    }
    return $false
}

function Write-KyuuDefender {
    $installed = $true
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        Write-KyuuKv 'installed' 'True'
        Write-KyuuKv 'available' 'True'
        Write-KyuuKv 'am_service_enabled' $st.AMServiceEnabled
        Write-KyuuKv 'antivirus_enabled' $st.AntivirusEnabled
        Write-KyuuKv 'realtime_enabled' $st.RealTimeProtectionEnabled
        Write-KyuuKv 'behavior_monitor_enabled' $st.BehaviorMonitorEnabled
        Write-KyuuKv 'ioav_enabled' $st.IoavProtectionEnabled
        Write-KyuuKv 'on_access_enabled' $st.OnAccessProtectionEnabled
        Write-KyuuKv 'am_running_mode' $st.AMRunningMode
        Write-KyuuKv 'tamper_protected' $st.IsTamperProtected
        Write-KyuuKv 'signature_age_days' $st.AntivirusSignatureAge
        Write-KyuuKv 'product_version' $st.AMProductVersion
    } catch {
        $kind = Get-KyuuErrorKind $_
        if ($kind -cne 'denied' -and (Test-KyuuDefenderAbsent)) {
            $installed = $false
            Write-KyuuKv 'installed' 'False'
        } else {
            $script:SectionState = $kind
            $script:SectionDetail = 'status'
        }
        Write-KyuuKv 'available' 'False'
    }
    if ($installed) {
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            Write-KyuuKv 'pref_realtime_disabled' $pref.DisableRealtimeMonitoring
            $visible = $true
            foreach ($pair in @(@('path', $pref.ExclusionPath), @('process', $pref.ExclusionProcess), @('extension', $pref.ExclusionExtension))) {
                foreach ($x in @($pair[1])) {
                    if ($null -eq $x) { continue }
                    $sx = [string]$x
                    if ($sx.StartsWith('N/A', [System.StringComparison]::Ordinal)) { $visible = $false; continue }
                    Write-KyuuRecord 'excl' @($pair[0], $sx)
                }
            }
            Write-KyuuKv 'exclusions_visible' $visible
        } catch {
            Set-KyuuPartial 'preferences'
        }
    }
    try {
        foreach ($av in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
            Write-KyuuRecord 'av' @([string]$av.displayName, [string]$av.productState)
        }
        Write-KyuuKv 'av_state' 'ok'
    } catch {
        # Windows Server has no Security Center (unavailable). Otherwise other antivirus products
        # are unknown.
        $kind = Get-KyuuErrorKind $_
        Write-KyuuKv 'av_state' $kind
        if ($kind -cne 'unavailable') { Set-KyuuPartial 'antivirus_products' }
    }
}

# ---------------------------------------------------------------------------
# Credential files (mirror of internal/secrets/credfile)
# ---------------------------------------------------------------------------

$script:SanitizeRe = New-Object System.Text.RegularExpressions.Regex('[^A-Za-z0-9_.@/:-]+')
$script:UriPwRe = New-Object System.Text.RegularExpressions.Regex('^[A-Za-z][A-Za-z0-9+.-]*://(?:\$\{[^}]*\}|\$[^/@:{]|[^/@:$])*:((?:\$\{[^}]*\}|\$[^/@{]|[^/@$])+)@')
$script:DbPwRe = New-Object System.Text.RegularExpressions.Regex('(?i)(?:^|[?&; \t])(?:password|passwd|pwd)=([^?&; \t]+)')
$script:DefaultRe = New-Object System.Text.RegularExpressions.Regex('^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^{}]+|\$\{[^{}]*\})\}\z')
$script:VariableRe = New-Object System.Text.RegularExpressions.Regex('^\$(?:[A-Za-z_]+\z|[A-Z_][A-Z0-9_]*(?:[^A-Za-z0-9_]|\z))')
$script:PathRe = New-Object System.Text.RegularExpressions.Regex('^/(?:[a-z_-]*(?:\.[a-z0-9.]+)?/?\z|[A-Za-z0-9._@:,(){} $~-]+/[A-Za-z0-9._@:,(){} $~/-]+\z)')
$script:DigitsRe = New-Object System.Text.RegularExpressions.Regex('^[0-9]+\z')
# The bytes of the file are read as Latin-1, so that a bullet has three characters.
$script:MaskRe = New-Object System.Text.RegularExpressions.Regex('^(?:[*]|\u00E2\u0080\u00A2)+\z')
$script:GithubRe = New-Object System.Text.RegularExpressions.Regex('^gh[pousr]_')
$script:SlackRe = New-Object System.Text.RegularExpressions.Regex('^xox[abprs]-')
$script:AwsKeyIdRe = New-Object System.Text.RegularExpressions.Regex('^A[KS]IA[A-Z0-9]+\z')
$script:BlockScalarRe = New-Object System.Text.RegularExpressions.Regex('^[|>][-+0-9]*\z')
$script:AddressRe = New-Object System.Text.RegularExpressions.Regex('(?s)[?=]|://.*@')
$script:LongWordRe = New-Object System.Text.RegularExpressions.Regex('[A-Za-z0-9]{20,}')
$script:MixedWordRe = New-Object System.Text.RegularExpressions.Regex('[0-9][A-Za-z]|[A-Za-z][0-9]')
$script:LastNameRe = New-Object System.Text.RegularExpressions.Regex('[A-Za-z0-9_.-]+\z')
$script:SetsNameRe = New-Object System.Text.RegularExpressions.Regex('(^|[ \t;&(\x22\x27])(export|env|set)[ \t]+[^ \t]*\z')
$script:SchemeRe = New-Object System.Text.RegularExpressions.Regex('^[A-Za-z][A-Za-z0-9+.-]*\z')
$script:PemBeginRe = New-Object System.Text.RegularExpressions.Regex('-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
$script:GatewayRe = New-Object System.Text.RegularExpressions.Regex('(?m)^(model_list|litellm_settings|general_settings|router_settings):')
$script:OpensshMagic = 'b3BlbnNzaC1rZXktdjE'
$script:OpensshUnencrypted = 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u'
$script:NameExclude = @('id', 'ids', 'type', 'uri', 'url', 'urls', 'file', 'path', 'name', 'names', 'expiry', 'expiresat', 'expiresin', 'expireson', 'expires', 'expiration', 'scope', 'scopes', 'hint', 'endpoint', 'enabled', 'count', 'length', 'region', 'user', 'username', 'email', 'version', 'fingerprint', 'kind', 'mode', 'prefix', 'helper', 'format', 'command', 'env', 'var', 'age', 'ttl', 'lifetime', 'seconds', 'minutes', 'hours', 'days', 'limit', 'timeout', 'interval', 'duration', 'secure', 'httponly', 'samesite', 'domain', 'issuer', 'audience', 'algorithm', 'header', 'provider', 'tokenizer', 'users')
$script:NameInclude = @('token', 'secret', 'passw', 'apikey', 'privatekey', 'accesskey', 'masterkey', 'keydata', 'credential', 'passphrase', 'authorization', 'bearer', 'cookie', 'sessionkey')
$script:SkipValues = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($x in @('', 'null', 'none', 'nil', 'true', 'false', '~', 'undefined')) { [void]$script:SkipValues.Add($x) }
$script:SensCache = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([System.StringComparer]::Ordinal)
$script:JsonChars = [char[]]@([char]34, [char]123, [char]91, [char]125, [char]93, [char]44, [char]58)
$script:QuoteBackslash = [char[]]@([char]34, [char]92)
$script:GatewayNames = @('config.yaml', 'config.yml', 'litellm_config.yaml', 'litellm-config.yaml', 'proxy_config.yaml', 'proxy_server_config.yaml')

# Home-relative catalog: class, parse mode, relative path. Keep in sync with
# credfile.WindowsHomeCatalog (the first entries mirror cred_home() in kyuu-readonly-collect.sh).
$script:CredCatalog = @(
    @('claude_code', 'json', '.claude/.credentials.json'),
    @('claude_config', 'json', '.claude.json'),
    @('claude_config', 'json', '.claude/settings.json'),
    @('claude_config', 'json', '.claude/settings.local.json'),
    @('codex_cli', 'json', '.codex/auth.json'),
    @('mcp_config', 'json', '.cursor/mcp.json'),
    @('mcp_config', 'json', '.vscode/mcp.json'),
    @('mcp_config', 'json', '.mcp.json'),
    @('mcp_config', 'json', '.config/Claude/claude_desktop_config.json'),
    @('mcp_config', 'json', '.codeium/windsurf/mcp_config.json'),
    @('gcloud_adc', 'json', '.config/gcloud/application_default_credentials.json'),
    @('aws_cli', 'kv', '.aws/credentials'),
    @('azure_cli', 'kv', '.azure/credentials'),
    @('azure_cli', 'json', '.azure/accessTokens.json'),
    @('azure_cli', 'json', '.azure/msal_token_cache.json'),
    @('azure_cli', 'json', '.azure/service_principal_entries.json'),
    @('oci_cli', 'kv', '.oci/config'),
    @('kubeconfig', 'kv', '.kube/config'),
    @('git_credentials', 'gitcred', '.git-credentials'),
    @('git_credentials', 'gitcred', '.config/git/credentials'),
    @('mcp_config', 'json', 'AppData/Roaming/Claude/claude_desktop_config.json'),
    @('mcp_config', 'json', 'AppData/Roaming/Code/User/mcp.json'),
    @('gcloud_adc', 'json', 'AppData/Roaming/gcloud/application_default_credentials.json')
)

function Limit-KyuuString {
    param([string]$S, [int]$N)
    if ($S.Length -gt $N) { return $S.Substring(0, $N) }
    return $S
}

# Test-KyuuHiddenName mirrors hiddenName(): a name can be a key itself, or an address with a password.
function Test-KyuuHiddenName {
    param([string]$S)
    return ((Get-KyuuValueKind $S) -cne 'other' -or $script:AddressRe.IsMatch($S) -or (Test-KyuuRandom $S))
}

# Test-KyuuRandom mirrors random(): a word of 20 letters and digits or more is a key, not a name.
function Test-KyuuRandom {
    param([string]$S)
    foreach ($m in $script:LongWordRe.Matches($S)) {
        if ($script:MixedWordRe.IsMatch($m.Value)) { return $true }
    }
    return $false
}

# Get-KyuuLastName mirrors lastName(): what stands before "=" or ":" is a name, or a command or an address that ends
# with one. The rest can hold passwords.
function Get-KyuuLastName {
    param([string]$K, [string]$V)
    $m = $script:LastNameRe.Match($K)
    if (-not $m.Success) { return '' }
    if ($m.Index -eq 0) { return $K }
    if ($K.Contains('://') -and $V.Contains('@')) { return '' }
    $c = [int]$K[$m.Index - 1]
    if ('"''`?&;,{(['.IndexOf([char]$c) -ge 0) { return $m.Value }
    if (($c -eq 32 -or $c -eq 9) -and ([int]$m.Value[0] -eq 45 -or $script:SetsNameRe.IsMatch($K))) { return $m.Value }
    return ''
}

function Get-KyuuSanitizedComponent {
    param([string]$S)
    if (Test-KyuuHiddenName $S) { return '_' }
    return (Limit-KyuuString ($script:SanitizeRe.Replace($S, '_')) $script:MaxComponentLen)
}

function Get-KyuuNormalizedName {
    param([string]$K)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $K.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { $c = $c + 32 }
        if (($c -ge 97 -and $c -le 122) -or ($c -ge 48 -and $c -le 57)) { [void]$sb.Append([char]$c) }
    }
    return $sb.ToString()
}

function Test-KyuuSensitiveName {
    param([string]$K)
    $cached = $false
    if ($script:SensCache.TryGetValue($K, [ref]$cached)) { return $cached }
    $n = Get-KyuuNormalizedName $K
    $r = $false
    if ($n.Length -gt 0) {
        $excluded = $false
        foreach ($suf in $script:NameExclude) {
            if ($n.EndsWith($suf, [System.StringComparison]::Ordinal)) { $excluded = $true; break }
        }
        if (-not $excluded) {
            foreach ($tok in $script:NameInclude) {
                if ($n.Contains($tok)) { $r = $true; break }
            }
            if (-not $r) {
                $r = ($n.Length -gt 3) -and $n.EndsWith('key', [System.StringComparison]::Ordinal) -and (-not $n.EndsWith('publickey', [System.StringComparison]::Ordinal))
            }
        }
    }
    $script:SensCache[$K] = $r
    return $r
}

function Test-KyuuPrefixFold {
    param([string]$S, [string]$Prefix)
    if ($S.Length -lt $Prefix.Length) { return $false }
    return [string]::Equals($S.Substring(0, $Prefix.Length).ToLowerInvariant(), $Prefix, [System.StringComparison]::Ordinal)
}

# Get-KyuuUnwrapped mirrors unwrap(): the default of a variable is a value that stands in the file.
function Get-KyuuUnwrapped {
    param([string]$V)
    while ($true) {
        $m = $script:DefaultRe.Match($V)
        if (-not $m.Success) { return $V }
        $V = $m.Groups[1].Value
    }
}

# Test-KyuuNothing mirrors nothing().
function Test-KyuuNothing {
    param([string]$V)
    return ($script:SkipValues.Contains($V.ToLowerInvariant()) -or $script:MaskRe.IsMatch($V) -or
        $V.StartsWith('<', [System.StringComparison]::Ordinal) -or $V.StartsWith('[REDACTED', [System.StringComparison]::Ordinal))
}

# Test-KyuuRefers mirrors refers(): what says where the value is. Passwords begin with "/" and "$", too.
function Test-KyuuRefers {
    param([string]$V)
    foreach ($ref in @('${', '$(', '{{', './', '~/', 'os.environ/')) {
        if ($V.StartsWith($ref, [System.StringComparison]::Ordinal)) { return $true }
    }
    return ($script:VariableRe.IsMatch($V) -or ($script:PathRe.IsMatch($V) -and -not (Test-KyuuRandom $V)))
}

# Set-KyuuValueClass mirrors classifyValue(): sets $script:ClsStatus ('' to skip) and $script:ClsValue.
function Set-KyuuValueClass {
    param([string]$V)
    if (Test-KyuuPrefixFold $V 'bearer ') {
        $V = $V.Substring(7).TrimStart($script:SpaceTab)
    } elseif ((Test-KyuuPrefixFold $V 'basic ') -or (Test-KyuuPrefixFold $V 'token ')) {
        $V = $V.Substring(6).TrimStart($script:SpaceTab)
    }
    $script:ClsValue = $V
    $script:ClsStatus = ''
    $d = Get-KyuuUnwrapped $V
    if (Test-KyuuRefers $d) { $script:ClsStatus = 'ref'; return }
    if ((Test-KyuuNothing $d) -or $d.Length -lt 6) {
        if ($d -cne $V) { $script:ClsStatus = 'ref' }
        return
    }
    $script:ClsValue = $d
    $script:ClsStatus = 'inline'
}

# Get-KyuuWithin mirrors within(): the password in an address, or in the words that open the connection to a database.
function Get-KyuuWithin {
    param([string]$V)
    foreach ($re in @($script:UriPwRe, $script:DbPwRe)) {
        $m = $re.Match($V)
        if ($m.Success) { return $m.Groups[1].Value }
    }
    return ''
}

function Get-KyuuValueKind {
    param([string]$V)
    $within = Get-KyuuUnwrapped (Get-KyuuWithin $V)
    if (-not (Test-KyuuNothing $within) -and -not (Test-KyuuRefers $within)) { return 'uri_pw' }
    if ($V.StartsWith('-----BEGIN', [System.StringComparison]::Ordinal)) { return 'pem' }
    if ($V.StartsWith('sk-', [System.StringComparison]::Ordinal)) { return 'sk' }
    if ($script:GithubRe.IsMatch($V) -or $V.StartsWith('github_pat_', [System.StringComparison]::Ordinal)) { return 'github' }
    if ($script:SlackRe.IsMatch($V)) { return 'slack' }
    if ($V.Length -eq 20 -and $script:AwsKeyIdRe.IsMatch($V)) { return 'aws_akid' }
    if ($V.StartsWith('AIza', [System.StringComparison]::Ordinal)) { return 'google_api' }
    if ($V.StartsWith('eyJ', [System.StringComparison]::Ordinal) -and $V.Contains('.')) { return 'jwt' }
    return 'other'
}

function Get-KyuuFingerprint {
    param([byte[]]$Bytes)
    $h = $script:Sha.ComputeHash($Bytes)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt 8; $i++) { [void]$sb.Append($h[$i].ToString('x2')) }
    return 'sha256:' + $sb.ToString()
}

function Reset-KyuuSink {
    $script:SinkEntries = New-Object 'System.Collections.Generic.List[object]'
    $script:SinkStop = $false
}

# Add-KyuuCandidate mirrors entrySink.candidate(); returns $false once the entry cap is reached.
function Add-KyuuCandidate {
    param([string]$Path, [string]$Nearest, [string]$Raw, [int]$Line)
    if ($script:SinkStop) { return $false }
    if ($Raw.IndexOf([char]10) -ge 0) { return $true }
    Set-KyuuValueClass $Raw
    $status = $script:ClsStatus
    $v = $script:ClsValue
    if ($status.Length -eq 0) { return $true }
    if ($status -ceq 'inline' -and $script:DigitsRe.IsMatch($v) -and (Get-KyuuNormalizedName $Nearest).Contains('tokens')) { return $true }
    if (-not (Test-KyuuSensitiveName $Nearest)) {
        if ($status -cne 'inline') { return $true }
        $vk = Get-KyuuValueKind $v
        if ($vk -ceq 'uri_pw') {
        } elseif ($vk -ceq 'pem' -or $vk -ceq 'sk' -or $vk -ceq 'github' -or $vk -ceq 'slack' -or $vk -ceq 'aws_akid' -or $vk -ceq 'google_api') {
            if ($v.Length -lt 20) { return $true }
        } else {
            return $true
        }
    }
    if ($script:SinkEntries.Count -ge $script:MaxEntriesPerFile) {
        $script:SinkStop = $true
        return $false
    }
    $kind = ''
    $fp = ''
    if ($status -ceq 'inline') {
        $kind = Get-KyuuValueKind $v
        $fp = Get-KyuuFingerprint ($script:Latin1.GetBytes($v))
    }
    $script:SinkEntries.Add(@($Path, $Line, $status, $kind, $fp))
    return $true
}

function Join-KyuuComponent {
    param([string]$P, [string]$C)
    if ($C.Length -eq 0) { return $P }
    if ($C.StartsWith('[', [System.StringComparison]::Ordinal)) { return $P + $C }
    if ($P.Length -eq 0) { return $C }
    return $P + '.' + $C
}

function Invoke-KyuuJsonAnalyzer {
    param([string]$T)
    Reset-KyuuSink
    $ft = New-Object 'System.Collections.Generic.List[int]'
    $fn = New-Object 'System.Collections.Generic.List[string]'
    $fi = New-Object 'System.Collections.Generic.List[int]'
    $ck = ''
    $pend = $false
    $ptok = ''
    $pline = 0
    $line = 1
    $lastPos = 0
    $n = $T.Length
    $i = 0
    while ($i -lt $n) {
        $idx = $T.IndexOfAny($script:JsonChars, $i)
        if ($idx -lt 0) { break }
        while ($lastPos -lt $idx) {
            $nl = $T.IndexOf([char]10, $lastPos, $idx - $lastPos)
            if ($nl -lt 0) { break }
            $line++
            $lastPos = $nl + 1
        }
        $lastPos = $idx
        $c = [int]$T[$idx]
        if ($c -eq 34) {
            $j = $idx + 1
            while ($j -lt $n) {
                $k = $T.IndexOfAny($script:QuoteBackslash, $j)
                if ($k -lt 0) { $j = $n; break }
                if ([int]$T[$k] -eq 92) { $j = $k + 2; continue }
                $j = $k
                break
            }
            if ($j -gt $n) { break }
            $pend = $true
            $ptok = $T.Substring($idx + 1, $j - $idx - 1)
            $pline = $line
            $i = $j + 1
            continue
        }
        if ($pend) {
            $pend = $false
            if ($c -eq 58) {
                $ck = Get-KyuuSanitizedComponent $ptok
                $i = $idx + 1
                continue
            }
            if (-not (Invoke-KyuuJsonEmit $ft $fn $fi $ck $ptok $pline)) { return }
        }
        if ($c -eq 123 -or $c -eq 91) {
            $name = ''
            if ($ft.Count -gt 0) { $name = Get-KyuuJsonComp $ft $fi $ck }
            if ($c -eq 123) { $ft.Add(111) } else { $ft.Add(97) }
            $fn.Add($name)
            $fi.Add(0)
            $ck = ''
        } elseif ($c -eq 125 -or $c -eq 93) {
            $d = $ft.Count
            if ($d -gt 0) {
                $ft.RemoveAt($d - 1)
                $fn.RemoveAt($d - 1)
                $fi.RemoveAt($d - 1)
            }
        } elseif ($c -eq 44) {
            $d = $ft.Count
            if ($d -gt 0 -and $ft[$d - 1] -eq 97) { $fi[$d - 1] = $fi[$d - 1] + 1 } else { $ck = '' }
        }
        $i = $idx + 1
    }
    if ($pend) { [void](Invoke-KyuuJsonEmit $ft $fn $fi $ck $ptok $pline) }
}

function Get-KyuuJsonComp {
    param($Ft, $Fi, [string]$Ck)
    $d = $Ft.Count
    if ($d -gt 0 -and $Ft[$d - 1] -eq 97) { return '[' + [string]$Fi[$d - 1] + ']' }
    return $Ck
}

function Invoke-KyuuJsonEmit {
    param($Ft, $Fn, $Fi, [string]$Ck, [string]$Tok, [int]$Line)
    $leaf = Get-KyuuJsonComp $Ft $Fi $Ck
    $p = ''
    foreach ($c in $Fn) { $p = Join-KyuuComponent $p $c }
    $p = Limit-KyuuString (Join-KyuuComponent $p $leaf) $script:MaxKeyNameLen
    $nearest = $leaf
    if ($leaf.StartsWith('[', [System.StringComparison]::Ordinal)) {
        $nearest = ''
        for ($k = $Fn.Count - 1; $k -ge 0; $k--) {
            $f = $Fn[$k]
            if ($f.Length -gt 0 -and -not $f.StartsWith('[', [System.StringComparison]::Ordinal)) { $nearest = $f; break }
        }
    }
    return (Add-KyuuCandidate $p $nearest $Tok $Line)
}

function Split-KyuuLines {
    param([string]$T)
    $lines = $T.Split([char]10)
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1].Length -eq 0) {
        $out = New-Object 'string[]' ($lines.Count - 1)
        [Array]::Copy($lines, $out, $lines.Count - 1)
        return ,$out
    }
    return ,$lines
}

function Invoke-KyuuKvAnalyzer {
    param([string]$T)
    Reset-KyuuSink
    $stackKeys = New-Object 'System.Collections.Generic.List[string]'
    $stackInd = New-Object 'System.Collections.Generic.List[int]'
    $sect = ''
    $lines = Split-KyuuLines $T
    for ($idx = 0; $idx -lt $lines.Count; $idx++) {
        $lineNo = $idx + 1
        $line = $lines[$idx]
        if ($line.EndsWith([string][char]13, [System.StringComparison]::Ordinal)) { $line = $line.Substring(0, $line.Length - 1) }
        $t = $line.TrimStart($script:SpaceTab)
        if ($t.Length -eq 0) { continue }
        $c0 = [int]$t[0]
        if ($c0 -eq 35 -or $c0 -eq 59) { continue }
        $ind = $line.Length - $t.Length
        $tt = $t.TrimEnd($script:SpaceTab)
        if ($c0 -eq 91 -and $tt.EndsWith(']', [System.StringComparison]::Ordinal) -and $tt.Length -ge 2) {
            # In YAML it is a list, which has quotes or commas or stands below its key.
            if ($ind -gt 0 -or $tt.IndexOfAny([char[]]@([char]34, [char]44, [char]39)) -ge 0) { continue }
            $sect = Get-KyuuSanitizedComponent ($tt.Substring(1, $tt.Length - 2).Trim($script:SpaceTab))
            $stackKeys.Clear()
            $stackInd.Clear()
            continue
        }
        if ($c0 -eq 45 -and ($t.Length -eq 1 -or [int]$t[1] -eq 32 -or [int]$t[1] -eq 9)) {
            $r = $t.Substring(1)
            $r2 = $r.TrimStart($script:SpaceTab)
            $ind = $ind + 1 + $r.Length - $r2.Length
            $t = $r2
            if ($t.Length -eq 0) { continue }
        }
        $pe = $t.IndexOf([char]61) + 1
        $pc = 0
        $off = 0
        while ($true) {
            $j = $t.IndexOf([char]58, $off)
            if ($j -lt 0) { break }
            if ($j + 1 -ge $t.Length -or [int]$t[$j + 1] -eq 32 -or [int]$t[$j + 1] -eq 9) { $pc = $j + 1; break }
            $off = $j + 1
        }
        $sep = 0
        if ($pc -gt 0 -and ($pe -eq 0 -or $pc -lt $pe)) { $sep = $pc } elseif ($pe -gt 0) { $sep = $pe } else { continue }
        $k = $t.Substring(0, $sep - 1).Trim($script:SpaceTab)
        $v = $t.Substring($sep).Trim($script:SpaceTab)
        if ($k.Length -ge 2) {
            $q = [int]$k[0]
            if (($q -eq 34 -or $q -eq 39) -and [int]$k[$k.Length - 1] -eq $q) { $k = $k.Substring(1, $k.Length - 2) }
        }
        while ($stackInd.Count -gt 0 -and $stackInd[$stackInd.Count - 1] -ge $ind) {
            $stackKeys.RemoveAt($stackKeys.Count - 1)
            $stackInd.RemoveAt($stackInd.Count - 1)
        }
        $k = Get-KyuuLastName $k $v
        if ($k.Length -eq 0) { continue }
        $k = Get-KyuuSanitizedComponent $k
        if (($v.Length -eq 0 -and $sep -eq $pc) -or $script:BlockScalarRe.IsMatch($v)) {
            $stackKeys.Add($k)
            $stackInd.Add($ind)
            continue
        }
        if ($v.Length -eq 0) { continue }
        $q = [int]$v[0]
        if ($q -eq 34 -or $q -eq 39) {
            $r = $v.Substring(1)
            $j = $r.IndexOf([char]$q)
            if ($j -ge 0) { $v = $r.Substring(0, $j) } else { $v = $r }
        } else {
            $j = $v.IndexOf(' #', [System.StringComparison]::Ordinal)
            if ($j -ge 0) { $v = $v.Substring(0, $j) }
            $j = $v.IndexOf(([string][char]9) + '#', [System.StringComparison]::Ordinal)
            if ($j -ge 0) { $v = $v.Substring(0, $j) }
            $v = $v.TrimEnd($script:SpaceTab)
        }
        $p = $sect
        foreach ($sk in $stackKeys) { $p = Join-KyuuComponent $p $sk }
        $p = Limit-KyuuString (Join-KyuuComponent $p $k) $script:MaxKeyNameLen
        if (-not (Add-KyuuCandidate $p $k $v $lineNo)) { break }
    }
}

function Invoke-KyuuGitCredAnalyzer {
    param([string]$T)
    Reset-KyuuSink
    $lines = Split-KyuuLines $T
    for ($idx = 0; $idx -lt $lines.Count; $idx++) {
        $line = $lines[$idx]
        if ($line.EndsWith([string][char]13, [System.StringComparison]::Ordinal)) { $line = $line.Substring(0, $line.Length - 1) }
        $line = $line.Trim($script:SpaceTab)
        if ($line.Length -eq 0 -or [int]$line[0] -eq 35) { continue }
        $j = $line.IndexOf('://', [System.StringComparison]::Ordinal)
        if ($j -le 0) { continue }
        $scheme = $line.Substring(0, $j)
        if (-not $script:SchemeRe.IsMatch($scheme)) { continue }
        $rest = $line.Substring($j + 3)
        $hp = $rest
        $k = $rest.IndexOf([char]47)
        if ($k -ge 0) { $hp = $rest.Substring(0, $k) }
        $at = $hp.LastIndexOf([char]64)
        if ($at -lt 0) { continue }
        $ui = $hp.Substring(0, $at)
        $hostPart = $hp.Substring($at + 1)
        # With an "@" after the "/", what looks like the host can be a part of the password.
        if ($k -ge 0 -and $rest.IndexOf([char]64, $k) -ge 0) { $hostPart = '_' }
        $c = $ui.IndexOf([char]58)
        if ($c -lt 0) { continue }
        $pw = $ui.Substring($c + 1)
        if ($pw.Length -eq 0) { continue }
        if ($script:SinkEntries.Count -ge $script:MaxEntriesPerFile) { break }
        $key = Limit-KyuuString ($script:SanitizeRe.Replace($scheme + '://' + $hostPart, '_')) $script:MaxKeyNameLen
        $script:SinkEntries.Add(@($key, ($idx + 1), 'inline', (Get-KyuuValueKind $pw), (Get-KyuuFingerprint ($script:Latin1.GetBytes($pw)))))
    }
}

function Invoke-KyuuPemAnalyzer {
    param([string]$T, [byte[]]$Bytes)
    Reset-KyuuSink
    $lines = Split-KyuuLines $T
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if (-not $script:PemBeginRe.IsMatch($l)) { continue }
        $enc = $l.Contains('ENCRYPTED')
        $openssh = $l.Contains('OPENSSH')
        if ($i + 1 -lt $lines.Count) {
            $next = $lines[$i + 1]
            if ($next.EndsWith([string][char]13, [System.StringComparison]::Ordinal)) { $next = $next.Substring(0, $next.Length - 1) }
            if ($next.StartsWith('Proc-Type:', [System.StringComparison]::Ordinal) -and $next.Contains('ENCRYPTED')) { $enc = $true }
            if ($openssh -and $next.StartsWith($script:OpensshMagic, [System.StringComparison]::Ordinal) -and -not $next.StartsWith($script:OpensshUnencrypted, [System.StringComparison]::Ordinal)) { $enc = $true }
        }
        $status = 'inline'
        if ($enc) { $status = 'encrypted' }
        $script:SinkEntries.Add(@('private_key', ($i + 1), $status, 'pem', (Get-KyuuFingerprint $Bytes)))
        return
    }
}

function Read-KyuuBounded {
    param([string]$Path)
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
    try {
        $len = [int][Math]::Min([int64]$fs.Length, [int64]$script:MaxParseBytes)
        $buf = New-Object 'byte[]' $len
        $off = 0
        while ($off -lt $len) {
            $got = $fs.Read($buf, $off, $len - $off)
            if ($got -le 0) { break }
            $off += $got
        }
        if ($off -lt $len) {
            $short = New-Object 'byte[]' $off
            [Array]::Copy($buf, $short, $off)
            $buf = $short
        }
        return ,$buf
    } finally {
        $fs.Dispose()
    }
}

# Test-KyuuReparse reports reparse points. A path whose attributes cannot be read counts as one and
# makes the section partial, unless it no longer exists.
function Test-KyuuReparse {
    param([string]$Path)
    try {
        $attr = Get-KyuuFileAttributes $Path
    } catch {
        $k = Get-KyuuPathFailure $_
        if ($k -cne 'missing') { Set-KyuuPartial $k }
        return $true
    }
    return (([int]$attr -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-KyuuNoReparseBelow {
    param([string]$Base, [string]$Rel)
    $p = $Base
    foreach ($c in $Rel.Split('/')) {
        if ($c.Length -eq 0) { continue }
        $p = $p + [System.IO.Path]::DirectorySeparatorChar + $c
        if (Test-KyuuReparse $p) { return $false }
    }
    return $true
}

function Test-KyuuDisplaySafe {
    param([string]$S)
    foreach ($ch in $S.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 32 -or $c -eq 127) { return $false }
    }
    return $true
}

function Get-KyuuCredDisplayBase {
    param([string]$RealHome)
    if ($script:Fixture) {
        $rel = $RealHome.Substring($script:Root.TrimEnd('\', '/').Length).Replace('\', '/')
        return 'C:' + $rel
    }
    return $RealHome.Replace('\', '/')
}

function Write-KyuuCredFile {
    param([string]$RealBase, [string]$DispBase, [string]$Rel, [string]$Class, [string]$Mode, [string]$User, [string]$UserSid, [byte[]]$Preloaded)
    $real = $RealBase + [System.IO.Path]::DirectorySeparatorChar + $Rel.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar)
    if (-not (Test-KyuuPath $real 'file')) { return }
    if (-not (Test-KyuuNoReparseBelow $RealBase $Rel)) { return }
    # A path that cannot be shown is left out of the output, name included.
    $disp = $DispBase + '/' + $Rel
    if (-not (Test-KyuuDisplaySafe $disp)) { Set-KyuuPartial 'unsafe_name'; return }
    if ($script:CredFiles -ge $script:MaxFiles) { Set-KyuuPartial 'truncated'; return }
    $bytes = $Preloaded
    try {
        if ($null -eq $bytes) { $bytes = Read-KyuuBounded $real }
        $fi = New-Object System.IO.FileInfo($real)
        $size = [int64]$fi.Length
        $mtime = [int64]0
        if (-not $script:Fixture) { $mtime = [int64]([DateTimeOffset]::new($fi.LastWriteTimeUtc)).ToUnixTimeSeconds() }
    } catch {
        Set-KyuuPartial (Get-KyuuErrorKind $_)
        return
    }
    $script:CredFiles++
    $text = $script:Latin1.GetString($bytes)
    switch ($Mode) {
        'json' { Invoke-KyuuJsonAnalyzer $text }
        'kv' { Invoke-KyuuKvAnalyzer $text }
        'gitcred' { Invoke-KyuuGitCredAnalyzer $text }
        'pem' { Invoke-KyuuPemAnalyzer $text $bytes }
        default { Reset-KyuuSink }
    }
    Write-KyuuRecord 'file' @($disp, $Class, $User, $UserSid, $size, $mtime)
    if ($size -gt $script:MaxParseBytes) { Write-KyuuRecord 'trunc' @($disp) }
    foreach ($e in $script:SinkEntries) {
        Write-KyuuRecord 'entry' @($disp, $e[1], $e[2], $e[3], $e[0], $e[4])
    }
    if ($script:Fixture) {
        if ($script:FixtureAcl.ContainsKey($disp)) {
            $a = $script:FixtureAcl[$disp]
            Write-KyuuRecord 'acl' @($disp, $a[0], $a[1])
        }
    } else {
        $acl = Get-KyuuAclFields $real
        if ($acl[2] -ceq 'ok') { Write-KyuuRecord 'acl' @($disp, $acl[0], $acl[1]) } else { Set-KyuuPartial $acl[2] }
    }
    Write-KyuuRecord 'end' @($disp)
}

function Get-KyuuGlob {
    param([string]$Dir, [string]$Prefix, [string]$Suffix)
    $names = New-Object 'System.Collections.Generic.List[string]'
    if (-not (Test-KyuuPath $Dir 'dir')) { return ,$names.ToArray() }
    try {
        foreach ($e in [System.IO.Directory]::GetFileSystemEntries($Dir)) {
            $name = [System.IO.Path]::GetFileName($e)
            if ($name.StartsWith('.', [System.StringComparison]::Ordinal)) { continue }
            if ($Prefix.Length -gt 0 -and -not $name.StartsWith($Prefix, [System.StringComparison]::Ordinal)) { continue }
            if ($Suffix.Length -gt 0 -and -not $name.EndsWith($Suffix, [System.StringComparison]::Ordinal)) { continue }
            $names.Add($name)
        }
    } catch {
        Set-KyuuPartial (Get-KyuuErrorKind $_)
    }
    $arr = $names.ToArray()
    [Array]::Sort($arr, [System.StringComparer]::Ordinal)
    return ,$arr
}

function Write-KyuuCredHome {
    param([string]$RealHome, [string]$User, [string]$UserSid)
    $disp = Get-KyuuCredDisplayBase $RealHome
    foreach ($c in $script:CredCatalog) {
        Write-KyuuCredFile $RealHome $disp $c[2] $c[0] $c[1] $User $UserSid $null
    }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    foreach ($m in (Get-KyuuGlob ($RealHome + $sep + '.oci') '' '.pem')) {
        Write-KyuuCredFile $RealHome $disp ('.oci/' + $m) 'oci_api_key' 'pem' $User $UserSid $null
    }
    foreach ($m in (Get-KyuuGlob ($RealHome + $sep + '.ssh') 'id_' '')) {
        if ($m.EndsWith('.pub', [System.StringComparison]::Ordinal)) { continue }
        Write-KyuuCredFile $RealHome $disp ('.ssh/' + $m) 'ssh_private_key' 'pem' $User $UserSid $null
    }
    foreach ($sub in @('', 'litellm', '.litellm')) {
        $dirRel = $sub
        $dirReal = $RealHome
        if ($sub.Length -gt 0) {
            $dirReal = $RealHome + $sep + $sub
            if (-not (Test-KyuuPath $dirReal 'dir') -or (Test-KyuuReparse $dirReal)) { continue }
        }
        foreach ($g in $script:GatewayNames) {
            $rel = $g
            if ($dirRel.Length -gt 0) { $rel = $dirRel + '/' + $g }
            $real = $dirReal + $sep + $g
            if (-not (Test-KyuuPath $real 'file') -or (Test-KyuuReparse $real)) { continue }
            $bytes = $null
            try { $bytes = Read-KyuuBounded $real } catch { Set-KyuuPartial (Get-KyuuErrorKind $_); continue }
            if (-not $script:GatewayRe.IsMatch($script:Latin1.GetString($bytes))) { continue }
            Write-KyuuCredFile $RealHome $disp $rel 'llm_gateway_config' 'kv' $User $UserSid $bytes
        }
    }
}

function Get-KyuuHomeName {
    param([string]$Sid, [string]$Path)
    $name = Resolve-KyuuSidName $Sid
    if ($name.Length -gt 0) {
        $slash = $name.IndexOf('\')
        if ($slash -ge 0) {
            $dom = $name.Substring(0, $slash)
            if ([string]::Equals($dom, $script:ComputerName, [System.StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($dom, 'NT AUTHORITY', [System.StringComparison]::OrdinalIgnoreCase)) {
                $name = $name.Substring($slash + 1)
            }
        }
        return $name
    }
    return [System.IO.Path]::GetFileName($Path.TrimEnd('\'))
}

function Write-KyuuCredentialFiles {
    $script:CredFiles = 0
    $script:FixtureAcl = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    if ($script:Fixture) {
        Write-KyuuRecord 'scan' @('fixture')
        $records = Read-KyuuFixtureRecords 'win_credential_acl'
        if ($null -ne $records) {
            foreach ($arr in $records) {
                if ($arr.Count -ge 4 -and [string]$arr[0] -ceq 'acl') { $script:FixtureAcl[[string]$arr[1]] = @([string]$arr[2], [string]$arr[3]) }
            }
        }
        $usersDir = Join-Path $script:Root 'Users'
        $homes = Get-KyuuGlob $usersDir '' ''
        $count = 0
        foreach ($h in $homes) {
            $real = $usersDir + [System.IO.Path]::DirectorySeparatorChar + $h
            if (-not (Test-KyuuPath $real 'dir') -or (Test-KyuuReparse $real)) { continue }
            $count++
            if ($count -gt $script:MaxHomes) { Set-KyuuPartial 'truncated'; break }
            Write-KyuuCredHome $real $h ''
        }
        return
    }
    if ($script:Elevated) { Write-KyuuRecord 'scan' @('root') } else { Write-KyuuRecord 'scan' @('user'); Set-KyuuPartial 'requires_admin' }
    $prof = Get-KyuuProfilePaths
    if (-not $prof[1]) { Set-KyuuPartial 'profiles' }
    $profiles = $prof[0]
    $sids = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in $profiles.Keys) { $sids.Add($k) }
    $arr = $sids.ToArray()
    [Array]::Sort($arr, [System.StringComparer]::Ordinal)
    $count = 0
    foreach ($sid in $arr) {
        if (-not ($sid.StartsWith('S-1-5-21-', [System.StringComparison]::Ordinal) -or $sid -ceq 'S-1-5-18' -or $sid -ceq 'S-1-5-19' -or $sid -ceq 'S-1-5-20')) { continue }
        $real = $profiles[$sid].TrimEnd('\')
        if (-not (Test-KyuuPath $real 'dir')) { continue }
        if (-not (Test-KyuuDisplaySafe $real)) { Set-KyuuPartial 'unsafe_name'; continue }
        $count++
        if ($count -gt $script:MaxHomes) { Set-KyuuPartial 'truncated'; break }
        Write-KyuuCredHome $real (Get-KyuuHomeName $sid $real) $sid
    }
}

function Write-KyuuAcls {
    if ($script:AclDropped) { Set-KyuuPartial 'truncated' }
    # A service or task runs a file whose presence could not be checked (Test-KyuuFile).
    if ($script:CommandUnchecked) { Set-KyuuPartial 'unchecked' }
    foreach ($p in $script:AclPaths) {
        $kind = Get-KyuuPathKind $p
        if ($kind -ceq 'missing') {
            Write-KyuuRecord 'acl' @($p, $kind, 'ok', '', '')
            continue
        }
        if ($kind -cne 'file' -and $kind -cne 'dir') {
            # Whether the path exists is unknown.
            Set-KyuuPartial $kind
            Write-KyuuRecord 'acl' @($p, '', $kind, '', '')
            continue
        }
        $a = Get-KyuuAclFields $p
        if ($a[2] -cne 'ok') { Set-KyuuPartial $a[2] }
        Write-KyuuRecord 'acl' @($p, $kind, $a[2], $a[0], $a[1])
    }
}

# ---------------------------------------------------------------------------
# Script files in IIS sites, and probe files. File content is never printed: a file is
# reduced to its metadata, a hash and marker names.
# ---------------------------------------------------------------------------

$script:MaxWebRoots = 48
$script:MaxWebDepth = 8
$script:MaxWebEntries = 40000
$script:MaxWebFiles = 1000
$script:MaxWebOwners = 300
$script:MaxWebReadBytes = 524288
$script:MaxWebSeconds = 60
$script:WebExtensions = @('.aspx', '.ashx', '.asp', '.php', '.phtml', '.jsp', '.jspx', '.cfm', '.war')
# Names and meaning match ha_markers in kyuu-forensic-collect.sh. Repeats are bounded, so a crafted
# file cannot stall the match.
$script:WebMarkers = @(
    @('php_request_to_exec', '(?<![\w>:$.])(?:eval|system|shell_exec|passthru|popen|proc_open|exec)\s{0,8}\([^;]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)\b'),
    @('php_request_to_assert', '(?<![\w>:$.])assert\s{0,8}\(\s{0,8}@?\$_(?:GET|POST|REQUEST|COOKIE)\b'),
    @('php_decode_to_eval', '(?<![\w>:$.])(?:eval|assert)\s{0,8}\(\s{0,8}@?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\b'),
    @('php_request_callable', '\$_(?:GET|POST|REQUEST|COOKIE)\s{0,8}\[[^\]]{1,64}\]\s{0,8}\('),
    @('php_request_input', '\$_(?:GET|POST|REQUEST|COOKIE)\b|php://input'),
    @('jsp_process', 'Runtime\.getRuntime|ProcessBuilder'),
    @('jsp_request_input', 'request\.(?:getParameter|getHeader|getInputStream|getReader|getQueryString)'),
    @('jsp_class_load', 'defineClass|URLClassLoader|extends\s{1,8}ClassLoader'),
    @('asp_process', 'Process\.Start|ProcessStartInfo|WScript\.Shell|Shell\.Application'),
    @('asp_request_input', '\bRequest\s{0,8}(?:\[|\(|\.(?:Form|QueryString|Item|Params|Headers|InputStream|BinaryRead|Files|Cookies))'),
    @('asp_eval_request', '\b(?:eval|execute|executeglobal)[\s(]{1,8}Request\s{0,8}[\[(.]'),
    @('asp_assembly_load', 'Assembly\.Load'),
    @('cfm_execute', '<cfexecute'),
    @('cfm_request_input', '#(?:form|url|cgi)\.'),
    @('database_log_header', '(?:mysqld|mariadbd)[^\x00-\x1F]{0,200}started with:')
)

function Add-KyuuWebRoot {
    param([string]$Path, [string]$Source)
    $p = (Expand-KyuuPath $Path).Replace('/', '\').TrimEnd('\')
    # A drive root and the Windows directory are not sites.
    if ($p.Length -lt 4 -or $p.Substring(1, 2) -cne ':\') { return }
    if ($p.StartsWith($env:SystemRoot, [System.StringComparison]::OrdinalIgnoreCase)) { return }
    if ($script:WebSeen.Contains($p)) { return }
    if ($script:WebRoots.Count -ge $script:MaxWebRoots) { Set-KyuuPartial 'truncated'; return }
    if (-not (Test-KyuuPath $p 'dir')) { return }
    if (Test-KyuuReparse $p) { return }
    [void]$script:WebSeen.Add($p)
    $script:WebRoots.Add(@($p, $Source))
}

function Write-KyuuWebRoots {
    $script:WebRoots = New-Object 'System.Collections.Generic.List[object]'
    $script:WebSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $config = $env:SystemRoot + '\System32\inetsrv\config\applicationHost.config'
    $kind = Get-KyuuPathKind $config
    if ($kind -ceq 'file') {
        try {
            $text = $script:Utf8.GetString((Read-KyuuBounded $config))
            foreach ($m in [regex]::Matches($text, '<virtualDirectory\b[^>]{0,2000}?\bphysicalPath\s*=\s*"([^"<>]{1,400})"')) {
                Add-KyuuWebRoot $m.Groups[1].Value 'iis_config'
            }
        } catch {
            Set-KyuuPartial ('iis_config_' + (Get-KyuuErrorKind $_))
        }
    } elseif ($kind -cne 'missing') {
        Set-KyuuPartial ('iis_config_' + $kind)
    }
    Add-KyuuWebRoot ($env:SystemDrive + '\inetpub\wwwroot') 'default'
}

function Get-KyuuWebMarkers {
    param([byte[]]$Bytes)
    $text = $script:Latin1.GetString($Bytes)
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in $script:WebMarkers) {
        if ([regex]::IsMatch($text, [string]$m[1], [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) { $names.Add([string]$m[0]) }
    }
    if ($names.Count -eq 0) { return 'none' }
    return [string]::Join(';', $names.ToArray())
}

function Write-KyuuWebFiles {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    Write-KyuuWebRoots
    $found = New-Object 'System.Collections.Generic.List[object]'
    $entries = 0
    foreach ($r in $script:WebRoots) {
        $root = [string]$r[0]
        $state = 'ok'
        $dirs = New-Object 'System.Collections.Generic.Queue[string]'
        $depths = New-Object 'System.Collections.Generic.Queue[int]'
        $dirs.Enqueue($root)
        $depths.Enqueue(0)
        while ($dirs.Count -gt 0) {
            if ($clock.Elapsed.TotalSeconds -ge $script:MaxWebSeconds -or $entries -ge $script:MaxWebEntries) {
                $state = 'truncated'
                break
            }
            $dir = $dirs.Dequeue()
            $depth = $depths.Dequeue()
            try {
                foreach ($path in [System.IO.Directory]::GetFiles($dir)) {
                    $entries++
                    if ($script:WebExtensions -notcontains [System.IO.Path]::GetExtension($path)) { continue }
                    $info = New-Object System.IO.FileInfo($path)
                    $stamp = $info.LastWriteTimeUtc
                    if ($info.CreationTimeUtc -gt $stamp) { $stamp = $info.CreationTimeUtc }
                    $found.Add((New-Object PSObject -Property @{ Root = $root; Path = $path; Info = $info; Stamp = $stamp }))
                }
                if ($depth -lt $script:MaxWebDepth) {
                    foreach ($sub in [System.IO.Directory]::GetDirectories($dir)) {
                        $entries++
                        # Another site, or a link that can lead out of this one.
                        if ($script:WebSeen.Contains($sub) -or (Test-KyuuReparse $sub)) { continue }
                        $dirs.Enqueue($sub)
                        $depths.Enqueue($depth + 1)
                    }
                }
            } catch {
                if ($state -ceq 'ok') { $state = Get-KyuuErrorKind $_ }
            }
        }
        if ($state -cne 'ok') { Set-KyuuPartial $state }
        Write-KyuuRecord 'root' @($root, [string]$r[1], $state)
    }

    if ($found.Count -gt $script:MaxWebFiles) { Set-KyuuPartial 'truncated' }
    $count = 0
    foreach ($f in @($found.ToArray() | Sort-Object -Property Stamp -Descending | Select-Object -First $script:MaxWebFiles)) {
        $count++
        $path = [string]$f.Path
        $sid = ''
        $owner = ''
        if ($count -le $script:MaxWebOwners) {
            $acl = Get-KyuuAclFields $path
            $sid = [string]$acl[0]
            $owner = Resolve-KyuuSidName $sid
        }
        $hash = ''
        $markers = 'unread'
        if ($f.Info.Length -le $script:MaxWebReadBytes -and $clock.Elapsed.TotalSeconds -lt $script:MaxWebSeconds) {
            try {
                $bytes = Read-KyuuBounded $path
                $hash = [BitConverter]::ToString($script:Sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
                $markers = Get-KyuuWebMarkers $bytes
            } catch {
                $markers = 'unread'
            }
        }
        Write-KyuuRecord 'file' @([string]$f.Root, $path, $sid, $owner, (Format-KyuuTime $f.Info.LastWriteTimeUtc), (Format-KyuuTime $f.Info.CreationTimeUtc), [string]$f.Info.Length, $hash, $markers)
    }

    $probes = New-Object 'System.Collections.Generic.List[string]'
    $probes.Add($env:ProgramData + '\artx5v')
    foreach ($d in @($env:ProgramData, ($env:SystemRoot + '\Temp'), ($env:SystemDrive + '\Users\Public'), ($env:SystemDrive + '\inetpub\wwwroot'), $env:TEMP)) {
        if ([string]::IsNullOrEmpty($d) -or -not (Test-KyuuPath $d 'dir')) { continue }
        try {
            foreach ($e in [System.IO.Directory]::GetFileSystemEntries($d, 'artex-probe-*')) {
                if ($probes.Count -lt 100) { $probes.Add($e) }
            }
            if ($d -ceq $env:ProgramData) { continue }
            foreach ($e in [System.IO.Directory]::GetFileSystemEntries($d, 'zz*')) {
                if ($probes.Count -lt 100 -and [System.IO.Path]::GetFileName($e) -cmatch '^zz[0-9]{3,8}[_-]?(probe|cfg|perm)(\.[a-z0-9]{1,5})?$') { $probes.Add($e) }
            }
        } catch {
            Set-KyuuPartial (Get-KyuuErrorKind $_)
        }
    }
    foreach ($p in $probes) {
        $kind = Get-KyuuPathKind $p
        if ($kind -cne 'file' -and $kind -cne 'dir') { continue }
        Write-KyuuRecord 'probe' @($p, $kind, (Format-KyuuTime ([System.IO.File]::GetLastWriteTimeUtc($p))))
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

Write-KyuuMeta
Invoke-KyuuSection 'win_listening' { Write-KyuuListening }
Invoke-KyuuSection 'win_network' { Write-KyuuNetwork }
Invoke-KyuuSection 'win_users' { Write-KyuuUsers }
Invoke-KyuuSection 'win_services' { Write-KyuuServices }
Invoke-KyuuSection 'win_tasks' { Write-KyuuTasks }
Invoke-KyuuSection 'win_software' { Write-KyuuSoftware }
Invoke-KyuuSection 'win_firewall' { Write-KyuuFirewall }
Invoke-KyuuSection 'win_rdp' { Write-KyuuRdp }
Invoke-KyuuSection 'win_smb' { Write-KyuuSmb }
Invoke-KyuuSection 'win_winrm' { Write-KyuuWinRm }
Invoke-KyuuSection 'win_defender' { Write-KyuuDefender }
Invoke-KyuuSection 'win_credential_files' { Write-KyuuCredentialFiles }
Invoke-KyuuSection 'win_web_files' { Write-KyuuWebFiles }
Invoke-KyuuSection 'win_acl' { Write-KyuuAcls }
Add-KyuuLine '===KYUU_END==='
Send-KyuuOutput
