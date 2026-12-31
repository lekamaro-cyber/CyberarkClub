<#
.SYNOPSIS
    CyberArk SSH stress test: populate test SSH-key accounts across a few servers,
    distribute each account's PRIVATE key onto the root accounts of the other
    servers (dependencies), then rotate the keys with the CPM and MEASURE how long
    the full propagation takes (vault + every server that holds a copy of the key).

.DESCRIPTION
    Goal: measure CyberArk CPM performance for SSH-key rotation when the same
    private key lives in several places (a "dependency" topology).

    Topology built by this script (all configurable below):
      - PRIMARY server      : holds the test OS accounts (svc-stress-01..N). Each
                              account has the matching PUBLIC key in authorized_keys.
      - DEPENDENCY servers  : each account's PRIVATE key is copied under root's
                              ~/.ssh (so root there can log in as the test account).
      - CyberArk            : each test account is onboarded as an SSH-key account
                              (private key in the vault). Rotating it must update the
                              authorized_keys on PRIMARY and every private-key copy
                              on the DEPENDENCY servers.

    Phases (toggles below, run them one at a time while testing):
      1. Connect to PVWA, resolve the 3 root accounts, fetch their passwords.
      2. $DoOsSetup   : create users + deploy keys over SSH (root).
      3. $DoOnboard   : onboard the test accounts in CyberArk (SSH-key).
      4. $DoRotate    : trigger CPM key change and TIME the end-to-end propagation,
                        verified by reading the real key files on every server.
      5. Report       : per-account + aggregate timings (CSV + console).
      6. $DoCleanup   : delete the CyberArk accounts and remove users/keys.

    SAFETY: $DryRun is $TRUE by default. Nothing is created, changed or deleted
    until you set $DryRun = $false. This tool creates OS accounts and connects as
    root over SSH — review the CONFIGURATION, run on a test environment only.

.NOTES
    Requires PowerShell 5.1+ and the Posh-SSH module for the SSH/SCP parts
    (Install-Module Posh-SSH -Scope CurrentUser). The CyberArk part only needs the
    PVWA REST API. Dependency auto-propagation by the CPM assumes CyberArk already
    knows the private-key-file dependencies (via Discovery or the usages added on
    the platform); the measurement here reads the real files on each server, so it
    reports the true propagation time regardless of how dependencies were declared.
#>

# =====================================================================================
# ============================  CONFIGURATION (EDIT THIS)  =============================
# =====================================================================================

# --- Safety ---
$DryRun   = $true     # $true = plan only, change NOTHING. Set $false to actually run.
$DoOsSetup = $true    # phase 2: create users + deploy keys over SSH
$DoOnboard = $true    # phase 3: onboard the accounts in CyberArk
$DoRotate  = $true    # phase 4: rotate + measure
$DoCleanup = $false   # phase 6: remove everything created by this script

# --- PVWA / CyberArk ---
$PvwaUrl  = 'https://oneconnection.intra.corp'   # <-- EDIT: PVWA URL (the CyberArk server)
$AuthType = 'LDAP'                               # 'CyberArk' | 'LDAP' | 'RADIUS'
$PvwaUsername = ''                               # empty = prompt at runtime
$PvwaPassword = ''                               # empty = secure prompt (recommended)
$SkipCertificateCheck = $false
$MaxRelogon  = 3

# --- The 3 (or 2) servers. The PRIVILEGED account's password is retrieved from CyberArk. ---
# On hardened hosts root SSH login is disabled (PermitRootLogin no), so use a NON-ROOT
# privileged account that can log in AND has sudo (e.g. 'adminunx'). The script connects
# as it and runs privileged commands via sudo (set $UseSudo below).
# For each server give: Address (what you SSH to), the privileged account identity in the
# vault (PrivUser + PrivAddressInVault), and SSH port. Set IsPrimary on exactly ONE server.
$Servers = @(
    @{ Address = 'FRPRDSRV10027'; PrivUser = 'adminunx'; PrivAddressInVault = 'FRPRDSRV10027'; SshPort = 2222; IsPrimary = $true  },
    @{ Address = 'FRPRDSRV10028'; PrivUser = 'adminunx'; PrivAddressInVault = 'FRPRDSRV10028'; SshPort = 2222; IsPrimary = $false },
    @{ Address = 'FRDRPSRV10024'; PrivUser = 'adminunx'; PrivAddressInVault = 'FRDRPSRV10024'; SshPort = 2222; IsPrimary = $false }
)
$UseSudo = $true                       # prefix privileged commands with sudo (non-root login)

# --- Test accounts to create ---
$AccountCount     = 20                 # how many test SSH-key accounts (20-30)
$AccountPrefix    = 'svc-stress'       # OS user = svc-stress-01, -02, ...
$AccountNumFormat = 'D2'               # 2-digit numbering (D2 -> 01); use D3 for 100+
$TestUserShell    = '/bin/bash'
$RemovePrivKeyFromPrimary = $true      # on PRIMARY keep only authorized_keys (public), no private key

# --- SSH key options (initial keys this script generates for onboarding) ---
$KeyType = 'ed25519'                   # 'ed25519' | 'rsa'
$KeyBits = 3072                        # only used for rsa
# Where each account's PRIVATE key is copied on the DEPENDENCY servers (root's ~/.ssh)
$DepPrivKeyDir = '/root/.ssh'          # file name = <AccountPrefix>-<nn>
# Local scratch dir for generated keys (on THIS machine). Cleaned at the end.
$LocalKeyDir = "$env:TEMP\ca-stress-keys"

# --- CyberArk onboarding ---
$Safe        = 'STRESS-TEST-SSH'       # safe that will hold the test accounts
$PlatformId  = 'UnixSSHKeys'           # SSH-key platform id (adjust to your platform)
$AutomaticManagement = $true           # let the CPM manage (required to rotate)

# --- Bulk-upload CSV for the DEPENDENT accounts (PVWA 'Bulk upload of accounts' format) ---
# The script generates a ready-to-import CSV: one row per (account x dependency server),
# each dependent linked to its master via linkedAccountNameIndex1. Import it in PVWA
# instead of creating the dependencies by hand.
$DependentPlatformId = $PlatformId     # platform for the dependent accounts (often same as master)
$BulkSecretMode      = 'Empty'         # 'Empty' (dependent syncs from master via the link) | 'PrivateKey' (embed the key)
$MasterFolder        = 'Root'          # vault folder of the master accounts (usually 'Root')

# --- Dependencies (created manually in CyberArk, no Discovery) ---
# After onboarding, the script lists every private-key dependency it placed on the
# servers (what you must register in CyberArk by hand), exports it to a CSV, then
# PAUSES until you type OK — so you can create the dependencies, then let it rotate.
$PauseForDependencies = $true

# --- Rotation / measurement ---
$RotateMode      = 'Sequential'        # 'Sequential' (one by one) | 'Burst' (all then wait)
$ChangeEntireGroup = $true             # ask CPM to change the account AND its dependencies
$PollIntervalSec = 5                   # how often to check vault status + key files
$TimeoutSec      = 900                 # give up on one account after this long
$VerifyOnServers = $true               # SSH-verify the real key files changed (ground truth)

# --- Measurement depth ---
$RepeatCount   = 3                     # rotations per account (for stable averages). 1 = single pass
$WarmupRuns    = 1                     # first N runs per account excluded from the averages (cold CPM queue)
$Operations    = @('Change')           # subset of 'Change','Verify','Reconcile' to measure, in order
$FunctionalTest = $true                # after a Change/Reconcile, SSH-login with the new key to prove it works
$SplitQueueVsChange = $true            # approximate CPM queue-wait vs actual-change via status transitions

# --- Robustness ---
$PreFlight   = $true                   # pre-flight checks (PVWA / safe / platform / SSH / DNS) before anything
$StateFile   = "$OutputDir\state_$AccountPrefix.json"   # checkpoint for resume / idempotence
$CleanupMode = 'Created'               # 'Created' = only what this run tracked | 'ByPrefix' = everything matching $AccountPrefix (even after a crash)

# --- Output ---
$OutputDir = "$PSScriptRoot\Output"
$ResultsCsv = "$OutputDir\StressTest_SSH_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').csv"

$DebugMode = $true
# =====================================================================================
# ==============================  END OF CONFIGURATION  ===============================
# =====================================================================================

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

#region ----------------------------------------------------------- TLS / cert
if ($SkipCertificateCheck) {
    if ($PSVersionTable.PSEdition -eq 'Core') { $script:IrmExtra = @{ SkipCertificateCheck = $true } }
    else {
        add-type @"
            using System.Net; using System.Security.Cryptography.X509Certificates;
            public class TrustAllCertsPolicy : ICertificatePolicy {
                public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) { return true; }
            }
"@
        [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
        $script:IrmExtra = @{}
    }
}
else { $script:IrmExtra = @{} }

$PvwaUrl = $PvwaUrl.TrimEnd('/')
$ApiBase = "$PvwaUrl/PasswordVault/api"
$script:Sudo = if ($UseSudo) { 'sudo ' } else { '' }   # prefix for privileged remote commands
#endregion

#region ----------------------------------------------------------- Logging
function Log      { param($m, $c = 'Gray')    Write-Host $m -ForegroundColor $c }
function LogStep  { param($m) Write-Host "==> $m" -ForegroundColor Cyan }
function LogDebug { param($m) if ($DebugMode) { Write-Host "[DEBUG] $m" -ForegroundColor DarkGray } }
function LogWhatIf{ param($m) Write-Host "[DRY-RUN] would: $m" -ForegroundColor Yellow }

function Wait-ForOk {
    <#  Block until the user types OK (case-insensitive). ABORT raises to stop.  #>
    param([string]$Prompt = "Type OK to continue, or ABORT to stop")
    while ($true) {
        $ans = Read-Host $Prompt
        if ("$ans" -match '^(?i)\s*ok\s*$')    { return }
        if ("$ans" -match '^(?i)\s*abort\s*$') { throw "Aborted by user at the dependency gate." }
        Write-Host "  (type OK to continue, or ABORT to stop)" -ForegroundColor DarkGray
    }
}
#endregion

#region ----------------------------------------------------------- PVWA REST (reused helpers)
function Invoke-PvwaLogon {
    param([pscredential]$Cred, [string]$Type)
    $url = "$ApiBase/auth/$Type/Logon"
    $body = @{ username = $Cred.UserName; password = $Cred.GetNetworkCredential().Password; concurrentSession = $true } | ConvertTo-Json
    $token = Invoke-RestMethod -Uri $url -Method Post -Body $body -ContentType 'application/json' @script:IrmExtra
    return ($token -replace '"', '')
}
function Invoke-PvwaLogoff {
    try { Invoke-RestMethod -Uri "$ApiBase/auth/Logoff" -Method Post -Headers @{ Authorization = $script:Token } @script:IrmExtra | Out-Null } catch {}
}
function Get-HttpStatusCode {
    param($ErrorRecord)
    try { if ($ErrorRecord.Exception.Response) { return [int]$ErrorRecord.Exception.Response.StatusCode } } catch {}
    if ("$($ErrorRecord.Exception.Message)" -match '\((\d{3})\)') { return [int]$Matches[1] }
    return 0
}
function Invoke-PvwaRequest {
    param([string]$Url, [string]$Method = 'Get', $Body = $null)
    $tries = 0
    while ($true) {
        $tries++
        try {
            $headers = @{ Authorization = $script:Token }
            if ($null -ne $Body) {
                $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 10 }
                return Invoke-RestMethod -Uri $Url -Method $Method -Headers $headers -Body $json -ContentType 'application/json' @script:IrmExtra
            }
            return Invoke-RestMethod -Uri $Url -Method $Method -Headers $headers @script:IrmExtra
        }
        catch {
            $status = Get-HttpStatusCode $_
            if ($status -eq 401 -and $tries -le $MaxRelogon) {
                Log "    Session lost (401) -> re-logon ($tries/$MaxRelogon)..." Yellow
                Start-Sleep -Milliseconds 500
                $script:Token = Invoke-PvwaLogon -Cred $script:Credential -Type $script:AuthType
                continue
            }
            throw
        }
    }
}

function Get-RestErrorBody {
    <#  Extract the server's response body (the real CyberArk error) from an error.  #>
    param($ErrorRecord)
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { return "$($ErrorRecord.ErrorDetails.Message)" }
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp) {
            $s = $resp.GetResponseStream(); $s.Position = 0
            $r = New-Object System.IO.StreamReader($s)
            $body = $r.ReadToEnd(); $r.Close()
            if ($body) { return $body }
        }
    }
    catch {}
    return "$($ErrorRecord.Exception.Message)"
}
#endregion

#region ----------------------------------------------------------- CyberArk account helpers
function Find-CaAccount {
    <#  Find one account by userName + address. Returns the account object or $null.  #>
    param([string]$UserName, [string]$Address)
    $q = "search=$([uri]::EscapeDataString("$UserName $Address"))&searchType=contains&limit=50"
    $resp = Invoke-PvwaRequest -Url "$ApiBase/Accounts?$q"
    return $resp.value | Where-Object {
        $_.userName -and ($_.userName.ToLower() -eq $UserName.ToLower()) -and
        $_.address -and ($_.address.ToLower() -eq $Address.ToLower())
    } | Select-Object -First 1
}

function Get-CaSecret {
    <#  Retrieve an account's secret (password or key) from the vault.  #>
    param([string]$AccountId, [string]$Reason = 'SSH stress test setup')
    $body = @{ reason = $Reason }
    return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId/Password/Retrieve" -Method Post -Body $body
}

function Add-CaSshKeyAccount {
    <#  Onboard an SSH-key account (private key as the secret). Returns the new account.  #>
    param([string]$Name, [string]$Address, [string]$UserName, [string]$PrivateKey)
    $body = [ordered]@{
        name       = $Name
        address    = $Address
        userName   = $UserName
        platformId = $PlatformId
        safeName   = $Safe
        secretType = 'key'
        secret     = $PrivateKey
        secretManagement = @{ automaticManagementEnabled = [bool]$AutomaticManagement }
    }
    return Invoke-PvwaRequest -Url "$ApiBase/Accounts" -Method Post -Body $body
}

function Invoke-CaOperation {
    <#  Trigger a CPM operation: 'Change' | 'Verify' | 'Reconcile'.  #>
    param([string]$AccountId, [string]$Operation)
    switch ($Operation) {
        'Change'    { return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId/Change"    -Method Post -Body @{ ChangeEntireGroup = [bool]$ChangeEntireGroup } }
        'Verify'    { return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId/Verify"     -Method Post -Body @{} }
        'Reconcile' { return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId/Reconcile"  -Method Post -Body @{} }
        default     { throw "Unknown operation '$Operation'" }
    }
}

function Test-CaSafeExists {
    param([string]$SafeName)
    try { Invoke-PvwaRequest -Url "$ApiBase/Safes/$([uri]::EscapeDataString($SafeName))" | Out-Null; return $true } catch { return $false }
}

function Test-CaPlatformExists {
    param([string]$Id)
    try { Invoke-PvwaRequest -Url "$ApiBase/Platforms/$([uri]::EscapeDataString($Id))" | Out-Null; return $true }
    catch {
        # Fallback: some versions restrict GET by id; list and match
        try { $r = Invoke-PvwaRequest -Url "$ApiBase/Platforms?search=$([uri]::EscapeDataString($Id))"; return [bool]($r.Platforms | Where-Object { $_.general.id -eq $Id -or $_.PlatformID -eq $Id }) } catch { return $false }
    }
}

function Find-CaAccountsByPrefix {
    <#  All accounts in a safe whose userName or name starts with a prefix.  #>
    param([string]$SafeName, [string]$Prefix)
    $q = "search=$([uri]::EscapeDataString($Prefix))&searchType=contains&filter=safeName%20eq%20$([uri]::EscapeDataString($SafeName))&limit=1000"
    $resp = Invoke-PvwaRequest -Url "$ApiBase/Accounts?$q"
    return @($resp.value | Where-Object { ($_.userName -like "$Prefix*") -or ($_.name -like "$Prefix*") })
}

function Get-CaAccountById {
    param([string]$AccountId)
    return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId"
}

function Remove-CaAccount {
    param([string]$AccountId)
    Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId" -Method Delete | Out-Null
}
#endregion

#region ----------------------------------------------------------- SSH layer (Posh-SSH)
function Assert-PoshSSH {
    if (Get-Module -ListAvailable -Name Posh-SSH) { Import-Module Posh-SSH -ErrorAction SilentlyContinue; return $true }
    Log "Posh-SSH module not found. Install it once with:  Install-Module Posh-SSH -Scope CurrentUser" Red
    return $false
}

function New-SshToServer {
    <#  Open a Posh-SSH session to a server as root (password from the vault).
        Returns the session object (has .SessionId).  #>
    param([string]$Address, [int]$Port, [string]$PrivUser, [securestring]$PrivPassword)
    $cred = New-Object System.Management.Automation.PSCredential($PrivUser, $PrivPassword)
    return New-SSHSession -ComputerName $Address -Port $Port -Credential $cred -AcceptKey -ConnectionTimeout 30
}

function Invoke-Ssh {
    <#  Run a command on an open SSH session. Returns the trimmed stdout.  #>
    param($Session, [string]$Command, [int]$TimeoutSec = 60)
    $r = Invoke-SSHCommand -SessionId $Session.SessionId -Command $Command -TimeOut $TimeoutSec
    if ($r.ExitStatus -ne 0 -and $DebugMode) { LogDebug "ssh exit=$($r.ExitStatus) on '$Command': $($r.Error)" }
    return ("$($r.Output -join "`n")").Trim()
}

function Write-RemoteFile {
    <#  Write text content to a remote file via base64 (avoids SCP session juggling).
        Sets the given permissions (chmod).  #>
    param($Session, [string]$Path, [string]$Content, [string]$Perms = '600', [string]$Owner = $null)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Content))
    $dir = ($Path -replace '/[^/]+$', '')
    # sudo tee writes into privileged dirs (/root/.ssh, another user's ~/.ssh) when logged in as a non-root account
    [void](Invoke-Ssh $Session "$($script:Sudo)mkdir -p '$dir' && printf '%s' '$b64' | base64 -d | $($script:Sudo)tee '$Path' >/dev/null && $($script:Sudo)chmod $Perms '$Path'")
    if ($Owner) { [void](Invoke-Ssh $Session "$($script:Sudo)chown $Owner '$Path'") }
}

function Test-SshLoginFromDep {
    <#  From a dependency server (root, which holds the account's private key copy),
        try to SSH into the account on the primary with that key. True = key works.  #>
    param($DepSession, [string]$KeyPath, [string]$User, [string]$PrimaryAddr, [int]$Port = 22)
    # sudo: the private key lives under a privileged dir the login account cannot read directly
    $cmd = "$($script:Sudo)ssh -i '$KeyPath' -p $Port -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10 -o UserKnownHostsFile=/dev/null $User@$PrimaryAddr 'echo LOGIN_OK' 2>/dev/null"
    $out = Invoke-Ssh $DepSession $cmd 40
    return ($out -match 'LOGIN_OK')
}

function Get-RemoteKeyFingerprint {
    <#  Fingerprint of a key file on a server. Works for a private OR public key.
        Returns '' if the file is missing/unreadable.  #>
    param($Session, [string]$Path, [switch]$Private)
    if ($Private) {
        # derive the public key from the private key, then fingerprint it (sudo: key under a privileged dir)
        return Invoke-Ssh $Session "$($script:Sudo)ssh-keygen -yf '$Path' 2>/dev/null | ssh-keygen -lf - 2>/dev/null | awk '{print `$2}'"
    }
    return Invoke-Ssh $Session "$($script:Sudo)ssh-keygen -lf '$Path' 2>/dev/null | awk '{print `$2}'"
}
#endregion

#region ----------------------------------------------------------- Local key generation
function New-LocalKeyPair {
    <#  Generate a key pair on THIS machine with ssh-keygen. Returns @{ Priv; Pub; PrivPath; PubPath }.  #>
    param([string]$Name)
    if (-not (Test-Path -LiteralPath $LocalKeyDir)) { New-Item -ItemType Directory -Force -Path $LocalKeyDir | Out-Null }
    $priv = Join-Path $LocalKeyDir $Name
    if (Test-Path -LiteralPath $priv) { Remove-Item -LiteralPath $priv, "$priv.pub" -Force -ErrorAction SilentlyContinue }
    # Empty passphrase: pass '""' (literal two double-quotes), NOT '' — Windows PowerShell
    # drops an empty native argument, which makes ssh-keygen misparse ("Too many arguments").
    $kargs = @('-t', $KeyType, '-N', '""', '-f', $priv, '-C', "$Name-stress", '-q')
    if ($KeyType -eq 'rsa') { $kargs += @('-b', "$KeyBits") }
    & ssh-keygen @kargs 2>&1 | Out-Null
    if (-not (Test-Path -LiteralPath "$priv.pub")) { throw "ssh-keygen did not produce a key for $Name (check `$KeyType='$KeyType')." }
    return @{
        Priv = ((Get-Content -LiteralPath $priv -Raw) -replace "`r`n", "`n")   # LF-only for Linux
        Pub  = (Get-Content -LiteralPath "$priv.pub" -Raw).Trim()
        PrivPath = $priv
        PubPath  = "$priv.pub"
    }
}
#endregion

#region ----------------------------------------------------------- Rotation measurement
function Get-RotationBaseline {
    <#  Capture the current key fingerprint of an account on every server location.  #>
    param([string]$Name)
    $bl = @{}
    if ($VerifyOnServers -and $sshReady) {
        $bl[$primary.Address] = Get-RemoteKeyFingerprint -Session $SessionMap[$primary.Address] -Path "/home/$Name/.ssh/authorized_keys"
        foreach ($d in $deps) { $bl[$d.Address] = Get-RemoteKeyFingerprint -Session $SessionMap[$d.Address] -Path "$DepPrivKeyDir/$Name" -Private }
    }
    return $bl
}

function Get-LastModEpoch {
    param($Acct)
    $v = $Acct.secretManagement.lastModifiedTime
    if ($null -eq $v) { return 0 }
    try { return [double]$v } catch { return 0 }
}

function Invoke-FailureDiagnostics {
    <#  Best-effort: read the vault status detail + a server log snippet on failure.  #>
    param([hashtable]$Target, $Acct)
    $parts = @()
    if ($Acct) { $parts += "vault.status=$($Acct.secretManagement.status)"; if ($Acct.secretManagement.lastModifiedTime) { $parts += "lastModified=$($Acct.secretManagement.lastModifiedTime)" } }
    if ($sshReady -and $SessionMap[$primary.Address]) {
        $log = Invoke-Ssh $SessionMap[$primary.Address] "$($script:Sudo)grep -h '$($Target.Name)' /var/log/secure /var/log/auth.log 2>/dev/null | tail -n 3"
        if ($log) { $parts += "log: $($log -replace '\s+', ' ')" }
    }
    return ($parts -join ' | ')
}

function Wait-RotationComplete {
    <#  Poll ONE account for ONE operation until the vault reports done AND (for a
        Change/Reconcile) every server shows a new key fingerprint. Then optionally
        prove the new key works (functional SSH login). Returns the measured record.
        NOTE: the vault-side queue/change split is approximate (status transitions);
        the server-side timings and the functional test are the ground truth.  #>
    param([hashtable]$Target, [string]$Operation = 'Change')   # Target: Name,Id,Baseline,Start,PreStatus,PreLastMod
    $expectKeyChange = @('Change', 'Reconcile') -contains $Operation
    $useServers = ($VerifyOnServers -and $sshReady -and $expectKeyChange)
    $preStatus  = "$($Target.PreStatus)".ToLower()
    $preLastMod = [double]$Target.PreLastMod
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $vaultDone = $null; $vaultFailed = $false; $serverDone = @{}
    $cpmPickup = $null; $failAcct = $null
    while ((Get-Date) -lt $deadline) {
        if (-not $vaultDone) {
            $acct = Get-CaAccountById -AccountId $Target.Id
            $st = "$($acct.secretManagement.status)".ToLower()
            $lm = Get-LastModEpoch $acct
            if ($SplitQueueVsChange -and (-not $cpmPickup) -and $st -and ($st -ne $preStatus)) { $cpmPickup = Get-Date }  # CPM dequeued it
            if ($st -like '*fail*') { $vaultFailed = $true; $vaultDone = Get-Date; $failAcct = $acct }
            elseif ($st -eq 'success') {
                # success counts only once the secret truly changed (Change/Reconcile) or a transition was seen (Verify)
                if ($expectKeyChange) { if ($lm -gt $preLastMod) { $vaultDone = Get-Date } }
                elseif ($cpmPickup)   { $vaultDone = Get-Date }
            }
        }
        if ($useServers) {
            foreach ($srvAddr in @($Target.Baseline.Keys)) {
                if ($serverDone[$srvAddr]) { continue }
                $isPriv = ($srvAddr -ne $primary.Address)
                $path = if ($isPriv) { "$DepPrivKeyDir/$($Target.Name)" } else { "/home/$($Target.Name)/.ssh/authorized_keys" }
                $fp = if ($isPriv) { Get-RemoteKeyFingerprint -Session $SessionMap[$srvAddr] -Path $path -Private } else { Get-RemoteKeyFingerprint -Session $SessionMap[$srvAddr] -Path $path }
                if ($fp -and $fp -ne $Target.Baseline[$srvAddr]) { $serverDone[$srvAddr] = Get-Date }
            }
        }
        $allServers = (-not $useServers) -or (@($Target.Baseline.Keys | Where-Object { -not $serverDone[$_] }).Count -eq 0)
        if ($vaultDone -and $allServers) { break }
        Start-Sleep -Seconds $PollIntervalSec
    }

    # --- functional proof: can root on a dep server actually log in with the new key? ---
    $functional = 'n/a'
    if ($expectKeyChange -and $FunctionalTest -and $sshReady -and $vaultDone -and -not $vaultFailed) {
        $allOk = $true
        foreach ($d in $deps) {
            $ok = Test-SshLoginFromDep -DepSession $SessionMap[$d.Address] -KeyPath "$DepPrivKeyDir/$($Target.Name)" -User $Target.Name -PrimaryAddr $primary.Address -Port $primary.SshPort
            if (-not $ok) { $allOk = $false }
        }
        $functional = $allOk
    }

    $rec = [ordered]@{
        Account      = $Target.Name
        AccountId    = $Target.Id
        Operation    = $Operation
        Iteration    = $Target.Iteration
        IsWarmup     = [bool]$Target.IsWarmup
        Started      = $Target.Start.ToString('o')
        VaultStatus  = if ($vaultFailed) { 'failure' } elseif ($vaultDone) { 'success' } else { 'timeout' }
        QueueWaitSeconds = if ($cpmPickup) { [math]::Round(($cpmPickup - $Target.Start).TotalSeconds, 1) } else { $null }
        ChangeSeconds    = if ($vaultDone -and $cpmPickup) { [math]::Round(($vaultDone - $cpmPickup).TotalSeconds, 1) } else { $null }
        VaultSeconds     = if ($vaultDone) { [math]::Round(($vaultDone - $Target.Start).TotalSeconds, 1) } else { $null }
    }
    $maxServer = $null
    foreach ($srvAddr in @($Target.Baseline.Keys)) {
        $done = $serverDone[$srvAddr]
        $rec["Srv_${srvAddr}_sec"] = if ($done) { [math]::Round(($done - $Target.Start).TotalSeconds, 1) } else { $null }
        if ($done -and (($null -eq $maxServer) -or ($done -gt $maxServer))) { $maxServer = $done }
    }
    $endToEnd = if ($useServers) { $maxServer } else { $vaultDone }
    $rec['EndToEndSeconds'] = if ($endToEnd) { [math]::Round(($endToEnd - $Target.Start).TotalSeconds, 1) } else { $null }
    $rec['PropagatedAll']   = if ($useServers) { (@($Target.Baseline.Keys | Where-Object { -not $serverDone[$_] }).Count -eq 0) } else { 'n/a' }
    $rec['FunctionalOK']    = $functional
    $rec['Error']           = if ($vaultFailed -or (-not $vaultDone)) { Invoke-FailureDiagnostics -Target $Target -Acct $failAcct } else { $null }
    return [pscustomobject]$rec
}

function Start-OneRotation {
    <#  Capture the baseline + pre-trigger vault state, then trigger the operation.  #>
    param([hashtable]$Target, [string]$Operation)
    $Target.Baseline = Get-RotationBaseline -Name $Target.Name
    $pre = Get-CaAccountById -AccountId $Target.Id
    $Target.PreStatus  = $pre.secretManagement.status
    $Target.PreLastMod = Get-LastModEpoch $pre
    $Target.Start = Get-Date
    Invoke-CaOperation -AccountId $Target.Id -Operation $Operation | Out-Null
    LogDebug "$Operation triggered for $($Target.Name) (iter $($Target.Iteration))"
}
#endregion

#region ----------------------------------------------------------- Pre-flight & state
function Invoke-PreFlight {
    <#  Verify PVWA access, safe, platform, SSH sessions and DNS before doing work.  #>
    LogStep "Pre-flight checks"
    $ok = $true
    Log "  [OK]   PVWA authenticated ($PvwaUrl)" Green
    if ($DoOnboard -or $DoRotate -or $DoCleanup) {
        if (Test-CaSafeExists -SafeName $Safe) { Log "  [OK]   safe '$Safe' exists" Green }
        else { Log "  [FAIL] safe '$Safe' not found / not visible" Red; $ok = $false }
    }
    if ($DoOnboard) {
        if (Test-CaPlatformExists -Id $PlatformId) { Log "  [OK]   platform '$PlatformId' exists" Green }
        else { Log "  [WARN] platform '$PlatformId' not confirmed (continuing)" Yellow }
    }
    if ($DoOsSetup) {
        if (Get-Command ssh-keygen -ErrorAction SilentlyContinue) { Log "  [OK]   ssh-keygen available" Green }
        else { Log "  [FAIL] ssh-keygen not found (needed to generate keys)" Red; $ok = $false }
    }
    foreach ($srv in $Servers) {
        try { [void][System.Net.Dns]::GetHostAddresses($srv.Address); Log "  [OK]   DNS resolves $($srv.Address)" Green }
        catch { Log "  [WARN] DNS cannot resolve $($srv.Address)" Yellow }
        if ($sshReady -and $SessionMap[$srv.Address]) {
            if ((Invoke-Ssh $SessionMap[$srv.Address] "echo PING") -match 'PING') { Log "  [OK]   SSH works on $($srv.Address) (as $($srv.PrivUser))" Green }
            else { Log "  [FAIL] SSH not responding on $($srv.Address)" Red; $ok = $false }
            if ($UseSudo -and $DoOsSetup) {
                if ((Invoke-Ssh $SessionMap[$srv.Address] "sudo -n true 2>&1 && echo SUDO_OK") -match 'SUDO_OK') { Log "  [OK]   passwordless sudo works on $($srv.Address)" Green }
                else { Log "  [FAIL] 'sudo -n' failed on $($srv.Address) for $($srv.PrivUser) (need NOPASSWD sudo)" Red; $ok = $false }
            }
        }
    }
    if (-not $ok -and -not $DryRun) { throw "Pre-flight failed. Fix the [FAIL] items (or set `$PreFlight = `$false)." }
    Log $(if ($ok) { "Pre-flight OK." } else { "Pre-flight: issues above (dry-run, not blocking)." }) $(if ($ok) { 'Green' } else { 'Yellow' })
}

function Import-State {
    <#  Load the resume checkpoint (name -> CyberArk account id).  #>
    if (Test-Path -LiteralPath $StateFile) {
        try {
            $j = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
            $map = @{}
            if ($j.Onboarded) { $j.Onboarded.PSObject.Properties | ForEach-Object { $map[$_.Name] = $_.Value } }
            if ($map.Count) { Log "Resume: loaded $($map.Count) onboarded account(s) from $StateFile" DarkCyan }
            return $map
        }
        catch { return @{} }
    }
    return @{}
}

function Save-State {
    param([hashtable]$Onboarded)
    try {
        [pscustomobject]@{ Prefix = $AccountPrefix; Primary = $primary.Address; Safe = $Safe; Updated = (Get-Date).ToString('o'); Onboarded = $Onboarded } |
            ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StateFile -Encoding UTF8
    }
    catch { LogDebug "could not save state: $($_.Exception.Message)" }
}
#endregion

#region ----------------------------------------------------------- Bulk-upload CSV
function Export-BulkUploadCsv {
    <#  Generate a PVWA 'Bulk upload of accounts' CSV for the DEPENDENT accounts:
        one row per (account x dependency server), each linked to its master.  #>
    param($Accounts)   # array of names (string) or records (@{ Name; Priv })
    $header = 'userName,address,safeName,platformID,secret,automaticManagementEnabled,manualManagementReason,groupName,logonDomain,linkedAccountNameIndex1,linkedAccountSafeIndex1,linkedAccountFolderIndex1,linkedAccountNameIndex2,linkedAccountSafeIndex2,linkedAccountFolderIndex2,linkedAccountNameIndex3,linkedAccountSafeIndex3,linkedAccountFolderIndex3'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine($header)
    foreach ($a in $Accounts) {
        $nm   = if ($a -is [hashtable]) { $a.Name } else { $a }
        $priv = if ($a -is [hashtable]) { $a.Priv } else { $null }
        $master = "$nm-$($primary.Address)"
        $secret = ''
        if ($BulkSecretMode -eq 'PrivateKey' -and $priv) { $secret = '"' + ($priv -replace '"', '""') + '"' }  # quoted, multi-line
        foreach ($d in $deps) {
            $row = @($nm, $d.Address, $Safe, $DependentPlatformId, $secret, 'TRUE', '', '', '',
                     $master, $Safe, $MasterFolder, '', '', '', '', '', '')
            [void]$sb.AppendLine(($row -join ','))
        }
    }
    $path = "$OutputDir\BulkUpload_dependents_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').csv"
    Set-Content -LiteralPath $path -Value $sb.ToString() -Encoding UTF8 -NoNewline
    return $path
}
#endregion

# =====================================================================================
# ===============================  MAIN  ==============================================
# =====================================================================================
if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null }

# Build the list of test account names
$accounts = @()
for ($i = 1; $i -le $AccountCount; $i++) {
    $accounts += ("{0}-{1}" -f $AccountPrefix, $i.ToString($AccountNumFormat))
}
$primary = $Servers | Where-Object { $_.IsPrimary } | Select-Object -First 1
$deps    = @($Servers | Where-Object { -not $_.IsPrimary })
if (-not $primary) { throw "No PRIMARY server (set IsPrimary = `$true on exactly one server)." }

Log ""
LogStep "CyberArk SSH stress test  (DryRun=$DryRun)"
Log  "Primary server    : $($primary.Address)"
Log  "Dependency servers: $(($deps | ForEach-Object { $_.Address }) -join ', ')"
Log  "Test accounts     : $AccountCount ($($accounts[0]) .. $($accounts[-1]))"
Log  "Safe / Platform   : $Safe / $PlatformId"
Log ""

# --- Credentials for the PVWA logon ---
if ($PvwaUsername -and $PvwaPassword) {
    $sec = ConvertTo-SecureString $PvwaPassword -AsPlainText -Force
    $script:Credential = New-Object System.Management.Automation.PSCredential($PvwaUsername, $sec)
}
elseif ($PvwaUsername) { $script:Credential = Get-Credential -UserName $PvwaUsername -Message "CyberArk PVWA password ($AuthType)" }
else { $script:Credential = Get-Credential -Message "CyberArk PVWA credentials ($AuthType)" }
$script:AuthType = $AuthType
$script:Token = $null

$sshReady = $false
$SessionMap = @{}   # server address -> SSH session
$results = New-Object System.Collections.Generic.List[object]

try {
    # ============================= PHASE 1: connect + fetch root passwords =============================
    LogStep "Phase 1: connect to PVWA and fetch the root passwords"
    $script:Token = Invoke-PvwaLogon -Cred $script:Credential -Type $AuthType
    Log "Connected to $PvwaUrl." Green

    $needSsh = ($DoOsSetup -or $DoCleanup -or $VerifyOnServers)
    if ($needSsh) { $sshReady = Assert-PoshSSH }

    foreach ($srv in $Servers) {
        $acct = Find-CaAccount -UserName $srv.PrivUser -Address $srv.PrivAddressInVault
        if (-not $acct) { Log "  [!] root account not found in CyberArk for $($srv.Address) ($($srv.PrivUser)@$($srv.PrivAddressInVault))" Red; continue }
        $srv._PrivAccountId = $acct.id
        $srv._PrivSafe = $acct.safeName
        LogDebug "root for $($srv.Address): account id=$($acct.id) safe=$($acct.safeName)"

        if ($needSsh -and $sshReady) {
            if ($DryRun) { LogWhatIf "retrieve root password for $($srv.Address) and open an SSH session as $($srv.PrivUser)" ; continue }
            $pw = Get-CaSecret -AccountId $acct.id -Reason 'SSH stress test'
            $srv._PrivSecure = (ConvertTo-SecureString "$pw" -AsPlainText -Force)
            $sess = New-SshToServer -Address $srv.Address -Port $srv.SshPort -PrivUser $srv.PrivUser -PrivPassword $srv._PrivSecure
            $SessionMap[$srv.Address] = $sess
            Log "  SSH session open to $($srv.Address) (session $($sess.SessionId))." Green
        }
    }

    if ($PreFlight) { Invoke-PreFlight }

    # ============================= PHASE 2: OS setup (users + keys over SSH) =============================
    if ($DoOsSetup) {
        LogStep "Phase 2: create test users on PRIMARY and deploy private keys to DEPENDENCY servers"
        $primSess = $SessionMap[$primary.Address]
        for ($idx = 0; $idx -lt $accounts.Count; $idx++) {
            $name = $accounts[$idx]
            $kp = $null
            if (-not $DryRun) { $kp = New-LocalKeyPair -Name $name }

            # 2a) PRIMARY: create the user and install its authorized_keys (public key)
            if ($DryRun) {
                LogWhatIf "on $($primary.Address): useradd $name, install authorized_keys (public key)"
            }
            else {
                [void](Invoke-Ssh $primSess "id -u $name >/dev/null 2>&1 || $($script:Sudo)useradd -m -s $TestUserShell $name")
                $userHome = "/home/$name"
                Write-RemoteFile -Session $primSess -Path "$userHome/.ssh/authorized_keys" -Content ($kp.Pub + "`n") -Perms '600' -Owner "${name}:${name}"
                [void](Invoke-Ssh $primSess "$($script:Sudo)chmod 700 '$userHome/.ssh' && $($script:Sudo)chown -R ${name}:${name} '$userHome/.ssh'")
            }

            # 2b) DEPENDENCY servers: drop the PRIVATE key under root's ~/.ssh
            foreach ($d in $deps) {
                if ($DryRun) { LogWhatIf "on $($d.Address): write $DepPrivKeyDir/$name (private key, 600, root)"; continue }
                $ds = $SessionMap[$d.Address]
                Write-RemoteFile -Session $ds -Path "$DepPrivKeyDir/$name" -Content $kp.Priv -Perms '600' -Owner 'root:root'
            }

            # 2c) store the initial key with the account record (used at onboarding)
            if (-not $DryRun) { $accounts[$idx] = @{ Name = $name; Priv = $kp.Priv; Pub = $kp.Pub } }
            if ((($idx + 1) % 5) -eq 0) { Log "  ... $($idx + 1)/$($accounts.Count) accounts set up" DarkGray }
        }
        Log "Phase 2 done." Green
    }

    # ============================= PHASE 3: onboard in CyberArk =============================
    # Seed from the resume checkpoint so a re-run does not duplicate accounts.
    $onboarded = @{}   # name -> CyberArk account id
    $stateOnboarded = Import-State
    foreach ($k in $stateOnboarded.Keys) { $onboarded[$k] = $stateOnboarded[$k] }

    if ($DoOnboard) {
        LogStep "Phase 3: onboard the test accounts in CyberArk (SSH-key, safe=$Safe)"
        $newCount = 0
        foreach ($a in $accounts) {
            $name = if ($a -is [hashtable]) { $a.Name } else { $a }
            $priv = if ($a -is [hashtable]) { $a.Priv } else { $null }
            if ($DryRun) { LogWhatIf "onboard $name@$($primary.Address) as SSH-key account in safe $Safe (platform $PlatformId), unless it already exists"; continue }
            # idempotent: skip if already known (state) or already present in the vault
            if ($onboarded.ContainsKey($name)) { LogDebug "skip $name (already onboarded, from state)"; continue }
            $existing = Find-CaAccount -UserName $name -Address $primary.Address
            if ($existing) { $onboarded[$name] = $existing.id; LogDebug "reuse existing $name -> id=$($existing.id)"; continue }
            if (-not $priv) { Log "  [!] no private key for $name (run phase 2 first)" Red; continue }
            try {
                $acct = Add-CaSshKeyAccount -Name "$name-$($primary.Address)" -Address $primary.Address -UserName $name -PrivateKey $priv
                $onboarded[$name] = $acct.id; $newCount++
                LogDebug "onboarded $name -> id=$($acct.id)"
            }
            catch { Log "  [!] onboarding failed for $name : $($_.Exception.Message)" Red }
        }
        if (-not $DryRun) { Save-State -Onboarded $onboarded }
        Log "Phase 3 done ($newCount new, $($onboarded.Count) total known)." Green
    }

    # ============================= PHASE 3a: bulk-upload CSV for the dependent accounts =============================
    if ($deps.Count -gt 0) {
        $bulkPath = Export-BulkUploadCsv -Accounts $accounts
        $bulkRows = $accounts.Count * $deps.Count
        LogStep "Bulk-upload CSV generated ($bulkRows dependent-account rows, secret=$BulkSecretMode)"
        Log "  Import it in PVWA (Accounts -> Bulk upload) to create the dependents: $bulkPath" Green
    }

    # ============================= PHASE 3b: list dependencies + WAIT for "OK" =============================
    if ($DoRotate -and $PauseForDependencies) {
        LogStep "Phase 3b: dependencies to create MANUALLY in CyberArk (no Discovery)"
        $names = @($accounts | ForEach-Object { if ($_ -is [hashtable]) { $_.Name } else { $_ } })
        $depRows = New-Object System.Collections.Generic.List[object]
        foreach ($nm in $names) {
            foreach ($d in $deps) {
                $depRows.Add([pscustomobject]@{
                    MasterAccount  = "$nm-$($primary.Address)"
                    MasterUser     = $nm
                    MasterAddress  = $primary.Address
                    MasterId       = if ($onboarded.ContainsKey($nm)) { $onboarded[$nm] } else { '(not onboarded)' }
                    DependencyType = 'SSH private key file'
                    OnServer       = $d.Address
                    KeyFilePath    = "$DepPrivKeyDir/$nm"
                    LogonAccount   = "$($d.PrivUser)@$($d.PrivAddressInVault)"
                })
            }
        }
        $depCsv = "$OutputDir\Dependencies_to_create_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').csv"
        $depRows | Export-Csv -LiteralPath $depCsv -NoTypeInformation -Encoding UTF8
        Log ""
        Log "Create these $($depRows.Count) private-key-file dependencies in CyberArk (master account -> key file on server):" Yellow
        $depRows | Select-Object MasterAccount, OnServer, KeyFilePath, LogonAccount | Format-Table -AutoSize | Out-Host
        Log "Full list exported to: $depCsv" Green
        Log ""
        if ($DryRun) {
            LogWhatIf "PAUSE here and wait for you to type OK once the dependencies are created"
        }
        else {
            Log "Create the dependencies above in CyberArk, then type OK to run the rotation test." Cyan
            Wait-ForOk -Prompt "Dependencies created? Type OK to continue (ABORT to stop)"
        }
    }

    # ============================= PHASE 4: rotate + measure =============================
    if ($DoRotate) {
        LogStep "Phase 4: rotate + measure (mode=$RotateMode, repeat=$RepeatCount, warmup=$WarmupRuns, ops=$($Operations -join ','))"
        if ($DryRun) {
            LogWhatIf "for each operation [$($Operations -join ', ')], each account, x$($RepeatCount): trigger (ChangeEntireGroup=$ChangeEntireGroup), poll vault + the real key files on every server, split queue/change, SSH-login with the new key, and time it. First $WarmupRuns run(s) per account marked as warm-up."
        }
        else {
            $t0all = Get-Date
            $order = @($onboarded.GetEnumerator() | Sort-Object Name)   # stable, by account name

            if ($RotateMode -eq 'Sequential') {
                Log "  Sequential: one account at a time, $RepeatCount run(s) each (trigger -> wait full propagation -> next)" DarkCyan
                foreach ($op in $Operations) {
                    foreach ($kv in $order) {
                        for ($it = 1; $it -le $RepeatCount; $it++) {
                            $target = @{ Name = $kv.Key; Id = $kv.Value; Iteration = $it; IsWarmup = ($it -le $WarmupRuns) }
                            try { Start-OneRotation -Target $target -Operation $op }
                            catch { Log "  [!] $op trigger failed for $($target.Name): $($_.Exception.Message)" Red; continue }
                            $rec = Wait-RotationComplete -Target $target -Operation $op
                            $results.Add($rec)
                            $wu = if ($rec.IsWarmup) { ' [warmup]' } else { '' }
                            Log ("  {0} {1} #{2}{3}: vault={4}s end2end={5}s func={6} {7}" -f $rec.Account, $op, $it, $wu, $rec.VaultSeconds, $rec.EndToEndSeconds, $rec.FunctionalOK, $rec.VaultStatus) Green
                        }
                    }
                }
            }
            else {
                Log "  Burst: per operation/iteration, trigger all accounts then measure each" DarkCyan
                foreach ($op in $Operations) {
                    for ($it = 1; $it -le $RepeatCount; $it++) {
                        $targets = @()
                        foreach ($kv in $order) {
                            $target = @{ Name = $kv.Key; Id = $kv.Value; Iteration = $it; IsWarmup = ($it -le $WarmupRuns) }
                            try { Start-OneRotation -Target $target -Operation $op } catch { Log "  [!] $op trigger failed for $($target.Name): $($_.Exception.Message)" Red; $target.Failed = $true }
                            $targets += $target
                        }
                        foreach ($target in $targets) {
                            if ($target.Failed) { continue }
                            $rec = Wait-RotationComplete -Target $target -Operation $op
                            $results.Add($rec)
                            Log ("  {0} {1} #{2}: vault={3}s end2end={4}s func={5} {6}" -f $rec.Account, $op, $it, $rec.VaultSeconds, $rec.EndToEndSeconds, $rec.FunctionalOK, $rec.VaultStatus) Green
                        }
                    }
                }
            }
            Log ("Phase 4 done in {0}s total." -f [math]::Round(((Get-Date) - $t0all).TotalSeconds, 1)) Green
        }
    }

    # ============================= PHASE 6: cleanup =============================
    if ($DoCleanup) {
        LogStep "Phase 6: cleanup (mode=$CleanupMode)"
        # Build the set of accounts to delete from the vault
        $toDelete = @{}   # name -> id
        if ($CleanupMode -eq 'ByPrefix') {
            try {
                foreach ($f in (Find-CaAccountsByPrefix -SafeName $Safe -Prefix $AccountPrefix)) { $toDelete[$f.userName] = $f.id }
                Log "  found $($toDelete.Count) account(s) in '$Safe' matching '$AccountPrefix*'" DarkCyan
            }
            catch { Log "  [!] could not search by prefix: $($_.Exception.Message)" Red }
        }
        else {
            foreach ($k in $onboarded.Keys) { $toDelete[$k] = $onboarded[$k] }
        }

        $delOk = 0; $delKo = 0
        foreach ($kv in $toDelete.GetEnumerator()) {
            if ($DryRun) { LogWhatIf "delete CyberArk account $($kv.Key) (id=$($kv.Value))"; continue }
            try { Remove-CaAccount -AccountId $kv.Value; $delOk++ }
            catch { $delKo++; Log "  [!] delete failed for $($kv.Key) (id=$($kv.Value)): $(Get-RestErrorBody $_)" Red }
        }
        if (-not $DryRun) { Log "  deleted $delOk, failed $delKo" DarkCyan }

        # Servers: remove users (PRIMARY) + private key copies (DEPENDENCY)
        if ($DryRun) {
            LogWhatIf "on $($primary.Address): userdel -r for '$AccountPrefix-*'  |  on dependency servers: rm $DepPrivKeyDir/$AccountPrefix-*"
        }
        elseif ($sshReady) {
            if ($CleanupMode -eq 'ByPrefix') {
                [void](Invoke-Ssh $SessionMap[$primary.Address] "for u in `$(getent passwd | awk -F: '{print `$1}' | grep -E '^$AccountPrefix-'); do $($script:Sudo)userdel -r `$u 2>/dev/null; done")
                foreach ($d in $deps) { [void](Invoke-Ssh $SessionMap[$d.Address] "$($script:Sudo)rm -f $DepPrivKeyDir/$AccountPrefix-*") }
            }
            else {
                foreach ($name in $toDelete.Keys) {
                    [void](Invoke-Ssh $SessionMap[$primary.Address] "$($script:Sudo)userdel -r $name 2>/dev/null")
                    foreach ($d in $deps) { [void](Invoke-Ssh $SessionMap[$d.Address] "$($script:Sudo)rm -f '$DepPrivKeyDir/$name'") }
                }
            }
        }
        if (-not $DryRun -and (Test-Path -LiteralPath $StateFile)) { Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue }
        Log "Phase 6 done." Green
    }
}
finally {
    foreach ($s in $SessionMap.Values) { try { Remove-SSHSession -SessionId $s.SessionId | Out-Null } catch {} }
    if ($script:Token) { Invoke-PvwaLogoff }
    if (-not $DryRun -and (Test-Path -LiteralPath $LocalKeyDir)) { Remove-Item -LiteralPath $LocalKeyDir -Recurse -Force -ErrorAction SilentlyContinue }
    Log "Disconnected." Cyan
}

# ============================= REPORT =============================
function Measure-Stats {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $sorted = @($Values | Sort-Object)
    $avg = ($Values | Measure-Object -Average).Average
    $sd = if ($Values.Count -gt 1) { [math]::Sqrt((($Values | ForEach-Object { [math]::Pow($_ - $avg, 2) } | Measure-Object -Sum).Sum) / ($Values.Count - 1)) } else { 0 }
    $p95 = $sorted[[math]::Min($sorted.Count - 1, [int][math]::Ceiling(0.95 * $sorted.Count) - 1)]
    return [pscustomobject]@{ N = $Values.Count; Min = [math]::Round($sorted[0], 1); Avg = [math]::Round($avg, 1); P95 = [math]::Round($p95, 1); Max = [math]::Round($sorted[-1], 1); StdDev = [math]::Round($sd, 1) }
}

if ($results.Count -gt 0) {
    $results | Export-Csv -LiteralPath $ResultsCsv -NoTypeInformation -Encoding UTF8
    Log ""
    LogStep "Results (warm-up runs excluded from the stats)"
    $measured = @($results | Where-Object { -not $_.IsWarmup })
    Log  "Measured runs     : $($measured.Count) / $($results.Count) total (warm-up: $(@($results | Where-Object { $_.IsWarmup }).Count))"
    $failed = @($measured | Where-Object { $_.VaultStatus -ne 'success' })
    if ($failed.Count) { Log "  failures/timeouts : $($failed.Count)" Red }
    $funcKo = @($measured | Where-Object { $_.FunctionalOK -eq $false })
    if ($funcKo.Count) { Log "  functional KO     : $($funcKo.Count) (new key did not log in)" Red }

    foreach ($op in ($measured | Select-Object -ExpandProperty Operation -Unique)) {
        $opRows = @($measured | Where-Object { $_.Operation -eq $op })
        $e2e = @($opRows | Where-Object { $_.EndToEndSeconds } | ForEach-Object { [double]$_.EndToEndSeconds })
        $vlt = @($opRows | Where-Object { $_.VaultSeconds }   | ForEach-Object { [double]$_.VaultSeconds })
        $s1 = Measure-Stats $e2e; $s2 = Measure-Stats $vlt
        Log ""
        Log "  [$op] ($($opRows.Count) runs)" Cyan
        if ($s2) { Log ("    vault (s)       : min={0} avg={1} p95={2} max={3} sd={4}" -f $s2.Min, $s2.Avg, $s2.P95, $s2.Max, $s2.StdDev) }
        if ($s1) { Log ("    end-to-end (s)  : min={0} avg={1} p95={2} max={3} sd={4}" -f $s1.Min, $s1.Avg, $s1.P95, $s1.Max, $s1.StdDev) }
    }
    Log ""
    Log  "Per-run CSV       : $ResultsCsv" Green
}
elseif ($DryRun) {
    Log ""
    Log "DRY-RUN complete. Review the planned actions above, then set `$DryRun = `$false to run for real." Yellow
}
