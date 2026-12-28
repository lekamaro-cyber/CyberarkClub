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

# --- The 3 (or 2) servers. Root passwords are retrieved from CyberArk. ---
# For each server give: its network Address (what you SSH to), the CyberArk root
# account identity (userName + address used to find it in the vault), and SSH port.
# Set IsPrimary on exactly ONE server (where the test OS accounts are created).
$Servers = @(
    @{ Address = 'srv01.intra.corp'; RootUser = 'root'; RootAddressInVault = 'srv01.intra.corp'; SshPort = 22; IsPrimary = $true  },
    @{ Address = 'srv02.intra.corp'; RootUser = 'root'; RootAddressInVault = 'srv02.intra.corp'; SshPort = 22; IsPrimary = $false },
    @{ Address = 'srv03.intra.corp'; RootUser = 'root'; RootAddressInVault = 'srv03.intra.corp'; SshPort = 22; IsPrimary = $false }
)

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

function Invoke-CaChange {
    <#  Trigger a CPM credential change (optionally the whole dependency group).  #>
    param([string]$AccountId)
    $body = @{ ChangeEntireGroup = [bool]$ChangeEntireGroup }
    return Invoke-PvwaRequest -Url "$ApiBase/Accounts/$AccountId/Change" -Method Post -Body $body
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
    param([string]$Address, [int]$Port, [string]$RootUser, [securestring]$RootPassword)
    $cred = New-Object System.Management.Automation.PSCredential($RootUser, $RootPassword)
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
    [void](Invoke-Ssh $Session "mkdir -p '$dir' && printf '%s' '$b64' | base64 -d > '$Path' && chmod $Perms '$Path'")
    if ($Owner) { [void](Invoke-Ssh $Session "chown $Owner '$Path'") }
}

function Get-RemoteKeyFingerprint {
    <#  Fingerprint of a key file on a server. Works for a private OR public key.
        Returns '' if the file is missing/unreadable.  #>
    param($Session, [string]$Path, [switch]$Private)
    if ($Private) {
        # derive the public key from the private key, then fingerprint it
        return Invoke-Ssh $Session "ssh-keygen -yf '$Path' 2>/dev/null | ssh-keygen -lf - 2>/dev/null | awk '{print `$2}'"
    }
    return Invoke-Ssh $Session "ssh-keygen -lf '$Path' 2>/dev/null | awk '{print `$2}'"
}
#endregion

#region ----------------------------------------------------------- Local key generation
function New-LocalKeyPair {
    <#  Generate a key pair on THIS machine with ssh-keygen. Returns @{ Priv; Pub; PrivPath; PubPath }.  #>
    param([string]$Name)
    if (-not (Test-Path -LiteralPath $LocalKeyDir)) { New-Item -ItemType Directory -Force -Path $LocalKeyDir | Out-Null }
    $priv = Join-Path $LocalKeyDir $Name
    if (Test-Path -LiteralPath $priv) { Remove-Item -LiteralPath $priv, "$priv.pub" -Force -ErrorAction SilentlyContinue }
    $kargs = @('-t', $KeyType, '-N', '', '-f', $priv, '-C', "$Name-stress")
    if ($KeyType -eq 'rsa') { $kargs += @('-b', "$KeyBits") }
    & ssh-keygen @kargs | Out-Null
    return @{
        Priv = (Get-Content -LiteralPath $priv -Raw)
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
        $bl[$primary.Address] = Get-RemoteKeyFingerprint -Session $sshSessions[$primary.Address] -Path "/home/$Name/.ssh/authorized_keys"
        foreach ($d in $deps) { $bl[$d.Address] = Get-RemoteKeyFingerprint -Session $sshSessions[$d.Address] -Path "$DepPrivKeyDir/$Name" -Private }
    }
    return $bl
}

function Wait-RotationComplete {
    <#  Poll ONE account until the vault reports done AND every server shows a new
        fingerprint (or timeout). Returns the measured record.  #>
    param([hashtable]$Target)   # keys: Name, Id, Baseline, Start
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $vaultDone = $null; $vaultFailed = $false; $serverDone = @{}
    while ((Get-Date) -lt $deadline) {
        if (-not $vaultDone) {
            $acct = Get-CaAccountById -AccountId $Target.Id
            $st = "$($acct.secretManagement.status)".ToLower()
            if ($st -eq 'success') { $vaultDone = Get-Date }
            elseif ($st -like '*fail*') { $vaultDone = Get-Date; $vaultFailed = $true }
        }
        if ($VerifyOnServers -and $sshReady) {
            foreach ($srvAddr in @($Target.Baseline.Keys)) {
                if ($serverDone[$srvAddr]) { continue }
                $isPriv = ($srvAddr -ne $primary.Address)
                $path = if ($isPriv) { "$DepPrivKeyDir/$($Target.Name)" } else { "/home/$($Target.Name)/.ssh/authorized_keys" }
                $fp = if ($isPriv) { Get-RemoteKeyFingerprint -Session $sshSessions[$srvAddr] -Path $path -Private } else { Get-RemoteKeyFingerprint -Session $sshSessions[$srvAddr] -Path $path }
                if ($fp -and $fp -ne $Target.Baseline[$srvAddr]) { $serverDone[$srvAddr] = Get-Date }
            }
        }
        $allServers = (-not ($VerifyOnServers -and $sshReady)) -or (@($Target.Baseline.Keys | Where-Object { -not $serverDone[$_] }).Count -eq 0)
        if ($vaultDone -and $allServers) { break }
        Start-Sleep -Seconds $PollIntervalSec
    }
    $rec = [ordered]@{
        Account      = $Target.Name
        AccountId    = $Target.Id
        Started      = $Target.Start.ToString('o')
        VaultStatus  = if ($vaultFailed) { 'failure' } elseif ($vaultDone) { 'success' } else { 'timeout' }
        VaultSeconds = if ($vaultDone) { [math]::Round(($vaultDone - $Target.Start).TotalSeconds, 1) } else { $null }
    }
    $maxServer = $null
    foreach ($srvAddr in @($Target.Baseline.Keys)) {
        $done = $serverDone[$srvAddr]
        $rec["Srv_${srvAddr}_sec"] = if ($done) { [math]::Round(($done - $Target.Start).TotalSeconds, 1) } else { $null }
        if ($done -and (($null -eq $maxServer) -or ($done -gt $maxServer))) { $maxServer = $done }
    }
    $endToEnd = if ($VerifyOnServers -and $sshReady) { $maxServer } else { $vaultDone }
    $rec['EndToEndSeconds'] = if ($endToEnd) { [math]::Round(($endToEnd - $Target.Start).TotalSeconds, 1) } else { $null }
    $rec['PropagatedAll']   = if ($VerifyOnServers -and $sshReady) { (@($Target.Baseline.Keys | Where-Object { -not $serverDone[$_] }).Count -eq 0) } else { 'n/a' }
    return [pscustomobject]$rec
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
$sshSessions = @{}   # server address -> SSH session
$results = New-Object System.Collections.Generic.List[object]

try {
    # ============================= PHASE 1: connect + fetch root passwords =============================
    LogStep "Phase 1: connect to PVWA and fetch the root passwords"
    $script:Token = Invoke-PvwaLogon -Cred $script:Credential -Type $AuthType
    Log "Connected to $PvwaUrl." Green

    $needSsh = ($DoOsSetup -or $DoCleanup -or $VerifyOnServers)
    if ($needSsh) { $sshReady = Assert-PoshSSH }

    foreach ($srv in $Servers) {
        $acct = Find-CaAccount -UserName $srv.RootUser -Address $srv.RootAddressInVault
        if (-not $acct) { Log "  [!] root account not found in CyberArk for $($srv.Address) ($($srv.RootUser)@$($srv.RootAddressInVault))" Red; continue }
        $srv._RootAccountId = $acct.id
        $srv._RootSafe = $acct.safeName
        LogDebug "root for $($srv.Address): account id=$($acct.id) safe=$($acct.safeName)"

        if ($needSsh -and $sshReady) {
            if ($DryRun) { LogWhatIf "retrieve root password for $($srv.Address) and open an SSH session as $($srv.RootUser)" ; continue }
            $pw = Get-CaSecret -AccountId $acct.id -Reason 'SSH stress test'
            $srv._RootSecure = (ConvertTo-SecureString "$pw" -AsPlainText -Force)
            $sess = New-SshToServer -Address $srv.Address -Port $srv.SshPort -RootUser $srv.RootUser -RootPassword $srv._RootSecure
            $sshSessions[$srv.Address] = $sess
            Log "  SSH session open to $($srv.Address) (session $($sess.SessionId))." Green
        }
    }

    # ============================= PHASE 2: OS setup (users + keys over SSH) =============================
    if ($DoOsSetup) {
        LogStep "Phase 2: create test users on PRIMARY and deploy private keys to DEPENDENCY servers"
        $primSess = $sshSessions[$primary.Address]
        for ($idx = 0; $idx -lt $accounts.Count; $idx++) {
            $name = $accounts[$idx]
            $kp = $null
            if (-not $DryRun) { $kp = New-LocalKeyPair -Name $name }

            # 2a) PRIMARY: create the user and install its authorized_keys (public key)
            if ($DryRun) {
                LogWhatIf "on $($primary.Address): useradd $name, install authorized_keys (public key)"
            }
            else {
                [void](Invoke-Ssh $primSess "id -u $name >/dev/null 2>&1 || useradd -m -s $TestUserShell $name")
                $home = "/home/$name"
                Write-RemoteFile -Session $primSess -Path "$home/.ssh/authorized_keys" -Content ($kp.Pub + "`n") -Perms '600' -Owner "${name}:${name}"
                [void](Invoke-Ssh $primSess "chmod 700 '$home/.ssh' && chown -R ${name}:${name} '$home/.ssh'")
            }

            # 2b) DEPENDENCY servers: drop the PRIVATE key under root's ~/.ssh
            foreach ($d in $deps) {
                if ($DryRun) { LogWhatIf "on $($d.Address): write $DepPrivKeyDir/$name (private key, 600, root)"; continue }
                $ds = $sshSessions[$d.Address]
                Write-RemoteFile -Session $ds -Path "$DepPrivKeyDir/$name" -Content $kp.Priv -Perms '600' -Owner 'root:root'
            }

            # 2c) store the initial key with the account record (used at onboarding)
            if (-not $DryRun) { $accounts[$idx] = @{ Name = $name; Priv = $kp.Priv; Pub = $kp.Pub } }
            if ((($idx + 1) % 5) -eq 0) { Log "  ... $($idx + 1)/$($accounts.Count) accounts set up" DarkGray }
        }
        Log "Phase 2 done." Green
    }

    # ============================= PHASE 3: onboard in CyberArk =============================
    $onboarded = @{}   # name -> CyberArk account id
    if ($DoOnboard) {
        LogStep "Phase 3: onboard the test accounts in CyberArk (SSH-key, safe=$Safe)"
        foreach ($a in $accounts) {
            $name = if ($a -is [hashtable]) { $a.Name } else { $a }
            $priv = if ($a -is [hashtable]) { $a.Priv } else { $null }
            if ($DryRun) { LogWhatIf "onboard $name@$($primary.Address) as SSH-key account in safe $Safe (platform $PlatformId)"; continue }
            if (-not $priv) { Log "  [!] no private key for $name (run phase 2 first)" Red; continue }
            try {
                $acct = Add-CaSshKeyAccount -Name "$name-$($primary.Address)" -Address $primary.Address -UserName $name -PrivateKey $priv
                $onboarded[$name] = $acct.id
                LogDebug "onboarded $name -> id=$($acct.id)"
            }
            catch { Log "  [!] onboarding failed for $name : $($_.Exception.Message)" Red }
        }
        Log "Phase 3 done ($($onboarded.Count) onboarded)." Green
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
                    LogonAccount   = "$($d.RootUser)@$($d.RootAddressInVault)"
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
        LogStep "Phase 4: rotate the keys with the CPM and measure propagation (mode=$RotateMode)"
        if ($DryRun) {
            LogWhatIf "for each account: POST /Accounts/{id}/Change (ChangeEntireGroup=$ChangeEntireGroup), then poll vault status + the real key files on every server until all reflect the new key, timing each step"
        }
        else {
            $t0all = Get-Date
            $order = @($onboarded.GetEnumerator() | Sort-Object Name)   # stable, by account name

            if ($RotateMode -eq 'Sequential') {
                Log "  Sequential: one account at a time (trigger -> wait full propagation -> next)" DarkCyan
                foreach ($kv in $order) {
                    $target = @{ Name = $kv.Key; Id = $kv.Value }
                    $target.Baseline = Get-RotationBaseline -Name $target.Name   # baseline right before trigger
                    $target.Start = Get-Date
                    try { Invoke-CaChange -AccountId $target.Id | Out-Null; LogDebug "change triggered for $($target.Name)" }
                    catch { Log "  [!] change trigger failed for $($target.Name): $($_.Exception.Message)" Red; continue }
                    $rec = Wait-RotationComplete -Target $target
                    $results.Add($rec)
                    Log ("  {0}: vault={1}s end-to-end={2}s propagated={3}" -f $rec.Account, $rec.VaultSeconds, $rec.EndToEndSeconds, $rec.PropagatedAll) Green
                }
            }
            else {
                Log "  Burst: trigger all changes, then measure each" DarkCyan
                $targets = @()
                foreach ($kv in $order) { $targets += @{ Name = $kv.Key; Id = $kv.Value; Baseline = (Get-RotationBaseline -Name $kv.Key) } }
                foreach ($target in $targets) {
                    $target.Start = Get-Date
                    try { Invoke-CaChange -AccountId $target.Id | Out-Null; LogDebug "change triggered for $($target.Name)" }
                    catch { Log "  [!] change trigger failed for $($target.Name): $($_.Exception.Message)" Red; $target.Failed = $true }
                }
                foreach ($target in $targets) {
                    if ($target.Failed) { continue }
                    $rec = Wait-RotationComplete -Target $target
                    $results.Add($rec)
                    Log ("  {0}: vault={1}s end-to-end={2}s propagated={3}" -f $rec.Account, $rec.VaultSeconds, $rec.EndToEndSeconds, $rec.PropagatedAll) Green
                }
            }
            Log ("Phase 4 done in {0}s total." -f [math]::Round(((Get-Date) - $t0all).TotalSeconds, 1)) Green
        }
    }

    # ============================= PHASE 6: cleanup =============================
    if ($DoCleanup) {
        LogStep "Phase 6: cleanup (delete CyberArk accounts + remove users/keys)"
        foreach ($name in $accounts | ForEach-Object { if ($_ -is [hashtable]) { $_.Name } else { $_ } }) {
            if ($DryRun) { LogWhatIf "delete CyberArk account $name, userdel on $($primary.Address), remove $DepPrivKeyDir/$name on dependency servers"; continue }
            if ($onboarded.ContainsKey($name)) { try { Remove-CaAccount -AccountId $onboarded[$name] } catch {} }
            if ($sshReady) {
                try { [void](Invoke-Ssh $sshSessions[$primary.Address] "userdel -r $name 2>/dev/null") } catch {}
                foreach ($d in $deps) { try { [void](Invoke-Ssh $sshSessions[$d.Address] "rm -f '$DepPrivKeyDir/$name'") } catch {} }
            }
        }
        Log "Phase 6 done." Green
    }
}
finally {
    foreach ($s in $sshSessions.Values) { try { Remove-SSHSession -SessionId $s.SessionId | Out-Null } catch {} }
    if ($script:Token) { Invoke-PvwaLogoff }
    if (-not $DryRun -and (Test-Path -LiteralPath $LocalKeyDir)) { Remove-Item -LiteralPath $LocalKeyDir -Recurse -Force -ErrorAction SilentlyContinue }
    Log "Disconnected." Cyan
}

# ============================= REPORT =============================
if ($results.Count -gt 0) {
    $results | Export-Csv -LiteralPath $ResultsCsv -NoTypeInformation -Encoding UTF8
    $vals = @($results | Where-Object { $_.EndToEndSeconds } | Select-Object -ExpandProperty EndToEndSeconds)
    Log ""
    LogStep "Results"
    Log  "Accounts rotated  : $($results.Count)"
    if ($vals.Count -gt 0) {
        $sorted = $vals | Sort-Object
        $p95 = $sorted[[math]::Min($sorted.Count - 1, [int][math]::Ceiling(0.95 * $sorted.Count) - 1)]
        Log ("End-to-end (s)    : min={0}  avg={1}  p95={2}  max={3}" -f $sorted[0], [math]::Round(($vals | Measure-Object -Average).Average, 1), $p95, $sorted[-1])
    }
    Log  "CSV               : $ResultsCsv" Green
}
elseif ($DryRun) {
    Log ""
    Log "DRY-RUN complete. Review the planned actions above, then set `$DryRun = `$false to run for real." Yellow
}
