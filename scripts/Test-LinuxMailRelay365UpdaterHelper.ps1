#requires -Version 7.0
<#
Actual published RC20 unsigned updater helper in a disposable STANDARD user
profile. Controller runs only after the pinned ZIP verification.
No production updater switches, signing bypasses or application changes.
#>
[CmdletBinding(DefaultParameterSetName='Controller')]
param(
    [Parameter(Mandatory,ParameterSetName='Controller')][string]$OldExe,
    [Parameter(Mandatory,ParameterSetName='Controller')][string]$CandidateExe,
    [Parameter(Mandatory)][string]$Sandbox,
    [Parameter(Mandatory,ParameterSetName='Worker')][switch]$Worker,
    [Parameter(Mandatory,ParameterSetName='Worker')][string]$ExpectedSid,
    [Parameter(Mandatory,ParameterSetName='Worker')][string]$ControllerLocal,
    [Parameter(Mandatory,ParameterSetName='Worker')][string]$OldSha,
    [Parameter(Mandatory,ParameterSetName='Worker')][string]$NewSha,
    [Parameter(Mandatory,ParameterSetName='Worker')][string]$FailureSha
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Assert([bool]$condition,[string]$message) {
    if (-not $condition) { throw $message }
}
function Sha([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Version([string]$path) {
    return [string](Get-Item -LiteralPath $path).VersionInfo.ProductVersion
}
function IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { return ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $id.Dispose() }
}
function LocalFolder {
    return [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
}
function RunBounded([Diagnostics.ProcessStartInfo]$info,[int]$milliseconds) {
    $process = [Diagnostics.Process]::Start($info)
    if ($null -eq $process) { throw 'Process start failed.' }
    try {
        if (-not $process.WaitForExit($milliseconds)) {
            $process.Kill($true)
            $null = $process.WaitForExit(10000)
            throw 'Process timeout.'
        }
        return $process.ExitCode
    }
    finally { $process.Dispose() }
}
function InvokeHelper([string]$helper,[string]$target,[string]$candidate,[string]$approvedHash) {
    # Keep the exited parent's handle until the helper returns.
    $parent = Start-Process -FilePath $env:ComSpec -ArgumentList '/d /c exit 0' -PassThru
    try {
        Assert ($parent.WaitForExit(15000)) 'Disposable parent did not exit.'
        $psi = [Diagnostics.ProcessStartInfo]::new($helper)
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = [IO.Path]::GetDirectoryName($helper)
        foreach ($arg in @('--apply-preview-update',[string]$parent.Id,$target,$candidate,
                $approvedHash,('0' * 64),$psi.WorkingDirectory,'0.1.1-rc.21')) {
            $psi.ArgumentList.Add($arg)
        }
        return (RunBounded $psi 210000)
    }
    finally { $parent.Dispose() }
}
function NewFixtureCase([string]$name,[string]$source,[string]$payload,[string]$updaterRoot) {
    $live = Join-Path $Sandbox $name
    $stage = Join-Path $updaterRoot ('stage-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($live) | Out-Null
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $target = Join-Path $live 'LinuxMailRelay365.exe'
    $candidate = Join-Path $stage 'LinuxMailRelay365.exe'
    $helper = Join-Path $stage 'LinuxMailRelay365-UpdateHelper.exe'
    [IO.File]::Copy($source,$target)
    [IO.File]::Copy($source,$helper)
    [IO.File]::Copy($payload,$candidate)
    [IO.File]::WriteAllText("$target.bak",'disposable previous backup sentinel')
    return @{Target=$target;Candidate=$candidate;Helper=$helper;PriorSha=(Sha "$target.bak")}
}
function StopSandboxGui([string]$target) {
    foreach ($process in @(Get-Process -Name LinuxMailRelay365 -ErrorAction SilentlyContinue)) {
        try {
            if ($process.Path -and [string]::Equals($process.Path,$target,[StringComparison]::OrdinalIgnoreCase)) {
                $process.Kill($true)
                Assert ($process.WaitForExit(15000)) 'Disposable GUI did not exit.'
            }
        }
        finally { $process.Dispose() }
    }
}
$Sandbox = [IO.Path]::GetFullPath($Sandbox)
$report = Join-Path $Sandbox 'helper-evidence.txt'
if ($Worker) {
    $phase = 'identity'
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { Assert ($identity.User.Value -ceq $ExpectedSid) 'Wrong worker SID.' }
        finally { $identity.Dispose() }
        Assert (-not (IsAdministrator)) 'Worker must not be elevated.'
        $local = LocalFolder
        $userProfile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
        Assert ([IO.Path]::IsPathFullyQualified($local) -and
                [IO.Path]::IsPathFullyQualified($userProfile) -and
                $local.StartsWith($userProfile.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase) -and
                -not [string]::Equals($local,$ControllerLocal,[StringComparison]::OrdinalIgnoreCase)) 'Wrong worker profile.'
        $updaterRoot = Join-Path $local 'LinuxMailRelay365\Updater'
        Assert (-not (Test-Path -LiteralPath $updaterRoot)) 'Worker updater directory must be new.'
        [IO.Directory]::CreateDirectory($updaterRoot) | Out-Null
        $hold = Join-Path $updaterRoot 'manual-review.hold'
        $status = Join-Path $updaterRoot 'last-update-result.txt'
        $source = Join-Path $Sandbox 'source.exe'
        $payload = Join-Path $Sandbox 'candidate.exe'
        $failure = Join-Path $Sandbox 'health-failure.exe'
        Assert ((Sha $source) -ceq $OldSha -and (Sha $payload) -ceq $NewSha -and (Sha $failure) -ceq $FailureSha) 'Input hash mismatch.'
        $phase = 'refusal'
        $a = NewFixtureCase 'live-success' $source $payload $updaterRoot
        Assert ((InvokeHelper $a.Helper $a.Target $a.Candidate ('0' * 64)) -eq 2) 'Wrong digest was not refused.'
        $lease = [IO.File]::Open((Join-Path $updaterRoot 'helper.update.lock'),[IO.FileMode]::OpenOrCreate,
                [IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            Assert ((InvokeHelper $a.Helper $a.Target $a.Candidate $NewSha) -eq 3) 'Competing lock was not refused.'
        }
        finally { $lease.Dispose() }
        Assert ((Sha $a.Target) -ceq $OldSha -and (Sha "$($a.Target).bak") -ceq $a.PriorSha -and
                -not (Test-Path -LiteralPath "$($a.Target).update-new") -and
                -not (Test-Path -LiteralPath $status) -and -not (Test-Path -LiteralPath $hold)) 'Refusal modified transaction evidence.'
        $phase = 'genuine-replacement'
        try {
            Assert ((InvokeHelper $a.Helper $a.Target $a.Candidate $NewSha) -eq 0) 'Actual RC20 helper did not install RC21.'
            Assert ((Sha $a.Target) -ceq $NewSha -and (Sha "$($a.Target).bak") -ceq $OldSha -and
                    ([IO.File]::ReadAllText($status).Trim() -ceq 'UNSIGNED_PREVIEW_UPDATE_INSTALLED') -and
                    -not (Test-Path -LiteralPath $hold)) 'Installed/backup evidence mismatch.'
        }
        finally { StopSandboxGui $a.Target }
        $phase = 'failed-health-rollback'
        $b = NewFixtureCase 'live-rollback' $source $failure $updaterRoot
        Assert ((InvokeHelper $b.Helper $b.Target $b.Candidate $FailureSha) -eq 4) 'Actual helper did not report verified rollback.'
        Assert ((Sha $b.Target) -ceq $OldSha -and (Sha "$($b.Target).bak") -ceq $b.PriorSha -and
                -not (Test-Path -LiteralPath "$($b.Target).update-new") -and
                ([IO.File]::ReadAllText($status).Trim() -ceq 'UNSIGNED_PREVIEW_UPDATE_ROLLED_BACK') -and
                (Test-Path -LiteralPath $hold -PathType Leaf)) 'Rollback/hold evidence mismatch.'
        $phase = 'manual-hold'
        $c = NewFixtureCase 'live-hold' $source $payload $updaterRoot
        Assert ((InvokeHelper $c.Helper $c.Target $c.Candidate $NewSha) -eq 2) 'Manual review hold did not refuse another update.'
        Assert ((Sha $c.Target) -ceq $OldSha -and (Sha "$($c.Target).bak") -ceq $c.PriorSha -and
                ([IO.File]::ReadAllText($status).Trim() -ceq 'UNSIGNED_PREVIEW_UPDATE_ROLLED_BACK') -and
                (Test-Path -LiteralPath $hold -PathType Leaf)) 'Hold refusal modified evidence.'
        [IO.File]::WriteAllLines($report,[string[]]@(
            'NATIVE_HELPER_STANDARD_USER=PASS','NATIVE_HELPER_REFUSAL_AND_LOCK=PASS',
            'NATIVE_HELPER_RC20_TO_RC21=PASS','NATIVE_HELPER_FAILED_HEALTH_ROLLBACK=PASS',
            'NATIVE_HELPER_MANUAL_HOLD=PASS'))
        exit 0
    }
    catch {
        # Only bounded synthetic phase/type, no account credentials or paths.
        [IO.File]::WriteAllText($report,"NATIVE_HELPER_FAILED=$phase/" + $_.Exception.GetType().Name)
        exit 1
    }
}

Assert ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and
        [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP) -and (IsAdministrator)) 'Controller requires disposable GitHub-hosted Windows administration.'
$prefix = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\') + '\'
Assert ($Sandbox.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -and
        [IO.Path]::GetFileName($Sandbox) -ceq 'native-helper' -and
        -not (Test-Path -LiteralPath $Sandbox)) 'Native helper sandbox must be a new runner-temporary directory.'
Assert ((Version $OldExe) -match '^0\.1\.1-rc\.20(?:\+.*)?$' -and
        (Version $CandidateExe) -match '^0\.1\.1-rc\.21(?:\+.*)?$') 'Wrong helper version transition.'
[IO.Directory]::CreateDirectory($Sandbox) | Out-Null
$account = $null
$secret = $null
try {
    $source = Join-Path $Sandbox 'source.exe'
    $payload = Join-Path $Sandbox 'candidate.exe'
    $failure = Join-Path $Sandbox 'health-failure.exe'
    $script = Join-Path $Sandbox 'worker.ps1'
    [IO.File]::Copy($OldExe,$source)
    [IO.File]::Copy($CandidateExe,$payload)
    [IO.File]::Copy($PSCommandPath,$script)
    # Inert Win64 PE/product version: intentionally fails health.
    # The real updater is never rebuilt with a testing bypass.
    $fixtureSource = Join-Path $Sandbox 'FixtureHealthFailure.cs'
    @'
using System.Reflection;
[assembly: AssemblyVersion("0.1.1.0")]
[assembly: AssemblyFileVersion("0.1.1.0")]
[assembly: AssemblyInformationalVersion("0.1.1-rc.21")]
internal static class FixtureHealthFailure
{
    private static int Main(string[] args) { return 73; }
}
'@ | Set-Content -LiteralPath $fixtureSource -Encoding utf8
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $csc /nologo /target:winexe /platform:x64 "/out:$failure" $fixtureSource | Out-Host
    Assert ($LASTEXITCODE -eq 0 -and (Version $failure) -ceq '0.1.1-rc.21') 'Health failure fixture not built.'
    $fixtureInfo = [Diagnostics.ProcessStartInfo]::new($failure)
    $fixtureInfo.UseShellExecute = $false
    $fixtureInfo.ArgumentList.Add('--self-test')
    Assert ((RunBounded $fixtureInfo 15000) -eq 73) 'Fixture did not intentionally fail health.'
    $name = 'LMR' + [guid]::NewGuid().ToString('N').Substring(0,14)
    $secret = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N') + '!z9') -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $secret -AccountNeverExpires -Description 'Disposable updater CI worker'
    $sid = $account.SID.Value
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (-not @(Get-LocalGroupMember -SID $users | Where-Object { $_.SID.Value -ceq $sid }).Count) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    & icacls.exe $Sandbox /grant ('*' + $sid + ':(OI)(CI)M') /T /Q | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not grant sandbox-only access.'
    Start-Service -Name seclogon
    $psi = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $Sandbox
    $psi.UserName = $name
    $psi.Domain = $env:COMPUTERNAME
    $psi.Password = $secret
    $psi.LoadUserProfile = $true
    foreach ($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$script,'-Worker',
            '-Sandbox',$Sandbox,'-ExpectedSid',$sid,'-ControllerLocal',(LocalFolder),
            '-OldSha',(Sha $source),'-NewSha',(Sha $payload),'-FailureSha',(Sha $failure))) {
        $psi.ArgumentList.Add($arg)
    }
    $exitCode = RunBounded $psi 780000
    Assert (Test-Path -LiteralPath $report -PathType Leaf) 'Native helper worker returned no evidence.'
    $rows = @([IO.File]::ReadAllLines($report))
    $rows | Write-Output
    $expected = @('NATIVE_HELPER_STANDARD_USER=PASS','NATIVE_HELPER_REFUSAL_AND_LOCK=PASS',
        'NATIVE_HELPER_RC20_TO_RC21=PASS','NATIVE_HELPER_FAILED_HEALTH_ROLLBACK=PASS','NATIVE_HELPER_MANUAL_HOLD=PASS')
    Assert ($exitCode -eq 0 -and $rows.Count -eq $expected.Count) 'Native helper worker failed.'
    foreach ($marker in $expected) { Assert (@($rows | Where-Object { $_ -ceq $marker }).Count -eq 1) 'Missing/duplicate native helper evidence.' }
}
finally {
    if ($null -ne $account) {
        $sid = $account.SID.Value
        try {
            $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
            # Only known executable paths in this disposable sandbox/profile.
            $allowed = @($Sandbox.TrimEnd('\') + '\')
            foreach ($p in $profiles) {
                if ($p.LocalPath) { $allowed += ($p.LocalPath.TrimEnd('\') + '\') }
            }
            foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='LinuxMailRelay365.exe' OR Name='LinuxMailRelay365-UpdateHelper.exe'")) {
                if ($p.ExecutablePath -and @($allowed | Where-Object {
                    $p.ExecutablePath.StartsWith($_,[StringComparison]::OrdinalIgnoreCase)
                }).Count -gt 0) { Invoke-CimMethod -InputObject $p -MethodName Terminate | Out-Null }
            }
            foreach ($p in @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) {
                if (-not $p.Loaded -and -not $p.Special) { Remove-CimInstance -InputObject $p }
            }
        }
        finally { Remove-LocalUser -SID $account.SID }
    }
    if ($null -ne $secret) { $secret.Dispose() }
}
