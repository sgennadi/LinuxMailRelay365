#requires -Version 7.0
[CmdletBinding()]
param([guid]$TenantId=[guid]::Empty,[string]$Nonce='',[string]$ResultPath='',[switch]$SelfTest)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function AssertTenant {
    $sessions=@(Get-ConnectionInformation -ErrorAction Stop)
    if($sessions.Count -ne 1 -or [guid]$sessions[0].TenantID -ne $TenantId){throw 'wrong_exchange_tenant'}
}
function IsDns([string]$v) {
    $ip=[Net.IPAddress]::None
    return ($v.Length -le 253 -and $v -cmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$' -and -not [Net.IPAddress]::TryParse($v,[ref]$ip))
}
if($SelfTest){
    if(-not (IsDns 'mail.example.org') -or (IsDns '127.0.0.1') -or (IsDns '*.example.org') -or (IsDns 'a..org')){throw 'dns_validation_failed'}
    Write-Output 'ACCEPTED_DOMAIN_DISCOVERY_SELF_TEST=PASS';return
}
if($TenantId -eq [guid]::Empty -or $Nonce -cnotmatch '^[a-f0-9]{64}$' -or
    -not [IO.Path]::IsPathFullyQualified($ResultPath) -or (Test-Path -LiteralPath $ResultPath)){throw 'invalid_read_request'}
Import-Module ExchangeOnlineManagement -ErrorAction Stop
try {
    Connect-ExchangeOnline -Device -ShowBanner:$false -ErrorAction Stop
    AssertTenant
    $all=@(Get-AcceptedDomain -ErrorAction Stop)
    if($all.Count -gt 2048){throw 'domain_inventory_limit'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows=@(foreach($d in $all){
        $name=([string]$d.DomainName).ToLowerInvariant()
        $kind=[string]$d.DomainType
        if((IsDns $name) -and $kind -cin @('Authoritative','InternalRelay')){
            if(-not $seen.Add($name)){throw 'duplicate_domain'}
            [ordered]@{name=$name;kind=$kind}
        }
    })
    AssertTenant
    [ordered]@{schema='lmr365-accepted-domains/v1';tenant=$TenantId.ToString('D');nonce=$Nonce;changesApplied=$false;domains=$rows} |
        ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $ResultPath -Encoding utf8
} finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue }
