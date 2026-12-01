#requires -Version 7.0
# Exchange-only mailbox preparation. Never changes tenant-wide policy or Entra grants.
[CmdletBinding()]
param(
    [ValidateSet('Inspect','Create','CreateAndEnableSmtp','EnableSmtp','Search')][string]$Phase='Inspect',
    [guid]$TenantId=[guid]::Empty,
    [string]$Mailbox='',
    [string]$SearchPrefix='',
    [string]$DisplayName='Linux Mail Relay',
    [string]$Nonce='',
    [string]$ExpectedSha256='',
    [string]$TypedConfirmation='',
    [string]$ResultPath='',
    [guid]$ClientId=[guid]::Empty,
    [guid]$EnterpriseObjectId=[guid]::Empty,
    [switch]$SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function Require([bool]$ok,[string]$code) { if (-not $ok) { throw $code } }
function ValidAddress([string]$value) {
    return ($value.Length -le 254 -and $value -cmatch '^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$' -and $value -notmatch '\.\.')
}
function ValidPrefix([string]$value) {
    return ($value -cmatch '^[a-z0-9][a-z0-9._-]{1,63}$' -and $value -notmatch '\.\.')
}
function GuidText($value) {
    $id=[guid]::Empty
    Require ([guid]::TryParse([string]$value,[ref]$id) -and $id -ne [guid]::Empty) 'invalid_exchange_guid'
    return $id.ToString('D')
}
function HashPlan($plan) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::UTF8.GetBytes(($plan | ConvertTo-Json -Compress -Depth 5)))).ToLowerInvariant()
}
function AssertTenant {
    $sessions=@(Get-ConnectionInformation -ErrorAction Stop)
    Require ($sessions.Count -eq 1 -and (GuidText $sessions[0].TenantID) -ceq $TenantId.ToString('D')) 'wrong_exchange_tenant'
}
function Policy($item,[bool]$allowInherit) {
    $p=$item.PSObject.Properties['SmtpClientAuthenticationDisabled']
    Require ($null -ne $p) 'smtp_policy_missing'
    if ($null -eq $p.Value) {
        Require $allowInherit 'smtp_organization_policy_unknown'
        return 'inherit'
    }
    Require ($p.Value -is [bool]) 'smtp_policy_type_unknown'
    if ($p.Value) { return 'disabled' }
    return 'enabled'
}
function PermissionState {
    if ($ClientId -eq [guid]::Empty) { return 'not_checked' }
    $items=@(Get-ServicePrincipal -ErrorAction Stop)
    Require ($items.Count -le 8192) 'principal_inventory_limit'
    $matches=@($items | Where-Object {
        (GuidText $_.AppId) -ceq $ClientId.ToString('D') -or
        (GuidText $_.ObjectId) -ceq $EnterpriseObjectId.ToString('D')
    })
    Require ($matches.Count -le 1) 'ambiguous_exchange_principal'
    if ($matches.Count -eq 0) { return 'principal_missing' }
    Require ((GuidText $matches[0].AppId) -ceq $ClientId.ToString('D') -and
             (GuidText $matches[0].ObjectId) -ceq $EnterpriseObjectId.ToString('D')) 'exchange_principal_mismatch'
    $auth=@(Test-ServicePrincipalAuthorization -Identity $EnterpriseObjectId.ToString('D') -Resource $Mailbox -ErrorAction Stop)
    Require ($auth.Count -le 256) 'authorization_inventory_limit'
    $smtp=@($auth | Where-Object { [string]$_.RoleName -ceq 'Application SMTP.SendAsApp' })
    foreach ($r in $smtp) { Require ($r.InScope -is [bool]) 'authorization_unverified' }
    if (@($smtp | Where-Object { $_.InScope }).Count -gt 0) { return 'in_scope' }
    return 'not_in_scope'
}
function ReadPlan {
    AssertTenant
    $alias,$domain=$Mailbox.Split('@')
    # Never interpret an arbitrary Get-Mailbox error as absence.
    $matches=@(Get-Recipient -Filter "EmailAddresses -eq 'smtp:$Mailbox'" -ResultSize 2 -ErrorAction Stop)
    Require ($matches.Count -le 1) 'ambiguous_recipient'
    $status='missing'; $id=''; $kind=''; $org='not_checked'; $local='not_checked'; $effective='not_checked'
    $permission='not_checked'; $create=$false
    if ($matches.Count -eq 1) {
        $recipient=$matches[0]
        $kind=[string]$recipient.RecipientTypeDetails
        $id=GuidText $recipient.Guid
        if (([string]$recipient.PrimarySmtpAddress).ToLowerInvariant() -cne $Mailbox -or
            $kind -cnotin @('SharedMailbox','UserMailbox')) { $status='conflict' }
        else {
            $rows=@(Get-Mailbox -Identity $id -ErrorAction Stop)
            Require ($rows.Count -eq 1 -and (GuidText $rows[0].Guid) -ceq $id -and
                ([string]$rows[0].PrimarySmtpAddress).ToLowerInvariant() -ceq $Mailbox -and
                [string]$rows[0].RecipientTypeDetails -ceq $kind) 'mailbox_identity_changed'
            $status='existing'
            $o=@(Get-TransportConfig -ErrorAction Stop)
            $m=@(Get-CASMailbox -Identity $id -ErrorAction Stop)
            Require ($o.Count -eq 1 -and $m.Count -eq 1 -and (GuidText $m[0].Guid) -ceq $id) 'smtp_policy_ambiguous'
            $org=Policy $o[0] $false
            $local=Policy $m[0] $true
            $effective=if ($local -ceq 'inherit') { $org } else { $local }
            $permission=PermissionState
        }
    } elseif ($alias -cmatch '^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$') {
        $domains=@(Get-AcceptedDomain -ErrorAction Stop | Where-Object {
            ([string]$_.DomainName).ToLowerInvariant() -ceq $domain -and [string]$_.DomainType -ceq 'Authoritative'
        })
        $aliases=@(Get-Recipient -Filter "Alias -eq '$alias'" -ResultSize 2 -ErrorAction Stop)
        # New-Mailbox must still enforce server-side uniqueness. A hidden or
        # soft-deleted object can cause a refusal; never recover/delete it here.
        $create=($domains.Count -eq 1 -and $aliases.Count -eq 0)
    }
    AssertTenant
    return [ordered]@{
        schema='linuxmailrelay365-primary-mailbox/v1'; tenant=$TenantId.ToString('D')
        mailbox=$Mailbox; displayName=$DisplayName; status=$status; mailboxGuid=$id; kind=$kind
        organizationPolicy=$org; mailboxPolicy=$local; effectivePolicy=$effective
        createAllowed=[bool]$create; permission=$permission
        clientId=$ClientId.ToString('D'); enterpriseObjectId=$EnterpriseObjectId.ToString('D')
    }
}
function SearchMailboxes {
    AssertTenant
    Require (ValidPrefix $SearchPrefix) 'invalid_search_prefix'
    # Prefix only, no arbitrary OPATH or unlimited tenant enumeration.
    $matches=@(Get-Mailbox -Filter "Alias -like '$($SearchPrefix)*'" -RecipientTypeDetails SharedMailbox,UserMailbox -ResultSize 51 -ErrorAction Stop)
    Require ($matches.Count -le 51) 'mailbox_search_limit'
    $addresses=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $unsupported=0
    $rows=@(foreach ($item in ($matches | Select-Object -First 50)) {
        $address=([string]$item.PrimarySmtpAddress).ToLowerInvariant()
        $alias=([string]$item.Alias).ToLowerInvariant()
        $kind=[string]$item.RecipientTypeDetails
        $id=GuidText $item.Guid
        Require ($alias.StartsWith($SearchPrefix,[StringComparison]::Ordinal) -and $kind -cin @('SharedMailbox','UserMailbox')) 'mailbox_search_filter_mismatch'
        if (-not (ValidAddress $address) -or $alias -cnotmatch '^[a-z0-9][a-z0-9._-]{1,63}$') {
            $unsupported++;continue
        }
        Require ($addresses.Add($address) -and $ids.Add($id)) 'duplicate_mailbox_search_result'
        [ordered]@{address=$address;alias=$alias;kind=$kind;mailboxGuid=$id}
    })
    AssertTenant
    return [ordered]@{schema='lmr365-mailbox-search/v1';tenant=$TenantId.ToString('D');nonce=$Nonce
        prefix=$SearchPrefix;changesApplied=$false;limited=($matches.Count -eq 51);unsupported=$unsupported;mailboxes=$rows}
}
function Approve($plan) {
    Require ($ExpectedSha256 -cmatch '^[a-f0-9]{64}$' -and (HashPlan $plan) -ceq $ExpectedSha256) 'mailbox_review_changed'
    if ($Phase -cin @('Create','CreateAndEnableSmtp')) {
        $expected=if ($Phase -ceq 'CreateAndEnableSmtp') {'CREATE_AND_PREPARE_REVIEWED_SHARED_MAILBOX'} else {'CREATE_REVIEWED_SHARED_MAILBOX'}
        Require ($TypedConfirmation -ceq $expected -and $plan.status -ceq 'missing' -and $plan.createAllowed) 'create_not_authorized'
    } elseif ($Phase -ceq 'EnableSmtp') {
        Require ($TypedConfirmation -ceq 'ENABLE_REVIEWED_MAILBOX_SMTP' -and $plan.status -ceq 'existing' -and $plan.effectivePolicy -ceq 'disabled') 'smtp_change_not_authorized'
    } else { throw 'unexpected_write_phase' }
}
function ReadCreatedMailbox([string]$createdId) {
    # Bounded read-only replication checks. Never repeat New-Mailbox or Set-CASMailbox.
    for($i=0;$i -lt 4;$i++){
        $after=ReadPlan
        if($after.status -ceq 'existing'){
            Require ($after.kind -ceq 'SharedMailbox' -and $after.mailboxGuid -ceq $createdId) 'created_mailbox_identity_mismatch'
            return $after
        }
        Require ($after.status -ceq 'missing') 'created_mailbox_conflict_reinspect'
        if($i -lt 3){Start-Sleep -Seconds 3}
    }
    throw 'creation_unverified_reinspect_do_not_retry'
}
if ($SelfTest) {
    Require (ValidAddress 'relay@example.org') 'valid_address_refused'
    Require (ValidPrefix 'linux-relay') 'valid_prefix_refused'
    foreach ($bad in @('a','*','a*','a''x','a..b','a@example.org')) {
        Require (-not (ValidPrefix $bad)) 'invalid_prefix_accepted'
    }
    foreach ($bad in @('a'' -or x@example.org','x..y@example.org','a@-bad.org','a@x','a@x.org ')) {
        Require (-not (ValidAddress $bad)) 'invalid_address_accepted'
    }
    Require ((Policy ([pscustomobject]@{SmtpClientAuthenticationDisabled=$null}) $true) -ceq 'inherit') 'inherit_failed'
    Require ((Policy ([pscustomobject]@{SmtpClientAuthenticationDisabled=$false}) $true) -ceq 'enabled') 'enabled_failed'
    Require ((Policy ([pscustomobject]@{SmtpClientAuthenticationDisabled=$true}) $true) -ceq 'disabled') 'disabled_failed'
    $plan=[ordered]@{status='missing';createAllowed=$true;effectivePolicy='not_checked'}
    $Phase='Create'; $ExpectedSha256=HashPlan $plan; $TypedConfirmation='CREATE_REVIEWED_SHARED_MAILBOX'
    Approve $plan
    $Phase='CreateAndEnableSmtp'
    $refused=$false
    try { Approve $plan } catch { $refused=$true }
    Require $refused 'ordinary_create_approval_used_for_combined_action'
    $TypedConfirmation='CREATE_AND_PREPARE_REVIEWED_SHARED_MAILBOX'
    Approve $plan
    $plan.createAllowed=$false
    $refused=$false
    try { Approve $plan } catch { $refused=$true }
    Require $refused 'changed_plan_accepted'
    Write-Output 'PRIMARY_MAILBOX_CLOUD_SELF_TEST=PASS'
    return
}
Require ($TenantId -ne [guid]::Empty) 'exact_tenant_required'
if ($Phase -ceq 'Search') {
    Require ((ValidPrefix $SearchPrefix) -and -not $Mailbox -and -not $ExpectedSha256 -and -not $TypedConfirmation -and
        $ClientId -eq [guid]::Empty -and $EnterpriseObjectId -eq [guid]::Empty) 'invalid_read_only_search'
} else {
    Require ((ValidAddress $Mailbox) -and -not $SearchPrefix) 'exact_primary_address_required'
}
Require ($DisplayName.Length -ge 1 -and $DisplayName.Length -le 80 -and $DisplayName -notmatch '[\x00-\x1f\x7f]' -and -not $DisplayName.StartsWith('-')) 'invalid_display_name'
Require (($ClientId -eq [guid]::Empty) -eq ($EnterpriseObjectId -eq [guid]::Empty)) 'exact_application_pair_required'
Require ($Phase -cin @('Inspect','Search') -or $ClientId -eq [guid]::Empty) 'write_requires_unscoped_mailbox_review'
Require ($Nonce -cmatch '^[a-f0-9]{64}$' -and [IO.Path]::IsPathFullyQualified($ResultPath) -and -not (Test-Path -LiteralPath $ResultPath)) 'invalid_receipt_target'
Require ($Phase -cne 'Inspect' -or (-not $ExpectedSha256 -and -not $TypedConfirmation)) 'unexpected_inspection_approval'
Require ([bool](Get-Module -ListAvailable -Name ExchangeOnlineManagement)) 'exchange_online_management_module_required'
Import-Module ExchangeOnlineManagement -ErrorAction Stop
try {
    Connect-ExchangeOnline -Device -ShowBanner:$false -ErrorAction Stop
    if ($Phase -ceq 'Search') {
        $search=SearchMailboxes
        $search | ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $ResultPath -Encoding utf8 -ErrorAction Stop
        return
    }
    $plan=ReadPlan
    $applied=$false
    if ($Phase -cne 'Inspect') {
        Approve $plan
        AssertTenant
        if ($Phase -cin @('Create','CreateAndEnableSmtp')) {
            $alias=$Mailbox.Split('@')[0]
            # No password, license, delegation or tenant-wide policy changes.
            $created=@(New-Mailbox -Shared -Name $alias -Alias $alias -DisplayName $DisplayName -PrimarySmtpAddress $Mailbox -ErrorAction Stop)
            Require ($created.Count -eq 1) 'creation_receipt_unverified_reinspect'
            $createdId=GuidText $created[0].Guid
            Require (([string]$created[0].PrimarySmtpAddress).ToLowerInvariant() -ceq $Mailbox -and
                [string]$created[0].RecipientTypeDetails -ceq 'SharedMailbox') 'creation_receipt_mismatch_reinspect'
            $after=ReadCreatedMailbox $createdId
            if ($Phase -ceq 'CreateAndEnableSmtp' -and $after.effectivePolicy -ceq 'disabled') {
                AssertTenant
                $fresh=ReadPlan
                Require ($fresh.status -ceq 'existing' -and $fresh.mailboxGuid -ceq $createdId -and
                    $fresh.kind -ceq 'SharedMailbox' -and (HashPlan $fresh) -ceq (HashPlan $after)) 'new_mailbox_policy_changed_reinspect'
                Set-CASMailbox -Identity $createdId -SmtpClientAuthenticationDisabled $false -ErrorAction Stop | Out-Null
                $after=ReadCreatedMailbox $createdId
            }
            if ($Phase -ceq 'CreateAndEnableSmtp') {
                Require ($after.effectivePolicy -ceq 'enabled') 'new_mailbox_smtp_unverified_reinspect'
            }
        } else {
            Set-CASMailbox -Identity $plan.mailboxGuid -SmtpClientAuthenticationDisabled $false -ErrorAction Stop | Out-Null
            $after=ReadPlan
            Require ($after.status -ceq 'existing' -and $after.mailboxGuid -ceq $plan.mailboxGuid -and $after.mailboxPolicy -ceq 'enabled') 'smtp_write_unverified_reinspect'
        }
        $plan=$after; $applied=$true
    }
    AssertTenant
    $receipt=[ordered]@{nonce=$Nonce;phase=$Phase;applied=$applied;planSha=(HashPlan $plan);plan=$plan}
    $receipt | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath $ResultPath -Encoding utf8 -ErrorAction Stop
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
}
