# Exchange Online checks

Run in PowerShell 7 after `Connect-ExchangeOnline`. Replace the example addresses. These are the checks I run after the KQL, in roughly this order.

> Graph and Exchange Online modules can conflict in one session (MSAL load errors). If that happens, use a separate window for each, and `Connect-ExchangeOnline -DisableWAM`.

## Who owns an address?

An address on a phish can be an alias on an M365 Group that admin center searches don't show.

```powershell
Get-Recipient -Filter "EmailAddresses -like '*sales@contoso.com*'" |
    Select-Object DisplayName, RecipientTypeDetails, PrimarySmtpAddress
```

## Could someone inside have sent it?

```powershell
Get-RecipientPermission -Identity "sales@contoso.com" | Where-Object Trustee -ne 'NT AUTHORITY\SELF'
Get-UnifiedGroup -Identity "sales@contoso.com" | Select-Object -ExpandProperty GrantSendOnBehalfTo
```

No Send As and no Send on Behalf means the From address was forged.

## Where did each copy end up?

```powershell
$trace = Get-MessageTraceV2 -SenderAddress "sender@example.net" -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date)
$trace | Select-Object Received, RecipientAddress, Subject, Status, FromIP
# Per-recipient detail (forwards, redirects, quarantine)
$trace | Select-Object -First 1 | ForEach-Object {
    Get-MessageTraceDetailV2 -MessageTraceId $_.MessageTraceId -RecipientAddress $_.RecipientAddress
} | Select-Object Date, Event, Detail
```

## Is the mailbox forwarding or hiding mail?

```powershell
Get-Mailbox "user@contoso.com" | Select-Object RecipientTypeDetails, ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward
Get-InboxRule -Mailbox "user@contoso.com" | Where-Object Enabled |
    Select-Object Name, Priority, ForwardTo, RedirectTo, MoveToFolder, DeleteMessage, StopProcessingRules
```

## Sweep: mailbox forwards that leave the tenant

A mailbox forward (`ForwardingSmtpAddress`) sends a copy out **even when Defender quarantines the original**, and zero-hour auto purge can't recall mail that has left. I found phish reaching an outside AP system this way. An inbox rule with `RedirectTo` doesn't run on quarantined mail, so it's the safer way to feed an outside system.

```powershell
Get-Mailbox -ResultSize Unlimited | Where-Object ForwardingSmtpAddress |
    Select-Object PrimarySmtpAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward
```

Swapping a forward for a redirect rule (keep the rule at priority 1 so an earlier rule with `StopProcessingRules` can't block it):

```powershell
New-InboxRule -Mailbox "ap@contoso.com" -Name "Redirect to AP system" -RedirectTo "inbox@ap-vendor.example" -Priority 1
Set-Mailbox "ap@contoso.com" -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false
# Rollback:
# Set-Mailbox "ap@contoso.com" -ForwardingSmtpAddress "smtp:inbox@ap-vendor.example" -DeliverToMailboxAndForward $true
# Remove-InboxRule -Mailbox "ap@contoso.com" -Identity "Redirect to AP system"
```

Send a test message afterwards and confirm it in message trace.

## Sweep: shared mailboxes that can still sign in

A shared mailbox converted from a user keeps its account, and sign-in stays enabled unless someone blocks it. This checks every one from Exchange Online alone, with no Graph connection.

```powershell
Get-User -RecipientTypeDetails SharedMailbox -ResultSize Unlimited |
    Where-Object { -not $_.AccountDisabled } |
    Select-Object UserPrincipalName, DisplayName
```

An empty result is the goal.

## Block it

Sender and URL (with subdomains):

```powershell
New-TenantAllowBlockListItems -ListType Sender -Block -Entries "sender@example.net" -NoExpiration -Notes "Phish, ticket 1234"
New-TenantAllowBlockListItems -ListType Url -Block -Entries "phish-example.online", "*.phish-example.online" -NoExpiration -Notes "Phish, ticket 1234"
Get-TenantAllowBlockListItems -ListType Url -Block | Where-Object Value -like "*phish-example*"
```

Spoofing IPs. The Tenant Allow/Block List may reject IPv4 entries, so a transport rule does it instead:

```powershell
New-TransportRule -Name "Block - spoof IPs (2026-12-01)" -SenderIpRanges "203.0.113.10", "198.51.100.25" -DeleteMessage $true -StopRuleProcessing $true
Get-TransportRule "Block - spoof IPs (2026-12-01)" | Select-Object Name, State, Mode, Priority
```

Spoofers rotate IPs, so an IP rule only stops today's sources. Fix the path (forwards, DMARC) for the lasting result.

## Audit trail for odd downloads or shares

```powershell
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-3) -EndDate (Get-Date) -UserIds "guest_user@example.net" -RecordType SharePointFileOperation -ResultSize 1000 |
    Select-Object CreationDate, Operations, @{n='Site';e={($_.AuditData | ConvertFrom-Json).SiteUrl}}, @{n='IP';e={($_.AuditData | ConvertFrom-Json).ClientIP}}
```
