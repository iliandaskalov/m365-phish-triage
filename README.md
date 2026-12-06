# Microsoft 365 Phishing Triage

The KQL queries and Exchange Online checks I use to triage reported or flagged phishing in Microsoft 365, with the lessons that changed how I run them. I built it from real investigations in a two-tenant environment (a multi-brand hospitality group). All names, domains and IPs here are examples.

Questions it answers, in order:

1. **Did it actually land?** A SIEM saying "Delivered" is not the final word.
2. **Who else got it?** Same sender, same IPs, same subject.
3. **Did anyone click, and did they reach the site?**
4. **Was an inside account involved,** or was the From address forged?
5. **Is mail leaving the tenant in a way Defender can't stop?**
6. **Block it,** and fix the path so it doesn't come back.

## KQL (Defender Advanced Hunting)

| File | Use it for |
|---|---|
| [01-sender-verdict.kql](kql/01-sender-verdict.kql) | Every message from a sender: SPF, DKIM, DMARC, threat type, detection method, and the **latest** delivery action and location. |
| [02-who-clicked.kql](kql/02-who-clicked.kql) | Every Safe Links click on a domain, tenant wide. |
| [03-user-click-history.kql](kql/03-user-click-history.kql) | What one person clicked, grouped by domain, to rule them in or out. |
| [04-campaign-scope.kql](kql/04-campaign-scope.kql) | The rest of a campaign by sending IP or subject, and where each copy ended up. |
| [05-own-domain-spoofs.kql](kql/05-own-domain-spoofs.kql) | Inbound mail claiming to be your own domain that fails DMARC. |
| [06-urls-in-message.kql](kql/06-urls-in-message.kql) | Every URL in a sender's messages, joined to any clicks on them. |

Tables used: `EmailEvents`, `EmailUrlInfo`, `UrlClickEvents`.

## Exchange Online

[exchange-online.md](exchange-online.md) covers the PowerShell side: finding who owns an address (including hidden M365 Group aliases), Send As and Send on Behalf checks, message trace with per-recipient detail, forwarding and inbox rules, and blocking by sender, URL or IP. It also has two sweeps I now run regularly: mailbox forwards leaving the tenant, and shared mailboxes that can still sign in.

## Lessons from real cases

- **"Delivered" in the SIEM is not final.** Wazuh showed a phish as Delivered while Defender's `LatestDeliveryAction` showed it Blocked and quarantined. Always check the latest fields.
- **A mailbox forward is a hole.** `ForwardingSmtpAddress` sent copies of quarantined phish to an outside AP system, where zero-hour auto purge couldn't reach them. Replacing the forward with an inbox rule (`RedirectTo`) fixed it, because quarantined mail never reaches the inbox rules.
- **"ClickAllowed" with IsClickedThrough 0 means the user reached the site.** It means no warning page was shown, not that the click was stopped.
- **A forged From can look like your own group.** The spoofed address was an alias on an M365 Group that admin center searches didn't show. `Get-Recipient` with an EmailAddresses filter found it.
- **"Forwarded" isn't always external.** A shared mailbox forwarding to a coworker shows as Forwarded. Check the coworker's copy for the real outcome.
- **Converted shared mailboxes can keep sign-in enabled.** One sweep of `Get-User -RecipientTypeDetails SharedMailbox` found the one that was missed.
- **IP blocks expire in practice.** Spoofers rotate IPs. A transport rule stops today's sources, and fixing the path (forwards, DMARC policy) is the lasting fix.
- **Check what your tenant actually has.** Not every tenant gets every Advanced Hunting table. In one of mine the sign-in and device tables were empty, so sign-ins came from Graph `auditLogs/signIns` instead.
- **Check for protected accounts early.** Members of role-assignable groups can't have sessions revoked or passwords reset by non-Global Admins (403). Spot it first and escalate right away.

---
*Ilian Daskalov, Systems Administrator*
