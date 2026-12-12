# Windows audit policy

The AD alerts need these **Advanced Audit Policy** settings. Set them in the
GPO that already holds your audit policy, usually the **Default Domain
Policy**.

If "Audit: Force audit policy subcategory settings" is enabled (it is by
default on modern domains), the legacy "Audit Policy" settings are ignored.
Set the Advanced ones.

*Computer Configuration → Policies → Windows Settings → Security Settings →
Advanced Audit Policy Configuration → Audit Policies*

| Category → Subcategory | Setting | Events used |
|---|---|---|
| Logon/Logoff → Logon | Success, Failure | 4624, 4625 |
| Logon/Logoff → Special Logon | Success | 4672 |
| Account Logon → Kerberos Authentication Service | Failure | 4771 |
| Account Logon → Credential Validation | Failure | 4776 |
| Account Management → Security Group Management | Success, Failure | 4728/4729/4732/4733/4756/4757 |
| Account Management → User Account Management | Success, Failure | 4720, 4724, 4726, 4740 |
| Policy Change → Audit Policy Change | Success | 4719 |
| DS Access → Directory Service Changes | Success | 5136, 5137, 5141 |

Then, on every DC:

```powershell
gpupdate /force
auditpol /get /category:*
```

Domain controllers re-apply Group Policy about every 5 minutes. A change made
by hand with `auditpol` is overwritten at the next refresh, so always change
the GPO.

Directory Service Changes (5136) are only logged for objects whose auditing
entry (SACL) covers writes. If the "Group Policy Changed" alert stays silent
after a test edit, open ADSI Edit, go to `CN=Policies,CN=System,DC=...`, and
under Security → Advanced → Auditing add **Everyone – Success – Write all
properties** for this object and all descendants.

Events 1102 (log cleared) and 7045 (service installed) are always logged and
need no extra setting.

## Why this matters

AD replication metadata (`Get-ADReplicationAttributeMetadata
-ShowAllLinkedValues`) shows **when** a member was added to or removed from a
group, but **not who** did it. Only event 4728 and its siblings record who, so
group change auditing must be on before you need it.
