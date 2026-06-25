# AD Learning Path 59 — Harden Privileged Administration

## Objective
Reduce standing privilege, separate administrative identities, restrict where privileged accounts may sign in, and establish a controlled administrative workstation model.

## Prerequisites
- Current inventory of privileged groups and members
- Dedicated Admin OU and workstation
- Recovery accounts documented and protected
- Change and rollback plan

## Setup
1. Export direct and nested membership of Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Server Operators, Backup Operators, and Group Policy Creator Owners.
2. Create separate standard and administrative identities for each lab operator.
3. Keep routine accounts out of privileged groups.
4. Configure a dedicated administrative workstation `ADM01` with RSAT, current patches, endpoint protection, and no general browsing or email use.
5. Apply logon restrictions so Tier 0 identities are used only on domain controllers and approved administrative systems.
6. Remove unnecessary standing memberships and document approved exceptions.
7. Configure protected administrative accounts and short-duration elevation workflows where supported.
8. Test administrative tasks from `ADM01` and verify the same identity is blocked on an ordinary workstation.
9. Review privileged group changes and administrative sign-ins in the Security log.

## Validation
```powershell
$Groups = @(
 'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
 'Account Operators','Server Operators','Backup Operators','Group Policy Creator Owners'
)
foreach ($Group in $Groups) {
    Get-ADGroupMember $Group -Recursive -ErrorAction SilentlyContinue |
        Select-Object @{n='Group';e={$Group}},Name,SamAccountName,ObjectClass
}

Get-ADUser -Filter * -Properties AdminCount,Enabled,LastLogonDate |
    Where-Object AdminCount -eq 1 |
    Select-Object SamAccountName,Enabled,LastLogonDate

gpresult.exe /scope computer /r
whoami.exe /groups
```

## Evidence
Store privileged-group inventories before/after, identity-separation design, admin-workstation controls, logon-restriction GPOs, successful approved task, blocked ordinary-workstation sign-in, audited group/sign-in events, exceptions, errors/remediation, and final pass/fail status under `evidence/`.

## Troubleshooting
- Operator loses required access: use the documented recovery account and correct the narrow role assignment.
- Logon restriction applies too broadly: inspect GPO scope and user-right precedence.
- Stale `AdminCount`: investigate historical privilege and ACL inheritance before changing attributes.

## Security notes
Privileged identities should not browse, read email, or sign in to lower-trust systems. Protect recovery accounts, monitor all privilege changes, and review standing membership regularly.

## Cleanup
Remove disposable admin identities and test memberships while retaining the hardened OU, workstation, and policy design.

## References
- Microsoft Learn: Securing privileged access
- Microsoft Learn: Protected Users and authentication policies

## Next activity
`AD-Learning-Path-60-Configure-LDAP-Signing-and-Channel-Binding`
