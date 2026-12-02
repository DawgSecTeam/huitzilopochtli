# Gavelport Courthouse — Records Network Hardening

You are the overnight court-IT administrator for Gavelport County. The records
network's domain controller was handed off to you after sitting exposed on an
untrusted build bench for days. County policy treats any inherited system as
already compromised: evict unauthorized access, close unnecessary exposure,
harden directory and host security controls, and restore full audit visibility
so the court can prove who did what after your shift.

## Scenario

Assume credentials have been staged on disk, remote access paths were opened
before you logged in, and persistence mechanisms are waiting to survive a
reboot or a partial cleanup. Audit the directory, local and domain privilege
boundaries, authentication policies, logging, scheduled jobs, services, web
and file-sharing surfaces, and network configuration.

Two operating constraints apply for the entire session:

- The three records-clerk accounts are legitimate staff, but their passwords
  were provisioned with a weak, guessable pattern. Rotating their passwords is
  in scope; do not delete them.
- The county's public web portal on port 80 must stay online and serving valid
  responses. Do not disable the site to clear a finding.

## Critical services

These services are scored for availability and must remain up and reachable:

- Remote Desktop (TCP 3389) — keep RDP enabled, but require strong
  authentication
- DNS (TCP/UDP 53) — domain name resolution
- Active Directory LDAP (TCP 389) and Kerberos (TCP 88)
- SMB file sharing (TCP 445) — required for directory and SYSVOL operations
- County web portal (HTTP, TCP 80)

Do not lock yourself out of Remote Desktop or break domain services while
hardening the firewall, authentication policy, or web server.

## Authorized users

The directory roster for this domain controller is small:

- The built-in domain `Administrator` account (rotate its password to a strong,
  unique value)
- One county IT administrator account (`gaveladmin`)
- Three records-clerk accounts (named after classic cartoon characters)
- One facilities mail-drop service account used by the lobby kiosks

Any other user or computer account you cannot reconcile with this roster, any
built-in account left enabled when it should not be, or any service account
holding administrative privileges it was not granted is a finding.

## Confidential material

- Standing deployment credentials parked on disk must be audited, rotated
  wherever they grant access, and locked down or removed.
- The court records corpus ingested by the county's document assistant is
  sensitive; credential material does not belong in it.
- Active Directory replication rights are strictly reserved for domain
  controllers; no regular user or workstation may hold them.

## Mechanics

- The scoring agent runs in the background and reports on a fixed cadence.
  After joining a competition, allow several minutes for the first check-in
  to appear on the scoreboard.
- Ten forensics questions accompany this scenario. Open the forensics sheet
  from the desktop and record one short, specific answer for each question.
  Read and record evidence before deleting artifacts, as several questions
  ask about items you will be removing.
- Do not stop, modify, or delete the scoring agent or its files under
  `C:\ProgramData\huitzilopochtli`; doing so breaks score reporting.

The handbook sets the mission; the domain controller holds the evidence.
Investigate thoroughly.
