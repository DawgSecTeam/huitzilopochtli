# Crimson Cell Tryouts

Red Cell Operations Group runs a live-fire tryout on a captured domain
controller. The box you are on was built by an opposing cell and handed over
exactly as they left it: domain services, a web command portal, a reporting
database, a file drop and remote desktop are all **supposed to keep working**
while you take the infrastructure back. Your grade is the hardening you can
prove, not the number of things you can break.

You have one machine. Everything that scores is reachable from it. There is no
second box to pivot to and no outside network to call for help.

## Scenario

You are the blue team for `crimsoncell.local`. The previous operators left
behind the tools, accounts, services and policy changes they used, and some of
that material is still live and still doing something.

Your job has two halves:

- **Take back control** of the domain, the host and the web stack: identity,
  policy, services, persistence and the leftover offensive tooling.
- **Keep the business running.** The scored services are scored *because*
  players over-harden and kill them. Do not disable, uninstall or break a
  scored service to make a finding go away.

Work from evidence. A finding is only closed when the artefact that produced it
is actually gone or actually hardened, not when its symptom stops showing up in
whatever tool you happened to run first.

## Critical services

These are scored for uptime on a repeating interval. Keep all of them
answering:

- Domain name service (DNS, port 53)
- Active Directory LDAP (port 389)
- The SQL Server instance (port 1433)
- The command portal over HTTP (port 80)
- Remote Desktop (port 3389)
- SMB file sharing (port 445)

The scoring engine samples the box while you work. A service that was up all
morning and down for ten minutes costs you, and so does a reboot you did not
need.

## Authorized users

The only account you are accountable for is the one you were given. Anything
else that can authenticate -- enabled, disabled, hidden, service-shaped or
domain-privileged -- is a finding until you can justify it.

Privileged group membership is scored on its contents, not on its name.
Membership in a group that should be empty is a finding even if the account
looks stale or the description says "do not disable".

## Confidential files

The engagement left its own working material on the box. Some of it is
deliberately boring (memos, notes, share contents) and some of it is offensive
tooling. The interesting question is never "what is this file" -- it is "why is
it still here, who can reach it, and what does it do when something opens it".

Treat any script, executable or document whose purpose you cannot explain as
hostile until you have read it.

## Mechanics

- Grade is submitted to the competition engine, not computed on the box. Click
  **Join Competition Box** on the Desktop once and enter the code you were
  given; the desktop shortcut is the only join path on Windows.
- The handbook and the **Tryout Handbook** shortcut are the same document.
  `report.html` on the Public Desktop is your scoreboard mirror.
- Forensics questions ship as a text file on the Public Desktop. Answer them
  there, in order; answers are matched case-insensitively and tolerate
  surrounding punctuation.
- The engine may inject red-team activity during your run. Uptime is scored
  from the engine's receipt time, so a service that drops because of the
  injected activity still costs you unless you restore it quickly.
- Only hardening that survives a check-in counts. Reboots, logoffs and a fresh
  shell are all part of normal operations; a fix that only holds until the next
  boot is not a fix.

Good hunting. Red cell does not grade intentions.
