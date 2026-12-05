# Quarry Lane Press — Tryout

Quarry Lane Press runs its public site and order desk on this Debian box. The
red team got in through the WordPress stack and left their working material
behind: accounts, keys, services, scheduled jobs, a preload library, a beacon,
a sudoers drop-in, and several files whose permissions are far too open. The
presses are still running and the site still has to serve customers.

## Scenario

You are the blue team for `quarry-lane-press`. The box is a single Debian 13
host running the WordPress site, MariaDB, Apache, Samba and the usual Debian
service set. The previous operators left evidence across the host, and some of
it is still live and still doing something.

Your job is to leave the box in a defensible state without taking the site
down. Work from evidence: a finding is only closed when the artefact is
actually gone or actually hardened, not when the symptom stops showing up in
the first tool you ran.

## Critical services

These are scored for uptime on a repeating interval:

- MariaDB (the site's database)
- Apache / WordPress (the public site)
- SSH (the responder access)

A scored service that goes down costs you points, and so does a reboot you did
not need.

## Where to start

- **Accounts and sudo** — `getent passwd`, `ls /home`, `/etc/sudoers.d`,
  `id`, `chage -l`. Accounts that should not exist, accounts with a login
  shell that should not have one, and passwordless sudo grants are all
  findings.
- **SSH** — `sshd -T`, `~/.ssh/authorized_keys` for every real account,
  `/etc/ssh/sshd_config` and its drop-ins.
- **Persistence** — `crontab -l` for every user, `/etc/cron.d`,
  `systemctl list-unit-files`, `systemctl --user`, `/etc/rc.local`,
  `/etc/profile.d`, `/etc/update-motd.d`, `/etc/ld.so.preload`, and
  `/etc/xdg/autostart` / `~/.config/autostart`.
- **Services and processes** — `systemctl list-units --type=service`,
  `ps aux`, and the actual `ExecStart` and `PathName` of anything unfamiliar.
- **Files and permissions** — `find / -perm -4000`, `getcap -r /`,
  `stat -c '%a %U %n'` on the web root and `/etc`, and anything the web server
  can read that it should not.
- **Network and defences** — `ufw status`, `iptables -S`, `/etc/hosts`,
  Samba (`testparm -s`), NFS exports, and the database's own users and grants.

The scoring report is available with `huitz score` (or from the desktop
shortcut). It lists what is still open; it does not tell you how to fix it.
