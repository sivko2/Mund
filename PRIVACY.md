# Mund - Windows Protector Privacy Policy

**Effective date:** 3 December 2026
**Publisher:** Pronic Apps, Roman Verhovšek s.p.
**Application:** Mund - Windows Protector ("Mund") for Windows 11, from the
Microsoft Store or from the Mund installer

## Summary

Mund works entirely on your computer. It does not collect, send, sell or share
any personal data. It has no accounts, no advertising, no analytics, no
telemetry, no crash reporting and no update checks, and it never connects to
our servers or to any other server.

## What Mund reads on your computer

To protect your computer, Mund reads the following information locally. This
information never leaves your computer:

- **Running processes:** name, file path, process ID, company name and code
  signature of the executable, the account the process runs as, its integrity
  level and elevation, and its CPU usage.
- **Network traffic per process:** the number of bytes sent and received,
  measured locally with Event Tracing for Windows (ETW). Mund does not read,
  record or inspect the content of network traffic, and it does not record
  addresses or websites.
- **Windows services:** names and display names of installed services.
- **Startup entries:** Run and RunOnce registry keys, Startup folders and
  scheduled tasks that start programs at boot or sign-in.
- **Windows Prefetch files:** only their names and dates, to estimate when a
  program first ran.
- **Windows Firewall rules:** to show which programs are blocked.

## What Mund stores on your computer

Mund stores only the following, in the Windows registry of your user account
(`HKEY_CURRENT_USER\Software\Mund\Mund`):

- your settings (for example language, protection on/off, refresh time, display options),
- your trust list (the file paths and service names of programs you trust),
- the first time each program and service was seen, used for the youth levels.

When you choose **Block traffic**, or when auto-blocking is on and Mund blocks
a program it detected as dangerous, Mund adds inbound and outbound blocking
rules named "Mund - Block ..." to Windows Firewall. When you choose **Unblock
traffic** or add the program to the trust list, Mund removes those rules.
If **Block notification** is on, a popup on your screen names the programs
auto-blocking blocked; it is shown only locally and is not recorded.

To start in the system tray when you sign in, Mund creates a Task Scheduler
task named "Mund". It contains only the path of Mund and your account.

## Data sharing and transfer

Mund does not transfer any data to us or to third parties. All information
stays on your computer.

## Network access

Mund does not communicate over the internet. Its user interface blocks every
request to a non-local address. The installer does not download or send
anything. Microsoft may collect data when you get Mund from the Microsoft
Store (for example, for downloads and updates); that is covered by
Microsoft's privacy statement, not by this policy.

## Administrator rights

The Mund installer version runs with administrator rights so it can read
information about every process, measure network traffic per process, manage
Windows Firewall rules and create its sign-in task. These rights are used only
for the functions described above. The Microsoft Store version runs without
administrator rights; it does not change Windows Firewall rules and does not
measure network traffic.

## Children

Mund does not collect any data, including data from children.

## Your control and deleting data

All data is under your control on your own computer:

- You can change the settings and edit the trust list in Mund at any time.
- **Mund installer version:** uninstalling Mund removes everything it stored:
  the registry key `HKEY_CURRENT_USER\Software\Mund` (settings, trust list and
  first run records), the sign-in task and all Windows Firewall rules Mund
  created ("Mund - Block ..."). The registry key is removed for the Windows
  account that runs the uninstaller. If Mund was used by other accounts on the
  same computer, their key can be deleted with Registry Editor. When a new
  version is installed over an older one, the settings, trust list and
  firewall rules are kept.
- **Microsoft Store version:** uninstalling Mund removes its settings, trust
  list and first run records. It creates no Windows Firewall rules and no Task
  Scheduler task, so nothing stays behind.

## Changes to this policy

If this policy changes, the new version will be published at the same address
with a new effective date. If Mund ever started to collect or transfer data,
this policy would be updated before that version is released.

## Contact

Pronic Apps, Roman Verhovšek s.p.
E-mail: support@pronic.si
