# Mund

**Mund** (Old Germanic for *protection*) is a **Windows protector** (*Mund - Windows Protector*): a background
application that protects the operating system - currently Windows 11 - against
cyber-attacks. It lives in the system tray and continuously monitors all live
processes (CPU usage, network traffic); further protection modules will be
added in upcoming versions.

![Mund screenshot](screen.png)

Made by **Pronic Apps, Roman Verhovšek s.p.**

The user interface uses the Qt Quick Controls **Material** style and follows the
Windows light/dark setting. It is translated into all **24 official languages of
the European Union**; the first run uses the language of Windows (English if it is
not an EU language) and the language can be changed in *Settings*.

Current version: **v1.2** (full version text: `v<MAJOR>.<MINOR>-b<BUILDRUN>`, e.g. `v1.2-b17`).

---

## Using the application

When Mund starts it shows a 2-second intro screen (Mund logo, "Windows Protector",
version and a small Pronic Apps logo), then hides itself in the **system tray**.
If the *Start hidden* setting is off, the main window opens after the intro.

Tray icon:

| Action | Result |
|---|---|
| Double-click / click the icon | Opens the main window |
| Right-click → **Open Mund** | Opens the main window |
| Right-click → **Settings...** | Modal settings window (see below) |
| Right-click → **Help...** | Modal help window: header with logo, "Windows Protector" and version, contents list on the left, help sections as cards on the right (welcome, tray icon, main window, trust levels, youth levels, blocking and trust list, settings, administrator rights, privacy). The text is HTML built into the application (`resources/help/help.html`, translations `help_<code>.html`) and shown in the language of Mund; callouts, feature tiles, striped name/description lists and trust badges are drawn as styled components and follow the light/dark theme |
| Right-click → **About...** | Modal about dialog, title `Mund - Windows Protector v1.2-b<BUILDRUN>`: Mund logo, version, Qt version, small Pronic Apps logo and copyright |
| Right-click → **Exit** | Modal YES/NO confirmation, then Mund quits |
| Block popup | When auto-blocking blocks processes and *Block notification* is on, a 3-second popup appears above the taskbar date/time naming the blocked processes; clicking it opens the main window |

- Settings, Help, About and Exit are **application-modal**: while one is open, the main
  window cannot be used until it is closed. They always stay above the main
  window - the main window becomes their owner, also when it is opened from the
  tray while a dialog is already open. The Exit dialog additionally stays on top
  of all other windows.
- Opening a dialog that is already open brings it to the front instead of
  opening a second one.
- The tray tooltip shows the version and whether protection is active or paused.
- Closing the main window only hides it — Mund keeps running in the tray.
- The main window takes 70 % of the screen width and height and is centered on
  the screen. It can be resized and moved; its size and position are kept until
  Mund exits. On small screens the minimum size (960 × 420) shrinks to fit.
- Only one Mund runs on the computer (across all user sessions). Launching it
  again brings the running instance's main window to the front; if Mund already
  runs in another user's session, a message says so and the new launch exits.

### Settings

| Setting | Values | Default |
|---|---|---|
| Language | The 24 official languages of the European Union, each shown by its own name. Switches the whole application at once | Language of Windows; English when Windows uses a language that is not an EU one |
| *separator* | | |
| Protection | On / Off - when off, abuse detection is on hold (no scans) | On |
| Auto-blocking | On / Off - when on (and Protection is on), apps and services marked with an exclamation mark icon of the auto-blocking level are blocked in the Windows firewall unless already blocked or on the trust list | On |
| Auto-blocking level | Critical and suspicious: processes with CRITICAL or SUSPICIOUS trust (RED or YELLOW exclamation mark) are blocked / Critical only: CRITICAL ones only. Enabled only while Auto-blocking is on | Critical only |
| Block notification | On / Off - when on, each time auto-blocking blocks processes a popup (toaster) is shown for 3 seconds at the bottom right of the screen, just above the taskbar date/time; processes blocked in one scan share one toaster, clicking it opens the main window. Enabled only while Auto-blocking is on | On |
| *separator* | | |
| Refresh time | 1 second, 5 seconds, 10 seconds, 30 seconds, 1 minute | 10 seconds |
| Runtime priority | Lowest, Low, Medium, High, Highest | Lowest |
| *separator* | | |
| Start hidden | On: only the tray icon after the intro / Off: the main window opens after the intro | On |
| Don't show System Idle Process | On: the System Idle Process row is hidden in the process table / Off: it is shown. Takes effect at once | On |
| Don't show Windows processes | On: Windows applications and services are hidden in the process table unless important (*Hidden (unless important)*) / Off: they are shown. Takes effect at once | Off |
| Don't show processes without any traffic | On: only processes with network traffic, and important ones, are shown in the process table (*With network traffic only (and important ones)*) / Off: all are shown. Takes effect at once | Off |

The settings are shown in this order inside a scroll pane whose vertical scroll
bar is always shown and never covers the drop boxes; the **Close** button sits at
the bottom of the window, outside the scroll pane, so it is always visible. The
window is 760 px wide (fixed); its height (640 px) can be reduced down to 240 px
and the settings then scroll. Changes take effect immediately (there is
only a **Close** button) and are stored in
`HKCU\Software\Mund\Mund` (`Background`, `Startup` and `View` keys; the
language as its code, for example `sl`, in `View\Language`), so they are restored at
the next start-up. Switching Protection on starts a scan at once; while it is off
the main window and tray tooltip show *Protection paused* and **Refresh now** is
disabled. Switching Auto-blocking on, or raising its level from Critical only to
Critical and suspicious,
also starts a scan at once. The level is stored as `Background/AutoBlockLevel`
(`High` = Critical and suspicious, `Low` = Critical only; the texts are kept from
earlier versions) and its drop down (with its label and hint) is enabled while the
Auto-blocking checkbox is ticked and disabled as soon as it is cleared. Block
notification is stored as `Background/BlockNotificationEnabled` and is enabled
and disabled together with the level.
Start hidden takes effect at the next start-up. Don't show System Idle Process
is stored as `View/HideIdleProcess`, Don't show Windows processes as
`View/HideWindowsProcesses` and Don't show processes without any
traffic as `View/HideNoTraffic`.

A **Windows process** (application or service) has trust NORMAL and the author
*Microsoft* or *Microsoft Corporation* (kernel processes such as System,
Registry and Memory Compression count too). A program that only claims Microsoft
as its author without Microsoft's signature gets trust SUSPICIOUS, so it is never
hidden as a Windows one. *Don't show processes without any traffic* hides
processes whose measured traffic is zero; when traffic cannot be measured (no
administrator rights) nothing is hidden. Processes with an exclamation mark are
never hidden by either setting.

### Background functionality

At start-up Mund starts a background scanner thread that scans for abuses in a
forever loop until the application exits. It sleeps for the *refresh time*
between scans and runs with the thread priority set by *runtime priority*.
While *Protection* is off, abuse detection is on hold: the thread waits without
scanning and the table keeps the last results.

### Main window - live processes

The main window shows:

- a header with the Mund logo, "Windows Protector", the version and the protection
  status (*Protection active* in green or *Protection paused* in orange),
- a toolbar with the number of shown and live processes, the number of CRITICAL
  and SUSPICIOUS processes (red and yellow exclamation marks), the number of
  young services per clock colour (red BABY, yellow KID, green TEEN), the
  number of *service* processes and *startup* applications (a counter is
  hidden while it is 0), **Important only** (shows only processes with an
  exclamation mark or a clock icon), a search box and
  **Refresh now**,
- the live process table (below),
- a footer with the time of the last scan and the refresh time (or *Protection
  off - abuse detection on hold*) and the **Settings...**, **Help...**, **About...** and
  **Hide to tray** buttons.

Each scan checks all live processes; the table shows:

| Column | Source |
|---|---|
| Service or application | Display name(s) of the Windows services hosted by the process; otherwise the file description of the executable; otherwise the `.exe` name. A young service gets a clock icon right of the name (see *Youth levels*). Next to it a *service* tag marks Windows services and a *startup* tag marks applications configured to start at boot or logon (see *Startup applications*); hover the name for the youth level, the first run time and what starts it |
| Trust | **CRITICAL** (red, bold) with a RED exclamation mark, **SUSPICIOUS** (orange, bold) with a YELLOW one, NORMAL without one, **TRUSTED** (green, bold) for processes on the trust list - it overrides the others (hover the name for the overridden findings). Sorting by it starts with CRITICAL |
| Author | *Company name* from the executable's version resource |
| User | Account the process runs as (e.g. `NT AUTHORITY\SYSTEM`); hover for the SID. Only local accounts are resolved - Mund never asks a domain controller, so other accounts show their SID |
| Integrity | Mandatory integrity level of the process token: Untrusted, Low, Medium, Medium Plus, High, System or Protected; *(AppContainer)* is added for sandboxed apps |
| Elevated | *Yes* when the process token is elevated (administrator rights), otherwise *No* |
| Verified | **OK** (green icon) when the executable has a valid code signature (checked offline against the local certificate store, catalog signatures included; Microsoft Store apps by their package), a program claiming to be from Microsoft is signed by Microsoft, and the token account matches the Windows session list; **NOT OK** (red icon, bold) when a check fails; — when Windows does not reveal enough. Hover for the signer or the reason |
| CPU | CPU usage since the previous scan, in % of all logical processors (the first scan shows the average since the process started) |
| Network traffic | Network data sent + received by the process (TCP and UDP, IPv4 and IPv6, including local loopback traffic) since Mund started watching it, in the shortest unit with one decimal (e.g. `512 B`, `12.1 KiB`, `3.4 GiB`; B, KiB, MiB, GiB, TiB); hover for the exact number of bytes |

- Rows are **ordered by network traffic, highest first** by default (without
  administrator rights traffic is unknown, so rows then fall back to name order). Click any column
  header to sort by it (text A→Z, numbers and Trust highest first); click it again to
  reverse. ▼/▲ marks the sort column. Unknown values (—) are always last;
  equal values are ordered by name. The order is updated after every scan.
- Rows are updated in place after a scan, so the scroll position is kept.
- The System Idle Process is hidden by default; Windows processes and processes
  without network traffic can be hidden too (see Settings). Important
  processes (trust CRITICAL or SUSPICIOUS) are always shown.
- The search box filters by any column and by the threat findings; hover a name
  to see the `.exe`, PID, path and findings.
- Without administrator rights the header shows *Limited view - not running as
  administrator*.
- **Refresh now** starts a scan immediately instead of waiting for the refresh
  time (disabled while Protection is off).
- Services are marked with a *service* tag next to their name.
- A dash (—) means Windows does not reveal the value (protected processes, or
  other users' processes when Mund runs without administrator rights).
- Network traffic is measured with a private, local Event Tracing for Windows
  (ETW) session (`Mund-Network-Trace`, provider Microsoft-Windows-Kernel-Network),
  the same source Resource Monitor uses. It needs administrator rights; without
  them the column shows a dash (—). Windows keeps no per-process network total,
  so traffic from before Mund started is not included.

#### Threat detection - exclamation mark icons

After every scan Mund checks each process offline (name, author, signer, path,
account and parent process) and puts an exclamation mark in front of the name of
a suspicious one. The mark also sets the **trust level** shown in the Trust
column: CRITICAL (RED), SUSPICIOUS (YELLOW) or NORMAL (no mark). A process on
the **trust list** gets trust TRUSTED instead, which overrides the mark (see
*Protection actions*). A process with
several findings shows the most severe colour;
hover the name to see all findings. The toolbar shows how many processes are
flagged per colour, and **Important only** hides the rest (it also keeps
young services with a clock icon - see *Youth levels*). The search box also
searches the findings (e.g. "stalkerware", "impersonation").

| Icon (trust) | Meaning | Detected by |
|---|---|---|
| RED (CRITICAL) | Stalkerware, criminal tooling, impersonation, employee monitoring / insider threat, school / parental control | All names of the stalkerware list (Refog, Ardamax, Spyrix, Hoverwatch, mSpy, FlexiSPY, pcTattletale, KidLogger, ...) and the criminal tooling list (Remcos, AsyncRAT, njRAT, Agent Tesla, RedLine, Lumma, DarkGate, ...) in CLAUDE.md; NetSupport client outside Program Files or not signed by NetSupport (NetSupport RAT); remote access tools (AnyDesk, TeamViewer, UltraViewer, Ammyy Admin, ScreenConnect/ConnectWise Control, Splashtop, Supremo, RustDesk, LogMeIn, Atera, MeshAgent/MeshCentral, NetSupport Manager, Remote Utilities) not signed by their vendor; Windows process names (svchost.exe, lsass.exe, ...) running outside System32/SysWOW64, not signed by Microsoft, under the wrong account, with the wrong parent or in too many instances; look-alike names (svch0st.exe, scvhost.exe); disguised files (invoice.pdf.exe, right-to-left override); tampered, revoked or distrusted signatures; all names of the employee monitoring list (Teramind, ActivTrak, Veriato, InterGuard, StaffCop, Controlio, Kickidler, CurrentWare, Hubstaff, Time Doctor, DeskTime, Insightful, WorkTime, Work Examiner, Monitask, DTEX, Incydr/Code42, Purview Insider Risk Management, Syteca/Ekran, Cyberhaven, Forcepoint, Safetica, CleverControl, SentryPC, SoftActivity, OsMonitor, LanAgent/BrowseControl, BrowseReporter, Prodoscore, Sapience, Clockify, Toggl Track, Harvest, Traqq, KeepActive, Exabeam, Securonix, Splunk UBA, Varonis, SpyCloud, Mipko, Proofpoint ITM (ObserveIT)) and the school and parental control list (GoGuardian, Securly, Lightspeed, NetSupport School, LanSchool, Impero, Qustodio, Net Nanny, Senso.cloud, Dyknow, Hāpara, Blocksi, AristotleK12, Netop Vision, Gaggle, Bark, Linewize, Veyon, Apple Classroom/School Manager/Screen Time, Aura, Circle, Kidslox, OurPact, FamiSafe, Mobicip, Google Family Link, Kaspersky Safe Kids, Norton Family) in CLAUDE.md |
| YELLOW (SUSPICIOUS) | Author or user not legitimate | Claims a well-known brand (Microsoft, Google, Adobe, ...) without its signature; self-signed or untrusted certificate; unsigned without a company name, or unsigned with administrator/SYSTEM rights, outside the Windows and Program Files folders; unsigned program in a temporary, download, public or recycle bin folder; unverified service binary outside Windows/Program Files; SYSTEM process from a user profile; service under a personal account; account mismatch; executable deleted after start; genuine remote access tool run from a user-writable folder |

The findings are hints, not proof: a corporate agent pushed by your IT
department and disclosed in an acceptable-use policy is legitimate even though
it is flagged. WMI persistence is not checked yet; Run keys, Startup folders and
scheduled tasks are shown with the *startup* tag (below).

#### Startup applications - startup tag

An application that is not a service gets a *startup* tag (where services show
the *service* tag) when Windows is configured to start its executable at boot or
logon by:

| Place | Read from |
|---|---|
| Run keys | `HKLM` and `HKCU` `Software\Microsoft\Windows\CurrentVersion\Run`, `RunOnce`, `Policies\Explorer\Run`, and `HKLM\Software\WOW6432Node\...\Run` (32-bit apps) |
| Startup folders | Current user and all users (`.lnk` shortcuts are resolved to their target) |
| Scheduled tasks | Enabled tasks with an enabled boot or logon trigger and a program action (all folders, hidden tasks included) |

- Entries switched off in Task Manager (*Startup apps*, the
  `Explorer\StartupApproved` flags) are ignored.
- Generic launchers (cmd.exe, powershell.exe, pwsh.exe, wscript.exe,
  cscript.exe, mshta.exe, rundll32.exe, regsvr32.exe, msiexec.exe, conhost.exe,
  svchost.exe, taskhostw.exe, dllhost.exe, explorer.exe, sc.exe, schtasks.exe,
  reg.exe) never get the tag, since many unrelated processes run them.
- The executable is matched by its full path. The places are read again every
  30 seconds by the scanner thread; hover the name to see which ones start it.
- Without administrator rights some scheduled tasks cannot be read.

#### Youth levels - clock icons

Mund also checks when each process was run for the first time and gives it a
**youth level**:

| Youth level | First run | Icon (services only) |
|---|---|---|
| BABY | within 24 hours | RED clock |
| KID | within 72 hours | YELLOW clock |
| TEEN | within 168 hours | GREEN clock |
| ADULT | earlier | none |

The clock is shown right of the process name, before the *service* tag, for services
only; hovering any name shows its youth level and first run time. The first run
is the earliest local evidence of a run:

- the time Mund first saw the application or service running, stored in the
  registry under `HKCU\Software\Mund\Mund\FirstRun` (`Programs` keyed by the
  SHA-1 of the executable path, `Services` keyed by service name, `Since` = when
  tracking started), so it survives restarts;
- with administrator rights, the creation time of the program's Windows
  Prefetch file (`C:\Windows\Prefetch\<EXE>-<hash>.pf`, written by Windows at
  the first run).

Applications running at Mund's very first scan and all services installed at
that time count as already there (ADULT) unless their Prefetch file is younger,
so a fresh installation does not flag everything, and a service started on
demand later is not taken for a new one. A service process is as young as its
youngest part (its executable or any hosted service), so a new service joining
a shared `svchost.exe` gets a clock. **Important only** also shows services
with a clock icon (applications have no clock, so they are not kept by youth).
Youth levels do not change the trust level or the flagged counts and are not
auto-blocked.

#### Protection actions - block / unblock traffic, trust list, kill process

Right-click any row to open its protection menu:

- **Block traffic** (shown when the process is not blocked) adds inbound and
  outbound block rules for its executable to the Windows Defender Firewall.
  For services hosted by a shared `svchost.exe`, the rules name the services,
  so the other services in the same host keep working.
- **Unblock traffic** (shown when a firewall rule already blocks it) deletes the
  block rules Mund created and disables (does not delete) block rules created by
  you or other programs, so they can be switched on again. Rules set by group
  policy cannot be changed.
- **Add to trust list** (shown when the process is not on it) puts its
  application or service onto the trust list: it gets trust **TRUSTED**, loses
  its exclamation mark, is no longer counted as important and is never blocked
  by **Block traffic** or auto-blocking. A program that is already blocked is
  unblocked at the same time, the same way as **Unblock traffic** (needs
  administrator rights; without them it is trusted but stays blocked).
- **Remove from trust list** (shown when it is on it) gives it back the trust
  the threat detector found.
- **Kill process** ends the process at once after a YES/NO confirmation
  (unsaved data is lost; killing a service host stops all its hosted
  services). Mund never kills itself or a critical Windows process (one whose
  end would stop Windows), and it checks that the process identifier still
  belongs to the same executable. Processes of other users and protected
  processes need administrator rights or cannot be killed at all. When killing
  is not allowed, the item is disabled and the reason is shown below it. The
  next scan starts at once, so the ended process leaves the table.

The trust list identifies an entry by the executable path and, for service
hosts, the names of the hosted services (trusting one service of a shared
`svchost.exe` does not trust the others). It is stored in the registry as
`TrustList/Entries` under `HKCU\Software\Mund\Mund` and restored at the next
start-up. Changing it needs no administrator rights.

Blocked processes show a red *blocked* tag next to their name; the result of an
action appears in the footer. Mund's rules are named `Mund - Block <name> (in|out)`
in the rule group **Mund** (see *Windows Defender Firewall with Advanced
Security*). The firewall is changed through its local COM API only. Changing it
needs administrator rights; Mund never blocks itself or critical Windows
processes (lsass, csrss, smss, wininit, services, winlogon).

#### Auto-blocking

While *Protection* and *Auto-blocking* are both on, every scan blocks the
traffic of each process marked with a red exclamation mark icon that the
firewall does not block yet, the same way as **Block traffic**. Processes
marked with a yellow exclamation mark icon (SUSPICIOUS trust) are blocked too only
when the *Auto-blocking level* is **Critical and suspicious** (the default
**Critical only** blocks red ones only). Processes on the trust list, Mund
itself, critical Windows processes, `svchost.exe` without known services and
processes whose executable Windows does not reveal are skipped. A block that
fails is not retried until Mund restarts. Because a marked process is blocked
again at the next scan, put it onto the trust list to unblock it permanently
(adding it unblocks it).

When *Block notification* is on, each scan that blocks processes shows one
toaster (`BlockToast.qml`) for 3 seconds above the taskbar clock. It lists up to
three blocked process names with their exclamation mark icons (the rest as
*and N more*); blocks reported while it is on screen are added to it and restart
the 3 seconds. It never takes the focus; clicking it opens the main window.

Mund's own row is shown as verified (OK): Mund recognizes its own running
executable, even when the build is not code-signed.

### Privacy - no data leaves the computer

Mund works completely offline and **never sends data to other servers** (in line
with EU data protection rules such as the GDPR):

- No telemetry, update checks, crash reports or cloud lookups.
- Process information and settings stay on the computer (settings only in the
  local registry, `HKCU\Software\Mund\Mund`).
- The QML engine is given an offline network access manager
  (`src/offlineguard.cpp`): any request to a non-local URL is blocked and logged
  as `mund.offline`; only `qrc:` and `file:` resources load.
- The installer downloads nothing and sends nothing.

New features must keep this rule; do not add code that transmits data.

The privacy policy for the Microsoft Store is in [PRIVACY.md](PRIVACY.md); keep it
in step with what Mund reads and stores.

---

## Requirements

| Tool | Version used | Location (default Qt installer) |
|---|---|---|
| Qt (MinGW 64-bit kit) | 6.12.0 (6.10+ required) | `C:\Qt\6.12.0\mingw_64` |
| MinGW | 13.1 | `C:\Qt\Tools\mingw1310_64` |
| CMake | 3.25+ | `C:\Qt\Tools\CMake_64` |
| Ninja | any | `C:\Qt\Tools\Ninja` |
| Inno Setup 6 | 6.x | only for the installer |
| Windows 11 SDK | 10.0.22000+ (`makeappx`, `signtool`) | only for the MSIX package and signing |

Qt modules: Quick, QuickControls2, Widgets, Network (only to block network access, see Privacy), Svg (Svg is only used by the icon tool), LinguistTools (compiles the translations).
Windows libraries (part of MinGW): `version` (executable version resources),
`advapi32` (service control manager, process tokens, ETW), `wintrust` and
`crypt32` (signature verification), `wtsapi32` (session list of process
accounts), `ole32`/`oleaut32` (Windows firewall and Task Scheduler COM APIs),
`shell32` (Startup folders and `.lnk` shortcut targets).

Install Inno Setup (needed only for the `installer` target):

```powershell
winget install --id JRSoftware.InnoSetup -e --scope user
```

---

## Building

### Qt Creator

Open `CMakeLists.txt`, select the **Desktop Qt 6.12.0 MinGW 64-bit** kit and build.

### Command line (PowerShell)

```powershell
$env:PATH = "C:\Qt\6.12.0\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;C:\Qt\Tools\Ninja;C:\Qt\Tools\CMake_64\bin;$env:PATH"

cmake -S . -B build\Release -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=C:\Qt\6.12.0\mingw_64
cmake --build build\Release
```

Output: `build\Release\Mund.exe`.

### Build targets

| Target | What it does |
|---|---|
| `appMund` (default) | Builds `Mund.exe` |
| `installer` | Builds the app, deploys the Qt runtime and creates `build\Release\installer\MundSetup-v1.2-b<N>.exe` |
| `msix` | Builds the app, deploys the Qt runtime and creates the MSIX package `build\Release\installer\Mund-v1.2-b<N>.msix` (see [MSIX package](#msix-package)) |
| `icons` | Regenerates the PNG icons and `mund.ico` from `resources/icons/mund.svg`, and the MSIX logos in `resources/msix` |
| `update_translations` | Refreshes `translations/mund_<code>.ts` from the texts in the C++ and QML sources (new texts must then be translated) |

```powershell
cmake --build build\Release --target installer
cmake --build build\Release --target msix
cmake --build build\Release --target icons
```

### Code signing (optional)

Without a signature the UAC prompt of the installer shows *Unknown publisher*.
With an Authenticode code-signing certificate (installed in the certificate
store or on its hardware token) set `MUND_SIGN_ARGS` to the `signtool`
arguments without file names:

```bash
cmake -S . -B build/Release '-DMUND_SIGN_ARGS=sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /n "Roman Verhovšek s.p."'
```

The `installer` target then signs every deployed `.exe`/`.dll` without a valid
signature (`Mund.exe`, the MinGW runtime; Qt's own signed DLLs are kept), the
installer and its uninstaller. `signtool` is found in the Windows 10/11 SDK
(`MUND_SIGNTOOL` overrides it). An empty `MUND_SIGN_ARGS` (default) signs
nothing. The UAC prompt shows the certificate's subject name. In Windows
PowerShell 5.1 inner quotes get lost; use cmd or Bash, or a name without spaces.

### MSIX package

The `msix` target packs the same deployment as the Inno Setup installer into
`Mund-v1.2-b<N>.msix` with `makeappx` from the Windows SDK. The package version is
`MAJOR.MINOR.BUILDRUN.0`; the manifest template is `installer/AppxManifest.xml.in`
and the logos come from `resources/msix` (generated by the `icons` target).

The package identity is set with CMake cache variables:

| Variable | Default | Meaning |
|---|---|---|
| `MUND_MSIX_IDENTITY_NAME` | `PronicAppsRomanVerhoveks.Mund-WindowsProtector` | Package name (Partner Center: *Package/Identity/Name*) |
| `MUND_MSIX_PUBLISHER` | `CN=2276B330-BEED-441B-ABE8-56BEB5E32EF6` | Publisher (Partner Center: *Package/Identity/Publisher*); for sideloading it must equal the signing certificate's subject exactly |
| `MUND_MSIX_PUBLISHER_DISPLAY_NAME` | `Pronic Apps, Roman Verhovšek s.p.` | Publisher name shown to users (Partner Center: *Package/Properties/PublisherDisplayName*) |
| `MUND_MSIX_DISPLAY_NAME` | `Mund - Windows Protector` | App name shown to users; must be a name reserved in Partner Center |

- **Microsoft Store:** the defaults are the values from Partner Center →
  *Product identity*; upload the unsigned package; the Store signs it. The
  package declares only the restricted capability `runFullTrust`. The Store
  denied `allowElevation`, so the packaged Mund runs **without administrator
  rights** (see below).
- **Sideloading:** set `MUND_SIGN_ARGS` (see [Code signing](#code-signing-optional))
  and `MUND_MSIX_PUBLISHER` to the certificate subject; the target signs the
  deployed binaries and the package. Install it by double-clicking it (App
  Installer) or with `Add-AppxPackage Mund-v1.2-b<N>.msix`. The certificate must
  be trusted on the computer: a certificate that is not from a public CA must be
  in *Local Machine → Trusted People*. An unsigned package cannot be installed.

Differences from the Inno Setup installer:

- Windows installs the package into `C:\Program Files\WindowsApps` and updates it
  in place; there is no wizard and no *Run Mund* checkbox (start Mund from the
  Start menu).
- The packaged Mund runs without administrator rights: the `msix` target embeds
  an `asInvoker` manifest (`generated/mund-msix.manifest`) into the packaged copy
  of `Mund.exe` with `mt.exe` from the Windows SDK (which also drops the MinGW
  symbol table; the build's own `Mund.exe` keeps `requireAdministrator`). The
  main window shows *Limited view - not running as administrator*: Block
  traffic, Unblock traffic and auto-blocking report that the firewall needs
  administrator rights, network traffic is unknown (—), and accounts,
  integrity levels and signatures of other users' and elevated processes are
  partly unknown.
- It starts at sign-in through the package startup task (`windows.startupTask`
  in the manifest) instead of the logon task `\Mund`. Windows enables it after
  Mund has been started once from the Start menu; users can turn it off in Task
  Manager → *Startup apps*.
- Removing the package removes Mund's files and its settings (Windows keeps a
  packaged app's `HKCU` writes in a private per-package registry).

### Version and build number

- `MUND_VERSION_MAJOR` and `MUND_VERSION_MINOR` are set at the top of `CMakeLists.txt`.
- `BUILDRUN` is kept in `buildrun.txt` and increased by 1 on **every build**
  (by `cmake/BumpBuildRun.cmake`), shared by Debug and Release builds.
  Delete `buildrun.txt` to restart counting from 1. Every configured build
  folder (including test builds) increments the same counter.
- The version is shown in the About dialog and stored in the `.exe` file
  properties and the installer name.
- Released installers are kept in `installables/` (current:
  `installables/MundSetup-v1.2-b211.exe`).

---

## Running

### From the build folder

By default `Mund.exe` requires administrator rights (CMake option
`MUND_REQUIRE_ADMIN=ON`), so start Qt Creator or the terminal **as administrator**
to run or debug it. Alternatively configure with `-DMUND_REQUIRE_ADMIN=OFF` for a
development build that runs without elevation (other users' and protected
processes then show a dash). The Qt Creator Debug build folder
(`build\Desktop_Qt_6_12_0_MinGW_64_bit_Debug`) is configured this way; Release
builds and the installer keep `ON`.

The Qt and MinGW DLLs must be on `PATH` (Qt Creator does this automatically):

```powershell
$env:PATH = "C:\Qt\6.12.0\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;$env:PATH"
.\build\Release\Mund.exe
```

To see QML/Qt log messages from the GUI executable:

```powershell
$env:QT_FORCE_STDERR_LOGGING = "1"
Start-Process .\build\Release\Mund.exe -RedirectStandardError mund.log
```

### Installed

Run `MundSetup-v1.2-b<N>.exe` (administrator rights and Windows 11 required). The
installer:

- installs Mund into `C:\Program Files\Mund` with the Qt runtime,
- adds Start-menu shortcuts (Mund, Uninstall Mund),
- is listed in *Settings → Apps* as **Mund - Windows Protector** (also the
  wizard title and the setup file's product name),
- optionally (checked by default) starts Mund **with administrator rights** in the
  tray whenever a user signs in, through the Task Scheduler task `\Mund`
  (template `installer/MundTask.xml`: logon trigger, group *Users*, "run with highest
  privileges", no time limit). Windows does not start elevated programs from the
  `Run` registry key; an older `Run` entry is removed on upgrade.

The wizard window is 75 % as high as Inno Setup's default (`WizardHeightPercent`
in `installer/Mund.iss`).

The last wizard page shows a **Run Mund** checkbox (checked by default); when it
is left checked, Finish starts Mund (2-second intro, then the tray) with the
installer's administrator rights, so no extra UAC prompt appears. A silent install
(`/SILENT`, `/VERYSILENT`) always starts Mund. Afterwards
Mund starts at each sign-in (if autostart was selected) or from the Start menu.

Mund always runs with administrator rights (its manifest requests
`requireAdministrator`), so starting it from the Start menu shows a UAC prompt.
Users without administrator rights cannot run Mund.

Uninstall from **Settings → Apps → Installed apps → Mund** or the Start-menu
*Uninstall Mund* shortcut. A running Mund is stopped automatically during
upgrade and uninstall. Uninstall also cleans up after Mund:

- removes the logon task `\Mund`,
- removes all Windows Firewall rules Mund created (rule group `Mund`, names
  `Mund - Block ...`), so no program stays blocked,
- deletes the registry key `HKCU\Software\Mund` (settings, trust list and first
  run records) of the account that runs the uninstaller; other accounts that
  used Mund keep theirs.

When Mund is already installed, the installer first uninstalls that version
silently (after the wizard's *Ready* page), then installs the new one. Before
that it saves the registry key `HKCU\Software\Mund\Mund` and the firewall rules
of the group `Mund` into its temporary folder and puts them back afterwards, so
an upgrade keeps the settings, trust list and firewall rules. Installing an
older version over a newer one asks for confirmation first (silent installs
refuse it).

> **Note on "service":** a real Windows service runs in session 0 and cannot show
> a tray icon, so Mund is installed as a tray application started at logon.
> Future protection features that need system privileges can run in a separate
> Windows service that the tray application talks to.

---

## Code overview

```
Mund/
├── CMakeLists.txt            Build definition, version MAJOR/MINOR, targets
├── buildrun.txt              Persistent build-run counter (auto-updated)
├── qtquickcontrols2.conf     Qt Quick Controls style: Material, theme, accent
├── cmake/
│   ├── BumpBuildRun.cmake    Increments BUILDRUN, writes generated/buildrun.h
│   ├── DeployMund.cmake      windeployqt + optional signing (shared by both packages)
│   ├── MakeInstaller.cmake   Inno Setup packaging
│   └── MakeMsix.cmake        MSIX packaging (makeappx, optional signing)
├── src/
│   ├── main.cpp              Entry point: QApplication, single instance, QML engine
│   ├── appinfo.h/.cpp        AppInfo QML singleton (name, version, activation and block signals)
│   ├── appsettings.h/.cpp    AppSettings QML singleton (persisted user settings)
│   ├── translation.h/.cpp    Languages: list, Windows language, translator
│   ├── offlineguard.h/.cpp   Blocks all non-local network requests of the QML engine
│   ├── scanner.h/.cpp        Background scanner thread (abuse scanning loop)
│   ├── processinfo.h         ProcessInfo: one row of the process table
│   │                         (threat/trust/youth level, Windows process flag)
│   ├── processmonitor.h/.cpp Enumerates processes: names, authors, services, CPU %
│   ├── processsecurity.h/.cpp User, integrity, elevation and signature verification
│   ├── processkill.h/.cpp    Kill process action (critical process check, TerminateProcess)
│   ├── networkmonitor.h/.cpp Per-process network traffic (local ETW session)
│   ├── firewall.h/.cpp       Blocks/unblocks traffic with Windows firewall rules
│   ├── trustlist.h/.cpp      Trust list of trusted applications and services
│   │                         (stored in the registry, thread-safe)
│   ├── youthtracker.h/.cpp   First run time and youth level (BABY/KID/TEEN/ADULT)
│   │                         from Mund's own records and Prefetch files
│   ├── startupentries.h/.cpp Applications started at boot/logon (Run keys,
│   │                         Startup folders, scheduled tasks) - startup tag
│   ├── threatdetector.h/.cpp Flags stalkerware, RATs, monitoring/parental apps,
│   │                         impersonations and illegitimate authors/users;
│   │                         marks Windows applications and services
│   ├── processmodel.h/.cpp   ProcessModel QML singleton (sortable, filterable table)
│   ├── singleinstance.h/.cpp Machine-wide named mutex + event (one instance only)
│   ├── version.h.in          Template for generated/version.h (MAJOR, MINOR, icon path)
│   ├── mund.manifest.in      Application manifest template (execution level)
│   └── mund.rc               Windows resources: .exe icon, manifest, version info
├── qml/
│   ├── Main.qml              Root: tray icon + pop-up menu, intro, main window,
│   │                         openDialog() JavaScript that creates dialogs on demand
│   ├── SplashWindow.qml      2-second start-up intro screen (Mund + small Pronic logo)
│   ├── MainWindow.qml        Main window: live process table with Trust column
│   │                         (hides instead of closing)
│   ├── AboutDialog.qml       Modal about dialog ("Mund - Windows Protector v1.2-b<N>")
│   ├── ExitDialog.qml        Modal YES/NO exit confirmation
│   ├── HelpWindow.qml        Modal help window: splits help.html at <h2> headings
│   │                         into contents list + section cards; draws the
│   │                         callout/cards/defs/trust <div> blocks as components
│   ├── SettingsWindow.qml    Modal settings window (language, protection, auto-blocking,
│   │                         auto-blocking level, block notification,
│   │                         refresh time, runtime
│   │                         priority, start hidden, hide System Idle
│   │                         Process, hide Windows processes, hide
│   │                         processes without traffic)
│   │                         in a scroll pane
│   ├── BlockToast.qml        3-second block notification toaster (bottom right,
│   │                         above the taskbar clock)
│   └── Theme.qml             Material-matching colours (light/dark) and icon URLs
├── resources/icons/
│   ├── mund.svg              Logo source
│   ├── mund.ico, mund_*.png  Generated icons (window, tray, .exe, installer)
│   ├── threat_*.svg          RED/YELLOW exclamation mark icons
│   ├── clock_*.svg           RED/YELLOW/GREEN clock icons of young services
│   └── status_*.svg          OK / NOT OK / unknown icons of the Verified column
├── resources/images/
│   └── pronic_apps_logo.png  Pronic Apps logo from pronic.si (intro + About, embedded)
├── translations/
│   └── mund_<code>.ts        Translated texts, one file per language (Qt Linguist)
├── resources/help/
│   ├── help_<code>.html      Translated help texts, one file per language
│   └── help.html             English help text (HTML, built into the executable; edit it
│                             and rebuild to change the Help window - the block
│                             syntax is described in its header comment)
├── resources/msix/           Generated MSIX logos (tiles, app list, Store logo)
├── tools/icongen/            Tool that renders mund.svg into PNGs + .ico + MSIX logos
└── installer/
    ├── Mund.iss              Inno Setup installer script
    ├── AppxManifest.xml.in   MSIX package manifest template
    └── MundTask.xml          Logon task template (elevated autostart)
```

### How it fits together

- **C++** (`src/`) starts a `QApplication` with `quitOnLastWindowClosed = false`,
  so the app keeps running with no windows open. It enforces a single instance
  and loads the QML module `Mund`.
- **Scanner** (`scanner.cpp`) is a `QThread` running the forever scan loop. Each
  scan calls **ProcessMonitor** (`processmonitor.cpp`), which uses the Win32 API:
  Toolhelp snapshot for the process list, `GetProcessTimes` for CPU usage,
  **NetworkMonitor** (`networkmonitor.cpp`, ETW kernel network events) for
  network traffic, version resources for name and author, and
  `EnumServicesStatusEx` for service names. **ProcessSecurity**
  (`processsecurity.cpp`) reads the token (user, integrity, elevation) and
  verifies signatures with `WinVerifyTrust` (results cached per file), then
  **ThreatDetector** (`threatdetector.cpp`) sets the exclamation marks (trust
  level) and the Windows process flag, and
  **Firewall** (`firewall.cpp`) reports which processes are blocked.
  **YouthTracker** (`youthtracker.cpp`) sets the first run time and youth
  level of each process.
  **StartupEntries** (`startupentries.cpp`) reads the Run keys, Startup
  folders and Task Scheduler (COM) every 30 seconds and lists what starts each
  application at boot or logon (the *startup* tag).
  **TrustList** (`trustlist.cpp`) marks the processes on the trust list as
  TRUSTED before auto-blocking, so they are skipped. The result is sent with a
  queued signal to **ProcessModel** (`processmodel.cpp`) in the GUI thread, a
  `QSortFilterProxyModel` QML singleton that sorts the rows (default network traffic) and
  filters them by the search text, *Important only* and the three *Don't show*
  settings. **Refresh now** wakes the scanner at once. The row menu actions
  (block / unblock, trust list, kill) are `Q_INVOKABLE` methods of
  **ProcessModel**; **Kill process** uses **ProcessKill** (`processkill.cpp`:
  `NtQueryInformationProcess` critical-process check, executable path check,
  `TerminateProcess`).
- **AppSettings** is a C++ QML singleton holding the eleven settings (stored with
  `QSettings` in the registry). Its `settingsChanged()` signal is connected to
  `Scanner::applySettings()`, which wakes the sleeping thread: protection off puts
  scanning on hold, protection on scans at once, a new refresh time takes effect
  immediately and a new priority is set on the thread. *Start hidden* is read by
  `Main.qml` when the intro ends. The three *Don't show* settings re-filter
  **ProcessModel** at once.
- **Translation** (`translation.cpp`) knows the 24 languages and installs the Qt
  translator. English is the source language; the other 23 come from
  `translations/mund_<code>.ts` (compiled and embedded by `qt_add_translations`)
  and `resources/help/help_<code>.html`. On the first run the Windows display
  language is taken (English when it is not an EU language) and stored. After
  changing texts in the sources, build the target `update_translations`, translate
  the new entries in the `.ts` files and update the help files by hand. The
  installer wizard is in English.
- **OfflineGuard** (`offlineguard.cpp`) gives the QML engine a network access
  manager that blocks all non-local requests (see Privacy).
- **AppInfo** is a C++ singleton exposed to QML. It provides the name and version
  values from `version.h` and `buildrun.h`, emits `activationRequested()` when
  a second launch asks the running instance to show itself,
  `processesBlocked()` (forwarded from `Scanner::processesBlocked()`) when
  auto-blocking blocked processes, `notificationArea()` (the screen area not
  covered by the taskbar, for placing the toaster), and
  `readTextResource()` reads built-in text files (only `qrc:` resources, e.g. the
  help text) for QML.
- **QML** (`qml/`) defines the whole user interface. `Main.qml` owns the
  `Qt.labs.platform` `SystemTrayIcon` and its menu. Menu items call the JavaScript
  function `openDialog("<File>.qml")`, which creates each dialog with
  `Qt.createComponent()` and destroys it when it closes. Opening a dialog that is
  already open brings it to the front instead. A visible main window is passed as
  the dialog's `transientParent`, so modal dialogs stay above it.
- Controls use the **Material** style (Dense variant, Blue accent), configured in
  `qtquickcontrols2.conf`; the Material theme and `Theme.qml` colours follow the
  Windows light/dark setting.

### Adding a new tray dialog

1. Create `qml/MyDialog.qml` with an `ApplicationWindow` root; for a modal dialog
   set `modality: Qt.ApplicationModal` and
   `flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint`.
2. Add it to `QML_FILES` in `CMakeLists.txt`.
3. Add a `Platform.MenuItem` in `qml/Main.qml` with
   `onTriggered: root.openDialog("MyDialog.qml")`; end the text with `...`
   because the item opens a window (like *Settings...* and *About...*).

---

## Coding standard

C/C++ code follows the standard in `CLAUDE.md`: Allman style, `_ptr` suffix for
pointers (`_ptr_ptr` for pointers to pointers), braces around every `if`/`for`/
`while` body, empty lines around those statements and before `return`, `//`
comments for constants, types and globals, and function comments that list
`Parameters:` and `Returns:` and end with ` */`.
