# MUND


A name of this application is Mund - Windows Protector (as a Windows protector).

The application is used for protecting operaring system (e.g., Windows 11) against different cyber-attackes (will be introduced through development).

Follow coding standards mentioned below.

------------------

# REQUIREMENTS

It MUST BE written in Qt using:
* C/C++, and
* QML for user inrerface with JavaScript inside QMLs when opening windows and dialogs from pop-up menu (system tray).

It runs on Windows 11. It runs as a service inside the system tray. It is a background application.

------------------

# INSTALLER

Pack it as a simple graphical Windows 11 installer that also install the application as a service (shown inside system tray, use administrator rights) or uninstall it from there.

Install window should appear above all other windows.

Implementation: Inno Setup script (installer/Mund.iss, built by the CMake target "installer"). Because a real Windows service runs in session 0 and cannot show a tray icon, Mund is installed into C:\Program Files\Mund and started elevated at every user logon by the Task Scheduler task \Mund (template installer/MundTask.xml). Uninstall and upgrade stop a running Mund. When an older (or any) version is already installed, the installer uninstalls it first (silently, its settings, trust list and firewall rules are kept) and then installs the new version.

MSIX package: the CMake target "msix" (cmake/MakeMsix.cmake, manifest template installer/AppxManifest.xml.in, logos in resources/msix) packs the same deployment into Mund-v[MAJOR].[MINOR]-b[BUILDRUN].msix (version MAJOR.MINOR.BUILDRUN.0) for the Microsoft Store or for sideloading (signed with MUND_SIGN_ARGS; the publisher MUND_MSIX_PUBLISHER must match the certificate subject). The Microsoft Store denied the restricted capability allowElevation, so the packaged Mund runs WITHOUT administrator rights: the packaged copy of Mund.exe gets an asInvoker manifest (embedded with mt.exe from the Windows SDK) and the package declares only runFullTrust. It starts at sign-in through the package startup task (windows.startupTask, enabled after the first start, can be turned off in Task Manager). The Store version therefore shows the limited view: no firewall blocking or auto-blocking, no network traffic, fewer details about other users' and elevated processes.

Show option to run Mund: a "Run Mund" checkbox (checked by default) on the last wizard page starts Mund with the installer's administrator rights when Finish is pressed. Silent installs always start Mund.

------------------

# MAIN APP

When application starts, it shows an intro dialog for 2 seconds and than it hides inside system tray. Add Pronic Apps logo icon. Make it small.

Application MUST not communicate with other servers.

Only one instance of Mund can run. It uses Material style.

Width of the main app window is 70% of screen width. Height of the main app window is 70% of screen height. Thje window is centered.

Create logo of this protection application and use it for window and system tray icon.

Pop-up menu:
* put menu item called Open Mund
* put menu item called Settings...
* put menu item called Help...
* put menu item called About...
* put menu delimiter here
* put menu item called Exit

Setting menu item opens settings window.

Help menu item opens help window (see HELP DIALOG).

About menu item opens about dialog.

The main app window has Settings..., Help... and About... buttons (in that order) that do the same as the menu items.

Exit menu item opens exit dialog.

Create icon for application and window.

------------------

## ABOUT DIALOG

About menu item shows modal dialog with a title bar that contains: Mund - Windows Protector v[MAJOR].[MINOR]-b[BUILDRUN]

It also shows copyright to: Pronic Apps, Roman Verhovšek s.p.

It also includes Mund icon and mentioning Qt.

It also includes Pronic Apps logo icon. Make it small.

MAJOR and MINOR are defined in makefile (CMakeLists.txt: MUND_VERSION_MAJOR, MUND_VERSION_MINOR). MAJOR is 1. MINOR is 0. BUILDRUN start from 1 and each time build is done it increases by 1 (stored in buildrun.txt, increased by cmake/BumpBuildRun.cmake).

------------------

## HELP DIALOG

Help menu item shows modal window with a help text. Make a help text based on how to use this application.

The help text is written in HTML and stored inside the application (resources/help/help.html, built into the executable, never loaded from the web). The window shows a header with the Mund logo, title and version, a contents list of the sections (one per <h2> heading) on the left, the sections as cards on the right, and a Close button at the bottom. Ordinary HTML is shown as rich text; the blocks <div class="callout tip|note|ok">, <div class="cards">, <div class="defs"> and <div class="trust" level="..."> are drawn as styled components (coloured boxes, tiles, striped rows, trust badges). Colours follow the light/dark theme through {{name}} placeholders.

------------------

## EXIT DIALOG

Exit menu item shows a modal YES/NO question dialog asking if you really want to exit.

------------------

## SETTINGS WINDOW

Setting menu opens settings modal window with Close button that must stay above main app window.

Values inside settings are stored so at the next application start-up they are back.

Any change automatically propagates to background functionality.

The window contains the following values in that order inside scroll pane (vertical scrollers always on and not overlaping drop boxes):
* Protection as checkbox (default: on) - abuse detection is on hold if off.
* Auto-blocking as checkbox (default: on) - if application or service is marked with proper exclamination icon and auto-blocking level is set to proper level, block it, unless it is already blocked ot is in the trust list.
* Auto-blocking level as drop box with values Critical and suspicious and Critical only (default: Critical only) - if Critical and suspicious, auto-blocking is done for all candidates detected with criticaL OR suspicious trust, if Critical only, it is done for ones with critical trust only. Enabled when Auto-blocking is on, disabled when Auto-blocking is off.
* Block notification as checkbox (default: on) - when Mund blocks a process (auto-blocking), show a popup message (a 3 seconds lasting toaster) at the bottom right location above the date/time; several processes blocked in one scan share one toaster (up to three names listed, the rest counted); clicking it opens the main window. Enabled when Auto-blocking is on, disabled when Auto-blocking is off.
* Put a separator here
* Refresh time as drop down with the following values: 1 second, 5 seconds, 10 seconds (default), 30 seconds, and 1 minute.
* Runtime priority as drop down with the following values: Lowest (default), Low, Medium, High, and Highest.
* Put a separator here
* Start hidden as checkbox (default: on) - flag to show or not to show main app window on start up.
* Don't show System Idle Process as checkbox (default: on) - flag to show (FALSE) or not to show (TRUE) an application called System Idle Process.
* Don't show Windows processes as checkbox (default: off) - flag to show (FALSE) or not to show (TRUE) them.
* Don't show processes without any traffic as checkbox (default: off) - flag to show (FALSE) or not to show (TRUE) them.

Windows processes are applications and services that have trust NORMAL and where author is:
- Microsoft, or
- Microsoft Corporation.

Processes with trust CRITICAL or SUSPICIOUS (important ones) are always shown, regardless of the Don't show options. Processes whose network traffic cannot be measured (no administrator rights) are not hidden by Don't show processes without any traffic.

Close button is located in bottom part of the window outside scroller.

Settings are stored in the registry under HKCU\Software\Mund\Mund.

------------------

## BACKGROUND FUNCTIONALITY

Background functionality runs in a thread with the thread priority defined in settings.

It scans for abuses.

At start up, the application starts scanning for abuses in a forever loop (stopped when the application exits) with a sleep time defined in settings.

------------------

## ABUSE DETECTION

Check all live processes.

Processes (applications and services) are divided into different trust levels:
- CRITICAL when RED exclamination mark icon is attached,
- SUSPICIOUS when YELLOW exclamination mark icon is attached,
- NORMAL when no exclamination mark icon is attached, and
- TRUSTED when inside the trust list (highest priority, overrides others).

Processes (applications and services) also contains different youth levels:
- BABY when it was run for the first time within 24 hours,
- KID when it was run for the forst time within 72 hours,
- TEEN when it was run for the forst time within 168 hours, and
- ADULT otherwise.

List them on main app window inside a table. Table must be auto-refreshed so empty table must not appear ans resizing must not be solution to draw it again.

If the table is empty, don't show any text inside it.

In the table show:
* Service or application name
* Trust (CRITICAL / SUSPICIOUS / NORMAL / TRUSTED)
* Author
* User (account the process runs as; SID when it cannot be resolved locally)
* Integrity (Untrusted, Low, Medium, Medium Plus, High, System, Protected; AppContainer marked)
* Elevated (Yes / No)
* Verified (OK / NOT OK: valid code signature, Microsoft-claimed programs signed by Microsoft, account matches the session list)
* Used CPU power in %
* Network traffic (shortest print out using B, KiB, MiB, GiB, TiB; measured locally with ETW, needs administrator rights)

Show a dash (—) when Windows does not reveal a value.

Right of the service name put SERVICE icon.
Right of the application name that is configured to start at boot or login, put STARTUP icon.

Configured to start at boot or login means: a Run, RunOnce or policy Run registry key (HKLM, HKCU, 32-bit WOW6432Node), a Startup folder (current user, all users) or an enabled scheduled task with an enabled boot or logon trigger. Entries disabled in Task Manager (StartupApproved) are ignored. Generic launchers (cmd, PowerShell, rundll32, ...) never get the STARTUP icon. Services show the SERVICE icon only.

The toolbar above the table shows the number of CRITICAL and SUSPICIOUS processes, the number of SERVICE and STARTUP processes and an Important only checkbox that shows only processes with exclamination or clock icon.

Order table by network traffic, descendent.

Table can be sorted by all headers.

Check if author and users in the list are legit. Mark their service/application names YELLOW exclamination mark icon. Their trust is SUSPICIOUS.

Also check for each process when it was first time run.

If the process is service and BABY youth level, add RED clock icon right from the process name.
If the process is service and KID youth level, add YELLOW clock icon from the process name.
If the process is service and TEEN youth level, add GREEN clock icon from the process name.
If the process is service and ADULT youth level, add no icon.

Near live processes label and counter, there are also EXCLAMINATION icon counters (RED and YELLOW), YOUTH icon counters (RED, YELLOW and GREEN) and STARTUP counter.

------------------

### EMPLOYEE MONITORING

Check if application/service names and owners are the detected as employee monitoring/ insider threat apps. They need to be marked with RED exclamination mark icon. The following ones are candidates: 
* Teramind, 
* ActivTrak, 
* Veriato (formerly Spector 360), 
* InterGuard, 
* StaffCop, 
* Controlio, 
* Kickidler, 
* CurrentWare, 
* Hubstaff, 
* Time Doctor, 
* DeskTime, 
* Insightful (Workpuls), 
* WorkTime, 
* Work Examiner, 
* Monitask, 
* DTEX Systems (InTERCEPT),
* Mimecast Incydr,
* Code42,
* Microsoft Purview Insider Risk Management (IRM),
* Syteca,
* Ekran System,
* Cyberhaven,
* Forcepoint Insider Threat / Risk-Adaptive Protection,
* Safetica,
* CleverControl,
* SentryPC,
* SoftActivity Monitor,
* Spyrix Employee Monitoring,
* OsMonitor,
* LanAgent - BrowseControl,
* BrowseReporter,
* Prodoscore,
* Sapience Analytics,
* Clockify,
* Toggl Track,
* Harvest,
* Traqq,
* KeepActive,
* Exabeam, 
* Securonix, 
* Splunk UBA, 
* Varonis,
* SpyCloud,
* Mipko Employee Monitor, and
* Proofpoint ITM (ObserveIT).

------------------

### PARENTAL CONTROL

Check if application/service names and owners are the detected as schools and parental control apps. They need to be marked with RED exclamination mark icon. The following ones are candidates: 
* GoGuardian, 
* Securly, 
* Lightspeed, 
* NetSupport School, 
* LanSchool, 
* Impero, 
* Qustodio, 
* Net Nanny, 
* Senso.cloud,
* Dyknow,
* Hāpara,
* Blocksi,
* AristotleK12,
* Netop Vision,
* Gaggle & Bark for Schools,
* Linewize,
* Veyon,
* Apple Classroom,
* Apple School Manager,
* Bark
* Aura Parental Controls
* Circle
* mSpy
* Eyezy
* Kidslox
* OurPact
* FamiSafe,
* Apple Screen Time,
* Mobicip,
* Google Family Link,
* Kaspersky Safe Kids, and
* Norton Family.

------------------

### STALKERWARE

Check if application/service names and owners are the stalkerware apps. They need to be marked with RED exclamination mark icon. The following ones are candidates: 
* Refog, 
* Elite Keylogger, 
* Actual Keylogger, 
* Ardamax, 
* Revealer, 
* Perfect Keylogger, 
* All In One Keylogger, 
* Spyrix, 
* Spytector, 
* Realtime-Spy, 
* SniperSpy,
* WebWatcher, 
* Spytech SpyAgent, 
* NetVizor, 
* Wolfeye, 
* iKeyMonitor, 
* Hoverwatch, 
* SpywaremSpy,
* uMobix, 
* Cocospy,
* Spyic,
* Spyzie,
* Eyezy,
* KidsGuard Pro,
* TheTruthSpy,
* XNSPY, 
* Cerberus,
* Copy9,
* Highster Mobile,
* Auto Forward,
* BlackBox Security Monitor,
* Activity Monitor,
* Best Free Keylogger,
* HomeGuard Activity Monitor
* Revealer Keylogger,
* StealthGenie,
* MobiStealth,
* LetMeSpy,
* pcTattletale,
* KidLogger, and
* FlexiSPY.

------------------

### FRAUDSTERS

Check if application/service names and owners are the fraudster and criminal tooling apps. They need to be marked with RED exclamination mark icon. The following ones are candidates:
* NetSupport RAT, 
* Remcos, 
* AsyncRAT,
* DcRAT, 
* Quasar, 
* njRAT, 
* NanoCore, 
* DarkComet, 
* XWorm, 
* Warzone
* Ave Maria,
* NetWire,
* Dridex, 
* QakBot, 
* IcedID, 
* TrickBot, 
* Ursnif, 
* Emotet,
* Agent Tesla, 
* FormBook,
* Vidar,
* Raccoon Stealer,
* Stealc,
* RisePro,
* PureLogs,
* Snake Keylogger,
* Lokibot,
* Aurora Stealer,
* Stealer,
* VenomRAT,
* DarkGate,
* Orcus RAT,
* Gh0st RAT,
* BitRAT,
* LokiRAT,
* LimeRAT, 
* Vinci RAT,
* SocGholish,
* Gootloader,
* Latrodectus,
* Pikabot,
* Bumblebee,
* BuLoader,
* CloudEyE,
* ZeuS,
* ZLoader,
* Lumma, and 
* RedLine.

------------------

### IMPERSONATORS

Additionally check for the following application/service impersonations:
* AnyDesk, 
* TeamViewer, 
* UltraViewer, 
* Ammyy Admin, 
* ScreenConnect,
* ConnectWise Control
* Splashtop, 
* Supremo, 
* RustDesk, 
* LogMeIn, 
* Atera, 
* MeshAgent,
* MeshCentral, 
* NetSupport Manager, and 
* Remote Utilities.

To tell them apart on a machine:
* Services: Get-CimInstance Win32_Service | select Name,DisplayName,PathName,StartName,StartMode. Look for binaries outside C:\Windows and C:\Program Files, and for generic or misspelled display names.
* Persistence: Sysinternals Autoruns covers services, scheduled tasks, WMI, and Run keys. Fraudsters often use scheduled tasks and HKCU\...\Run instead of real services.
* Ownership: a corporate agent is normally pushed by GPO/Intune/MECM, code-signed by the vendor, and disclosed in an acceptable-use policy. Covert tools tend to be unsigned or self-signed, hide their tray icon, and use random or system-like names.

------------------

# PROTECTION ACTIONS

On each row inside the main app table, add pop-up menu to:
* Block traffic if application or service is not blocked by Windows firewall
* Unblock traffic if application or service is already blocked by Windows firewall
* Add to trust list to put application or service onto the trust list if not there yet.
* Remove from trust list to remove application or service from the trust list if already there yet.

Block traffic action adds the selected application to the blocked list in Windows firewall. It doesn't block if the application or service is in the trust list.

Unblock traffic action removes the selected application from the blocked list in Windows firewall.

Add to trust list action also unblocks the application or service if it is blocked by Windows firewall (needs administrator rights). Remove from trust list action gives it back the trust found by abuse detection.

The trust list identifies an application by its executable path and, for service hosts, the names of the hosted services. It is stored in the registry under HKCU\Software\Mund\Mund (TrustList/Entries) so it is back at the next application start-up.

------------------

# C/C++ CODINGS STANDARD

Use Allman coding style.

Add '_ptr' suffix for pointers. Add '_ptr_ptr' prefix for pointers of pointers.

Use empty line before if statement unless { is before. Use empty line after if statement unless } is after.

Use empty line before while loop statement unless { is before. Use empty line after while loop statement unless } is after.

Use empty line before for loop statement unless { is before. Use empty line after for loop statement unless } is after.

Use empty line before return.

Even if it is one line inside if statement, wrap the block inside { and }.

Even if it is one line inside for loop statement, wrap the block inside { and }.

Even if it is one line inside while loop statement, wrap the block inside { and }.

Put function return type and function name into the same line.

Use empty line before all cases in swtich statement unless { is before.

Comment defines, constants, and global variables. Use // instead of /* and */.

Comment types and structures.

Comment functions by additionaly listing the parameters and return values. Parameters are listed with 'Parameters:' in first line, followed by each parameter per line starting with dash. Omit 'Parameters:' if there are no parmaters in the function.

Start comments with upper case.

Multiline comments for functions should end with ' */' in last line.



