# MUND


A name of this application is Mund (as a system protector).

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

Implementation: Inno Setup script (installer/Mund.iss, built by the CMake target "installer"). Because a real Windows service runs in session 0 and cannot show a tray icon, Mund is installed into C:\Program Files\Mund and started elevated at every user logon by the Task Scheduler task \Mund (template installer/MundTask.xml). Uninstall and upgrade stop a running Mund.

Don't show option to run Mund. Always run Mund after installation, before the installer closes.

------------------

# MAIN APP

When application starts, it shows an intro dialog for 2 seconds and than it hides inside system tray. Add Pronic Apps logo icon. Make it small.

Application MUST not communicate with other servers.

Only one instance of Mund can run. It uses Material style.

Create logo of this protection application and use it for window and system tray icon.

Pop-up menu:
* put menu item called Open Mund
* put menu item called Settings...
* put menu item called About...
* put menu delimiter here
* put menu item called Exit

Setting menu item opens settings window.

About menu item opens about dialog.

Exit menu item opens exit dialog.

Create icon for application and window.

------------------

## ABOUT DIALOG

About menu item shows modal dialog with a title bar that contains: Hunt v[MAJOR].[MINOR]-b[BUILDRUN]

It also shows copyright to: Pronic Apps, Roman Verhovšek s.p.

It also includes Mund icon and mentioning Qt.

It also includes Pronic Apps logo icon. Make it small.

MAJOR and MINOR are defined in makefile (CMakeLists.txt: MUND_VERSION_MAJOR, MUND_VERSION_MINOR). MAJOR is 0. MINOR is 3. BUILDRUN start from 1 and each time build is done it increases by 1 (stored in buildrun.txt, increased by cmake/BumpBuildRun.cmake).

------------------

## EXIT DIALOG

Exit menu item shows a modal YES/NO question dialog asking if you really want to exit.

------------------

## SETTINGS WINDOW

Setting menu opens settings modal window with Close button that must stay above main app window.

Values inside settings are stored so at the next application start-up they are back.

Any change automatically propagates to background functionality.

The window contains the following values in that order:
* Protection as checkbox (default: on) - abuse detection is on hold if off.
* Auto-blocking as checkbox (default: on) - if application or service is marked with exclamination icon, block it, unless it is already blocked.
* Refresh time as drop down with the following values: 1 second, 5 seconds, 10 seconds (default), 30 seconds, and 1 minute.
* Runtime priority as drop down with the following values: Lowest (default), Low, Medium, High, and Highest.
* Start hidden as checkbox (default: on) - flag to show or not to showe main app window on start up.

Settings are stored in the registry under HKCU\Software\Mund\Mund.

------------------

## BACKGROUND FUNCTIONALITY

Background functionality runs in a thread with the thread priority defined in settings.

It scans for abuses.

At start up, the application starts scanning for abuses in a forever loop (stopped when the application exits) with a sleep time defined in settings.

------------------

## ABUSE DETECTION

Check all live processes.

List them on main app window inside a table.

If the table is empty, don't show any text inside it.

In the table show:
* Service or application name
* Author
* User (account the process runs as; SID when it cannot be resolved locally)
* Integrity (Untrusted, Low, Medium, Medium Plus, High, System, Protected; AppContainer marked)
* Elevated (Yes / No)
* Verified (OK / NOT OK: valid code signature, Microsoft-claimed programs signed by Microsoft, account matches the session list)
* Used CPU power in %
* Network traffic (shortest print out using B, KiB, MiB, GiB, TiB; measured locally with ETW, needs administrator rights)

Show a dash (—) when Windows does not reveal a value.

Order table by network traffic, descendent.

Table can be sorted by all headers.

Check if author and users in the list are legit. Mark their service/application names YELLOW exclamination mark icon.

------------------

### EMPLOYEE MONITORING

Check if application/service names and owners are the detected as employee monitoring/ insider threat apps. They need to be marked with MAGENTA exclamination mark icon. The following ones are candidates: 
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

Check if application/service names and owners are the detected as schools and parental control apps. They need to be marked with GREEN exclamination mark icon. The following ones are candidates: 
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

Block traffic action adds the selected application to the blocked list in Windows firewall. Unblock traffic action removes the selected application from the blocked list in Windows firewall.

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



