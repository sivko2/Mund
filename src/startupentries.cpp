#include "startupentries.h"

#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>

#include <iterator>
#include <vector>

namespace
{

// Registry path of the per-machine and per-user Run keys
constexpr wchar_t RUN_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";

// Registry path of the per-machine and per-user RunOnce keys
constexpr wchar_t RUN_ONCE_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";

// Registry path of the Run keys set by group policy
constexpr wchar_t POLICY_RUN_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run";

// Registry path of the Run key of 32-bit applications (64-bit registry view)
constexpr wchar_t RUN_KEY_32[] = L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";

// Registry path of the enabled / disabled flags Task Manager keeps for the
// Run entries (Startup apps page)
constexpr wchar_t APPROVED_RUN_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

// Registry path of the enabled / disabled flags of the 32-bit Run entries
constexpr wchar_t APPROVED_RUN_32_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32";

// Registry path of the enabled / disabled flags of the Startup folder items
constexpr wchar_t APPROVED_FOLDER_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";

// Bit of the first StartupApproved byte that marks a disabled entry
constexpr BYTE APPROVED_DISABLED_BIT = 0x01;

// Longest registry value name and value data read (in characters)
constexpr DWORD MAX_REGISTRY_TEXT = 4096;

// Generic programs that start scripts, DLLs or other programs. Many unrelated
// processes run them, so a startup entry that launches one of them does not
// mark every running copy as a startup application.
constexpr const char *GENERIC_HOSTS[] = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "msiexec.exe", "conhost.exe", "svchost.exe",
    "taskhostw.exe", "dllhost.exe", "explorer.exe", "sc.exe", "schtasks.exe", "reg.exe"
};

// Owns a COM interface pointer and releases it.
template <typename Interface>
class ComHolder
{
public:
    ComHolder() = default;
    ComHolder(const ComHolder &) = delete;
    ComHolder &operator=(const ComHolder &) = delete;

    /*
     * Releases the interface.
     */
    ~ComHolder()
    {
        if (m_ptr != nullptr)
        {
            m_ptr->Release();
        }
    }

    /*
     * Returns the interface.
     *
     * Returns: Interface pointer (may be nullptr).
     */
    Interface *get() const
    {
        return m_ptr;
    }

    /*
     * Gives access to the interface members.
     *
     * Returns: Interface pointer.
     */
    Interface *operator->() const
    {
        return m_ptr;
    }

    /*
     * Returns the address for a function that creates the interface.
     *
     * Returns: Address of the internal pointer (must be empty).
     */
    Interface **out()
    {
        return &m_ptr;
    }

private:
    // Owned interface (nullptr when empty)
    Interface *m_ptr = nullptr;
};

// Owns a BSTR and frees it.
class BstrHolder
{
public:
    BstrHolder() = default;
    BstrHolder(const BstrHolder &) = delete;
    BstrHolder &operator=(const BstrHolder &) = delete;

    /*
     * Frees the string.
     */
    ~BstrHolder()
    {
        SysFreeString(m_bstr);
    }

    /*
     * Returns the address for a function that returns a BSTR.
     *
     * Returns: Address of the internal string (must be empty).
     */
    BSTR *out()
    {
        return &m_bstr;
    }

    /*
     * Converts the string.
     *
     * Returns: String (empty when no string was returned).
     */
    QString toString() const
    {
        return m_bstr != nullptr ? QString::fromWCharArray(m_bstr, static_cast<int>(SysStringLen(m_bstr)))
                                 : QString();
    }

private:
    // Owned string (nullptr when empty)
    BSTR m_bstr = nullptr;
};

/*
 * Converts a QString to a null-terminated wide string for Win32 calls.
 *
 * Parameters:
 * - text: String to convert.
 *
 * Returns: Pointer valid while text lives.
 */
LPCWSTR wide(const QString &text)
{
    return reinterpret_cast<LPCWSTR>(text.utf16());
}

/*
 * Expands %VARIABLE% references of the current user's environment.
 *
 * Parameters:
 * - text: Text with environment variables.
 *
 * Returns: Expanded text (the original text when expansion fails).
 */
QString expandEnvironment(const QString &text)
{
    if (!text.contains(QLatin1Char('%')))
    {
        return text;
    }

    const DWORD length = ExpandEnvironmentStringsW(wide(text), nullptr, 0);

    if (length == 0)
    {
        return text;
    }

    std::vector<wchar_t> buffer(length);

    if (ExpandEnvironmentStringsW(wide(text), buffer.data(), length) == 0)
    {
        return text;
    }

    return QString::fromWCharArray(buffer.data());
}

/*
 * Finds an executable file named by a command line part: a full path, a
 * path without the .exe extension, or a bare file name on the search path.
 *
 * Parameters:
 * - candidate: Possible executable path.
 *
 * Returns: Full path of the existing file, or an empty string.
 */
QString findExecutable(const QString &candidate)
{
    if (candidate.isEmpty())
    {
        return QString();
    }

    const QFileInfo info(candidate);

    if (info.isAbsolute())
    {
        if (info.isFile())
        {
            return info.absoluteFilePath();
        }

        const QFileInfo with_extension(candidate + QStringLiteral(".exe"));

        if (with_extension.isFile())
        {
            return with_extension.absoluteFilePath();
        }

        return QString();
    }

    if (candidate.contains(QLatin1Char('\\')) || candidate.contains(QLatin1Char('/')))
    {
        return QString();
    }

    wchar_t found[MAX_PATH * 4];
    const DWORD length = SearchPathW(nullptr, wide(candidate), L".exe",
                                     static_cast<DWORD>(std::size(found)), found, nullptr);

    if (length == 0 || length >= std::size(found))
    {
        return QString();
    }

    return QString::fromWCharArray(found, static_cast<int>(length));
}

/*
 * Extracts the executable from a command line the way CreateProcess() reads
 * it: a quoted path, or the shortest space-separated prefix that names an
 * existing file.
 *
 * Parameters:
 * - command: Command line, e.g. "\"C:\\Program Files\\App\\app.exe\" -tray".
 *
 * Returns: Full path of the executable, or an empty string when it cannot be found.
 */
QString executableFromCommand(const QString &command)
{
    const QString expanded = expandEnvironment(command).trimmed();

    if (expanded.isEmpty())
    {
        return QString();
    }

    if (expanded.startsWith(QLatin1Char('"')))
    {
        const qsizetype end = expanded.indexOf(QLatin1Char('"'), 1);

        return findExecutable(end > 0 ? expanded.mid(1, end - 1) : expanded.mid(1));
    }

    qsizetype space = expanded.indexOf(QLatin1Char(' '));

    while (space > 0)
    {
        const QString found = findExecutable(expanded.left(space));

        if (!found.isEmpty())
        {
            return found;
        }

        space = expanded.indexOf(QLatin1Char(' '), space + 1);
    }

    return findExecutable(expanded);
}

/*
 * Tells whether a program is a generic host (see GENERIC_HOSTS).
 *
 * Parameters:
 * - path: Full executable path.
 *
 * Returns: True for a generic host.
 */
bool isGenericHost(const QString &path)
{
    const QString file_name = QFileInfo(path).fileName();

    for (const char *host_ptr : GENERIC_HOSTS)
    {
        if (file_name.compare(QLatin1String(host_ptr), Qt::CaseInsensitive) == 0)
        {
            return true;
        }
    }

    return false;
}

/*
 * Records the executable of a startup command.
 *
 * Parameters:
 * - sources: Map that receives the entry.
 * - command: Command line or executable path that is started.
 * - source: Description of the place that starts it.
 */
void addEntry(StartupSourceMap &sources, const QString &command, const QString &source)
{
    const QString path = executableFromCommand(command);

    if (path.isEmpty() || isGenericHost(path))
    {
        return;
    }

    QStringList &list = sources[StartupEntries::normalizePath(path)];

    if (!list.contains(source))
    {
        list.append(source);
    }
}

/*
 * Tells whether Task Manager (Startup apps) disabled a Run or Startup folder
 * entry.
 *
 * Parameters:
 * - root: Registry root of the StartupApproved key.
 * - approved_path_ptr: StartupApproved key (nullptr when the entry has no flag).
 * - name: Value name or file name of the entry.
 *
 * Returns: True when the entry is disabled.
 */
bool isDisabled(HKEY root, const wchar_t *approved_path_ptr, const QString &name)
{
    if (approved_path_ptr == nullptr)
    {
        return false;
    }

    BYTE data[64];
    DWORD size = sizeof(data);
    DWORD type = 0;
    const LSTATUS status = RegGetValueW(root, approved_path_ptr, wide(name), RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY,
                                        &type, data, &size);

    return status == ERROR_SUCCESS && size > 0 && (data[0] & APPROVED_DISABLED_BIT) != 0;
}

/*
 * Reads the commands of one Run-style registry key.
 *
 * Parameters:
 * - sources: Map that receives the entries.
 * - root: Registry root (HKEY_LOCAL_MACHINE or HKEY_CURRENT_USER).
 * - root_name: Short root name shown to the user ("HKLM" or "HKCU").
 * - key_path_ptr: Key below the root.
 * - approved_path_ptr: StartupApproved key holding the Task Manager flags,
 *   or nullptr when the key has none.
 */
void readRunKey(StartupSourceMap &sources, HKEY root, const QString &root_name, const wchar_t *key_path_ptr,
                const wchar_t *approved_path_ptr)
{
    HKEY key = nullptr;

    if (RegOpenKeyExW(root, key_path_ptr, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
    {
        return;
    }

    const QString key_name = root_name + QLatin1Char('\\') + QString::fromWCharArray(key_path_ptr);
    std::vector<wchar_t> name(MAX_REGISTRY_TEXT);
    std::vector<BYTE> data(MAX_REGISTRY_TEXT * sizeof(wchar_t));

    for (DWORD index = 0;; ++index)
    {
        DWORD name_length = static_cast<DWORD>(name.size());
        DWORD data_size = static_cast<DWORD>(data.size()) - sizeof(wchar_t);
        DWORD type = 0;
        const LSTATUS status = RegEnumValueW(key, index, name.data(), &name_length, nullptr, &type,
                                             data.data(), &data_size);

        if (status == ERROR_NO_MORE_ITEMS)
        {
            break;
        }

        if (status != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
        {
            continue;
        }

        data[data_size] = 0;
        data[data_size + 1] = 0;
        const QString value_name = QString::fromWCharArray(name.data(), static_cast<int>(name_length));
        const QString command = QString::fromWCharArray(reinterpret_cast<const wchar_t *>(data.data()));

        if (isDisabled(root, approved_path_ptr, value_name))
        {
            continue;
        }

        addEntry(sources, command, QCoreApplication::translate("StartupEntries",
                    "Registry: %1 (%2)").arg(key_name, value_name));
    }

    RegCloseKey(key);
}

/*
 * Returns the target of a shortcut (.lnk) file.
 *
 * Parameters:
 * - link_path: Full path of the shortcut.
 *
 * Returns: Target path, or an empty string when it cannot be read.
 */
QString shortcutTarget(const QString &link_path)
{
    ComHolder<IShellLinkW> link;

    if (FAILED(CoCreateInstance(__uuidof(ShellLink), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IShellLinkW),
                                reinterpret_cast<void **>(link.out()))))
    {
        return QString();
    }

    ComHolder<IPersistFile> file;

    if (FAILED(link->QueryInterface(__uuidof(IPersistFile), reinterpret_cast<void **>(file.out())))
        || FAILED(file->Load(wide(link_path), STGM_READ)))
    {
        return QString();
    }

    wchar_t target[MAX_PATH * 4];

    if (FAILED(link->GetPath(target, static_cast<int>(std::size(target)), nullptr, SLGP_RAWPATH)))
    {
        return QString();
    }

    return QString::fromWCharArray(target);
}

/*
 * Reads the programs of one Startup folder.
 *
 * Parameters:
 * - sources: Map that receives the entries.
 * - folder_id: CSIDL_STARTUP (current user) or CSIDL_COMMON_STARTUP (all users).
 * - approved_root: Registry root of the matching StartupApproved key.
 * - source_text: Description of the entries (%1 = file name).
 */
void readStartupFolder(StartupSourceMap &sources, int folder_id, HKEY approved_root, const QString &source_text)
{
    wchar_t folder[MAX_PATH];

    if (FAILED(SHGetFolderPathW(nullptr, folder_id, nullptr, SHGFP_TYPE_CURRENT, folder)))
    {
        return;
    }

    QDirIterator iterator(QString::fromWCharArray(folder), QDir::Files | QDir::Hidden);

    while (iterator.hasNext())
    {
        const QFileInfo file = iterator.nextFileInfo();

        if (file.fileName().compare(QLatin1String("desktop.ini"), Qt::CaseInsensitive) == 0
            || isDisabled(approved_root, APPROVED_FOLDER_KEY, file.fileName()))
        {
            continue;
        }

        const QString target = file.suffix().compare(QLatin1String("lnk"), Qt::CaseInsensitive) == 0
                                   ? shortcutTarget(file.absoluteFilePath())
                                   : QDir::toNativeSeparators(file.absoluteFilePath());

        if (!target.isEmpty())
        {
            addEntry(sources, QLatin1Char('"') + target + QLatin1Char('"'),
                     source_text.arg(file.fileName()));
        }
    }
}

/*
 * Tells whether a task starts at boot or at logon through an enabled trigger.
 *
 * Parameters:
 * - definition_ptr: Task definition.
 * - source_text: Receives the description of the entry (%1 = task path).
 *
 * Returns: True when the task has an enabled boot or logon trigger.
 */
bool hasStartupTrigger(ITaskDefinition *definition_ptr, QString &source_text)
{
    ComHolder<ITriggerCollection> triggers;
    LONG count = 0;

    if (FAILED(definition_ptr->get_Triggers(triggers.out())) || FAILED(triggers->get_Count(&count)))
    {
        return false;
    }

    for (LONG index = 1; index <= count; ++index)
    {
        ComHolder<ITrigger> trigger;
        TASK_TRIGGER_TYPE2 type = TASK_TRIGGER_EVENT;
        VARIANT_BOOL enabled = VARIANT_FALSE;

        if (FAILED(triggers->get_Item(index, trigger.out())) || FAILED(trigger->get_Type(&type))
            || FAILED(trigger->get_Enabled(&enabled)) || enabled == VARIANT_FALSE)
        {
            continue;
        }

        if (type == TASK_TRIGGER_BOOT)
        {
            source_text = QCoreApplication::translate("StartupEntries", "Scheduled task at boot: %1");

            return true;
        }

        if (type == TASK_TRIGGER_LOGON)
        {
            source_text = QCoreApplication::translate("StartupEntries", "Scheduled task at logon: %1");

            return true;
        }
    }

    return false;
}

/*
 * Reads the program actions of one task that starts at boot or logon.
 *
 * Parameters:
 * - sources: Map that receives the entries.
 * - task_ptr: Registered task.
 */
void readTask(StartupSourceMap &sources, IRegisteredTask *task_ptr)
{
    VARIANT_BOOL enabled = VARIANT_FALSE;

    if (FAILED(task_ptr->get_Enabled(&enabled)) || enabled == VARIANT_FALSE)
    {
        return;
    }

    ComHolder<ITaskDefinition> definition;
    QString source_text;

    if (FAILED(task_ptr->get_Definition(definition.out())) || !hasStartupTrigger(definition.get(), source_text))
    {
        return;
    }

    ComHolder<IActionCollection> actions;
    LONG count = 0;

    if (FAILED(definition->get_Actions(actions.out())) || FAILED(actions->get_Count(&count)))
    {
        return;
    }

    BstrHolder task_path;
    task_ptr->get_Path(task_path.out());

    for (LONG index = 1; index <= count; ++index)
    {
        ComHolder<IAction> action;
        ComHolder<IExecAction> exec_action;
        BstrHolder program;

        if (FAILED(actions->get_Item(index, action.out()))
            || FAILED(action->QueryInterface(__uuidof(IExecAction), reinterpret_cast<void **>(exec_action.out())))
            || FAILED(exec_action->get_Path(program.out())))
        {
            continue;
        }

        QString command = program.toString().trimmed();

        if (command.isEmpty())
        {
            continue;
        }

        if (!command.startsWith(QLatin1Char('"')))
        {
            command = QLatin1Char('"') + command + QLatin1Char('"');
        }

        addEntry(sources, command, source_text.arg(task_path.toString()));
    }
}

/*
 * Reads the tasks of a Task Scheduler folder and of all its subfolders.
 *
 * Parameters:
 * - sources: Map that receives the entries.
 * - folder_ptr: Task folder.
 */
void readTaskFolder(StartupSourceMap &sources, ITaskFolder *folder_ptr)
{
    ComHolder<IRegisteredTaskCollection> tasks;
    LONG count = 0;

    if (SUCCEEDED(folder_ptr->GetTasks(TASK_ENUM_HIDDEN, tasks.out())) && SUCCEEDED(tasks->get_Count(&count)))
    {
        for (LONG index = 1; index <= count; ++index)
        {
            ComHolder<IRegisteredTask> task;
            VARIANT item;
            VariantInit(&item);
            item.vt = VT_I4;
            item.lVal = index;

            if (SUCCEEDED(tasks->get_Item(item, task.out())))
            {
                readTask(sources, task.get());
            }
        }
    }

    ComHolder<ITaskFolderCollection> folders;
    count = 0;

    if (FAILED(folder_ptr->GetFolders(0, folders.out())) || FAILED(folders->get_Count(&count)))
    {
        return;
    }

    for (LONG index = 1; index <= count; ++index)
    {
        ComHolder<ITaskFolder> folder;
        VARIANT item;
        VariantInit(&item);
        item.vt = VT_I4;
        item.lVal = index;

        if (SUCCEEDED(folders->get_Item(item, folder.out())))
        {
            readTaskFolder(sources, folder.get());
        }
    }
}

/*
 * Reads all scheduled tasks that start a program at boot or logon.
 *
 * Parameters:
 * - sources: Map that receives the entries.
 */
void readScheduledTasks(StartupSourceMap &sources)
{
    ComHolder<ITaskService> service;

    if (FAILED(CoCreateInstance(__uuidof(TaskScheduler), nullptr, CLSCTX_INPROC_SERVER, __uuidof(ITaskService),
                                reinterpret_cast<void **>(service.out()))))
    {
        return;
    }

    VARIANT empty;
    VariantInit(&empty);

    if (FAILED(service->Connect(empty, empty, empty, empty)))
    {
        return;
    }

    ComHolder<ITaskFolder> root;
    BSTR root_path = SysAllocString(L"\\");
    const HRESULT result = service->GetFolder(root_path, root.out());
    SysFreeString(root_path);

    if (SUCCEEDED(result))
    {
        readTaskFolder(sources, root.get());
    }
}

}  // namespace

/*
 * Reads all places that start programs at boot or logon again. Must run on a
 * thread that may use COM (it initializes COM for the duration of the call).
 */
void StartupEntries::refresh()
{
    StartupSourceMap sources;
    const HRESULT com_result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool com_ready = SUCCEEDED(com_result) || com_result == RPC_E_CHANGED_MODE;

    readRunKey(sources, HKEY_LOCAL_MACHINE, QStringLiteral("HKLM"), RUN_KEY, APPROVED_RUN_KEY);
    readRunKey(sources, HKEY_LOCAL_MACHINE, QStringLiteral("HKLM"), RUN_KEY_32, APPROVED_RUN_32_KEY);
    readRunKey(sources, HKEY_LOCAL_MACHINE, QStringLiteral("HKLM"), RUN_ONCE_KEY, nullptr);
    readRunKey(sources, HKEY_LOCAL_MACHINE, QStringLiteral("HKLM"), POLICY_RUN_KEY, nullptr);
    readRunKey(sources, HKEY_CURRENT_USER, QStringLiteral("HKCU"), RUN_KEY, APPROVED_RUN_KEY);
    readRunKey(sources, HKEY_CURRENT_USER, QStringLiteral("HKCU"), RUN_ONCE_KEY, nullptr);
    readRunKey(sources, HKEY_CURRENT_USER, QStringLiteral("HKCU"), POLICY_RUN_KEY, nullptr);

    if (com_ready)
    {
        readStartupFolder(sources, CSIDL_STARTUP, HKEY_CURRENT_USER, QCoreApplication::translate("StartupEntries",
                    "Startup folder (current user): %1"));
        readStartupFolder(sources, CSIDL_COMMON_STARTUP, HKEY_LOCAL_MACHINE, QCoreApplication::translate("StartupEntries",
                    "Startup folder (all users): %1"));
        readScheduledTasks(sources);
    }

    if (SUCCEEDED(com_result))
    {
        CoUninitialize();
    }

    m_sources = sources;
}

/*
 * Returns the places that start an executable at boot or logon.
 *
 * Parameters:
 * - path: Full executable path of a process.
 *
 * Returns: Descriptions of the startup places (empty when none starts it).
 */
QStringList StartupEntries::sourcesFor(const QString &path) const
{
    if (path.isEmpty())
    {
        return QStringList();
    }

    return m_sources.value(normalizePath(path));
}

/*
 * Brings an executable path into the form used as the map key: long file
 * names, backslashes and lower case.
 *
 * Parameters:
 * - path: Full executable path.
 *
 * Returns: Normalized path.
 */
QString StartupEntries::normalizePath(const QString &path)
{
    QString result = QDir::toNativeSeparators(QDir::cleanPath(path));

    if (result.contains(QLatin1Char('~')))
    {
        wchar_t long_path[MAX_PATH * 4];
        const DWORD length = GetLongPathNameW(wide(result), long_path, static_cast<DWORD>(std::size(long_path)));

        if (length > 0 && length < std::size(long_path))
        {
            result = QString::fromWCharArray(long_path, static_cast<int>(length));
        }
    }

    return result.toLower();
}
