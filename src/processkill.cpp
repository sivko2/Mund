#include "processkill.h"

#include <windows.h>

#include <iterator>

#include <QCoreApplication>
#include <QDir>

// Information class of NtQueryInformationProcess that tells whether Windows
// stops with a bug check when the process ends (critical process)
constexpr ULONG PROCESS_BREAK_ON_TERMINATION_CLASS = 29;

// Exit code given to a killed process
constexpr UINT KILLED_EXIT_CODE = 1;

// Time to wait until a killed process has really ended, in milliseconds
constexpr DWORD KILL_WAIT_MS = 3000;

// Signature of NtQueryInformationProcess (ntdll.dll)
typedef LONG (WINAPI *NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

/*
 * Tells whether a process is marked critical by Windows: ending it stops
 * Windows with a blue screen, so Mund never kills it.
 *
 * Parameters:
 * - pid: Process identifier.
 *
 * Returns: True when the process is known to be critical, false when it is
 *          not or when Windows does not reveal it.
 */
bool isCriticalProcess(quint32 pid)
{
    static const NtQueryInformationProcessFn query_ptr = reinterpret_cast<NtQueryInformationProcessFn>(
        reinterpret_cast<void *>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));

    if (query_ptr == nullptr)
    {
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);

    if (process == nullptr)
    {
        return false;
    }

    ULONG break_on_termination = 0;
    const LONG status = query_ptr(process, PROCESS_BREAK_ON_TERMINATION_CLASS, &break_on_termination,
                                  sizeof(break_on_termination), nullptr);
    CloseHandle(process);

    return status >= 0 && break_on_termination != 0;
}

/*
 * Ends (kills) a process at once. The process is killed only when it still
 * runs the expected executable, so a process identifier that Windows reused
 * for another program after the last scan is never killed.
 *
 * Parameters:
 * - pid: Process identifier.
 * - expected_path: Full executable path found by the last scan.
 * - message: Receives the result for the user.
 *
 * Returns: True when the process was killed (or has already ended).
 */
bool killProcess(quint32 pid, const QString &expected_path, QString &message)
{
    HANDLE process = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);

    if (process == nullptr)
    {
        const DWORD error = GetLastError();

        if (error == ERROR_INVALID_PARAMETER)
        {
            message = QCoreApplication::translate("ProcessKill", "the process has already ended");

            return true;
        }

        if (error == ERROR_ACCESS_DENIED)
        {
            message = QCoreApplication::translate("ProcessKill",
                                                  "not killed - access denied (protected process, or "
                                                  "administrator rights needed)");

            return false;
        }

        message = QCoreApplication::translate("ProcessKill", "not killed - Windows error %1").arg(error);

        return false;
    }

    wchar_t path_buffer[MAX_PATH * 4];
    DWORD path_length = static_cast<DWORD>(std::size(path_buffer));
    QString current_path;

    if (QueryFullProcessImageNameW(process, 0, path_buffer, &path_length))
    {
        current_path = QString::fromWCharArray(path_buffer, static_cast<int>(path_length));
    }

    if (current_path.isEmpty()
        || QDir::toNativeSeparators(current_path).compare(QDir::toNativeSeparators(expected_path),
                                                          Qt::CaseInsensitive) != 0)
    {
        CloseHandle(process);
        message = QCoreApplication::translate("ProcessKill",
                                              "not killed - the process has ended and its identifier "
                                              "now belongs to another program");

        return false;
    }

    if (!TerminateProcess(process, KILLED_EXIT_CODE))
    {
        const DWORD error = GetLastError();
        CloseHandle(process);

        if (error == ERROR_ACCESS_DENIED)
        {
            message = QCoreApplication::translate("ProcessKill",
                                                  "not killed - access denied (protected process)");
        }
        else
        {
            message = QCoreApplication::translate("ProcessKill", "not killed - Windows error %1").arg(error);
        }

        return false;
    }

    const DWORD wait_result = WaitForSingleObject(process, KILL_WAIT_MS);
    CloseHandle(process);

    if (wait_result == WAIT_OBJECT_0)
    {
        message = QCoreApplication::translate("ProcessKill", "process killed");
    }
    else
    {
        message = QCoreApplication::translate("ProcessKill", "process is being ended");
    }

    return true;
}
