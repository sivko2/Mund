#include "singleinstance.h"

#include <QWinEventNotifier>

#include <windows.h>

namespace
{

// Name of the single-instance mutex; the Global\ namespace makes it machine-wide,
// so only one Mund runs across all user sessions
constexpr wchar_t MUTEX_NAME[] = L"Global\\MundSingleInstanceMutex";

// Name of the event a later launch signals to activate the running instance
constexpr wchar_t EVENT_NAME[] = L"Global\\MundActivateEvent";

}  // namespace

/*
 * Creates the single-instance guard and finds out whether this process is the
 * primary instance.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
SingleInstance::SingleInstance(QObject *parent_ptr)
    : QObject(parent_ptr)
{
    m_mutex_ptr = CreateMutexW(nullptr, FALSE, MUTEX_NAME);
    m_primary = (m_mutex_ptr != nullptr) && (GetLastError() != ERROR_ALREADY_EXISTS);

    if (m_primary)
    {
        // Auto-reset event: one SetEvent() wakes us exactly once.
        m_event_ptr = CreateEventW(nullptr, FALSE, FALSE, EVENT_NAME);

        if (m_event_ptr != nullptr)
        {
            m_notifier_ptr = new QWinEventNotifier(m_event_ptr, this);
            connect(m_notifier_ptr, &QWinEventNotifier::activated, this,
                    &SingleInstance::activationRequested);
        }
    }
}

/*
 * Releases the mutex and event handles.
 */
SingleInstance::~SingleInstance()
{
    delete m_notifier_ptr;
    m_notifier_ptr = nullptr;

    if (m_event_ptr != nullptr)
    {
        CloseHandle(m_event_ptr);
    }

    if (m_mutex_ptr != nullptr)
    {
        CloseHandle(m_mutex_ptr);
    }
}

/*
 * Tells whether this process is the first (primary) instance.
 *
 * Returns: True for the primary instance, false otherwise.
 */
bool SingleInstance::isPrimary() const
{
    return m_primary;
}

/*
 * Asks the already running primary instance to show itself. This only works
 * when it runs under the same user; an instance of another user cannot be
 * reached.
 *
 * Returns: True if the running instance was asked to show itself, false if it
 * belongs to another user session.
 */
bool SingleInstance::activatePrimary() const
{
    HANDLE event_ptr = OpenEventW(EVENT_MODIFY_STATE, FALSE, EVENT_NAME);

    if (event_ptr == nullptr)
    {
        return false;
    }

    SetEvent(event_ptr);
    CloseHandle(event_ptr);

    return true;
}
