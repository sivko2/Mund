#include "trustlist.h"

#include <QDir>
#include <QMutexLocker>
#include <QSettings>

#include <algorithm>

namespace
{

// Registry value holding the keys of the trusted applications and services
constexpr char KEY_TRUST_LIST[] = "TrustList/Entries";

}  // namespace

/*
 * Creates the trust list and loads the stored entries.
 */
TrustList::TrustList()
{
    load();
}

/*
 * Returns the single application-wide trust list. The application and
 * organization names must be set before the first call.
 *
 * Returns: Pointer to the trust list (never nullptr).
 */
TrustList *TrustList::instance()
{
    static TrustList trust_list;

    return &trust_list;
}

/*
 * Builds the key that identifies an application or service on the trust list:
 * the lower-case executable path, followed by the sorted lower-case names of
 * the hosted services (so trusting one service of a shared svchost.exe does
 * not trust the other services).
 *
 * Parameters:
 * - path: Full path of the executable.
 * - service_keys: Names (keys) of the hosted Windows services (may be empty).
 *
 * Returns: Key such as "c:\windows\system32\svchost.exe|dnscache", or an
 * empty string when the path is empty.
 */
QString TrustList::keyFor(const QString &path, const QStringList &service_keys)
{
    if (path.isEmpty())
    {
        return QString();
    }

    QStringList services;

    for (const QString &service : service_keys)
    {
        services.append(service.toLower());
    }

    std::sort(services.begin(), services.end());

    return QDir::toNativeSeparators(path).toLower() + QLatin1Char('|') + services.join(QLatin1Char(','));
}

/*
 * Tells whether an application or service is on the trust list.
 *
 * Parameters:
 * - path: Full path of the executable.
 * - service_keys: Names (keys) of the hosted Windows services (may be empty).
 *
 * Returns: True when it is trusted.
 */
bool TrustList::contains(const QString &path, const QStringList &service_keys) const
{
    const QString key = keyFor(path, service_keys);

    if (key.isEmpty())
    {
        return false;
    }

    QMutexLocker locker(&m_mutex);

    return m_entries.contains(key);
}

/*
 * Puts an application or service onto the trust list and stores the list.
 *
 * Parameters:
 * - path: Full path of the executable.
 * - service_keys: Names (keys) of the hosted Windows services (may be empty).
 *
 * Returns: True when it was added, false when the path is empty or it was
 * already trusted.
 */
bool TrustList::add(const QString &path, const QStringList &service_keys)
{
    const QString key = keyFor(path, service_keys);

    if (key.isEmpty())
    {
        return false;
    }

    QMutexLocker locker(&m_mutex);

    if (m_entries.contains(key))
    {
        return false;
    }

    m_entries.insert(key);
    save();

    return true;
}

/*
 * Removes an application or service from the trust list and stores the list.
 *
 * Parameters:
 * - path: Full path of the executable.
 * - service_keys: Names (keys) of the hosted Windows services (may be empty).
 *
 * Returns: True when it was removed, false when it was not trusted.
 */
bool TrustList::remove(const QString &path, const QStringList &service_keys)
{
    const QString key = keyFor(path, service_keys);
    QMutexLocker locker(&m_mutex);

    if (key.isEmpty() || !m_entries.remove(key))
    {
        return false;
    }

    save();

    return true;
}

/*
 * Loads the stored entries (called once, before the list is shared).
 */
void TrustList::load()
{
    QSettings settings;
    const QStringList entries = settings.value(KEY_TRUST_LIST).toStringList();

    for (const QString &entry : entries)
    {
        if (!entry.isEmpty())
        {
            m_entries.insert(entry.toLower());
        }
    }
}

/*
 * Stores the entries so they are restored at the next start-up (the caller
 * holds m_mutex).
 */
void TrustList::save() const
{
    QStringList entries(m_entries.cbegin(), m_entries.cend());
    std::sort(entries.begin(), entries.end());

    QSettings settings;
    settings.setValue(KEY_TRUST_LIST, entries);
}
