// TrustList - applications and services the user trusts.
//
// A process on the trust list gets trust TRUSTED, which overrides the trust
// found by the threat detector (no exclamation mark, never auto-blocked, never
// blocked by Block traffic). Entries are identified by the executable path
// and, for service hosts, the hosted service names, and are stored in the
// registry (HKCU\Software\Mund\Mund\TrustList) so they are restored at the
// next application start-up. The list is read by the scanner thread and
// changed by the main window, so all access is thread-safe.

#pragma once

#include <QMutex>
#include <QSet>
#include <QString>
#include <QStringList>

// Thread-safe, persistent list of trusted applications and services.
class TrustList
{
public:
    static TrustList *instance();
    static QString keyFor(const QString &path, const QStringList &service_keys);

    bool contains(const QString &path, const QStringList &service_keys) const;
    bool add(const QString &path, const QStringList &service_keys);
    bool remove(const QString &path, const QStringList &service_keys);

private:
    TrustList();

    void load();
    void save() const;

    // Protects m_entries
    mutable QMutex m_mutex;

    // Keys of the trusted applications and services (see keyFor())
    QSet<QString> m_entries;
};
