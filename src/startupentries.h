// StartupEntries - finds the applications configured to start at boot or at
// user logon: Run, RunOnce and policy Run registry keys, the Startup folders
// and scheduled tasks with a boot or logon trigger. Used only from the
// scanner thread.

#pragma once

#include <QHash>
#include <QString>
#include <QStringList>

// Places that start an executable at boot or logon, keyed by the normalized
// executable path (see StartupEntries::normalizePath())
using StartupSourceMap = QHash<QString, QStringList>;

// Collects the executables started at boot or logon together with the places
// that start them.
class StartupEntries
{
public:
    void refresh();
    QStringList sourcesFor(const QString &path) const;

    static QString normalizePath(const QString &path);

private:
    // Places that start each executable, keyed by normalized executable path
    StartupSourceMap m_sources;
};
