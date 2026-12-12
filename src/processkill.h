// ProcessKill - ends (kills) a live process on the user's request from the
// pop-up menu of the main window table.

#pragma once

#include <QString>

bool isCriticalProcess(quint32 pid);
bool killProcess(quint32 pid, const QString &expected_path, QString &message);
