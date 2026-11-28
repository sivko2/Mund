// SingleInstance - makes sure only one Mund runs on the computer.
//
// The first instance owns a machine-wide named mutex and waits on a named
// event. A later launch detects the mutex, signals the event (so the running
// instance shows its main window) and exits. If the running instance belongs
// to another user session, the later launch only tells the user and exits.

#pragma once

#include <QObject>

class QWinEventNotifier;

// Single-instance guard based on a named Windows mutex and event.
class SingleInstance : public QObject
{
    Q_OBJECT

public:
    explicit SingleInstance(QObject *parent_ptr = nullptr);
    ~SingleInstance() override;

    bool isPrimary() const;
    bool activatePrimary() const;

signals:
    // Emitted in the primary instance when a later launch asks it to show itself.
    void activationRequested();

private:
    // Handle of the named single-instance mutex
    void *m_mutex_ptr = nullptr;

    // Handle of the named activation event (primary instance only)
    void *m_event_ptr = nullptr;

    // True when this process is the first instance
    bool m_primary = false;

    // Watches the activation event
    QWinEventNotifier *m_notifier_ptr = nullptr;
};
