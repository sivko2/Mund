// NetworkMonitor - measures the real network traffic (TCP and UDP, IPv4 and
// IPv6, sent and received) of every process.
//
// Uses a private real-time Event Tracing for Windows (ETW) session with the
// Microsoft-Windows-Kernel-Network provider, the same source Resource Monitor
// uses. Nothing is sent anywhere; the events are only counted locally. Needs
// administrator rights; without them the traffic is reported as unknown.

#pragma once

#include <QHash>
#include <QMutex>

class QThread;
struct _EVENT_RECORD;

// Counts network bytes per process identifier; the ETW events are consumed by
// an own background thread.
class NetworkMonitor
{
public:
    NetworkMonitor();
    ~NetworkMonitor();

    NetworkMonitor(const NetworkMonitor &) = delete;
    NetworkMonitor &operator=(const NetworkMonitor &) = delete;

    bool start();
    void stop();
    bool isActive() const;
    QHash<quint32, quint64> takeBytes();

private:
    static void __stdcall onEvent(_EVENT_RECORD *record_ptr);
    void addBytes(quint32 pid, quint64 bytes);

    // Protects m_bytes
    QMutex m_mutex;

    // Bytes sent and received since the last takeBytes() call, keyed by
    // process identifier
    QHash<quint32, quint64> m_bytes;

    // Handle of the ETW session (0 when not started)
    quint64 m_session;

    // Handle used to consume the ETW session (0 when not opened)
    quint64 m_consumer;

    // Thread that runs ProcessTrace() (nullptr when not started)
    QThread *m_thread_ptr;
};
