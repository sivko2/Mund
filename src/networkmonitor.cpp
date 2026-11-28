#include "networkmonitor.h"

#include <QLoggingCategory>
#include <QMutexLocker>
#include <QThread>

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <cstring>
#include <vector>

// Logging category for the network traffic monitor
Q_LOGGING_CATEGORY(lcNetwork, "mund.network")

namespace
{

// Name of the private ETW session owned by Mund
constexpr wchar_t SESSION_NAME[] = L"Mund-Network-Trace";

// Microsoft-Windows-Kernel-Network provider
// {7DD42A49-5329-4832-8DFD-43D979153A88}
constexpr GUID KERNEL_NETWORK_PROVIDER =
    {0x7DD42A49, 0x5329, 0x4832, {0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}};

// Provider keywords: KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6
constexpr ULONGLONG KERNEL_NETWORK_KEYWORDS = 0x10 | 0x20;

// Event identifiers that carry transferred bytes: TCPv4 send/receive,
// TCPv6 send/receive, UDPv4 send/receive and UDPv6 send/receive
constexpr USHORT TRAFFIC_EVENT_IDS[] = {10, 11, 26, 27, 42, 43, 58, 59};

// Payload of every traffic event starts with the process identifier and the
// number of bytes, both 32-bit unsigned integers
constexpr ULONG TRAFFIC_PAYLOAD_SIZE = 2 * sizeof(quint32);

// Seconds between flushes of the ETW buffers to Mund
constexpr ULONG FLUSH_SECONDS = 1;

/*
 * Tells whether an event identifier carries transferred bytes.
 *
 * Parameters:
 * - id: Event identifier.
 *
 * Returns: True for a send or receive event.
 */
bool isTrafficEvent(USHORT id)
{
    for (const USHORT traffic_id : TRAFFIC_EVENT_IDS)
    {
        if (traffic_id == id)
        {
            return true;
        }
    }

    return false;
}

/*
 * Builds the EVENT_TRACE_PROPERTIES block for the Mund session, followed by
 * room for the session name.
 *
 * Returns: Zero-initialised buffer with the properties at its start.
 */
std::vector<BYTE> sessionProperties()
{
    const ULONG size = sizeof(EVENT_TRACE_PROPERTIES) + sizeof(SESSION_NAME);
    std::vector<BYTE> buffer(size, 0);
    auto *properties_ptr = reinterpret_cast<EVENT_TRACE_PROPERTIES *>(buffer.data());
    properties_ptr->Wnode.BufferSize = size;
    properties_ptr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties_ptr->Wnode.ClientContext = 1;
    properties_ptr->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    properties_ptr->FlushTimer = FLUSH_SECONDS;
    properties_ptr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    return buffer;
}

/*
 * Stops a Mund session left behind by an earlier instance that did not exit
 * cleanly (ETW sessions outlive their process).
 */
void stopStaleSession()
{
    std::vector<BYTE> buffer = sessionProperties();
    ControlTraceW(0, SESSION_NAME, reinterpret_cast<EVENT_TRACE_PROPERTIES *>(buffer.data()),
                  EVENT_TRACE_CONTROL_STOP);
}

}  // namespace

/*
 * Creates the (not yet started) monitor.
 */
NetworkMonitor::NetworkMonitor()
    : m_session(0),
      m_consumer(0),
      m_thread_ptr(nullptr)
{
}

/*
 * Stops the ETW session and its thread.
 */
NetworkMonitor::~NetworkMonitor()
{
    stop();
}

/*
 * Starts the ETW session and the thread that consumes its events.
 *
 * Returns: True when network traffic is being measured; false when Windows
 * refused (e.g. Mund runs without administrator rights).
 */
bool NetworkMonitor::start()
{
    if (isActive())
    {
        return true;
    }

    std::vector<BYTE> buffer = sessionProperties();
    TRACEHANDLE session = 0;
    ULONG status = StartTraceW(&session, SESSION_NAME,
                               reinterpret_cast<EVENT_TRACE_PROPERTIES *>(buffer.data()));

    if (status == ERROR_ALREADY_EXISTS)
    {
        stopStaleSession();
        buffer = sessionProperties();
        status = StartTraceW(&session, SESSION_NAME,
                             reinterpret_cast<EVENT_TRACE_PROPERTIES *>(buffer.data()));
    }

    if (status != ERROR_SUCCESS)
    {
        qCWarning(lcNetwork) << "Cannot start network trace, error" << status
                             << "- network traffic is not measured";

        return false;
    }

    m_session = session;
    status = EnableTraceEx2(session, &KERNEL_NETWORK_PROVIDER, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            TRACE_LEVEL_INFORMATION, KERNEL_NETWORK_KEYWORDS, 0, 0, nullptr);

    if (status != ERROR_SUCCESS)
    {
        qCWarning(lcNetwork) << "Cannot enable the kernel network provider, error" << status;
        stop();

        return false;
    }

    EVENT_TRACE_LOGFILEW log_file;
    std::memset(&log_file, 0, sizeof(log_file));
    log_file.LoggerName = const_cast<LPWSTR>(SESSION_NAME);
    log_file.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log_file.EventRecordCallback = &NetworkMonitor::onEvent;
    log_file.Context = this;

    const TRACEHANDLE consumer = OpenTraceW(&log_file);

    if (consumer == INVALID_PROCESSTRACE_HANDLE)
    {
        qCWarning(lcNetwork) << "Cannot open network trace, error" << GetLastError();
        stop();

        return false;
    }

    m_consumer = consumer;

    // ProcessTrace() delivers the events and returns only when the session
    // is stopped or the consumer handle is closed.
    m_thread_ptr = QThread::create([consumer]()
    {
        TRACEHANDLE handle = consumer;
        ProcessTrace(&handle, 1, nullptr, nullptr);
    });
    m_thread_ptr->setObjectName(QStringLiteral("MundNetworkTrace"));
    m_thread_ptr->start(QThread::LowPriority);

    qCInfo(lcNetwork) << "Network traffic monitor started";

    return true;
}

/*
 * Stops the ETW session, closes the consumer and waits for its thread.
 */
void NetworkMonitor::stop()
{
    if (m_session != 0)
    {
        std::vector<BYTE> buffer = sessionProperties();
        ControlTraceW(m_session, nullptr, reinterpret_cast<EVENT_TRACE_PROPERTIES *>(buffer.data()),
                      EVENT_TRACE_CONTROL_STOP);
        m_session = 0;
    }

    if (m_consumer != 0)
    {
        CloseTrace(m_consumer);
        m_consumer = 0;
    }

    if (m_thread_ptr != nullptr)
    {
        m_thread_ptr->wait();
        delete m_thread_ptr;
        m_thread_ptr = nullptr;
    }

    QMutexLocker locker(&m_mutex);
    m_bytes.clear();
}

/*
 * Tells whether network traffic is being measured.
 *
 * Returns: True while the ETW session runs.
 */
bool NetworkMonitor::isActive() const
{
    return m_session != 0;
}

/*
 * Returns the bytes counted since the previous call and starts counting
 * from zero again.
 *
 * Returns: Bytes sent plus received, keyed by process identifier (processes
 * without traffic are missing).
 */
QHash<quint32, quint64> NetworkMonitor::takeBytes()
{
    QMutexLocker locker(&m_mutex);
    QHash<quint32, quint64> bytes;
    bytes.swap(m_bytes);

    return bytes;
}

/*
 * ETW callback, called in the trace thread for every event of the session.
 *
 * Parameters:
 * - record_ptr: The event; UserContext points to the NetworkMonitor.
 */
void __stdcall NetworkMonitor::onEvent(_EVENT_RECORD *record_ptr)
{
    if (!IsEqualGUID(record_ptr->EventHeader.ProviderId, KERNEL_NETWORK_PROVIDER)
        || !isTrafficEvent(record_ptr->EventHeader.EventDescriptor.Id)
        || record_ptr->UserDataLength < TRAFFIC_PAYLOAD_SIZE
        || record_ptr->UserContext == nullptr)
    {
        return;
    }

    quint32 payload[2];
    std::memcpy(payload, record_ptr->UserData, sizeof(payload));
    static_cast<NetworkMonitor *>(record_ptr->UserContext)->addBytes(payload[0], payload[1]);
}

/*
 * Adds transferred bytes to a process.
 *
 * Parameters:
 * - pid: Process identifier that sent or received the data.
 * - bytes: Number of bytes.
 */
void NetworkMonitor::addBytes(quint32 pid, quint64 bytes)
{
    QMutexLocker locker(&m_mutex);
    m_bytes[pid] += bytes;
}
