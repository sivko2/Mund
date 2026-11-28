#include "offlineguard.h"

#include <QLoggingCategory>
#include <QNetworkRequest>
#include <QUrl>

// Logging category for blocked network requests
Q_LOGGING_CATEGORY(lcOffline, "mund.offline")

/*
 * Creates the offline network access manager.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
OfflineNetworkAccessManager::OfflineNetworkAccessManager(QObject *parent_ptr)
    : QNetworkAccessManager(parent_ptr)
{
}

/*
 * Lets local requests through and blocks all others: a blocked request is
 * replaced by a request without URL, which fails at once without any network
 * traffic.
 *
 * Parameters:
 * - operation: HTTP operation (GET, POST, ...).
 * - request: Requested resource.
 * - outgoing_data_ptr: Data to upload (never sent for a blocked request).
 *
 * Returns: Reply for the request; for a blocked request a reply that only
 * reports an error.
 */
QNetworkReply *OfflineNetworkAccessManager::createRequest(Operation operation,
                                                          const QNetworkRequest &request,
                                                          QIODevice *outgoing_data_ptr)
{
    const QUrl url = request.url();

    if (url.isLocalFile() || url.scheme() == QLatin1String("qrc"))
    {
        return QNetworkAccessManager::createRequest(operation, request, outgoing_data_ptr);
    }

    qCWarning(lcOffline) << "Blocked network request to" << url.toDisplayString(QUrl::RemoveUserInfo)
                         << "- Mund does not send data to other servers";

    return QNetworkAccessManager::createRequest(operation, QNetworkRequest(QUrl()), nullptr);
}

/*
 * Creates a network access manager for the QML engine.
 *
 * Parameters:
 * - parent_ptr: Parent of the new manager (set by the QML engine).
 *
 * Returns: New offline network access manager, owned by parent_ptr.
 */
QNetworkAccessManager *OfflineNetworkAccessManagerFactory::create(QObject *parent_ptr)
{
    return new OfflineNetworkAccessManager(parent_ptr);
}
