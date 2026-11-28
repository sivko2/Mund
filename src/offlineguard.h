// OfflineGuard - keeps Mund offline. Mund never sends data to other servers
// (EU data protection): every network request made through the QML engine
// (images, XMLHttpRequest, remote QML) is blocked; only local resources
// (qrc: and file:) are allowed.

#pragma once

#include <QNetworkAccessManager>
#include <QQmlNetworkAccessManagerFactory>

// Network access manager that refuses every request for a non-local URL.
class OfflineNetworkAccessManager : public QNetworkAccessManager
{
    Q_OBJECT

public:
    explicit OfflineNetworkAccessManager(QObject *parent_ptr = nullptr);

protected:
    QNetworkReply *createRequest(Operation operation, const QNetworkRequest &request,
                                 QIODevice *outgoing_data_ptr = nullptr) override;
};

// Factory that gives the QML engine only offline network access managers.
class OfflineNetworkAccessManagerFactory : public QQmlNetworkAccessManagerFactory
{
public:
    QNetworkAccessManager *create(QObject *parent_ptr) override;
};
