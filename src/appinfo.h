// AppInfo - application identity and version, exposed to QML as a singleton.

#pragma once

#include <QObject>
#include <QRect>
#include <QString>
#include <QUrl>
#include <QVariantList>
#include <QtQml/qqmlregistration.h>

class QJSEngine;
class QQmlEngine;

// Read-only application information (name, version, build run) for C++ and
// QML, plus the signals used to bring the running instance to the front and
// to announce processes blocked by the background scanner.
class AppInfo : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(QString name READ name CONSTANT)
    Q_PROPERTY(QString description READ description CONSTANT)
    Q_PROPERTY(int versionMajor READ versionMajor CONSTANT)
    Q_PROPERTY(int versionMinor READ versionMinor CONSTANT)
    Q_PROPERTY(int buildRun READ buildRun CONSTANT)
    Q_PROPERTY(QString versionText READ versionText CONSTANT)
    Q_PROPERTY(QString qtVersion READ qtVersion CONSTANT)
    Q_PROPERTY(bool elevated READ elevated CONSTANT)

public:
    static AppInfo *instance();
    static AppInfo *create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr);

    QString name() const;
    QString description() const;
    int versionMajor() const;
    int versionMinor() const;
    int buildRun() const;
    QString versionText() const;
    QString qtVersion() const;
    bool elevated() const;

    Q_INVOKABLE QString readTextResource(const QUrl &url) const;
    Q_INVOKABLE QRect notificationArea() const;

signals:
    // Emitted when another launch of Mund asks this instance to show itself.
    void activationRequested();

    // Emitted (in the GUI thread) when auto-blocking blocked processes; each
    // entry is a map with "name", "path" and "threatLevel" (1 = SUSPICIOUS,
    // 2 = CRITICAL).
    void processesBlocked(const QVariantList &blocked);

private:
    explicit AppInfo(QObject *parent_ptr = nullptr);
};
