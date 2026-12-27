#pragma once

#include <QJsonObject>
#include <QObject>
#include <QStringList>

/** What the page of the vaults needs besides what the engine answers. */
class Vaults : public QObject
{
    Q_OBJECT
    /** Applications that are open in a private session. */
    Q_PROPERTY(QStringList sessions READ sessions NOTIFY sessionsChanged)
public:
    explicit Vaults(QObject *parent = nullptr);

    QStringList sessions() const;
    /** What the engine answers, ready to be shown (vaultview.h). */
    Q_INVOKABLE QJsonObject shown(const QJsonObject &answer) const;
    /** Opens an application with its vault mounted only for it. The session goes on although this window is closed. */
    Q_INVOKABLE void openPrivately(const QString &app);

Q_SIGNALS:
    void sessionsChanged();
    /** The screen has been unlocked, which can open vaults. */
    void unlocked();
    /** Something to tell for a while. */
    void message(const QString &text, bool failed);

private Q_SLOTS:
    void screenChanged(bool locked);

private:
    QStringList m_sessions;
};
