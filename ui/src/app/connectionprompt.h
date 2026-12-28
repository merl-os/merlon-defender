#pragma once

#include <QObject>
#include <QQmlApplicationEngine>
#include <QTimer>
#include <QVariantMap>
#include <memory>

class QQuickWindow;
class QSocketNotifier;

/** The small window that asks about the connections that the firewall does not know. The monitor (aegis-watchd) opens it, writes
 * in its input what there is to ask, a line for each change, and reads the answers in its output. Nobody else can answer. */
class ConnectionPrompt : public QObject
{
    Q_OBJECT
    /** What to ask now, or nothing: see Question in crates/aegis-watchd/src/firewall/question.rs. */
    Q_PROPERTY(QVariantMap question READ question NOTIFY changed)
    /** How many more are waiting. */
    Q_PROPERTY(int more READ more NOTIFY changed)
    /** What the firewall does without an answer: "allow", "deny" or "reject". */
    Q_PROPERTY(QString byDefault READ byDefault NOTIFY changed)
public:
    ConnectionPrompt(int input, int output, QObject *parent = nullptr);
    ~ConnectionPrompt() override;

    /** @return false if the interface could not be loaded */
    bool load();
    QQuickWindow *window() const;
    QVariantMap question() const;
    int more() const;
    QString byDefault() const;

    /** @param answer "allow", "block" or "later", which has neither of the others
     * @param scope "program" or "address"
     * @param duration "once", "hour", "until-restart" or "always" */
    Q_INVOKABLE void answer(const QString &answer, const QString &scope = {}, const QString &duration = {});

Q_SIGNALS:
    void changed();
    /** Whoever asks has gone. */
    void ended();

private:
    void read();
    void show(const QByteArray &line);

    int m_input;
    int m_output;
    QByteArray m_unread;
    QVariantMap m_question;
    int m_more = 0;
    QString m_byDefault;
    std::unique_ptr<QSocketNotifier> m_notifier;
    /** Screens come and go several at a time. */
    QTimer m_screens;
    QQmlApplicationEngine m_engine;
};
