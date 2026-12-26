#pragma once

#include <QJSValue>
#include <QJsonValue>
#include <QObject>
#include <QQmlParserStatus>
#include <QTimer>
#include <QVariantMap>

/** Something that the engine knows, for a page. It is read when the page is opened, and again while it is looked at. */
class Source : public QObject, public QQmlParserStatus
{
    Q_OBJECT
    Q_INTERFACES(QQmlParserStatus)
    /** What to ask the engine for (crates/aegis-capi). */
    Q_PROPERTY(QString method MEMBER m_method NOTIFY methodChanged)
    Q_PROPERTY(QVariantMap parameters MEMBER m_parameters NOTIFY parametersChanged)
    /** Whether somebody is looking. */
    Q_PROPERTY(bool active MEMBER m_active WRITE setActive NOTIFY activeChanged)
    /** Milliseconds to read it again while it is active, or 0 to read it only once each time. */
    Q_PROPERTY(int interval MEMBER m_interval WRITE setInterval NOTIFY intervalChanged)
    /**
     * The last answer. It stays there while there is another on its way. It is an object of JavaScript:
     * a QVariant would be converted again, whole, each time that somebody looks at a part of it.
     */
    Q_PROPERTY(QJSValue value READ value NOTIFY changed)
    Q_PROPERTY(bool loaded READ isLoaded NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
public:
    explicit Source(QObject *parent = nullptr);

    void classBegin() override;
    void componentComplete() override;
    void setActive(bool active);
    void setInterval(int milliseconds);
    QJSValue value() const;
    bool isLoaded() const;
    QString error() const;

    Q_INVOKABLE void refresh();

Q_SIGNALS:
    void methodChanged();
    void parametersChanged();
    void activeChanged();
    void intervalChanged();
    void changed();

private:
    void updateTimer();

    QString m_method;
    QVariantMap m_parameters;
    QJsonValue m_answer = QJsonValue::Undefined;
    QJSValue m_value;
    QString m_error;
    QTimer m_timer;
    int m_interval = 0;
    bool m_complete = true;
    bool m_active = false;
    bool m_reading = false;
    bool m_again = false;
};
