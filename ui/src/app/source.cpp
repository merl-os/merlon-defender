#include "source.h"

#include "engine.h"

Source::Source(QObject *parent)
    : QObject(parent)
{
    connect(&m_timer, &QTimer::timeout, this, [this] {
        if (!m_reading) { // if it takes longer than the interval, it is not asked for twice
            refresh();
        }
    });
}

void Source::classBegin()
{
    m_complete = false; // QML gives the properties one by one, and what to ask may come after "active"
}

void Source::componentComplete()
{
    m_complete = true;
    if (m_active) {
        refresh();
    }
}

void Source::setActive(bool active)
{
    if (active == m_active) {
        return;
    }
    m_active = active;
    Q_EMIT activeChanged();
    if (active && m_complete) {
        refresh();
    }
    updateTimer();
}

void Source::setInterval(int milliseconds)
{
    if (milliseconds != m_interval) {
        m_interval = milliseconds;
        Q_EMIT intervalChanged();
        updateTimer();
    }
}

QVariant Source::value() const
{
    return m_value;
}

bool Source::isLoaded() const
{
    return m_value.isValid();
}

QString Source::error() const
{
    return m_error;
}

void Source::refresh()
{
    if (m_reading) {
        m_again = true;
        return;
    }
    m_reading = true;
    m_again = false;
    Engine::request(m_method, QJsonObject::fromVariantMap(m_parameters)).then(this, [this](const Answer &answer) {
        m_reading = false;
        if (m_again) {
            refresh(); // something has changed since it started
            return;
        }
        const QVariant value = answer.error.isEmpty() ? answer.value.toVariant() : m_value;
        if (value == m_value && value.isValid() == m_value.isValid() && answer.error == m_error) {
            return; // so that the page does not make its rows again for nothing
        }
        m_value = value;
        m_error = answer.error;
        Q_EMIT changed();
    });
}

void Source::updateTimer()
{
    if (m_active && m_interval > 0) {
        m_timer.start(m_interval);
    } else {
        m_timer.stop();
    }
}
