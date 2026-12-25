#pragma once

#include <QFuture>
#include <QJsonObject>
#include <QJsonValue>

/** What the engine (crates/aegis-core, through crates/aegis-capi) answers. */
struct Answer {
    QJsonValue value;
    /** Text to show, if it could not be done. */
    QString error;
};

namespace Engine
{
/** Waits for the answer: only for other threads. */
Answer ask(const QString &method, const QJsonObject &arguments = {});
/** The same without waiting. */
QFuture<Answer> request(const QString &method, const QJsonObject &arguments = {});
}
