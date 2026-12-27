#include "engine.h"

#include <QJsonDocument>
#include <QtConcurrentRun>
#include <aegis.h>
#include <memory>

using namespace Qt::StringLiterals;

Answer Engine::ask(const QString &method, const QJsonObject &arguments)
{
    const QByteArray json = QJsonDocument(arguments).toJson(QJsonDocument::Compact);
    const std::unique_ptr<char, decltype(&aegis_free)> text(aegis_call(method.toUtf8().constData(), json.constData()), &aegis_free);
    const QJsonObject answer = QJsonDocument::fromJson(QByteArray::fromRawData(text.get(), qstrlen(text.get()))).object();
    return {answer.value("ok"_L1), answer.value("error"_L1).toString()};
}

QFuture<Answer> Engine::request(const QString &method, const QJsonObject &arguments)
{
    return QtConcurrent::run([method, arguments] {
        return ask(method, arguments);
    });
}
