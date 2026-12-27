#pragma once

#include "timeline.h"

#include <QAbstractListModel>
#include <QTimer>

/** The list of the "Activity and alerts" page: what is pending, or the history. */
class Activity : public QAbstractListModel
{
    Q_OBJECT
    /** As in EventFilter. */
    Q_PROPERTY(bool history READ isHistory WRITE setHistory NOTIFY filterChanged)
    Q_PROPERTY(QString kind READ kind WRITE setKind NOTIFY filterChanged)
    Q_PROPERTY(QString words READ words WRITE setWords NOTIFY filterChanged)
    /** Whether the filter shows what the services write, which is read again every few seconds. */
    Q_PROPERTY(bool live READ isLive NOTIFY filterChanged)
    Q_PROPERTY(bool paused MEMBER m_paused WRITE setPaused NOTIFY pausedChanged)
    /** Whether somebody is looking at it. */
    Q_PROPERTY(bool watched MEMBER m_watched WRITE setWatched NOTIFY watchedChanged)
    /** The one that shows its details, or empty. */
    Q_PROPERTY(QString open READ open NOTIFY openChanged)
    Q_PROPERTY(int count READ count NOTIFY changed)
    Q_PROPERTY(int pending READ pending NOTIFY changed)
    Q_PROPERTY(bool loaded READ isLoaded NOTIFY changed)
public:
    enum Role {
        IdRole = Qt::UserRole,
        SeverityRole,
        TitleRole,
        SummaryRole,
        DetailsRole,
        SourceRole,
        TimeRole,
        FullTimeRole,
        DayRole,
        PendingRole,
        ResolvedRole,
        PageRole,
        ProcessRole,
        PidRole,
    };

    explicit Activity(QObject *parent = nullptr);

    QHash<int, QByteArray> roleNames() const override;
    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;

    bool isHistory() const;
    void setHistory(bool history);
    QString kind() const;
    void setKind(const QString &kind);
    QString words() const;
    void setWords(const QString &words);
    bool isLive() const;
    void setPaused(bool paused);
    void setWatched(bool watched);
    QString open() const;
    int count() const;
    int pending() const;
    bool isLoaded() const;

    void setEvents(const QList<Event> &events);

    Q_INVOKABLE void refresh();
    /** Opens its details, or closes them. */
    Q_INVOKABLE void toggle(const QString &id);
    /** Opens a notice, wherever it is: found() tells its row. */
    Q_INVOKABLE void showNotice(qint64 time);
    /** Leaves it only in the history. */
    Q_INVOKABLE void dismiss(const QString &id);
    Q_INVOKABLE void dismissAll();
    Q_INVOKABLE void clearHistory();
    /** Ends the process of that event, if it is still the same one. */
    Q_INVOKABLE void endProcess(const QString &id);
    Q_INVOKABLE void allowProcess(const QString &id);
    Q_INVOKABLE void copy(const QString &id);

Q_SIGNALS:
    void changed();
    void filterChanged();
    void openChanged();
    void pausedChanged();
    void watchedChanged();
    /** The row that was asked for with showNotice(). */
    void found(int row);
    void message(const QString &text, bool failed);
    /** Something that the rest of the window also shows is no longer the same. */
    void alertsChanged();

private:
    void filter();
    void setOpen(const QString &id);
    void dismiss(const QList<Event *> &events);
    void act(const QString &method, const QJsonObject &arguments);
    void updateTimer();
    const Event *find(const QString &id) const;

    QList<Event> m_events;
    QList<Event> m_shown;
    EventFilter m_filter;
    QString m_open;
    QString m_wanted;
    QTimer m_timer;
    bool m_loaded = false;
    bool m_paused = false;
    bool m_watched = false;
    /** Of the last reading that was asked for: the answers of those before are out of date. */
    int m_reading = 0;
};
