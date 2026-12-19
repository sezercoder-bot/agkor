#pragma once
#include <QAbstractTableModel>
#include <QColor>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>

// The engine already resolved identity and event order. Use its line references,
// including when events in the original JSONL arrived out of order.
class Chains : public QAbstractTableModel {
  struct Row {
    QString platform, start;
    int failure, success, group;
    qint64 loginMs, changeMs;
  };
  QList<Row> rows;
  int groups = 0;

  static QString duration(qint64 ms) {
    if (ms < 0)
      return "—";
    return QString("%1:%2:%3.%4")
        .arg(ms / 3600000, 2, 10, QChar('0'))
        .arg(ms / 60000 % 60, 2, 10, QChar('0'))
        .arg(ms / 1000 % 60, 2, 10, QChar('0'))
        .arg(ms % 1000, 3, 10, QChar('0'));
  }
  static QByteArray number(qint64 ms) {
    return ms < 0 ? QByteArray{} : QByteArray::number(ms);
  }

public:
  void refresh(const QJsonObject &report) {
    beginResetModel();
    rows.clear();
    groups = 0;
    QHash<int, QJsonObject> events;
    for (const auto &v : report.value("alerts").toArray()) {
      const auto event = v.toObject();
      events.insert(event.value("line").toInt(), event);
    }
    auto elapsed = [&](int first, int last) -> qint64 {
      const auto from = QDateTime::fromString(events.value(first).value("time").toString(), Qt::ISODateWithMs);
      const auto to = QDateTime::fromString(events.value(last).value("time").toString(), Qt::ISODateWithMs);
      return from.isValid() && to.isValid() ? from.msecsTo(to) : -1;
    };
    for (const auto &v : report.value("chains").toArray()) {
      const auto link = v.toObject();
      const int a = link.value("failure_line").toInt();
      const int b = link.value("success_line").toInt();
      const int c = link.value("group_line").toInt();
      const auto start = events.value(a);
      rows.append({start.value("platform").toString(), start.value("time").toString(),
                   a, b, c, elapsed(a, b), c ? elapsed(b, c) : -1});
      if (c)
        ++groups;
    }
    endResetModel();
  }
  QString summary() const {
    return rows.isEmpty() ? "Bu raporda birbirine bağlı uyarı yok."
                          : QString("%1 zincir    ·    %2 zincirde grup değişikliği var")
                                .arg(rows.size()).arg(groups);
  }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 6; }
  QVariant headerData(int column, Qt::Orientation dir, int role) const override {
    if (dir != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{"Zincir", "Sistem", "Eşik · UTC", "Eşik → Giriş",
                       "Giriş → Grup", "Kaynak satırları"}.value(column);
  }
  QVariant data(const QModelIndex &index, int role) const override {
    if (!index.isValid() || index.row() >= rows.size())
      return {};
    const auto &row = rows.at(index.row());
    if (role == Qt::ForegroundRole && index.column() == 4 && row.group)
      return QColor("#f1c77e");
    if (role != Qt::DisplayRole)
      return {};
    switch (index.column()) {
    case 0: return QString("#%1").arg(index.row() + 1);
    case 1: return row.platform == "windows" ? "Windows" : "Linux";
    case 2: return row.start.left(19).replace('T', ' ');
    case 3: return duration(row.loginMs);
    case 4: return duration(row.changeMs);
    default:
      return QString("%1 → %2").arg(row.failure).arg(row.success) +
             (row.group ? QString(" → %1").arg(row.group) : QString());
    }
  }
  QByteArray csv() const {
    QByteArray bytes = "chain,platform,threshold_utc,failure_line,success_line,group_line,login_ms,change_ms\r\n";
    int n = 0;
    for (const auto &row : rows) {
      bytes += number(++n) + "," + row.platform.toUtf8() + "," + row.start.toUtf8() +
               "," + number(row.failure) + "," + number(row.success) + "," +
               number(row.group ? row.group : -1) + "," + number(row.loginMs) +
               "," + number(row.changeMs) + "\r\n";
    }
    return bytes;
  }
};
