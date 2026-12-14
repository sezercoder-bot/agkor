#pragma once
#include <QAbstractTableModel>
#include <QColor>
#include <QJsonObject>
#include <QLocale>
#include <QMap>

// An observed hour includes all normalized events, not just flagged rows.
class Activity : public QAbstractTableModel {
  struct Hour {
    QString stamp;
    int failure;
    int success;
    int groups;
    int total() const { return failure + success + groups; }
  };
  QList<Hour> rows;
  int busiest = -1;

public:
  void resetHours(const QJsonObject &hours) {
    beginResetModel();
    rows.clear();
    busiest = -1;
    for (auto it = hours.begin(); it != hours.end(); ++it) {
      const auto counts = it.value().toObject();
      rows.append({it.key(), counts["failure"].toInt(), counts["success"].toInt(),
                   counts["group_change"].toInt()});
      if (busiest < 0 || rows.last().failure > rows[busiest].failure)
        busiest = int(rows.size() - 1);
    }
    if (busiest >= 0 && !rows[busiest].failure)
      busiest = -1;
    endResetModel();
  }
  QString summary() const {
    if (rows.isEmpty())
      return "Saatlik kayıt yok.";
    if (busiest < 0)
      return "Kayıtlarda başarısız giriş yok.";
    return QString("En çok başarısız giriş   ·   %1 UTC   ·   %2 kayıt")
        .arg(rows[busiest].stamp.left(16).replace('T', ' '))
        .arg(rows[busiest].failure);
  }
  QString prefix(int index) const { return rows.value(index).stamp.left(13); }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 6; }
  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal)
      return {};
    return QStringList{"Saat · UTC", "Olay", "Başarılı", "Başarısız", "Grup değişimi",
                       "Hata oranı"}.value(section);
  }
  QVariant data(const QModelIndex &index, int role) const override {
    if (!index.isValid() || index.row() >= rows.size())
      return {};
    const auto &h = rows.at(index.row());
    if (role == Qt::ForegroundRole && index.column() == 3 && index.row() == busiest)
      return QColor("#ffc779");
    if (role == Qt::ToolTipRole)
      return "Hata oranı, başarısız girişlerin tüm giriş denemelerine oranıdır.";
    if (role != Qt::DisplayRole)
      return {};
    switch (index.column()) {
    case 0: return h.stamp.left(16).replace('T', ' ');
    case 1: return h.total();
    case 2: return h.success;
    case 3: return h.failure;
    case 4: return h.groups;
    case 5:
      if (h.failure + h.success == 0)
        return QString("—");
      return QString("%") + QLocale(QLocale::Turkish).toString(
          100.0 * h.failure / (h.failure + h.success), 'f', 1);
    default: return {};
    }
  }
  QByteArray csv() const {
    QByteArray result = "utc,events,success,failure,group_change,failure_percent\r\n";
    for (const auto &h : rows) {
      result += h.stamp.toUtf8() + "," + QByteArray::number(h.total()) + "," +
                QByteArray::number(h.success) + "," + QByteArray::number(h.failure) +
                "," + QByteArray::number(h.groups) + ",";
      if (h.success + h.failure)
        result += QByteArray::number(100.0 * h.failure / (h.failure + h.success), 'f', 1);
      result += "\r\n";
    }
    return result;
  }
};
