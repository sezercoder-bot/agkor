#pragma once
#include <QAbstractTableModel>
#include <QColor>
#include <QJsonArray>
#include <QJsonObject>
#include <QStringList>

namespace riskui {
inline QString levelLabel(const QString &level) {
  if (level == "critical")
    return "Kritik";
  if (level == "high")
    return "Yüksek";
  if (level == "medium")
    return "Orta";
  if (level == "low")
    return "Düşük";
  return "Yok";
}

inline QColor levelColor(const QString &level) {
  if (level == "critical")
    return QColor("#ff6b6b");
  if (level == "high")
    return QColor("#ff9994");
  if (level == "medium")
    return QColor("#f1c77e");
  if (level == "low")
    return QColor("#79ddc5");
  return QColor("#98a4b6");
}

inline QString joinStrings(const QJsonArray &arr, const QString &sep) {
  QStringList out;
  out.reserve(arr.size());
  for (const auto &v : arr)
    out.append(v.toString());
  return out.join(sep);
}

inline QString joinInts(const QJsonArray &arr, const QString &sep) {
  QStringList out;
  out.reserve(arr.size());
  for (const auto &v : arr)
    out.append(QString::number(v.toInt()));
  return out.join(sep);
}
} // namespace riskui

class MitreModel : public QAbstractTableModel {
  struct Row {
    QString id, name, tactic, lines;
    int count;
  };
  QList<Row> rows;

public:
  void refresh(const QJsonArray &items) {
    beginResetModel();
    rows.clear();
    for (const auto &v : items) {
      const auto obj = v.toObject();
      rows.append({obj.value("id").toString(), obj.value("name").toString(),
                   obj.value("tactic").toString(),
                   riskui::joinInts(obj.value("lines").toArray(), ", "),
                   obj.value("count").toInt()});
    }
    endResetModel();
  }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 5; }
  QVariant headerData(int section, Qt::Orientation dir, int role) const override {
    if (dir != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{"Teknik", "Ad", "Taktik", "Eşleşme", "Satırlar"}.value(section);
  }
  QVariant data(const QModelIndex &idx, int role) const override {
    if (!idx.isValid() || idx.row() >= rows.size())
      return {};
    const auto &r = rows.at(idx.row());
    if (role == Qt::ForegroundRole && idx.column() == 0)
      return QColor("#f1c77e");
    if (role != Qt::DisplayRole)
      return {};
    switch (idx.column()) {
    case 0: return r.id;
    case 1: return r.name;
    case 2: return r.tactic;
    case 3: return r.count;
    default: return r.lines;
    }
  }
};

class RiskEntities : public QAbstractTableModel {
  struct Row {
    QString typeCode, typeLabel, ref, level, lines, factors, mitre;
    int score, alerts;
  };
  QList<Row> rows;
  int overall = 0;
  QString overallLevel = "none";
  int sprays = 0, bursts = 0, offHours = 0, weekend = 0;

public:
  void refresh(const QJsonObject &report) {
    beginResetModel();
    rows.clear();
    const auto risk = report.value("risk").toObject();
    overall = risk.value("overall_score").toInt();
    overallLevel = risk.value("level").toString("none");
    const auto anom = risk.value("anomalies").toObject();
    sprays = anom.value("password_sprays").toInt();
    bursts = anom.value("multi_host_bursts").toInt();
    offHours = anom.value("off_hours_events").toInt();
    weekend = anom.value("weekend_events").toInt();
    for (const auto &v : risk.value("accounts").toArray()) {
      const auto obj = v.toObject();
      rows.append({"account_ref", "Hesap (anonim)", obj.value("id").toString(),
                   obj.value("level").toString("none"),
                   riskui::joinInts(obj.value("lines").toArray(), ";"),
                   riskui::joinStrings(obj.value("factors").toArray(), ", "),
                   riskui::joinStrings(obj.value("mitre").toArray(), ", "),
                   obj.value("score").toInt(), obj.value("alerts").toInt()});
    }
    for (const auto &v : risk.value("sources").toArray()) {
      const auto obj = v.toObject();
      const auto kind = obj.value("kind").toString();
      rows.append({"source_" + kind,
                   kind == "ip" ? "Kaynak IP (anonim)" : "Kaynak sistem (anonim)",
                   obj.value("id").toString(),
                   obj.value("level").toString("none"),
                   riskui::joinInts(obj.value("lines").toArray(), ";"),
                   riskui::joinStrings(obj.value("factors").toArray(), ", "),
                   riskui::joinStrings(obj.value("mitre").toArray(), ", "),
                   obj.value("score").toInt(), obj.value("alerts").toInt()});
    }
    endResetModel();
  }
  QString summary() const {
    return QString("Genel risk: %1/100 (%2)   ·   Parola püskürtme: %3   ·   Çoklu makine: %4   ·   Mesai dışı / hafta sonu: %5 / %6")
        .arg(overall)
        .arg(riskui::levelLabel(overallLevel))
        .arg(sprays)
        .arg(bursts)
        .arg(offHours)
        .arg(weekend);
  }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 7; }
  QVariant headerData(int section, Qt::Orientation dir, int role) const override {
    if (dir != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{"Tür", "Anonim Ref", "Risk", "Seviye", "Bulgu", "Etkenler", "MITRE"}
        .value(section);
  }
  QVariant data(const QModelIndex &idx, int role) const override {
    if (!idx.isValid() || idx.row() >= rows.size())
      return {};
    const auto &r = rows.at(idx.row());
    if (role == Qt::ForegroundRole && (idx.column() == 2 || idx.column() == 3))
      return riskui::levelColor(r.level);
    if (role != Qt::DisplayRole)
      return {};
    switch (idx.column()) {
    case 0: return r.typeLabel;
    case 1: return r.ref;
    case 2: return QString("%1/100").arg(r.score);
    case 3: return riskui::levelLabel(r.level);
    case 4: return r.alerts;
    case 5: return r.factors;
    default: return r.mitre;
    }
  }
  QByteArray csv() const {
    QByteArray out = "entity_type,ref,score,level,alerts,lines,factors,mitre\r\n";
    for (const auto &r : rows) {
      QString csvFactors = r.factors;
      csvFactors.replace(", ", ";");
      QString csvMitre = r.mitre;
      csvMitre.replace(", ", ";");
      out += r.typeCode.toUtf8() + "," + r.ref.toUtf8() + "," +
             QByteArray::number(r.score) + "," + r.level.toUtf8() + "," +
             QByteArray::number(r.alerts) + "," + r.lines.toUtf8() + "," +
             csvFactors.toUtf8() + "," + csvMitre.toUtf8() + "\r\n";
    }
    return out;
  }
};
