#include "ui.h"
#include <QComboBox>
#include <QEventLoop>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QShortcut>
#include <QSpinBox>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>
#include <iostream>

class Findings : public QAbstractTableModel {
  QJsonArray rows;

public:
  static QString reason(const QString &code) {
    if (code == "repeated_failures")
      return "Art arda başarısız giriş";
    if (code == "success_after_failures")
      return "Denemeler sonrası giriş";
    if (code == "group_change")
      return "Grup değişikliği";
    return code;
  }
  void refresh(QJsonArray a, QString platform, QString code, QString hour) {
    beginResetModel();
    rows = {};
    for (auto row : a) {
      auto r = row.toObject();
      if ((platform.isEmpty() || r["platform"].toString() == platform) &&
          (code.isEmpty() || r["reason"].toString() == code) &&
          (hour.isEmpty() || r["time"].toString().startsWith(hour)))
        rows.append(row);
    }
    endResetModel();
  }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 4; }
  QVariant headerData(int section, Qt::Orientation direction,
                      int role) const override {
    if (direction != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{"Zaman · UTC", "Sistem", "Bulgu", "Satır"}.value(
        section);
  }
  QVariant data(const QModelIndex &idx, int role) const override {
    if (!idx.isValid())
      return {};
    auto r = rows.at(idx.row()).toObject();
    auto code = r["reason"].toString();
    if (role == Qt::ForegroundRole && idx.column() == 2)
      return QColor(code == "group_change"        ? "#7edbc9"
                    : code == "repeated_failures" ? "#efc87e"
                                                  : "#ff9994");
    if (role != Qt::DisplayRole)
      return {};
    switch (idx.column()) {
    case 0:
      return r["time"].toString().left(19).replace('T', ' ');
    case 1:
      return r["platform"].toString() == "windows" ? "Windows" : "Linux";
    case 2:
      return reason(code);
    default:
      return r["line"].toInt();
    }
  }
};

class Window : public QWidget {
  QProcess engine;
  QTimer limit;
  QString source;
  QJsonObject report;
  Findings findings;
  QComboBox platform, kind, hour;
  QSpinBox threshold, minutes;
  QLabel *fileLabel, *status, *matched;
  QLabel *values[4];
  QPushButton *save, *analyze, *open, *demo;
  bool busy = false;
  QString binary() const {
    return QCoreApplication::applicationDirPath() + "/agkor";
  }
  QString sample() const {
    return QCoreApplication::applicationDirPath() + "/events.jsonl";
  }
  void filter() {
    findings.refresh(
        report.value("alerts").toArray(), platform.currentData().toString(),
        kind.currentData().toString(), hour.currentData().toString());
    matched->setText(QString("%1 bulgu").arg(findings.rowCount()));
  }
  void toggle(bool working) {
    busy = working;
    for (auto b : {open, demo, analyze})
      b->setEnabled(!working);
    threshold.setEnabled(!working);
    minutes.setEnabled(!working);
    save->setEnabled(!working && !report.isEmpty());
    if (!working)
      limit.stop();
  }
  void clearReport() {
    report = {};
    hour.blockSignals(true);
    hour.clear();
    hour.addItem("Tüm saatler", "");
    hour.blockSignals(false);
    for (auto v : values)
      v->setText("—");
    filter();
    save->setEnabled(false);
  }
  void fail(QString text) {
    clearReport();
    status->setText(text);
    toggle(false);
  }
  void complete() {
    if (!busy)
      return;
    const auto err = QString::fromUtf8(engine.readAllStandardError()).trimmed();
    auto obj = QJsonDocument::fromJson(engine.readAllStandardOutput()).object();
    if (engine.exitStatus() != QProcess::NormalExit || engine.exitCode() != 0 ||
        !obj["alerts"].isArray()) {
      fail("Analiz başarısız. " + err.left(95));
      return;
    }
    report = obj;
    for (const auto &bucket : obj.value("hourly_utc").toObject().keys()) {
      auto prefix = bucket.left(13);
      hour.addItem(QString(prefix).replace("T", " ") + ":00", prefix);
    }
    auto counts = obj["counts"].toObject();
    int nums[] = {obj["events"].toInt(), counts["failure"].toInt(),
                  counts["success"].toInt(),
                  int(obj["alerts"].toArray().size())};
    for (int i = 0; i < 4; ++i)
      values[i]->setNum(nums[i]);
    filter();
    toggle(false);
    status->setText("Analiz tamamlandı. JSON raporu tüm bulguları ve saatlik "
                    "özeti içerir.");
  }
  void load(QString name) {
    if (name.isEmpty() || busy)
      return;
    source = QFileInfo(name).absoluteFilePath();
    fileLabel->setToolTip(source);
    fileLabel->setText(fileLabel->fontMetrics().elidedText(
        QFileInfo(source).fileName(), Qt::ElideMiddle, 240));
    clearReport();
    platform.setCurrentIndex(0);
    kind.setCurrentIndex(0);
    QFileInfo f(source);
    if (!f.isFile() || !f.isReadable() || f.size() > 16 * 1024 * 1024) {
      fail("En fazla 16 MiB boyutunda okunabilir bir JSONL dosyası seçin.");
      return;
    }
    toggle(true);
    status->setText("Yerel analiz sürüyor…");
    engine.start(binary(),
                 {"--hourly", source, QString::number(threshold.value()),
                  QString::number(minutes.value())});
    limit.start(30000);
  }
  bool exportTo(const QString &name) {
    if (report.isEmpty() || QFileInfo(name) == QFileInfo(source))
      return false;
    QJsonObject result = report;
    result["parameters"] = QJsonObject{{"minutes", minutes.value()},
                                       {"threshold", threshold.value()}};
    return ui::write(name, QJsonDocument(result).toJson());
  }

public:
  Window() {
    setWindowTitle("AĞKOR · Olay inceleme");
    resize(1020, 660);
    auto col = new QVBoxLayout(this);
    col->setContentsMargins(28, 25, 28, 22);
    col->setSpacing(18);
    auto top = ui::header("AĞKOR", "Olay inceleme", "A");
    demo = ui::button("Örnek");
    open = ui::button("Dosya aç");
    save = ui::button("JSON kaydet", true);
    for (auto b : {demo, open, save})
      top->addWidget(b);
    col->addLayout(top);
    auto options = new QHBoxLayout;
    fileLabel = ui::label("", "color:#99d7ce;font-weight:bold");
    options->addWidget(fileLabel);
    options->addStretch();
    threshold.setRange(1, 10000);
    threshold.setValue(3);
    minutes.setRange(1, 1440);
    minutes.setValue(5);
    auto modified = [this] {
      clearReport();
      status->setText(
          "Eşik değişti. Raporu güncellemek için Analiz et düğmesine basın.");
    };
    for (auto spin : {&threshold, &minutes}) {
      auto title = spin == &threshold ? "Giriş eşiği" : "Süre (dk)";
      options->addWidget(ui::label(title, "color:#a9b5c5"));
      options->addWidget(spin);
      spin->setAccessibleName(title);
      connect(spin, &QSpinBox::valueChanged, this, modified);
    }
    analyze = ui::button("Analiz et");
    options->addWidget(analyze);
    col->addLayout(options);
    auto cards = new QHBoxLayout;
    cards->setSpacing(12);
    const QStringList titles = {"Toplam olay", "Başarısız giriş",
                                "Başarılı giriş", "Toplam bulgu"};
    const QStringList colors = {"#eef2fa", "#ffab98", "#79ddc5", "#f1c77e"};
    for (int i = 0; i < 4; ++i) {
      auto panel = new QFrame;
      panel->setStyleSheet("QFrame{background:#1a202b;border-radius:12px}");
      auto card = new QVBoxLayout(panel);
      card->setContentsMargins(18, 14, 18, 14);
      card->addWidget(ui::label(titles[i], "color:#b4bece"));
      values[i] = ui::label("—", "font:bold 30px;color:" + colors[i]);
      card->addWidget(values[i]);
      cards->addWidget(panel);
    }
    col->addLayout(cards);
    auto line = new QHBoxLayout;
    line->addWidget(ui::label("İnceleme listesi", "font:bold 17px"));
    matched = ui::label("", "color:#98a4b6");
    line->addWidget(matched);
    line->addStretch();
    platform.addItem("Tüm sistemler", "");
    platform.addItem("Windows", "windows");
    platform.addItem("Linux", "linux");
    kind.addItem("Tüm bulgular", "");
    for (auto code :
         {"repeated_failures", "success_after_failures", "group_change"})
      kind.addItem(Findings::reason(code), code);
    for (auto box : {&hour, &platform, &kind}) {
      line->addWidget(box);
      connect(box, &QComboBox::currentIndexChanged, this, [this] { filter(); });
    }
    col->addLayout(line);
    auto table = new QTableView;
    table->setModel(&findings);
    table->verticalHeader()->hide();
    table->verticalHeader()->setDefaultSectionSize(44);
    table->setShowGrid(false);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft |
                                                   Qt::AlignVCenter);
    table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    table->setColumnWidth(0, 220);
    table->setColumnWidth(1, 150);
    table->setColumnWidth(3, 90);
    col->addWidget(table, 1);
    status = ui::label("", "color:#a9b5c5");
    status->setWordWrap(true);
    col->addWidget(status);
    limit.setSingleShot(true);
    connect(&limit, &QTimer::timeout, this, [this] {
      engine.kill();
      engine.waitForFinished(1000);
      fail("Analiz süre sınırını aştı.");
    });
    connect(&engine, &QProcess::finished, this, [this] { complete(); });
    connect(&engine, &QProcess::errorOccurred, this,
            [this](QProcess::ProcessError e) {
              if (e == QProcess::FailedToStart)
                fail("Rust motoru başlatılamadı.");
            });
    connect(demo, &QPushButton::clicked, this, [this] { load(sample()); });
    connect(open, &QPushButton::clicked, this, [this] {
      load(QFileDialog::getOpenFileName(
          this, "Olay dosyası", {}, "JSON Lines (*.jsonl *.ndjson);;Tümü (*)"));
    });
    connect(analyze, &QPushButton::clicked, this, [this] { load(source); });
    connect(save, &QPushButton::clicked, this, [this] {
      auto path = QFileDialog::getSaveFileName(
          this, "Tüm raporu kaydet", "agkor-report.json", "JSON (*.json)");
      if (!path.isEmpty())
        status->setText(exportTo(path)
                            ? "Rapor kaydedildi."
                            : "Farklı ve yazılabilir bir dosya seçin.");
    });
    open->setShortcut(QKeySequence::Open);
    save->setShortcut(QKeySequence::Save);
    load(sample());
  }
  ~Window() {
    if (engine.state() != QProcess::NotRunning) {
      engine.kill();
      engine.waitForFinished(1000);
    }
  }
  bool test(const QString &screen) {
    auto finish = [this] {
      if (busy)
        engine.waitForFinished(5000);
      QApplication::processEvents();
    };
    finish();
    QTemporaryDir tmp;
    if (!tmp.isValid() || findings.rowCount() != 3 || !save->isEnabled()) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    if (!screen.isEmpty() && !grab().save(screen)) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    if (hour.count() != 2)
      return false;
    hour.setCurrentIndex(1);
    platform.setCurrentIndex(2);
    if (findings.rowCount() != 1) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    auto path = tmp.filePath("report.json");
    if (!exportTo(path) || exportTo(source)) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    auto data = f.readAll();
    if (data.contains("demo") ||
        QJsonDocument::fromJson(data)["alerts"].toArray().size() != 3) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    threshold.setValue(4);
    if (save->isEnabled()) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    analyze->click();
    finish();
    if (findings.rowCount() != 1) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    load(path);
    finish();
    return !save->isEnabled() && findings.rowCount() == 0 && !busy;
  }
};
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  app.setDesktopFileName("agkor-desktop");
  ui::theme(app);
  Window w;
  w.show();
  if (app.arguments().value(1) == "--test")
    return w.test(app.arguments().value(2)) ? 0 : 1;
  return app.exec();
}
