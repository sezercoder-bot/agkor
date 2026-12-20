#include "ui.h"
#include "activity.h"
#include "chains.h"
#include "handoff.h"
#include <QThread>
#include <QTabWidget>
#include <QSet>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDateEdit>
#include <QSignalBlocker>
#include <QEventLoop>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHash>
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
  QHash<int, int> links;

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
  QByteArray csv() const {
    QByteArray bytes = "utc,platform,reason,source_line,chain\r\n";
    for (auto value : rows) {
      auto row = value.toObject();
      // Only normalized timestamps, enum names and line numbers from the Rust
      // engine.
      bytes += row["time"].toString().toUtf8() + "," +
               row["platform"].toString().toUtf8() + "," +
               row["reason"].toString().toUtf8() + "," +
               QByteArray::number(row["line"].toInt()) + ",";
      const int chain = links.value(row["line"].toInt());
      if (chain)
        bytes += QByteArray::number(chain);
      bytes += "\r\n";
    }
    return bytes;
  }
  void refresh(QJsonArray a, QJsonArray chains, QString platform, QString code, QString hour) {
    beginResetModel();
    rows = {};
    links.clear();
    QSet<int> linkedGroups;
    int number = 0;
    for (const auto &chain : chains) {
      ++number;
      if (chain.toObject().value("group_line").toInt() > 0)
        linkedGroups.insert(number);
      for (const auto field : {"failure_line", "success_line", "group_line"}) {
        int line = chain.toObject().value(field).toInt();
        if (line > 0)
          links.insert(line, number);
      }
    }
    const int selected = code.startsWith('#') ? code.mid(1).toInt() : 0;
    for (auto row : a) {
      auto r = row.toObject();
      if ((platform.isEmpty() || r["platform"].toString() == platform) &&
          (code.isEmpty() || r["reason"].toString() == code ||
           (selected > 0 && links.value(r["line"].toInt()) == selected) ||
           (code == "linked" && links.contains(r["line"].toInt())) ||
           (code == "three" && linkedGroups.contains(links.value(r["line"].toInt())))) &&
          (hour.isEmpty() || r["time"].toString().startsWith(hour)))
        rows.append(row);
    }
    endResetModel();
  }
  int rowCount(const QModelIndex & = {}) const override { return rows.size(); }
  int columnCount(const QModelIndex & = {}) const override { return 5; }
  QVariant headerData(int section, Qt::Orientation direction,
                      int role) const override {
    if (direction != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{"Zaman · UTC", "Sistem", "Bulgu", "Satır", "Zincir"}.value(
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
    case 4: {
      int link = links.value(r["line"].toInt());
      return link ? QString("#%1").arg(link) : QString("—");
    }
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
  Activity activity;
  Chains chains;
  QLabel *chainSummary;
  bool showChains() const { return views->currentIndex() == 2; }
  void selectChain(int index) {
    if (index < 0 || index >= chains.rowCount() || busy)
      return;
    const auto label = QString("#%1").arg(index + 1);
    platform.setCurrentIndex(0);
    hour.setCurrentIndex(0);
    if (kind.itemData(kind.count() - 1).toString().startsWith('#'))
      kind.removeItem(kind.count() - 1);
    kind.addItem("Zincir " + label, label);
    kind.setCurrentIndex(kind.count() - 1);
    views->setCurrentIndex(0);
  }
  QTabWidget *views;
  QLabel *peak;
  bool showHours() const { return views->currentIndex() == 1; }
  bool canExport() const {
    if (showChains())
      return chains.rowCount() > 0;
    return showHours() ? activity.rowCount() > 0 : findings.rowCount() > 0;
  }
  void selectHour(int index) {
    const auto key = activity.prefix(index);
    if (key.isEmpty())
      return;
    platform.setCurrentIndex(0);
    kind.setCurrentIndex(0);
    hour.setCurrentIndex(hour.findData(key));
    views->setCurrentIndex(0);
  }
  QComboBox platform, kind, hour;
  QSpinBox threshold, minutes;
  QComboBox systemScope;
  QCheckBox days{"Tarih · UTC"};
  QDateEdit firstDay, lastDay;
  QLabel *coverage;
  QPushButton *resetScope;
  void scopeControls() {
    systemScope.setEnabled(!busy);
    days.setEnabled(!busy);
    firstDay.setEnabled(!busy && days.isChecked());
    lastDay.setEnabled(firstDay.isEnabled());
    resetScope->setEnabled(!busy && (systemScope.currentIndex() || days.isChecked()));
  }
  void allEvents() {
    const QSignalBlocker a(systemScope), b(days);
    systemScope.setCurrentIndex(0);
    days.setChecked(false);
    scopeControls();
  }
  QLabel *fileLabel, *status, *matched;
  QLabel *values[4];
  QPushButton *save, *analyze, *open, *demo;
  QPushButton *saveCsv, *transfer;
  bool checking = false;
  void updateTransfer() {
    transfer->setEnabled(!busy && !checking && !report.isEmpty());
  }
  QCheckBox follow{"Dosyayı izle"};
  QTimer poll;
  QString selectedHour;
  QByteArray observed;
  bool busy = false;

  static QByteArray signature(const QString &path) {
    QFileInfo info(path);
    if (!info.isFile() || !info.isReadable())
      return {};
    return QByteArray::number(info.size()) + "/" +
           QByteArray::number(info.lastModified().toMSecsSinceEpoch()) + "/" +
           QByteArray::number(info.metadataChangeTime().toMSecsSinceEpoch());
  }
  void checkSource() {
    if (busy || !follow.isChecked())
      return;
    if (signature(source) != observed)
      load(source, true);
  }
  QString binary() const {
    return QCoreApplication::applicationDirPath() + "/agkor";
  }
  QString sample() const {
    return QCoreApplication::applicationDirPath() + "/events.jsonl";
  }
  void filter() {
    findings.refresh(
        report.value("alerts").toArray(), report.value("chains").toArray(),
        platform.currentData().toString(),
        kind.currentData().toString(), hour.currentData().toString());
    saveCsv->setEnabled(!busy && canExport());
    matched->setText(QString("%1 bulgu · toplam %2 zincir").arg(findings.rowCount())
                         .arg(report.value("chains").toArray().size()));
  }
  void toggle(bool working) {
    busy = working;
    scopeControls();
    updateTransfer();
    for (auto b : {open, demo, analyze})
      b->setEnabled(!working);
    saveCsv->setEnabled(!working && canExport());
    threshold.setEnabled(!working);
    minutes.setEnabled(!working);
    save->setEnabled(!working && !report.isEmpty());
    if (!working)
      limit.stop();
  }
  void clearReport() {
    report = {};
    coverage->clear();
    updateTransfer();
    chains.refresh(report);
    chainSummary->setText(chains.summary());
    // Chain IDs are local to one export. Do not carry them across watch ticks.
    if (kind.itemData(kind.count() - 1).toString().startsWith('#')) {
      if (kind.currentData().toString().startsWith('#'))
        kind.setCurrentIndex(0);
      kind.removeItem(kind.count() - 1);
    }
    activity.resetHours({});
    peak->setText(activity.summary());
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
        !obj["alerts"].isArray() || !obj["chains"].isArray()) {
      fail("Analiz başarısız. " + err.left(95));
      return;
    }
    if (signature(source) != observed) {
      fail("Dosya analiz sırasında değişti. Analizi yenileyin.");
      return;
    }
    report = obj;
    const int total = obj["events"].toInt();
    const int original = obj["scope"].toObject().value("input_events").toInt(total);
    coverage->setText(QString("%1 / %2 olay").arg(total).arg(original));
    const auto buckets = obj["hourly_utc"].toObject().keys();
    if (!days.isChecked() && !buckets.isEmpty()) {
      const QSignalBlocker a(firstDay), b(lastDay);
      firstDay.setDate(QDate::fromString(buckets.first().left(10), Qt::ISODate));
      lastDay.setDate(QDate::fromString(buckets.last().left(10), Qt::ISODate));
    }
    chains.refresh(report);
    chainSummary->setText(chains.summary());
    activity.resetHours(obj.value("hourly_utc").toObject());
    peak->setText(activity.summary());
    for (const auto &bucket : obj.value("hourly_utc").toObject().keys()) {
      auto prefix = bucket.left(13);
      hour.addItem(QString(prefix).replace("T", " ") + ":00", prefix);
    }
    const int index = hour.findData(selectedHour);
    hour.setCurrentIndex(index < 0 ? 0 : index);
    auto counts = obj["counts"].toObject();
    int nums[] = {obj["events"].toInt(), counts["failure"].toInt(),
                  counts["success"].toInt(),
                  int(obj["alerts"].toArray().size())};
    for (int i = 0; i < 4; ++i)
      values[i]->setNum(nums[i]);
    filter();
    toggle(false);
    status->setText(
        follow.isChecked()
            ? "İzleme açık  ·  Son analiz " +
                  QTime::currentTime().toString("HH:mm:ss")
            : "Analiz tamamlandı. JSON raporu tüm bulguları ve saatlik "
              "özeti içerir.");
  }
  void load(QString name, bool updating = false) {
    if (name.isEmpty() || busy)
      return;
    if (!updating && source != QFileInfo(name).absoluteFilePath()) {
      follow.setChecked(false);
      allEvents();
    }
    selectedHour = updating ? hour.currentData().toString() : QString();
    source = QFileInfo(name).absoluteFilePath();
    observed = signature(source);
    fileLabel->setToolTip(source);
    fileLabel->setText(fileLabel->fontMetrics().elidedText(
        QFileInfo(source).fileName(), Qt::ElideMiddle, 240));
    clearReport();
    if (!updating) {
      platform.setCurrentIndex(0);
      kind.setCurrentIndex(0);
    }
    QFileInfo f(source);
    if (!f.isFile() || !f.isReadable() || f.size() > 16 * 1024 * 1024) {
      fail("En fazla 16 MiB boyutunda okunabilir bir JSONL dosyası seçin.");
      return;
    }
    toggle(true);
    status->setText("Yerel analiz sürüyor…");
    QStringList args{"--hourly", "--chains"};
    if (systemScope.currentIndex())
      args << "--platform" << systemScope.currentData().toString();
    if (days.isChecked()) {
      if (firstDay.date() > lastDay.date())
        return fail("Başlangıç tarihi bitiş tarihinden sonra olamaz.");
      args << "--from" << firstDay.date().toString(Qt::ISODate)
           << "--through" << lastDay.date().toString(Qt::ISODate);
    }
    args << "--" << source << QString::number(threshold.value()) << QString::number(minutes.value());
    engine.start(binary(), args);
    limit.start(30000);
  }
  QByteArray snapshot() const {
    QJsonObject result = report;
    result["parameters"] = QJsonObject{{"minutes", minutes.value()},
                                       {"threshold", threshold.value()}};
    return QJsonDocument(result).toJson();
  }
  bool exportTo(const QString &name) {
    return !report.isEmpty() && QFileInfo(name) != QFileInfo(source)
           && ui::write(name, snapshot());
  }
  void openTcf() {
    if (busy || checking || report.isEmpty())
      return;
    const auto data = snapshot();
    if (data.size() > handoff::limit) {
      status->setText("Rapor 1 MiB sınırını aşıyor. Daha küçük bir olay dosyası seçin.");
      return;
    }
    const QString program = "/usr/lib/tulpar-desktop/tulpar-desktop";
    if (!QFileInfo(program).isExecutable()) {
      status->setText("TCF 1.5 veya üzerini kurun. JSON kaydet seçeneği de kullanılabilir.");
      return;
    }
    checking = true;
    updateTransfer();
    auto *probe = new QProcess(this);
    auto finish = [this, probe](const QString &message) {
      probe->deleteLater();
      checking = false;
      updateTransfer();
      if (!busy)
        status->setText(message);
    };
    connect(probe, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError e) {
      if (e == QProcess::FailedToStart)
        finish("TCF başlatılamadı. Kurulumu kontrol edin.");
    });
    connect(probe, &QProcess::finished, this, [=](int code, QProcess::ExitStatus exit) {
      if (code || exit != QProcess::NormalExit ||
          !handoff::compatible(probe->readAllStandardOutput()))
        return finish("Aktarım için TCF 1.5 veya üzeri gerekiyor.");
      QProcess reader;
      reader.setProgram(program);
      reader.setArguments({"--agkor-stdin"});
      finish(handoff::start(reader, data)
                 ? "TCF başlatıldı. Seçtiğiniz anın tam raporu ayrı pencerede inceleniyor."
                 : "TCF aktarımı başarısız. JSON kaydet seçeneğini kullanın.");
    });
    probe->start(program, {"--version"});
    QTimer::singleShot(3000, probe, &QProcess::kill);
  }

public:
  Window() {
    setWindowTitle("AĞKOR · Olay inceleme");
    resize(1040, 734);
    auto col = new QVBoxLayout(this);
    col->setContentsMargins(28, 25, 28, 22);
    col->setSpacing(18);
    auto top = ui::header("AĞKOR", "Olay inceleme · 1.6", "A");
    demo = ui::button("Örnek");
    open = ui::button("Dosya aç");
    save = ui::button("JSON kaydet");
    transfer = ui::button("TCF’de aç", true);
    transfer->setToolTip("Seçilen analiz kapsamındaki raporu TCF ile aç. Tablo filtreleri aktarımı etkilemez.");
    connect(transfer, &QPushButton::clicked, this, &Window::openTcf);
    saveCsv = ui::button("Görünümü CSV kaydet");
    for (auto b : {demo, open, saveCsv, save, transfer})
      top->addWidget(b);
    col->addLayout(top);
    auto options = new QHBoxLayout;
    fileLabel = ui::label("", "color:#99d7ce;font-weight:bold");
    options->addWidget(fileLabel);
    options->addStretch();
    options->addWidget(&follow);
    follow.setToolTip("Dosyada değişiklik varsa 3 saniyede bir analizi yenile");
    poll.setInterval(3000);
    connect(&poll, &QTimer::timeout, this, &Window::checkSource);
    connect(&follow, &QCheckBox::toggled, this, [this](bool enabled) {
      if (enabled)
        poll.start();
      else
        poll.stop();
      if (!busy)
        status->setText(enabled ? "İzleme açık  ·  3 saniye"
                                : "İzleme kapalı.");
    });
    threshold.setRange(1, 10000);
    threshold.setValue(3);
    minutes.setRange(1, 1440);
    minutes.setValue(5);
    auto modified = [this] {
      follow.setChecked(false);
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
    auto scope = new QHBoxLayout;
    scope->addWidget(ui::label("Analiz kapsamı", "font-weight:bold;color:#f1c77e"));
    systemScope.setAccessibleName("Analiz edilecek sistem");
    systemScope.addItem("Tüm sistemler", "");
    systemScope.addItem("Windows", "windows");
    systemScope.addItem("Linux", "linux");
    scope->addWidget(&systemScope);
    scope->addWidget(&days);
    days.setToolTip("İlk ve son gün dahil. Kapsam dışındaki olaylar zincirleri etkilemez.");
    auto changed = [this] {
      follow.setChecked(false);
      clearReport();
      scopeControls();
      status->setText("Kapsam değişti. Yeni sonuçlar için Analiz et düğmesine basın.");
    };
    connect(&systemScope, &QComboBox::currentIndexChanged, this, changed);
    connect(&days, &QCheckBox::toggled, this, changed);
    for (auto field : {&firstDay, &lastDay}) {
      field->setAccessibleName(field == &firstDay ? "İlk gün UTC" : "Son gün UTC");
      field->setCalendarPopup(true);
      field->setDisplayFormat("dd.MM.yyyy");
      field->setDate(QDateTime::currentDateTimeUtc().date());
      field->setMinimumWidth(125);
      scope->addWidget(field);
      connect(field, &QDateEdit::dateChanged, this, changed);
      if (field == &firstDay)
        scope->addWidget(ui::label("–"));
    }
    resetScope = ui::button("Sıfırla");
    connect(resetScope, &QPushButton::clicked, this, [this] { allEvents(); load(source); });
    scope->addWidget(resetScope);
    scope->addStretch();
    coverage = ui::label("", "color:#85dbca;font-weight:bold");
    scope->addWidget(coverage);
    col->addLayout(scope);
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
    views = new QTabWidget;
    views->setStyleSheet("QTabWidget::pane{border:none} QTabBar::tab{background:#1a202b;padding:9px 18px;color:#afbbc9} QTabBar::tab:selected{color:#f1c77e;border-bottom:2px solid #f1c77e}");
    auto *alertsPane = new QWidget;
    auto *alertsLayout = new QVBoxLayout(alertsPane);
    alertsLayout->setContentsMargins(0, 12, 0, 0);
    views->addTab(alertsPane, "Bulgular");
    auto line = new QHBoxLayout;
    matched = ui::label("", "color:#98a4b6");
    line->addWidget(matched);
    line->addStretch();
    platform.setAccessibleName("Tabloda gösterilecek sistem");
    platform.addItem("Tüm sistemler", "");
    platform.addItem("Windows", "windows");
    platform.addItem("Linux", "linux");
    kind.addItem("Tüm bulgular", "");
    for (auto code :
         {"repeated_failures", "success_after_failures", "group_change"})
      kind.addItem(Findings::reason(code), code);
    kind.addItem("Zincire bağlı", "linked");
    kind.addItem("Grup değişimli zincir", "three");
    kind.setToolTip("Zincirler aynı makine ve hesapta ilişkili uyarıları gösterir.");
    for (auto box : {&hour, &platform, &kind}) {
      line->addWidget(box);
      connect(box, &QComboBox::currentIndexChanged, this, [this] { filter(); });
    }
    alertsLayout->addLayout(line);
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
    table->setColumnWidth(4, 90);
    alertsLayout->addWidget(table, 1);
    auto *activityPane = new QWidget;
    auto *activityLayout = new QVBoxLayout(activityPane);
    activityLayout->setContentsMargins(0, 12, 0, 0);
    peak = ui::label("", "color:#f1c77e;font-weight:bold");
    activityLayout->addWidget(peak);
    activityLayout->addWidget(ui::label("Tüm sistemler · Bir saate çift tıklayarak o saatin bulgularına geç.", "color:#b4bece"));
    auto *hourTable = new QTableView;
    hourTable->setModel(&activity);
    hourTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    hourTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    hourTable->setShowGrid(false);
    hourTable->setAlternatingRowColors(true);
    hourTable->verticalHeader()->hide();
    hourTable->verticalHeader()->setDefaultSectionSize(42);
    hourTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    hourTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    activityLayout->addWidget(hourTable, 1);
    views->addTab(activityPane, "Saatlik dağılım");
    auto *chainPane = new QWidget;
    auto *chainLayout = new QVBoxLayout(chainPane);
    chainLayout->setContentsMargins(0, 12, 0, 0);
    chainSummary = ui::label("", "color:#f1c77e;font-weight:bold");
    chainLayout->addWidget(chainSummary);
    chainLayout->addWidget(ui::label("Tüm zincirler   ·   Adımlar arasındaki süreler   ·   Bulguları görmek için satıra çift tıkla.", "color:#b4bece"));
    auto *chainTable = new QTableView;
    chainTable->setModel(&chains);
    chainTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    chainTable->setSelectionMode(QAbstractItemView::SingleSelection);
    chainTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    chainTable->setShowGrid(false);
    chainTable->setAlternatingRowColors(true);
    chainTable->verticalHeader()->hide();
    chainTable->verticalHeader()->setDefaultSectionSize(42);
    chainTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    chainTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    connect(chainTable, &QTableView::activated, this, [this](const QModelIndex &index) {
      selectChain(index.row());
    });
    chainLayout->addWidget(chainTable, 1);
    views->addTab(chainPane, "Olay zincirleri");
    col->addWidget(views, 1);
    connect(hourTable, &QTableView::activated, this, [this](const QModelIndex &index) {
      selectHour(index.row());
    });
    connect(views, &QTabWidget::currentChanged, this, [this] {
      saveCsv->setText(showChains() ? "Zincirleri CSV kaydet" : showHours() ? "Saatleri CSV kaydet" : "Görünümü CSV kaydet");
      saveCsv->setEnabled(!busy && canExport());
    });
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
    connect(saveCsv, &QPushButton::clicked, this, [this] {
      const auto data = showChains() ? chains.csv() : showHours() ? activity.csv() : findings.csv();
      const auto input = source;
      const auto path = QFileDialog::getSaveFileName(
          this, "Görünen satırları kaydet", showChains() ? "zincirler.csv" : showHours() ? "saatler.csv" : "bulgular.csv", "CSV (*.csv)");
      if (!path.isEmpty())
        status->setText(QFileInfo(path) != QFileInfo(input) && QFileInfo(path) != QFileInfo(source) &&
                                ui::write(path, data)
                            ? "CSV kaydedildi."
                            : "Farklı ve yazılabilir bir dosya seçin.");
    });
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
    systemScope.setCurrentIndex(1);
    days.setChecked(true);
    if (save->isEnabled() || firstDay.date() != QDate(2026, 1, 1))
      return false;
    analyze->click();
    finish();
    if (findings.rowCount() != 2 || coverage->text() != "4 / 6 olay" ||
        report["scope"].toObject()["platform"] != "windows" ||
        !transfer->isEnabled() || !findings.csv().contains(",4,1"))
      return false;
    const auto scoped = qEnvironmentVariable("AGKOR_SCOPE_SCREENSHOT");
    if (!scoped.isEmpty() && !grab().save(scoped))
      return false;
    firstDay.setDate(QDate(2026, 1, 2));
    analyze->click();
    if (save->isEnabled() || busy || transfer->isEnabled())
      return false;
    resetScope->click();
    finish();
    if (report.contains("scope") || findings.rowCount() != 3)
      return false;
    views->setCurrentIndex(2);
    if (chains.rowCount() != 1 || !chains.csv().contains(",4,5,,60000,\r\n") ||
        !saveCsv->isEnabled() || chains.csv().contains("demo"))
      return false;
    selectChain(0);
    if (views->currentIndex() != 0 || findings.rowCount() != 2 ||
        kind.currentData().toString() != "#1")
      return false;
    views->setCurrentIndex(1);
    if (!activity.csv().contains("10:00:00Z,6,1,4,1,80.0") || !saveCsv->isEnabled())
      return false;
    const auto shot = qEnvironmentVariable("AGKOR_ACTIVITY_SCREENSHOT");
    if (!shot.isEmpty() && !grab().save(shot))
      return false;
    selectHour(0);
    if (showHours() || hour.currentIndex() != 1 || findings.rowCount() != 3)
      return false;
    Activity single;
    single.resetHours({{"2026-01-01T11:00:00Z", QJsonObject{{"group_change", 1}}}});
    if (!single.csv().contains(",1,0,0,1,\r\n"))
      return false;
    kind.setCurrentIndex(kind.findData("three"));
    if (findings.rowCount() != 0)
      return false;
    kind.setCurrentIndex(kind.findData("linked"));
    if (findings.rowCount() != 2 || !findings.csv().contains(",4,1\r\n") ||
        !findings.csv().contains(",5,1\r\n"))
      return false;
    kind.setCurrentIndex(0);
    if (hour.count() != 2)
      return false;
    hour.setCurrentIndex(1);
    platform.setCurrentIndex(2);
    if (findings.rowCount() != 1) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    if (!saveCsv->isEnabled() || findings.csv().count('\n') != 2 ||
        !findings.csv().contains(",linux,group_change,6") ||
        findings.csv().contains("demo"))
      return false;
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
    if (!transfer->isEnabled() || data != snapshot() ||
        data.contains("account") || data.contains("host") ||
        handoff::compatible("TULPAR 1.4.0") || !handoff::compatible("TULPAR 1.5.0"))
      return false;
#ifdef Q_OS_LINUX
    QProcess reader;
    reader.setProgram("/usr/bin/cat");
    QFile received(tmp.filePath("received.json"));
    reader.setStandardOutputFile(received.fileName());
    if (handoff::start(reader, QByteArray(handoff::limit + 1, ' ')) ||
        !handoff::start(reader, data))
      return false;
    for (int i = 0; i < 200 && received.size() != data.size(); ++i)
      QThread::msleep(10);
    if (!received.open(QIODevice::ReadOnly) || received.readAll() != data)
      return false;
#endif
    threshold.setValue(4);
    if (save->isEnabled() || transfer->isEnabled()) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    analyze->click();
    finish();
    if (findings.rowCount() != 1) {
      std::cerr << "test failed at " << __LINE__ << "\n";
      return false;
    }
    auto live = tmp.filePath("live.jsonl");
    if (!QFile::copy(sample(), live))
      return false;
    load(live);
    finish();
    follow.setChecked(true);
    platform.setCurrentIndex(2);
    if (!ui::write(live, "{}\n"))
      return false;
    checkSource();
    finish();
    if (saveCsv->isEnabled() || save->isEnabled() || transfer->isEnabled())
      return false;
    QFile demoFile(sample());
    if (!demoFile.open(QIODevice::ReadOnly) ||
        !ui::write(live, demoFile.readAll()))
      return false;
    checkSource();
    finish();
    if (!saveCsv->isEnabled() || platform.currentIndex() != 2 ||
        findings.rowCount() != 1)
      return false;
    const auto across = tmp.filePath("midnight.jsonl");
    QByteArray rows;
    for (auto point : {"00:00:03.300", "23:59:58.100", "00:00:01.250"}) {
      const QString time = point;
      const int event = time.startsWith("23") ? 4625 : time.startsWith("00:00:01") ? 4624 : 4732;
      const QString date = event == 4625 ? "2026-01-01T" : "2026-01-02T";
      rows += QJsonDocument(QJsonObject{{"time", date + time + "Z"}, {"event", event},
                           {"host", "lab"}, {"account", "demo"}, {"platform", "windows"}})
                  .toJson(QJsonDocument::Compact) + "\n";
    }
    threshold.setValue(1);
    if (!ui::write(across, rows))
      return false;
    load(across);
    finish();
    views->setCurrentIndex(2);
    if (!chains.csv().contains(",2,3,1,3150,2050\r\n") ||
        chains.data(chains.index(0, 4), Qt::DisplayRole) != "00:00:02.050")
      return false;
    const auto shotChains = qEnvironmentVariable("AGKOR_CHAIN_SCREENSHOT");
    if (!shotChains.isEmpty() && !grab().save(shotChains))
      return false;
    selectChain(0);
    if (findings.rowCount() != 3)
      return false;
    load(path);
    finish();
    if (kind.findData("#1") != -1 || chains.rowCount() != 0)
      return false;
    return !save->isEnabled() && findings.rowCount() == 0 && !busy;
  }
};
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  app.setDesktopFileName("agkor-desktop");
  app.setApplicationVersion("1.6.0");
  if (app.arguments().contains("--version")) {
    std::cout << "AĞKOR 1.6.0\n";
    return 0;
  }
  ui::theme(app);
  Window w;
  w.show();
  if (app.arguments().value(1) == "--test")
    return w.test(app.arguments().value(2)) ? 0 : 1;
  return app.exec();
}
