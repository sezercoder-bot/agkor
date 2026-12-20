#pragma once
#include <QApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QSaveFile>
#include <QStyleFactory>

namespace ui {
inline QLabel *label(const QString &text, const QString &style = {}) {
  auto *w = new QLabel(text);
  w->setTextFormat(Qt::PlainText);
  w->setStyleSheet(style);
  return w;
}
inline QPushButton *button(QString title, bool primary = false) {
  auto *b = new QPushButton(title);
  b->setCursor(Qt::PointingHandCursor);
  if (primary)
    b->setObjectName("primary");
  return b;
}
inline QHBoxLayout *header(QString brand, QString section, QString symbol) {
  auto *line = new QHBoxLayout;
  line->setSpacing(12);
  auto *logo = label(
      symbol,
      "background:#f1c77e;color:#13161c;font:bold 22px;border-radius:11px");
  logo->setFixedSize(42, 42);
  logo->setAlignment(Qt::AlignCenter);
  line->addWidget(logo);
  line->addWidget(label(brand, "font:bold 24px;letter-spacing:1px"));
  line->addWidget(label(" /  " + section, "color:#9ba7b8;font:15px"));
  line->addStretch();
  return line;
}
inline bool write(const QString &path, const QByteArray &bytes) {
  QSaveFile f(path);
  return f.open(QIODevice::WriteOnly) && f.write(bytes) == bytes.size() &&
         f.commit();
}
inline void theme(QApplication &app) {
  app.setStyle("Fusion");
  QPalette pal;
  pal.setColor(QPalette::Window, QColor("#0f1218"));
  pal.setColor(QPalette::WindowText, QColor("#edf0f6"));
  pal.setColor(QPalette::Base, QColor("#171c25"));
  pal.setColor(QPalette::AlternateBase, QColor("#1e2430"));
  pal.setColor(QPalette::Text, QColor("#edf0f6"));
  pal.setColor(QPalette::Button, QColor("#222936"));
  pal.setColor(QPalette::ButtonText, QColor("#eef1f7"));
  pal.setColor(QPalette::Highlight, QColor("#425573"));
  pal.setColor(QPalette::HighlightedText, Qt::white);
  pal.setColor(QPalette::PlaceholderText, QColor("#96a1b2"));
  app.setPalette(pal);
  app.setStyleSheet(R"(
 QWidget{font:14px "DejaVu Sans";color:#e6ebf3}
 QPushButton,QLineEdit,QComboBox,QDateEdit{background:#202632;border:1px solid #323b48;padding:8px 11px;border-radius:8px;min-height:19px}
 QComboBox{padding-right:22px} QSpinBox{min-height:34px}
 QPushButton:hover{background:#303949}
 QPushButton:pressed{background:#495368}
 QPushButton#primary{background:#f1c77e;color:#171613;font-weight:bold;border-color:#f1c77e}
 QPushButton#primary:hover{background:#ffd996}
 QPushButton:disabled,QPushButton#primary:disabled{color:#8b94a4;background:#222731;border-color:#282f39}
 QPushButton:focus,QLineEdit:focus,QSpinBox:focus,QComboBox:focus,QPlainTextEdit:focus{border:1px solid #eec579}
 QPlainTextEdit,QTableView,QListWidget{border:1px solid #2c3441;background:#161b24;border-radius:10px;outline:0;selection-background-color:#34445d}
 QPlainTextEdit{padding:12px;font:16px "DejaVu Sans"}
 QListWidget::item{padding:11px;border-bottom:1px solid #262d38}
 QHeaderView::section{padding:11px 9px;border:0;background:#222936;color:#aeb9ca;font-weight:bold}
 QTableView::item{padding:8px;border-bottom:1px solid #272e39}
 QToolTip{background:#232a36;color:white;padding:6px}
 QSlider::groove:horizontal{height:5px;background:#343c49;border-radius:2px}
 QSlider::sub-page:horizontal{background:#edc27b}
 QSlider::handle:horizontal{width:15px;margin:-5px 0;border-radius:7px;background:#f1c77e}
 )");
}
} // namespace ui
