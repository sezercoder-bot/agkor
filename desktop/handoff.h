#pragma once
#include <QFile>
#include <QProcess>
#include <QVersionNumber>
#ifdef Q_OS_LINUX
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace handoff {
constexpr qsizetype limit = 1024 * 1024;

inline bool compatible(const QByteArray &output) {
  const auto line = QString::fromUtf8(output).trimmed();
  return line.startsWith("TULPAR ") &&
         QVersionNumber::fromString(line.mid(7)) >= QVersionNumber(1, 5);
}

// Hand the detached reader a snapshot at fd 0. No named report, shell or
// report data in argv, and the reader can outlive the originating window.
inline bool start(QProcess &reader, const QByteArray &data) {
#ifdef Q_OS_LINUX
  if (data.isEmpty() || data.size() > limit)
    return false;
  const int fd = memfd_create("agkor", MFD_CLOEXEC);
  if (fd < 0)
    return false;
  QFile snapshot;
  if (!snapshot.open(fd, QIODevice::ReadWrite, QFileDevice::AutoCloseHandle)) {
    ::close(fd);
    return false;
  }
  if (snapshot.write(data) != data.size() || !snapshot.flush() || !snapshot.seek(0))
    return false;
  reader.setStandardInputFile(QString("/proc/self/fd/%1").arg(fd));
  return reader.startDetached();
#else
  Q_UNUSED(reader)
  Q_UNUSED(data)
  return false;
#endif
}
} // namespace handoff
