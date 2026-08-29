#include "imagereader.h"
#include "showcaseanalyzer.h"
#include "signaturecarver.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QSet>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QTextStream>

#include <algorithm>
#include <optional>

namespace
{
constexpr quint64 SectorSize = ShowcaseAnalyzer::SectorSize;
constexpr quint64 ReadChunkSectors = 8192;
constexpr qint64 WindowBytes = qint64(256) * 1024 * 1024;
constexpr qint64 OverlapBytes = qint64(16) * 1024 * 1024;

struct Range { quint64 start = 0; quint64 end = 0; };

QByteArray md5File(const QString &path)
{
    QFile input(path);
    if (!input.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash hash(QCryptographicHash::Md5);
    while (!input.atEnd()) hash.addData(input.read(1024 * 1024));
    return hash.result().toHex();
}

QByteArray md5Slice(QFile *input, quint64 offset, quint64 size)
{
    if (!input->seek(qint64(offset))) return {};
    QCryptographicHash hash(QCryptographicHash::Md5);
    quint64 remaining = size;
    while (remaining) {
        const qint64 request = qint64(qMin<quint64>(remaining, 1024 * 1024));
        const QByteArray data = input->read(request);
        if (data.size() != request) return {};
        hash.addData(data);
        remaining -= quint64(data.size());
    }
    return hash.result().toHex();
}

int confidenceRank(const QString &value)
{
    if (value == QStringLiteral("High")) return 3;
    if (value == QStringLiteral("Medium")) return 2;
    if (value == QStringLiteral("Low")) return 1;
    return 0;
}

void appendNonOverlapping(QVector<CarvedFile> *target, QVector<CarvedFile> source)
{
    std::sort(source.begin(), source.end(), [](const CarvedFile &left, const CarvedFile &right) {
        if (left.logicalStart != right.logicalStart) return left.logicalStart < right.logicalStart;
        if (confidenceRank(left.confidence) != confidenceRank(right.confidence)) return confidenceRank(left.confidence) > confidenceRank(right.confidence);
        return left.logicalEnd > right.logicalEnd;
    });
    for (const CarvedFile &file : source) {
        if (!target->isEmpty() && file.logicalStart <= target->last().logicalEnd) {
            if (confidenceRank(file.confidence) > confidenceRank(target->last().confidence)) target->last() = file;
        } else {
            target->append(file);
        }
    }
}

bool buildLogicalRange(ImageReader *reader, const Range &range, const QString &path, QString *error)
{
    QFile output(path);
    if (!output.open(QIODevice::WriteOnly)) { *error = output.errorString(); return false; }
    for (quint64 sector = range.start; sector <= range.end;) {
        const quint64 count = qMin<quint64>(ReadChunkSectors, range.end - sector + 1);
        const QByteArray data = reader->read(sector * SectorSize, count * SectorSize, error);
        if (quint64(data.size()) != count * SectorSize || output.write(data) != data.size()) {
            if (error->isEmpty()) *error = output.errorString();
            return false;
        }
        sector += count;
    }
    return true;
}

QString csv(QString value)
{
    value.replace('"', QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(value);
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QTextStream out(stdout), err(stderr);
    if (app.arguments().size() != 5) {
        err << "Usage: e5_stride_hash_test <fbinst-carving.E01> <original-files-root> <output-dir> <scan-stride>\n";
        return 1;
    }
    const QString source = QFileInfo(app.arguments().at(1)).absoluteFilePath();
    const QDir originals(app.arguments().at(2));
    const QDir output(app.arguments().at(3));
    const qsizetype stride = app.arguments().at(4).toLongLong();
    if (!QFileInfo::exists(source) || !originals.exists() || stride <= 0 || !QDir().mkpath(output.absolutePath())) {
        err << "Input validation failed.\n";
        return 2;
    }

    QHash<QByteArray, QString> originalNames;
    QDirIterator originalsIt(originals.absolutePath(), QDir::Files, QDirIterator::Subdirectories);
    while (originalsIt.hasNext()) {
        const QString path = originalsIt.next();
        const QByteArray hash = md5File(path);
        if (!hash.isEmpty()) originalNames.insert(hash, originals.relativeFilePath(path));
    }

    const QString connection = QStringLiteral("e5_%1").arg(stride);
    const QString databasePath = output.filePath(QStringLiteral("analysis_%1.sqlite").arg(stride));
    QFile::remove(databasePath);
    QSqlDatabase partition = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connection + QStringLiteral("_p"));
    QSqlDatabase bootice = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connection + QStringLiteral("_b"));
    QSqlDatabase fbinst = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connection + QStringLiteral("_f"));
    partition.setDatabaseName(output.filePath(QStringLiteral("partition_%1.sqlite").arg(stride)));
    bootice.setDatabaseName(output.filePath(QStringLiteral("bootice_%1.sqlite").arg(stride)));
    fbinst.setDatabaseName(databasePath);
    if (!partition.open() || !bootice.open() || !fbinst.open()) { err << "SQLite initialization failed.\n"; return 3; }

    QString failure;
    ShowcaseAnalyzer analyzer(source);
    analyzer.setProgressCallback([&out](int progress, const QString &message) { out << "[analysis] " << progress << "% " << message << '\n'; out.flush(); });
    if (!analyzer.analyze(partition, bootice, fbinst, &failure)) { err << "Analyzer failed: " << failure << '\n'; return 4; }

    QVector<Range> ranges;
    QSqlQuery sectors(fbinst);
    if (!sectors.exec(QStringLiteral("SELECT Sector_Number FROM Fbinst_Remaining_Sectors WHERE Area_Type='Extended' ORDER BY Sector_Number"))) { err << sectors.lastError().text() << '\n'; return 5; }
    bool active = false;
    Range current;
    while (sectors.next()) {
        const quint64 value = sectors.value(0).toULongLong();
        if (!active || value != current.end + 1) {
            if (active) ranges.append(current);
            current = Range{value, value}; active = true;
        } else current.end = value;
    }
    if (active) ranges.append(current);
    if (ranges.isEmpty()) { err << "No Extended remaining sectors were found.\n"; return 6; }

    std::unique_ptr<ImageReader> reader = ImageReader::create(source);
    if (!reader || !reader->open(&failure)) { err << "Image reader failed: " << failure << '\n'; return 7; }
    SignatureCarver carver;
    int candidates = 0, validated = 0, exact = 0, recovered = 0;
    QSet<QByteArray> matched;
    QFile report(output.filePath(QStringLiteral("e5_stride_%1_matches.csv").arg(stride)));
    if (!report.open(QIODevice::WriteOnly | QIODevice::Text)) { err << report.errorString() << '\n'; return 8; }
    QTextStream csvOut(&report); csvOut.setEncoding(QStringConverter::Utf8);
    csvOut << "range_start_sector,logical_start,size,extension,selected_method,validation_result,md5,exact_hash_match,original_relative_path\n";

    for (int rangeIndex = 0; rangeIndex < ranges.size(); ++rangeIndex) {
        const Range range = ranges.at(rangeIndex);
        const QString logicalPath = output.filePath(QStringLiteral("e5_extended_%1_%2_%3.dd").arg(stride).arg(range.start).arg(range.end));
        out << "[build] range=" << range.start << '-' << range.end << '\n'; out.flush();
        if (!buildLogicalRange(reader.get(), range, logicalPath, &failure)) { err << "Build failed: " << failure << '\n'; return 9; }
        QFile logical(logicalPath);
        if (!logical.open(QIODevice::ReadOnly)) { err << logical.errorString() << '\n'; return 10; }
        QVector<CarvedFile> files;
        const qint64 logicalSize = logical.size();
        for (qint64 offset = 0; offset < logicalSize; offset += WindowBytes) {
            const qint64 primary = qMin(WindowBytes, logicalSize - offset);
            const qint64 bytes = qMin(primary + OverlapBytes, logicalSize - offset);
            if (!logical.seek(offset)) { err << logical.errorString() << '\n'; return 11; }
            const QByteArray data = logical.read(bytes);
            if (data.size() != bytes) { err << "Logical stream read failed.\n"; return 12; }
            const QVector<CarveCandidateInfo> found = carver.scan(data, stride, quint64(offset));
            candidates += found.size();
            QVector<CarvedFile> windowFiles;
            for (const CarveCandidateInfo &candidate : found) {
                CarveCandidateInfo local = candidate;
                local.logicalOffset -= quint64(offset);
                const std::optional<CarvedFile> file = carver.validate(data, local);
                if (!file.has_value()) continue;
                CarvedFile global = *file;
                global.logicalStart += quint64(offset); global.logicalEnd += quint64(offset);
                if (global.logicalStart < quint64(offset + primary)) { windowFiles.append(global); ++validated; }
            }
            appendNonOverlapping(&files, windowFiles);
            out << "[scan] stride=" << stride << " range=" << (rangeIndex + 1) << '/' << ranges.size() << " offset=" << offset << '/' << logicalSize << " candidates=" << found.size() << '\n'; out.flush();
        }
        for (const CarvedFile &file : files) {
            if (file.logicalEnd < file.logicalStart || file.logicalEnd >= quint64(logical.size())) continue;
            const quint64 size = file.logicalEnd - file.logicalStart + 1;
            const QByteArray hash = md5Slice(&logical, file.logicalStart, size);
            const bool isExact = originalNames.contains(hash);
            ++recovered; if (isExact) { ++exact; matched.insert(hash); }
            csvOut << range.start << ',' << file.logicalStart << ',' << size << ',' << csv(file.extension) << ',' << csv(file.selectedMethod) << ',' << csv(file.validationResult) << ',' << csv(QString::fromLatin1(hash)) << ',' << (isExact ? "true" : "false") << ',' << csv(isExact ? originalNames.value(hash) : QString()) << '\n';
        }
        logical.close();
        QFile::remove(logicalPath);
    }
    const int missing = originalNames.size() - matched.size();
    out << "[summary] stride=" << stride << " originals=" << originalNames.size() << " candidates=" << candidates << " validated=" << validated << " recovered=" << recovered << " exact=" << exact << " unique_exact=" << matched.size() << " missing=" << missing << '\n';
    return 0;
}
