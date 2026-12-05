#include "benchmarkrecorder.h"
#include "booticecarvingworker.h"
#include "fbinstcarvingworker.h"
#include "imagereader.h"
#include "rawdevice.h"
#include "showcaseanalyzer.h"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QTemporaryFile>
#include <QTextStream>

#include <algorithm>
#include <atomic>
#include <memory>
#include <tsk/libtsk.h>
#include <windows.h>

namespace
{
constexpr quint64 SectorSize = ShowcaseAnalyzer::SectorSize;

void writeLine(QTextStream &stream, const QString &message)
{
    stream << message << Qt::endl;
}

bool isPhysicalDrivePath(const QString &path)
{
    return path.startsWith(QStringLiteral("\\\\.\\PhysicalDrive"), Qt::CaseInsensitive);
}

quint64 parseInteger(const QVariant &value)
{
    bool ok = false;
    const quint64 number = value.toULongLong(&ok);
    if (ok) return number;

    QString text = value.toString().trimmed();
    const int parenthesis = text.indexOf(QLatin1Char('('));
    if (parenthesis > 0) text = text.left(parenthesis).trimmed();
    if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) return text.mid(2).toULongLong(&ok, 16);
    return text.toULongLong(&ok, 10);
}

QString sanitizedFileName(QString value)
{
    value = value.trimmed();
    if (value.isEmpty()) return QStringLiteral("extracted_file");
    for (const QChar character : QStringLiteral("<>:\"/\\|?*")) value.replace(character, QLatin1Char('_'));
    while (value.endsWith(QLatin1Char('.')) || value.endsWith(QLatin1Char(' '))) value.chop(1);
    return value.isEmpty() ? QStringLiteral("extracted_file") : value;
}

QString uniquePath(const QString &directory, const QString &fileName)
{
    const QFileInfo fileInfo(sanitizedFileName(fileName));
    const QString base = fileInfo.completeBaseName().isEmpty() ? QStringLiteral("extracted_file") : fileInfo.completeBaseName();
    const QString suffix = fileInfo.completeSuffix().isEmpty() ? QString() : QStringLiteral(".") + fileInfo.completeSuffix();
    QDir dir(directory);
    QString candidate = dir.filePath(base + suffix);
    for (int suffixIndex = 1; QFileInfo::exists(candidate); ++suffixIndex) {
        candidate = dir.filePath(QStringLiteral("%1_%2%3").arg(base).arg(suffixIndex, 3, 10, QLatin1Char('0')).arg(suffix));
    }
    return candidate;
}

bool materializeE01(const QString &sourcePath, QTemporaryFile *rawFile, QString *errorMessage)
{
    std::unique_ptr<ImageReader> reader = ImageReader::create(sourcePath);
    if (!reader || !reader->open(errorMessage)) return false;

    rawFile->setFileTemplate(QDir::tempPath() + QStringLiteral("/FBBForensics_CLI_E01_XXXXXX.raw"));
    rawFile->setAutoRemove(true);
    if (!rawFile->open()) {
        *errorMessage = QStringLiteral("Unable to create temporary raw image: %1").arg(rawFile->errorString());
        return false;
    }

    constexpr quint64 chunkSize = 16ULL * 1024ULL * 1024ULL;
    for (quint64 offset = 0; offset < reader->size(); offset += chunkSize) {
        const quint64 requested = qMin(chunkSize, reader->size() - offset);
        const QByteArray data = reader->read(offset, requested, errorMessage);
        if (quint64(data.size()) != requested || rawFile->write(data) != data.size()) {
            if (errorMessage->isEmpty()) *errorMessage = rawFile->errorString();
            return false;
        }
    }
    return rawFile->flush();
}

bool extractFbinstFile(const QSqlRecord &record, ImageReader *reader, const QString &outputPath, QString *errorMessage)
{
    const QString area = record.value(QStringLiteral("Type_Of_DataArea")).toString();
    const QString startColumn = record.indexOf(QStringLiteral("File_Start_Sector")) >= 0
        ? QStringLiteral("File_Start_Sector") : QStringLiteral("File_Start");
    const quint64 startSector = parseInteger(record.value(startColumn));
    const quint64 size = parseInteger(record.value(QStringLiteral("File_Size")));
    QFile output(outputPath);
    if (!output.open(QIODevice::WriteOnly)) {
        *errorMessage = output.errorString();
        return false;
    }
    auto fail = [&](const QString &message) {
        output.close();
        output.remove();
        *errorMessage = message;
        return false;
    };

    quint64 remaining = size;
    quint64 sector = startSector;
    quint64 offset = startSector * SectorSize;
    while (remaining > 0) {
        const quint64 requested = area == QStringLiteral("Primary") ? SectorSize : qMin<quint64>(remaining, 1024 * 1024);
        QString readError;
        const QByteArray data = reader->read(area == QStringLiteral("Primary") ? sector * SectorSize : offset, requested, &readError);
        if (quint64(data.size()) != requested) return fail(readError.isEmpty() ? QStringLiteral("Evidence read failed.") : readError);
        const qint64 writeCount = area == QStringLiteral("Primary")
            ? qint64(qMin<quint64>(510, remaining))
            : qint64(requested);
        if (output.write(data.constData(), writeCount) != writeCount) return fail(output.errorString());
        remaining -= quint64(writeCount);
        ++sector;
        offset += requested;
    }
    return true;
}

bool extractBooticeFile(const QString &sourcePath, quint64 startLba, const QString &entryName, const QString &outputPath, QString *errorMessage)
{
    QString tskSource = sourcePath;
    QTemporaryFile temporaryRaw;
    if (QFileInfo(sourcePath).suffix().compare(QStringLiteral("e01"), Qt::CaseInsensitive) == 0) {
        if (!materializeE01(sourcePath, &temporaryRaw, errorMessage)) return false;
        tskSource = temporaryRaw.fileName();
    }

    TSK_IMG_INFO *image = tsk_img_open_utf8_sing(tskSource.toUtf8().constData(), TSK_IMG_TYPE_DETECT, 0);
    if (!image) { *errorMessage = QStringLiteral("libtsk could not open the evidence image."); return false; }
    TSK_FS_INFO *filesystem = tsk_fs_open_img(image, startLba * SectorSize, TSK_FS_TYPE_DETECT);
    if (!filesystem) { tsk_img_close(image); *errorMessage = QStringLiteral("libtsk could not open the Bootice FAT32 volume."); return false; }
    const QByteArray path = QByteArrayLiteral("/") + entryName.toUtf8();
    TSK_FS_FILE *file = tsk_fs_file_open(filesystem, nullptr, path.constData());
    if (!file || !file->meta) {
        if (file) tsk_fs_file_close(file);
        tsk_fs_close(filesystem); tsk_img_close(image);
        *errorMessage = QStringLiteral("libtsk could not open the requested Bootice root file.");
        return false;
    }
    QFile output(outputPath);
    if (!output.open(QIODevice::WriteOnly)) {
        tsk_fs_file_close(file); tsk_fs_close(filesystem); tsk_img_close(image);
        *errorMessage = output.errorString();
        return false;
    }
    QByteArray buffer(1024 * 1024, Qt::Uninitialized);
    quint64 offset = 0;
    const quint64 size = quint64(file->meta->size);
    bool ok = true;
    while (offset < size) {
        const size_t requested = size_t(qMin<quint64>(buffer.size(), size - offset));
        const ssize_t read = tsk_fs_file_read(file, TSK_OFF_T(offset), buffer.data(), requested, TSK_FS_FILE_READ_FLAG_NONE);
        if (read <= 0 || output.write(buffer.constData(), read) != read) { ok = false; break; }
        offset += quint64(read);
    }
    output.close(); tsk_fs_file_close(file); tsk_fs_close(filesystem); tsk_img_close(image);
    if (!ok) { output.remove(); *errorMessage = QStringLiteral("Failed while extracting the Bootice file."); }
    return ok;
}

bool extractBooticeVolume(const QString &sourcePath, quint64 startLba, quint64 sectorCount, const QString &outputPath, QString *errorMessage)
{
    std::unique_ptr<ImageReader> reader = ImageReader::create(sourcePath);
    if (!reader || !reader->open(errorMessage)) return false;

    const quint64 offset = startLba * SectorSize;
    const quint64 byteCount = sectorCount * SectorSize;
    if (sectorCount == 0 || offset > reader->size() || byteCount > reader->size() - offset) {
        *errorMessage = QStringLiteral("The Bootice volume range is outside the evidence image.");
        return false;
    }

    QFile output(outputPath);
    if (!output.open(QIODevice::WriteOnly)) {
        *errorMessage = output.errorString();
        return false;
    }
    auto fail = [&](const QString &message) {
        output.close();
        output.remove();
        *errorMessage = message;
        return false;
    };

    constexpr quint64 chunkSize = 16ULL * 1024ULL * 1024ULL;
    for (quint64 written = 0; written < byteCount; written += chunkSize) {
        const quint64 requested = qMin(chunkSize, byteCount - written);
        QString readError;
        const QByteArray data = reader->read(offset + written, requested, &readError);
        if (quint64(data.size()) != requested) {
            return fail(readError.isEmpty() ? QStringLiteral("Evidence read failed.") : readError);
        }
        if (output.write(data) != data.size()) return fail(output.errorString());
    }
    return output.flush();
}

quint32 readLe32(const QByteArray &data, int offset)
{
    if (offset < 0 || offset + 4 > data.size()) return 0;
    const auto *bytes = reinterpret_cast<const unsigned char *>(data.constData() + offset);
    return quint32(bytes[0]) | (quint32(bytes[1]) << 8) | (quint32(bytes[2]) << 16) | (quint32(bytes[3]) << 24);
}

bool locateBooticeVolume(const QString &sourcePath, quint64 *startLba, quint64 *sectorCount, QString *errorMessage)
{
    std::unique_ptr<ImageReader> reader = ImageReader::create(sourcePath);
    if (!reader || !reader->open(errorMessage)) return false;

    QString readError;
    const QByteArray signatureSector = reader->read(99ULL * SectorSize, SectorSize, &readError);
    const QByteArray partitionSector = reader->read(96ULL * SectorSize, SectorSize, &readError);
    if (signatureSector.size() != SectorSize || partitionSector.size() != SectorSize) {
        *errorMessage = readError.isEmpty() ? QStringLiteral("Bootice metadata sectors could not be read.") : readError;
        return false;
    }
    if (signatureSector.mid(71, 4) != QByteArrayLiteral("-ELM") && signatureSector.mid(480, 4) != QByteArrayLiteral("-ELC")) {
        *errorMessage = QStringLiteral("Bootice sector 99 does not contain the expected -ELM or -ELC follow-up signature.");
        return false;
    }

    const quint8 partitionType = static_cast<quint8>(partitionSector[498]);
    const quint64 candidateStart = readLe32(partitionSector, 502);
    const quint64 candidateSectors = readLe32(partitionSector, 506);
    const quint64 mediaSectors = reader->size() / SectorSize;
    if (partitionType == 0 || candidateStart == 0 || candidateSectors == 0
        || candidateStart >= mediaSectors || candidateSectors > mediaSectors - candidateStart) {
        *errorMessage = QStringLiteral("Bootice sector 96 partition metadata is invalid for this evidence image.");
        return false;
    }

    const QByteArray vbr = reader->read(candidateStart * SectorSize, SectorSize, &readError);
    if (vbr.size() != SectorSize || vbr.mid(82, 5) != QByteArrayLiteral("FAT32")) {
        *errorMessage = readError.isEmpty() ? QStringLiteral("The declared Bootice volume is not a FAT32 volume.") : readError;
        return false;
    }

    *startLba = candidateStart;
    *sectorCount = candidateSectors;
    return true;
}

QSqlDatabase openDatabase(const QString &path, const QString &connection, QString *errorMessage)
{
    QSqlDatabase database = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connection);
    database.setDatabaseName(path);
    if (!database.open()) *errorMessage = database.lastError().text();
    return database;
}

QString databasePath(const QString &caseDir, const QString &key)
{
    if (key == QStringLiteral("partition")) return QDir(caseDir).filePath(QStringLiteral("partition.db"));
    if (key == QStringLiteral("bootice")) return QDir(caseDir).filePath(QStringLiteral("bootice.db"));
    if (key == QStringLiteral("fbinst")) return QDir(caseDir).filePath(QStringLiteral("fbinsttool.db"));
    if (key == QStringLiteral("benchmark")) return QDir(caseDir).filePath(QStringLiteral("benchmark.db"));
    return {};
}

void printUsage(QTextStream &out)
{
    writeLine(out, QStringLiteral("FBBForensicsCLI commands:"));
    writeLine(out, QStringLiteral("  analyze --source <image|\\\\.\\PhysicalDriveN> --case-dir <directory> [--candidate-paths <both|signature|structure>]"));
    writeLine(out, QStringLiteral("  summary --case-dir <directory>"));
    writeLine(out, QStringLiteral("  list --case-dir <directory> --db <partition|bootice|fbinst|benchmark> [--table <name>]"));
    writeLine(out, QStringLiteral("  extract-fbinst --source <image> --case-dir <directory> --output <directory> (--id <row-id>|--all)"));
    writeLine(out, QStringLiteral("  extract-bootice --source <image> --case-dir <directory> --output <directory> --id <row-id>"));
    writeLine(out, QStringLiteral("  extract-bootice-volume --source <image> --case-dir <directory> --output <raw-dd-file>"));
    writeLine(out, QStringLiteral("  dump-unallocated --source <image|\\\\.\\PhysicalDriveN> --output <directory>"));
    writeLine(out, QStringLiteral("  carve-fbinst --source <image> --case-dir <directory>"));
    writeLine(out, QStringLiteral("  carve-bootice --source <image> --case-dir <directory>"));
    writeLine(out, QStringLiteral("All evidence reads are read-only. Physical-drive analysis requires an elevated console."));
}

struct LbaRange
{
    quint64 start = 0;
    quint64 end = 0;
};

bool dumpMbrUnallocated(const QString &sourcePath, const QString &outputDirectory, QString *errorMessage)
{
    std::unique_ptr<ImageReader> reader = ImageReader::create(sourcePath);
    if (!reader || !reader->open(errorMessage)) return false;

    const quint64 mediaSectors = reader->size() / SectorSize;
    QString readError;
    const QByteArray mbr = reader->read(0, SectorSize, &readError);
    if (mediaSectors <= 1 || mbr.size() != SectorSize) {
        *errorMessage = readError.isEmpty() ? QStringLiteral("The evidence image does not contain a readable MBR.") : readError;
        return false;
    }

    QVector<LbaRange> allocated;
    for (int slot = 0; slot < 4; ++slot) {
        const int offset = 446 + slot * 16;
        const quint64 start = readLe32(mbr, offset + 8);
        const quint64 count = readLe32(mbr, offset + 12);
        if (count == 0) continue;
        if (start == 0 || start >= mediaSectors || count > mediaSectors - start) {
            *errorMessage = QStringLiteral("MBR partition entry %1 has an invalid LBA range.").arg(slot + 1);
            return false;
        }
        allocated.append({start, start + count});
    }
    std::sort(allocated.begin(), allocated.end(), [](const LbaRange &left, const LbaRange &right) { return left.start < right.start; });

    QVector<LbaRange> merged;
    for (const LbaRange &range : allocated) {
        if (merged.isEmpty() || range.start > merged.last().end) merged.append(range);
        else merged.last().end = qMax(merged.last().end, range.end);
    }
    QVector<LbaRange> unallocated;
    quint64 cursor = 1; // Sector 0 is the MBR and is never part of an unallocated dump.
    for (const LbaRange &range : merged) {
        if (cursor < range.start) unallocated.append({cursor, range.start});
        cursor = qMax(cursor, range.end);
    }
    if (cursor < mediaSectors) unallocated.append({cursor, mediaSectors});
    if (unallocated.isEmpty()) {
        *errorMessage = QStringLiteral("No MBR-unallocated sectors exist in the evidence image.");
        return false;
    }

    QFile manifest(QDir(outputDirectory).filePath(QStringLiteral("mbr_unallocated_ranges.tsv")));
    if (!manifest.open(QIODevice::WriteOnly | QIODevice::Text)) {
        *errorMessage = manifest.errorString();
        return false;
    }
    QTextStream manifestStream(&manifest);
    manifestStream << "File\tStart_LBA\tSector_Count\tByte_Count\n";
    constexpr quint64 chunkSize = 16ULL * 1024ULL * 1024ULL;
    for (int index = 0; index < unallocated.size(); ++index) {
        const LbaRange range = unallocated.at(index);
        const quint64 sectors = range.end - range.start;
        const QString name = QStringLiteral("unallocated_%1_start_lba_%2_sectors_%3.dd")
            .arg(index + 1, 3, 10, QLatin1Char('0')).arg(range.start).arg(sectors);
        QFile output(QDir(outputDirectory).filePath(name));
        if (!output.open(QIODevice::WriteOnly)) { *errorMessage = output.errorString(); return false; }
        for (quint64 offset = 0; offset < sectors * SectorSize; offset += chunkSize) {
            const quint64 requested = qMin(chunkSize, sectors * SectorSize - offset);
            const QByteArray data = reader->read(range.start * SectorSize + offset, requested, &readError);
            if (quint64(data.size()) != requested || output.write(data) != data.size()) {
                output.close(); output.remove();
                *errorMessage = readError.isEmpty() ? output.errorString() : readError;
                return false;
            }
        }
        if (!output.flush()) { *errorMessage = output.errorString(); return false; }
        manifestStream << name << '\t' << range.start << '\t' << sectors << '\t' << sectors * SectorSize << '\n';
    }
    return true;
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("FBBForensicsCLI"));
    app.setApplicationVersion(QStringLiteral("1.0.0"));
    QTextStream out(stdout), err(stderr);

    const int exitCode = [&]() -> int {

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Read-only FbinstTool and Bootice forensic analysis CLI."));
    const QCommandLineOption helpOption = parser.addHelpOption();
    const QCommandLineOption versionOption = parser.addVersionOption();
    QCommandLineOption sourceOption(QStringList{QStringLiteral("s"), QStringLiteral("source")}, QStringLiteral("Evidence image or physical drive."), QStringLiteral("source"));
    QCommandLineOption caseOption(QStringList{QStringLiteral("c"), QStringLiteral("case-dir")}, QStringLiteral("Directory containing case SQLite databases."), QStringLiteral("directory"));
    QCommandLineOption outputOption(QStringList{QStringLiteral("o"), QStringLiteral("output")}, QStringLiteral("Directory for extracted or carved files."), QStringLiteral("directory"));
    QCommandLineOption dbOption(QStringList{QStringLiteral("db")}, QStringLiteral("Database key."), QStringLiteral("key"));
    QCommandLineOption tableOption(QStringList{QStringLiteral("table")}, QStringLiteral("Table name for list."), QStringLiteral("table"));
    QCommandLineOption idOption(QStringList{QStringLiteral("id")}, QStringLiteral("SQLite row ID for extraction; shown as Row_Id by list."), QStringLiteral("id"));
    QCommandLineOption allOption(QStringList{QStringLiteral("all")}, QStringLiteral("Extract every eligible Fbinst file."));
    QCommandLineOption candidatePathsOption(QStringList{QStringLiteral("candidate-paths")}, QStringLiteral("analyze only: hidden-area candidate generation path (both, signature, or structure; default both)."), QStringLiteral("mode"), QStringLiteral("both"));
    parser.addOptions({sourceOption, caseOption, outputOption, dbOption, tableOption, idOption, allOption, candidatePathsOption});
    parser.addPositionalArgument(QStringLiteral("command"), QStringLiteral("Command to execute."));
    if (!parser.parse(app.arguments())) {
        writeLine(err, parser.errorText());
        printUsage(err);
        return 1;
    }
    if (parser.isSet(helpOption)) {
        writeLine(out, parser.helpText());
        return 0;
    }
    if (parser.isSet(versionOption)) {
        writeLine(out, app.applicationVersion());
        return 0;
    }
    const QStringList positional = parser.positionalArguments();
    if (positional.isEmpty() || positional.first() == QStringLiteral("help")) { printUsage(out); return positional.isEmpty() ? 1 : 0; }
    const QString command = positional.first().toLower();
    const QString caseArgument = parser.value(caseOption).trimmed();
    const QString outputArgument = parser.value(outputOption).trimmed();
    const QString caseDir = caseArgument.isEmpty() ? QString() : QFileInfo(caseArgument).absoluteFilePath();
    const QString source = parser.value(sourceOption).trimmed();

    if (command == QStringLiteral("analyze")) {
        const QString candidatePathsValue = parser.value(candidatePathsOption).trimmed().toLower();
        ShowcaseAnalyzer::CandidatePaths candidatePaths = ShowcaseAnalyzer::CandidatePaths::Both;
        if (candidatePathsValue == QStringLiteral("both")) candidatePaths = ShowcaseAnalyzer::CandidatePaths::Both;
        else if (candidatePathsValue == QStringLiteral("signature")) candidatePaths = ShowcaseAnalyzer::CandidatePaths::SignatureOnly;
        else if (candidatePathsValue == QStringLiteral("structure")) candidatePaths = ShowcaseAnalyzer::CandidatePaths::StructureOnly;
        else { writeLine(err, QStringLiteral("--candidate-paths must be both, signature, or structure.")); return 2; }
        if (source.isEmpty() || caseDir.isEmpty() || !QDir().mkpath(caseDir)) { writeLine(err, QStringLiteral("analyze requires --source and --case-dir.")); return 2; }
        QString effectiveSource = source;
        if (isPhysicalDrivePath(source)) {
            if (!RawDevice::isUserAdmin()) { writeLine(err, QStringLiteral("Physical-drive analysis requires an elevated console.")); return 3; }
            effectiveSource = RawDevice::normalizePhysicalDrive(source);
        } else if (!QFileInfo::exists(source)) { writeLine(err, QStringLiteral("Evidence source does not exist: %1").arg(source)); return 3; }

        const QString partitionPath = databasePath(caseDir, QStringLiteral("partition"));
        const QString booticePath = databasePath(caseDir, QStringLiteral("bootice"));
        const QString fbinstPath = databasePath(caseDir, QStringLiteral("fbinst"));
        BenchmarkRecorder benchmark(QDir(caseDir).filePath(QStringLiteral("benchmark.db")));
        benchmark.beginRun({QStringLiteral("CLI Full Evidence Analysis"), effectiveSource, QStringLiteral("Auto"), QStringLiteral("Detection"), QStringLiteral("Read-only CLI analysis.")});
        const QString prefix = QStringLiteral("cli_analyze_%1").arg(QCoreApplication::applicationPid());
        QString errorMessage;
        QSqlDatabase partition = openDatabase(partitionPath, prefix + QStringLiteral("_partition"), &errorMessage);
        QSqlDatabase bootice = openDatabase(booticePath, prefix + QStringLiteral("_bootice"), &errorMessage);
        QSqlDatabase fbinst = openDatabase(fbinstPath, prefix + QStringLiteral("_fbinst"), &errorMessage);
        if (!partition.isOpen() || !bootice.isOpen() || !fbinst.isOpen()) { writeLine(err, QStringLiteral("Unable to open case databases: %1").arg(errorMessage)); benchmark.finishRun(QStringLiteral("Failed"), errorMessage); return 4; }
        ShowcaseAnalyzer analyzer(effectiveSource);
        analyzer.setCandidatePaths(candidatePaths);
        analyzer.setProgressCallback([&out, &benchmark](int value, const QString &message) { benchmark.sample(QStringLiteral("Analysis"), value, message); writeLine(out, QStringLiteral("[%1%] %2").arg(value).arg(message)); });
        const bool ok = analyzer.analyze(partition, bootice, fbinst, &errorMessage);
        if (!ok) { benchmark.finishRun(QStringLiteral("Failed"), errorMessage); writeLine(err, QStringLiteral("Analysis failed: %1").arg(errorMessage)); return 5; }
        QString verification = QStringLiteral("Completed");
        QSqlQuery query(partition); query.prepare(QStringLiteral("SELECT Summary_Value FROM AnalysisSummary WHERE Summary_Key='verification_status'"));
        if (query.exec() && query.next()) verification = query.value(0).toString();
        benchmark.finishRun(verification.compare(QStringLiteral("Failed"), Qt::CaseInsensitive) == 0 ? QStringLiteral("VerificationFailed") : QStringLiteral("Completed"), QStringLiteral("CLI analysis complete."));
        writeLine(out, QStringLiteral("Analysis complete. verification_status=%1").arg(verification));
        writeLine(out, QStringLiteral("partition.db=%1").arg(partitionPath));
        writeLine(out, QStringLiteral("bootice.db=%1").arg(booticePath));
        writeLine(out, QStringLiteral("fbinsttool.db=%1").arg(fbinstPath));
        return 0;
    }

    if (command == QStringLiteral("dump-unallocated")) {
        const QString outputDir = outputArgument.isEmpty() ? QString() : QFileInfo(outputArgument).absoluteFilePath();
        if (source.isEmpty() || outputDir.isEmpty() || !QDir().mkpath(outputDir)) {
            writeLine(err, QStringLiteral("dump-unallocated requires --source and --output.")); return 2;
        }
        QString effectiveSource = source;
        if (isPhysicalDrivePath(source)) {
            if (!RawDevice::isUserAdmin()) { writeLine(err, QStringLiteral("Physical-drive dumping requires an elevated console.")); return 3; }
            effectiveSource = RawDevice::normalizePhysicalDrive(source);
        } else if (!QFileInfo::exists(source)) { writeLine(err, QStringLiteral("Evidence source does not exist: %1").arg(source)); return 3; }
        QString errorMessage;
        if (!dumpMbrUnallocated(effectiveSource, outputDir, &errorMessage)) {
            writeLine(err, QStringLiteral("MBR-unallocated dump failed: %1").arg(errorMessage)); return 4;
        }
        writeLine(out, QStringLiteral("MBR-unallocated dump complete: %1").arg(outputDir));
        return 0;
    }

    if (caseDir.isEmpty() || !QDir(caseDir).exists()) { writeLine(err, QStringLiteral("A valid --case-dir is required.")); return 2; }
    if (command == QStringLiteral("summary")) {
        QString errorMessage; const QString connection = QStringLiteral("cli_summary");
        QSqlDatabase db = openDatabase(databasePath(caseDir, QStringLiteral("partition")), connection, &errorMessage);
        if (!db.isOpen()) { writeLine(err, errorMessage); return 3; }
        QSqlQuery query(db);
        if (!query.exec(QStringLiteral("SELECT Summary_Key, Summary_Value FROM AnalysisSummary ORDER BY Summary_Key"))) { writeLine(err, query.lastError().text()); return 4; }
        while (query.next()) writeLine(out, QStringLiteral("%1=%2").arg(query.value(0).toString(), query.value(1).toString()));
        return 0;
    }

    if (command == QStringLiteral("list")) {
        const QString dbKey = parser.value(dbOption).toLower(); const QString path = databasePath(caseDir, dbKey);
        if (path.isEmpty()) { writeLine(err, QStringLiteral("--db must be partition, bootice, fbinst, or benchmark.")); return 2; }
        QString errorMessage; QSqlDatabase db = openDatabase(path, QStringLiteral("cli_list_%1").arg(dbKey), &errorMessage);
        if (!db.isOpen()) { writeLine(err, errorMessage); return 3; }
        const QString table = parser.value(tableOption);
        if (table.isEmpty()) { for (const QString &name : db.tables()) writeLine(out, name); return 0; }
        if (!db.tables().contains(table)) { writeLine(err, QStringLiteral("Unknown table: %1").arg(table)); return 4; }
        QSqlQuery query(db); if (!query.exec(QStringLiteral("SELECT rowid AS Row_Id, * FROM \"%1\"").arg(table))) { writeLine(err, query.lastError().text()); return 5; }
        const QSqlRecord schema = query.record(); QStringList headers;
        for (int index = 0; index < schema.count(); ++index) headers << schema.fieldName(index);
        writeLine(out, headers.join('\t'));
        while (query.next()) { QStringList values; for (int index = 0; index < schema.count(); ++index) values << query.value(index).toString().replace('\t', ' '); writeLine(out, values.join('\t')); }
        return 0;
    }

    if (command == QStringLiteral("extract-fbinst")) {
        const QString outputDir = outputArgument.isEmpty() ? QString() : QFileInfo(outputArgument).absoluteFilePath();
        if (source.isEmpty() || outputDir.isEmpty() || !QDir().mkpath(outputDir) || (!parser.isSet(idOption) && !parser.isSet(allOption))) { writeLine(err, QStringLiteral("extract-fbinst requires --source, --output, and --id or --all.")); return 2; }
        QString errorMessage; QSqlDatabase db = openDatabase(databasePath(caseDir, QStringLiteral("fbinst")), QStringLiteral("cli_extract_fbinst"), &errorMessage);
        if (!db.isOpen()) { writeLine(err, errorMessage); return 3; }
        QSqlQuery query(db);
        if (parser.isSet(allOption)) query.prepare(QStringLiteral("SELECT * FROM Fbinst_List WHERE File_Names<>'' AND File_Size<>0 ORDER BY rowid"));
        else { query.prepare(QStringLiteral("SELECT * FROM Fbinst_List WHERE rowid=?")); query.addBindValue(parser.value(idOption).toLongLong()); }
        if (!query.exec()) { writeLine(err, query.lastError().text()); return 4; }
        std::unique_ptr<ImageReader> reader = ImageReader::create(source);
        if (!reader || !reader->open(&errorMessage)) { writeLine(err, QStringLiteral("Unable to open evidence: %1").arg(errorMessage)); return 5; }
        int success = 0, failed = 0;
        while (query.next()) {
            const QSqlRecord record = query.record(); const QString name = record.value(QStringLiteral("File_Names")).toString();
            if (name.isEmpty() || parseInteger(record.value(QStringLiteral("File_Size"))) == 0) continue;
            const QString path = uniquePath(outputDir, name);
            if (extractFbinstFile(record, reader.get(), path, &errorMessage)) { ++success; writeLine(out, QStringLiteral("Extracted: %1 -> %2").arg(name, path)); }
            else { ++failed; writeLine(err, QStringLiteral("Failed: %1: %2").arg(name, errorMessage)); }
        }
        writeLine(out, QStringLiteral("Fbinst extraction complete. success=%1 failed=%2").arg(success).arg(failed));
        return failed == 0 ? 0 : 6;
    }

    if (command == QStringLiteral("extract-bootice")) {
        const QString outputDir = outputArgument.isEmpty() ? QString() : QFileInfo(outputArgument).absoluteFilePath();
        if (source.isEmpty() || outputDir.isEmpty() || !parser.isSet(idOption) || !QDir().mkpath(outputDir)) { writeLine(err, QStringLiteral("extract-bootice requires --source, --output, and --id.")); return 2; }
        QString errorMessage; QSqlDatabase db = openDatabase(databasePath(caseDir, QStringLiteral("bootice")), QStringLiteral("cli_extract_bootice"), &errorMessage);
        if (!db.isOpen()) { writeLine(err, errorMessage); return 3; }
        QSqlQuery entry(db); entry.prepare(QStringLiteral("SELECT Name, Type FROM Bootice_List WHERE rowid=?")); entry.addBindValue(parser.value(idOption).toLongLong());
        if (!entry.exec() || !entry.next() || entry.value(1).toString() != QStringLiteral("FILE")) { writeLine(err, QStringLiteral("--id must identify a Bootice_List FILE row.")); return 4; }
        QSqlQuery metadata(db); if (!metadata.exec(QStringLiteral("SELECT Start_LBA_Address FROM Bootice LIMIT 1")) || !metadata.next()) { writeLine(err, QStringLiteral("Bootice metadata is unavailable.")); return 5; }
        const QString name = entry.value(0).toString(); const QString path = uniquePath(outputDir, name);
        if (!extractBooticeFile(source, parseInteger(metadata.value(0)), name, path, &errorMessage)) { writeLine(err, QStringLiteral("Extraction failed: %1").arg(errorMessage)); return 6; }
        writeLine(out, QStringLiteral("Extracted: %1 -> %2").arg(name, path)); return 0;
    }

    if (command == QStringLiteral("extract-bootice-volume")) {
        const QString outputPath = outputArgument.isEmpty() ? QString() : QFileInfo(outputArgument).absoluteFilePath();
        if (source.isEmpty() || outputPath.isEmpty() || !QDir().mkpath(QFileInfo(outputPath).absolutePath())) {
            writeLine(err, QStringLiteral("extract-bootice-volume requires --source and --output.")); return 2;
        }
        QString errorMessage;
        quint64 startLba = 0;
        quint64 sectorCount = 0;
        const QString booticeDbPath = databasePath(caseDir, QStringLiteral("bootice"));
        if (QFileInfo::exists(booticeDbPath)) {
            QSqlDatabase db = openDatabase(booticeDbPath, QStringLiteral("cli_extract_bootice_volume"), &errorMessage);
            QSqlQuery metadata(db);
            if (db.isOpen() && metadata.exec(QStringLiteral("SELECT Start_LBA_Address, Total_Sector_Count FROM Bootice LIMIT 1")) && metadata.next()) {
                startLba = parseInteger(metadata.value(0));
                sectorCount = parseInteger(metadata.value(1));
            }
        }
        if (startLba == 0 || sectorCount == 0) {
            if (!locateBooticeVolume(source, &startLba, &sectorCount, &errorMessage)) {
                writeLine(err, QStringLiteral("Bootice volume metadata is unavailable: %1").arg(errorMessage)); return 4;
            }
        }
        if (!extractBooticeVolume(source, startLba, sectorCount, outputPath, &errorMessage)) {
            writeLine(err, QStringLiteral("Bootice volume extraction failed: %1").arg(errorMessage)); return 5;
        }
        writeLine(out, QStringLiteral("Extracted Bootice volume: start_lba=%1 sectors=%2 -> %3").arg(startLba).arg(sectorCount).arg(outputPath));
        return 0;
    }

    if (command == QStringLiteral("carve-fbinst") || command == QStringLiteral("carve-bootice")) {
        if (source.isEmpty()) { writeLine(err, QStringLiteral("Carving requires --source.")); return 2; }
        auto cancelled = std::make_shared<std::atomic_bool>(false);
        const bool fbinst = command == QStringLiteral("carve-fbinst");
        const auto progress = [&out](int value, const QString &message) { writeLine(out, QStringLiteral("[%1%] %2").arg(value).arg(message)); };
        const auto log = [&out](const QString &message) { writeLine(out, message); };
        if (fbinst) {
            FbinstCarvingWorker worker({source, databasePath(caseDir, QStringLiteral("fbinst")), QDir(caseDir).filePath(QStringLiteral("benchmark.db")), caseDir, cancelled});
            const auto result = worker.run(progress, log); writeLine(out, result.message); return result.ok ? 0 : 5;
        }
        BooticeCarvingWorker worker({source, databasePath(caseDir, QStringLiteral("bootice")), QDir(caseDir).filePath(QStringLiteral("benchmark.db")), caseDir, cancelled});
        const auto result = worker.run(progress, log); writeLine(out, result.message); return result.ok ? 0 : 5;
    }

    writeLine(err, QStringLiteral("Unknown command: %1").arg(command));
    printUsage(err);
    return 1;
    }();

    out.flush();
    err.flush();
#ifdef _DEBUG
    // The current /MTd libtsk dependency keeps Qt console-process teardown waiting.
    // Command-local files and database handles have already been released above.
    ::ExitProcess(static_cast<UINT>(exitCode));
#endif
    return exitCode;
}
