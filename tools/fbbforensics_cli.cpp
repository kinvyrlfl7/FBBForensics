#include "booticecarvingworker.h"
#include "fbinstcarvingworker.h"
#include "imagereader.h"
#include "showcaseanalyzer.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QTextStream>

#include <atomic>
#include <memory>

namespace
{
bool openDatabase(QSqlDatabase *database, const QString &connectionName, const QString &path, QTextStream *error)
{
    *database = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName);
    database->setDatabaseName(path);
    if (database->open()) {
        return true;
    }
    *error << "Unable to open " << path << ": " << database->lastError().text() << '\n';
    return false;
}

void closeDatabase(QSqlDatabase *database, const QString &connectionName)
{
    if (database->isValid() && database->isOpen()) {
        database->close();
    }
    *database = QSqlDatabase();
    QSqlDatabase::removeDatabase(connectionName);
}

QString summaryValue(QSqlDatabase &database, const QString &key)
{
    QSqlQuery query(database);
    query.prepare(QStringLiteral("SELECT Summary_Value FROM AnalysisSummary WHERE Summary_Key=?"));
    query.addBindValue(key);
    return query.exec() && query.next() ? query.value(0).toString() : QString();
}

qint64 rowCount(QSqlDatabase &database, const QString &table)
{
    QSqlQuery query(database);
    return query.exec(QStringLiteral("SELECT COUNT(*) FROM %1").arg(table)) && query.next()
        ? query.value(0).toLongLong()
        : -1;
}

quint64 parseFormattedInteger(QString value)
{
    value = value.trimmed();
    const int annotation = value.indexOf(QLatin1Char(' '));
    const int parenthesis = value.indexOf(QLatin1Char('('));
    if (annotation >= 0) {
        value.truncate(annotation);
    }
    if (parenthesis >= 0) {
        value.truncate(parenthesis);
    }
    bool ok = false;
    const int base = value.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? 16 : 10;
    if (base == 16) {
        value.remove(0, 2);
    }
    const quint64 result = value.toULongLong(&ok, base);
    return ok ? result : 0;
}

QString safeOutputName(QString name)
{
    name = QFileInfo(name).fileName();
    for (QChar &character : name) {
        if (QStringLiteral("<>:\"/\\|?*").contains(character)) {
            character = QLatin1Char('_');
        }
    }
    return name.isEmpty() || name == QStringLiteral(".") || name == QStringLiteral("..")
        ? QStringLiteral("fbinst_file")
        : name;
}

QString uniqueOutputPath(const QString &directory, const QString &entryName)
{
    const QFileInfo inputInfo(safeOutputName(entryName));
    const QString suffix = inputInfo.completeSuffix();
    const QString base = inputInfo.completeBaseName().isEmpty()
        ? QStringLiteral("fbinst_file")
        : inputInfo.completeBaseName();
    const QString suffixPart = suffix.isEmpty() ? QString() : QStringLiteral(".%1").arg(suffix);
    QString path = QDir(directory).filePath(base + suffixPart);
    for (int index = 1; QFileInfo::exists(path); ++index) {
        path = QDir(directory).filePath(QStringLiteral("%1_%2%3").arg(base).arg(index, 3, 10, QLatin1Char('0')).arg(suffixPart));
    }
    return path;
}

bool extractFbinstRecord(const QSqlRecord &record, ImageReader &reader, const QString &outputPath, QString *errorMessage)
{
    const QString areaType = record.value(QStringLiteral("Type_Of_DataArea")).toString();
    const quint64 startSector = parseFormattedInteger(record.value(QStringLiteral("File_Start_Sector")).toString());
    const quint64 fileSize = parseFormattedInteger(record.value(QStringLiteral("File_Size")).toString());
    if (fileSize == 0 || (areaType != QStringLiteral("Primary") && areaType != QStringLiteral("Extended"))) {
        if (errorMessage) *errorMessage = QStringLiteral("Invalid Fbinst file-list record.");
        return false;
    }

    QFile output(outputPath);
    if (!output.open(QIODevice::WriteOnly)) {
        if (errorMessage) *errorMessage = QStringLiteral("Unable to create %1: %2").arg(outputPath, output.errorString());
        return false;
    }
    auto fail = [&](const QString &message) {
        output.close();
        output.remove();
        if (errorMessage) *errorMessage = message;
        return false;
    };

    quint64 remaining = fileSize;
    quint64 offset = startSector * ShowcaseAnalyzer::SectorSize;
    while (remaining > 0) {
        const quint64 readSize = areaType == QStringLiteral("Primary")
            ? ShowcaseAnalyzer::SectorSize
            : qMin<quint64>(remaining, 1024ULL * 1024ULL);
        QString readError;
        const QByteArray data = reader.read(offset, readSize, &readError);
        if (quint64(data.size()) != readSize) {
            return fail(readError.isEmpty() ? QStringLiteral("Unable to read Fbinst source data.") : readError);
        }
        const qint64 writeSize = qint64(qMin<quint64>(remaining,
            areaType == QStringLiteral("Primary") ? 510 : readSize));
        if (output.write(data.constData(), writeSize) != writeSize) {
            return fail(QStringLiteral("Unable to write extracted data."));
        }
        remaining -= quint64(writeSize);
        offset += readSize;
    }
    output.close();
    return true;
}

struct ExtractionResult
{
    int attempted = 0;
    int succeeded = 0;
    quint64 bytesWritten = 0;
    QStringList failures;
};

ExtractionResult extractAllFbinstFiles(QSqlDatabase &database, const QString &sourcePath, const QString &outputDirectory)
{
    ExtractionResult result;
    QSqlQuery query(database);
    if (!query.exec(QStringLiteral("SELECT File_Names, Type_Of_DataArea, File_Start_Sector, File_Size FROM Fbinst_List ORDER BY rowid"))) {
        result.failures << query.lastError().text();
        return result;
    }
    std::unique_ptr<ImageReader> reader = ImageReader::create(sourcePath);
    QString readerError;
    if (!reader || !reader->open(&readerError)) {
        result.failures << (readerError.isEmpty() ? QStringLiteral("Unable to open evidence image for extraction.") : readerError);
        return result;
    }

    const QString extractionDirectory = QDir(outputDirectory).filePath(QStringLiteral("extracted/fbinst"));
    if (!QDir().mkpath(extractionDirectory)) {
        result.failures << QStringLiteral("Unable to create extraction directory: %1").arg(extractionDirectory);
        reader->close();
        return result;
    }
    while (query.next()) {
        const QSqlRecord record = query.record();
        const QString name = record.value(QStringLiteral("File_Names")).toString();
        ++result.attempted;
        const QString outputPath = uniqueOutputPath(extractionDirectory, name);
        QString extractionError;
        if (!extractFbinstRecord(record, *reader, outputPath, &extractionError)) {
            result.failures << QStringLiteral("%1: %2").arg(name, extractionError);
            continue;
        }
        ++result.succeeded;
        result.bytesWritten += quint64(QFileInfo(outputPath).size());
    }
    reader->close();
    return result;
}

struct CarvingResult
{
    bool ok = false;
    int rangeCount = 0;
    int recoveredCount = 0;
    QString message;
};

CarvingResult carveEvidence(const QString &sourcePath, const QString &booticePath, const QString &fbinstPath,
                            const QString &benchmarkPath, const QString &outputDirectory, bool isFbinst, QTextStream *output)
{
    const auto cancelled = std::make_shared<std::atomic_bool>(false);
    CarvingResult result;
    if (isFbinst) {
        FbinstCarvingWorker worker({sourcePath, fbinstPath, benchmarkPath, outputDirectory, cancelled});
        const auto workerResult = worker.run(
            [output](int value, const QString &message) { *output << "CARVE_PROGRESS " << value << ' ' << message << '\n'; output->flush(); },
            [output](const QString &message) { *output << "CARVE_LOG " << message << '\n'; output->flush(); });
        result = {workerResult.ok, workerResult.rangeCount, workerResult.recoveredCount, workerResult.message};
    } else {
        BooticeCarvingWorker worker({sourcePath, booticePath, benchmarkPath, outputDirectory, cancelled});
        const auto workerResult = worker.run(
            [output](int value, const QString &message) { *output << "CARVE_PROGRESS " << value << ' ' << message << '\n'; output->flush(); },
            [output](const QString &message) { *output << "CARVE_LOG " << message << '\n'; output->flush(); });
        result = {workerResult.ok, workerResult.rangeCount, workerResult.recoveredCount, workerResult.message};
    }
    return result;
}
}

int main(int argc, char *argv[])
{
    QCoreApplication application(argc, argv);
    application.setApplicationName(QStringLiteral("FBBForensics CLI"));

    QTextStream output(stdout);
    QTextStream error(stderr);
    const QStringList arguments = application.arguments();
    bool fullMode = false;
    bool extractAll = false;
    bool carve = false;
    int argumentIndex = 1;
    while (argumentIndex < arguments.size() - 2) {
        const QString option = arguments.value(argumentIndex++);
        if (option == QStringLiteral("--full")) fullMode = true;
        else if (option == QStringLiteral("--metadata-only")) fullMode = false;
        else if (option == QStringLiteral("--extract-all")) extractAll = true;
        else if (option == QStringLiteral("--carve")) carve = true;
        else if (option == QStringLiteral("--test-all")) { extractAll = true; carve = true; }
        else {
            error << "Unknown option: " << option << '\n';
            return 64;
        }
    }
    if (arguments.size() != argumentIndex + 2) {
        error << "Usage: fbbforensics_cli [--metadata-only|--full] [--extract-all] [--carve|--test-all] <source-image> <output-directory>\n";
        return 64;
    }

    const QString sourcePath = QFileInfo(arguments.at(argumentIndex)).absoluteFilePath();
    const QString outputDirectory = QFileInfo(arguments.at(argumentIndex + 1)).absoluteFilePath();
    if (!QFileInfo::exists(sourcePath)) {
        error << "Source image does not exist: " << sourcePath << '\n';
        return 66;
    }
    if (!QDir().mkpath(outputDirectory)) {
        error << "Unable to create output directory: " << outputDirectory << '\n';
        return 73;
    }

    const QString temporaryDirectory = QDir(outputDirectory).filePath(QStringLiteral("fbbforensics_temp"));
    if (!QDir().mkpath(temporaryDirectory)) {
        error << "Unable to create temporary workspace: " << temporaryDirectory << '\n';
        return 73;
    }
    application.setProperty("FBBForensicsTempDirectory", temporaryDirectory);

    const QString connectionPrefix = QStringLiteral("fbb-cli-%1-").arg(QCoreApplication::applicationPid());
    const QString partitionConnection = connectionPrefix + QStringLiteral("partition");
    const QString booticeConnection = connectionPrefix + QStringLiteral("bootice");
    const QString fbinstConnection = connectionPrefix + QStringLiteral("fbinst");
    QSqlDatabase partitionDb;
    QSqlDatabase booticeDb;
    QSqlDatabase fbinstDb;
    const auto cleanup = [&]() {
        closeDatabase(&partitionDb, partitionConnection);
        closeDatabase(&booticeDb, booticeConnection);
        closeDatabase(&fbinstDb, fbinstConnection);
    };

    if (!openDatabase(&partitionDb, partitionConnection, QDir(outputDirectory).filePath(QStringLiteral("partition.db")), &error)
        || !openDatabase(&booticeDb, booticeConnection, QDir(outputDirectory).filePath(QStringLiteral("bootice.db")), &error)
        || !openDatabase(&fbinstDb, fbinstConnection, QDir(outputDirectory).filePath(QStringLiteral("fbinsttool.db")), &error)) {
        cleanup();
        return 74;
    }

    output << "ANALYZE source=" << sourcePath << " mode=" << (fullMode ? "full" : "metadata-only") << '\n';
    output.flush();
    ShowcaseAnalyzer analyzer(sourcePath, fullMode);
    analyzer.setProgressCallback([&output](int percent, const QString &message) {
        output << "PROGRESS " << percent << ' ' << message << '\n';
        output.flush();
    });
    QString analysisError;
    const bool ok = analyzer.analyze(partitionDb, booticeDb, fbinstDb, &analysisError);
    if (!ok) {
        error << "ANALYSIS_FAILED " << analysisError << '\n';
        cleanup();
        return 65;
    }

    output << "RESULT verification=" << summaryValue(partitionDb, QStringLiteral("verification_status"))
           << " hidden_type=" << summaryValue(partitionDb, QStringLiteral("hidden_boot_type"))
           << " partitions=" << rowCount(partitionDb, QStringLiteral("Partitions"))
           << " bootice_files=" << rowCount(booticeDb, QStringLiteral("Bootice_List"))
           << " bootice_deleted=" << rowCount(booticeDb, QStringLiteral("Bootice_Deleted_Files"))
           << " fbinst_files=" << rowCount(fbinstDb, QStringLiteral("Fbinst_List"))
           << " fbinst_remaining=" << rowCount(fbinstDb, QStringLiteral("Fbinst_Remaining_Sectors"))
           << '\n';
    output.flush();

    bool completed = true;
    const bool isFbinst = rowCount(fbinstDb, QStringLiteral("Fbinst")) > 0;
    const bool isBootice = rowCount(booticeDb, QStringLiteral("Bootice")) > 0;
    if (extractAll) {
        if (isFbinst) {
            const ExtractionResult extraction = extractAllFbinstFiles(fbinstDb, sourcePath, outputDirectory);
            output << "EXTRACTION attempted=" << extraction.attempted
                   << " succeeded=" << extraction.succeeded
                   << " failed=" << extraction.failures.size()
                   << " bytes_written=" << extraction.bytesWritten << '\n';
            for (const QString &failure : extraction.failures) error << "EXTRACTION_FAILED " << failure << '\n';
            completed = completed && extraction.failures.isEmpty() && extraction.attempted > 0;
        } else {
            output << "EXTRACTION skipped=no-fbinst-file-list\n";
        }
    }

    const QString booticePath = QDir(outputDirectory).filePath(QStringLiteral("bootice.db"));
    const QString fbinstPath = QDir(outputDirectory).filePath(QStringLiteral("fbinsttool.db"));
    const QString benchmarkPath = QDir(outputDirectory).filePath(QStringLiteral("benchmark.db"));
    cleanup();

    if (carve) {
        if (!isFbinst && !isBootice) {
            error << "CARVE_FAILED No supported Bootice or Fbinst structure was detected.\n";
            completed = false;
        } else {
            const CarvingResult carving = carveEvidence(sourcePath, booticePath, fbinstPath, benchmarkPath,
                                                        outputDirectory, isFbinst, &output);
            output << "CARVING type=" << (isFbinst ? "fbinst" : "bootice")
                   << " ranges=" << carving.rangeCount
                   << " recovered=" << carving.recoveredCount
                   << " status=" << (carving.ok ? "ok" : "failed") << '\n';
            if (!carving.ok) error << "CARVE_FAILED " << carving.message << '\n';
            completed = completed && carving.ok;
        }
    }
    return completed ? 0 : 70;
}
