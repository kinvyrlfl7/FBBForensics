#include "showcaseanalyzer.h"

#include <QDir>
#include <QFileInfo>
#include <QMap>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryFile>
#include <QVariantList>
#include <tsk/libtsk.h>

#include <algorithm>
#include <limits>

namespace
{
constexpr quint32 MinimumSignatureRunSectors = 32;
constexpr quint32 RepeatedSignatureCoverageSectors = 64;
constexpr quint32 MaxRecoverableSignatureLeadGapSectors = 31;
constexpr quint64 BooticeFirstMetadataGroupStart = 96;
constexpr quint64 BooticeMarkerSector = 99;
constexpr quint64 BooticeSecondMetadataGroupStart = 249;
constexpr quint64 BooticeMetadataGroupSectors = 3;
constexpr quint64 BooticeVbrWindowStart = 0x3F;
constexpr quint64 BooticeVbrWindowEnd = 0x5F;
constexpr int BooticePartitionEntryOffset = 0x1EE;
constexpr int BooticePartitionEntrySize = 16;
constexpr int MbrPartitionEntryOffset = 0x1BE;
// Fbinst's default file-list size (sectors), used only by the A5-class Sub-MBR recovery.
constexpr quint16 FbinstDefaultListSize = 0x380;

bool execQuery(QSqlQuery &query, QString *errorMessage)
{
    if (query.exec()) {
        return true;
    }

    if (errorMessage) {
        *errorMessage = query.lastError().text();
    }
    return false;
}

bool execSql(QSqlDatabase &database, const QString &sql, QString *errorMessage)
{
    QSqlQuery query(database);
    if (query.exec(sql)) {
        return true;
    }

    if (errorMessage) {
        *errorMessage = query.lastError().text();
    }
    return false;
}

QString formatSignatureBytes(const QByteArray &bytes)
{
    if (bytes.isEmpty()) {
        return QString();
    }

    bool printable = true;
    for (const char ch : bytes) {
        const uchar value = static_cast<uchar>(ch);
        if (value < 0x20 || value > 0x7E) {
            printable = false;
            break;
        }
    }

    if (printable) {
        return QString::fromLatin1(bytes);
    }

    return QStringLiteral("0x%1").arg(QString::fromLatin1(bytes.toHex().toUpper()));
}

QString formatPartitionSize(quint64 bytes)
{
    constexpr double BytesPerMb = 1024.0 * 1024.0;
    constexpr double BytesPerGb = 1024.0 * 1024.0 * 1024.0;
    return QStringLiteral("%1 MB / %2 GB")
        .arg(double(bytes) / BytesPerMb, 0, 'f', 2)
        .arg(double(bytes) / BytesPerGb, 0, 'f', 2);
}

QString formatHexDecimal(quint64 value, int minimumHexWidth = 4)
{
    return QStringLiteral("0x%1(%2)")
        .arg(value, minimumHexWidth, 16, QLatin1Char('0'))
        .arg(value);
}

bool isZeroGuid(const QByteArray &data, int offset)
{
    for (int index = 0; index < 16; ++index) {
        if (static_cast<uchar>(data[offset + index]) != 0) {
            return false;
        }
    }
    return true;
}

QString readGptName(const QByteArray &entry)
{
    QString name;
    for (int offset = 56; offset + 1 < entry.size(); offset += 2) {
        const ushort codeUnit = ushort(static_cast<uchar>(entry[offset]))
            | (ushort(static_cast<uchar>(entry[offset + 1])) << 8);
        if (codeUnit == 0) {
            break;
        }
        name.append(QChar(codeUnit));
    }
    return name.trimmed();
}

// resourceIoFailure is set when the failure is a resource or I/O one (temporary file creation or
// write failure, out of space, a reader I/O failure); it is left untouched for other failures.
bool materializeReaderToRawFile(ImageReader &reader, QTemporaryFile &rawFile, QString *errorMessage, bool *resourceIoFailure)
{
    rawFile.setFileTemplate(QDir::tempPath() + QStringLiteral("/FBBForensics_E01_XXXXXX.raw"));
    rawFile.setAutoRemove(true);
    if (!rawFile.open()) {
        if (resourceIoFailure) {
            *resourceIoFailure = true;
        }
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to create temporary raw image for E01 processing: %1").arg(rawFile.errorString());
        }
        return false;
    }

    constexpr quint64 ChunkSize = 16ULL * 1024ULL * 1024ULL;
    const quint64 imageSize = reader.size();
    for (quint64 offset = 0; offset < imageSize; offset += ChunkSize) {
        const quint64 bytesToRead = qMin<quint64>(ChunkSize, imageSize - offset);
        const QByteArray chunk = reader.read(offset, bytesToRead, errorMessage);
        if (quint64(chunk.size()) != bytesToRead) {
            if (resourceIoFailure && reader.lastReadFailure() == ImageReader::ReadFailure::Io) {
                *resourceIoFailure = true;
            }
            return false;
        }
        if (rawFile.write(chunk) != chunk.size()) {
            if (resourceIoFailure) {
                *resourceIoFailure = true;
            }
            if (errorMessage) {
                *errorMessage = QStringLiteral("Unable to write temporary raw image for E01 processing: %1").arg(rawFile.errorString());
            }
            return false;
        }
    }
    if (!rawFile.flush()) {
        if (resourceIoFailure) {
            *resourceIoFailure = true;
        }
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to write temporary raw image for E01 processing: %1").arg(rawFile.errorString());
        }
        return false;
    }
    return true;
}

bool isPowerOfTwo(quint32 value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

quint32 fat32Entry(const QByteArray &fat, quint32 cluster)
{
    const quint64 offset = quint64(cluster) * 4ULL;
    if (offset + 4ULL > quint64(fat.size())) {
        return 0x0FFFFFF8U;
    }
    const uchar *base = reinterpret_cast<const uchar *>(fat.constData() + qsizetype(offset));
    return (quint32(base[0])
        | (quint32(base[1]) << 8)
        | (quint32(base[2]) << 16)
        | (quint32(base[3]) << 24)) & 0x0FFFFFFFU;
}

bool isFat32EndOfChain(quint32 entry)
{
    return entry >= 0x0FFFFFF8U;
}

bool isFat32FreeCluster(const QByteArray &fat, quint32 cluster)
{
    return fat32Entry(fat, cluster) == 0;
}

// --- FAT12/16 support for the Bootice hidden volume (2026-11-30) -------------------------
// Bootice's Deep Hidden mode can format the hidden partition as FAT16 as well as FAT32.
// The FAT type is decided by the BPB form: BPB_FATSz16 == 0 marks the FAT32 form, whose
// root directory is a cluster chain; otherwise the volume is FAT12/16, whose root
// directory is a fixed region after the FATs.  FAT32 handling is kept byte-for-byte as
// before so that FAT32 results do not change.  FAT12 is reported as unsupported.

quint32 fatEntry(const QByteArray &fat, quint32 cluster, int fatBits)
{
    if (fatBits != 16) {
        return fat32Entry(fat, cluster);
    }
    const quint64 offset = quint64(cluster) * 2ULL;
    if (offset + 2ULL > quint64(fat.size())) {
        return 0xFFF8U;
    }
    const uchar *base = reinterpret_cast<const uchar *>(fat.constData() + qsizetype(offset));
    return quint32(base[0]) | (quint32(base[1]) << 8);
}

bool isFatEndOfChain(quint32 entry, int fatBits)
{
    return fatBits == 16 ? entry >= 0xFFF8U : isFat32EndOfChain(entry);
}

struct FatGeometry
{
    int fatBits = 0;               // 32, 16, or 12 (12 = unsupported)
    quint16 bytesPerSector = 0;
    quint8 sectorsPerCluster = 0;
    quint16 reservedSectors = 0;
    quint8 fatCount = 0;
    quint32 fatSize = 0;           // sectors per FAT
    quint32 rootEntryCount = 0;    // FAT12/16 only
    quint32 rootDirSectors = 0;    // FAT12/16 only
    quint32 rootCluster = 0;       // FAT32 only
    quint64 totalSectors = 0;      // as recorded in the BPB (0 if absent)
    quint64 effectiveTotal = 0;    // clipped to the containing range
    quint64 dataStart = 0;         // relative to the volume start
    quint64 clusterCount = 0;
};

quint16 fatLe16(const QByteArray &data, int offset)
{
    return quint16(quint8(data[offset])) | (quint16(quint8(data[offset + 1])) << 8);
}

quint32 fatLe32(const QByteArray &data, int offset)
{
    return quint32(quint8(data[offset])) | (quint32(quint8(data[offset + 1])) << 8)
        | (quint32(quint8(data[offset + 2])) << 16) | (quint32(quint8(data[offset + 3])) << 24);
}

FatGeometry readFatGeometry(const QByteArray &bootSector, quint64 containerSectors)
{
    FatGeometry g;
    if (bootSector.size() < 512) {
        return g;
    }
    g.bytesPerSector = fatLe16(bootSector, 11);
    g.sectorsPerCluster = static_cast<quint8>(bootSector[13]);
    g.reservedSectors = fatLe16(bootSector, 14);
    g.fatCount = static_cast<quint8>(bootSector[16]);
    const quint16 rootEntries = fatLe16(bootSector, 17);
    const quint16 totalSectors16 = fatLe16(bootSector, 19);
    const quint16 fatSize16 = fatLe16(bootSector, 22);
    const quint32 totalSectors32 = fatLe32(bootSector, 32);
    g.totalSectors = totalSectors16 != 0 ? totalSectors16 : totalSectors32;
    g.effectiveTotal = g.totalSectors == 0 ? containerSectors : qMin<quint64>(g.totalSectors, containerSectors);
    if (fatSize16 == 0) {
        // FAT32 form: identical to the original FAT32-only computation.
        g.fatBits = 32;
        g.fatSize = fatLe32(bootSector, 36);
        g.rootCluster = fatLe32(bootSector, 44);
        g.dataStart = quint64(g.reservedSectors) + quint64(g.fatCount) * g.fatSize;
    } else {
        g.fatSize = fatSize16;
        g.rootEntryCount = rootEntries;
        g.rootDirSectors = g.bytesPerSector != 0
            ? quint32((quint64(rootEntries) * 32ULL + g.bytesPerSector - 1ULL) / g.bytesPerSector) : 0;
        g.dataStart = quint64(g.reservedSectors) + quint64(g.fatCount) * g.fatSize + g.rootDirSectors;
    }
    g.clusterCount = g.dataStart < g.effectiveTotal && g.sectorsPerCluster != 0
        ? (g.effectiveTotal - g.dataStart) / g.sectorsPerCluster : 0;
    if (g.fatBits == 0) {
        g.fatBits = g.clusterCount < 4085 ? 12 : 16;   // FAT type by cluster count (Microsoft FAT spec)
    }
    return g;
}

QString decodeFatShortName(const QByteArray &entry, bool deleted)
{
    if (entry.size() < 11) {
        return {};
    }

    QByteArray base = entry.left(8);
    QByteArray ext = entry.mid(8, 3);
    if (deleted && !base.isEmpty()) {
        base[0] = '?';
    }
    base = base.trimmed();
    ext = ext.trimmed();
    if (base.isEmpty()) {
        return {};
    }
    QString name = QString::fromLatin1(base);
    if (!ext.isEmpty()) {
        name += QLatin1Char('.');
        name += QString::fromLatin1(ext);
    }
    return name;
}

QString fatAttributesToString(quint8 attributes)
{
    QStringList values;
    if (attributes & 0x01) values << QStringLiteral("READONLY");
    if (attributes & 0x02) values << QStringLiteral("HIDDEN");
    if (attributes & 0x04) values << QStringLiteral("SYSTEM");
    if (attributes & 0x08) values << QStringLiteral("VOLUME");
    if (attributes & 0x10) values << QStringLiteral("DIR");
    if (attributes & 0x20) values << QStringLiteral("ARCHIVE");
    return values.isEmpty() ? QStringLiteral("NONE") : values.join(QLatin1Char('|'));
}

bool looksLikeDirectoryEntry(const QByteArray &entry)
{
    if (entry.size() < 32) {
        return false;
    }
    const quint8 first = static_cast<quint8>(entry[0]);
    const quint8 attributes = static_cast<quint8>(entry[11]);
    if (first == 0x00 || first == 0x05 || first == 0x2E || attributes == 0x0F || (attributes & 0x08)) {
        return false;
    }
    if ((attributes & 0x3F) == 0 || (attributes & 0xC0)) {
        return false;
    }
    for (int index = 1; index < 11; ++index) {
        const quint8 value = static_cast<quint8>(entry[index]);
        if (value < 0x20 && value != 0x05) {
            return false;
        }
    }
    return true;
}
}

ShowcaseAnalyzer::ShowcaseAnalyzer(const QString &sourcePath)
    : m_sourcePath(sourcePath)
{
}

void ShowcaseAnalyzer::setProgressCallback(std::function<void(int, const QString &)> callback)
{
    m_progressCallback = std::move(callback);
}

void ShowcaseAnalyzer::reportProgress(int value, const QString &message) const
{
    if (m_progressCallback) {
        m_progressCallback(value, message);
    }
}

bool ShowcaseAnalyzer::analyze(QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QSqlDatabase &fbinstDb, QString *errorMessage)
{
    reportProgress(5, QStringLiteral("Resetting analysis state..."));
    m_primarySectors.clear();
    m_extendedSectors.clear();

    reportProgress(12, QStringLiteral("Resetting database schema..."));
    if (!resetPartitionSchema(partitionDb, errorMessage)
        || !resetBooticeSchema(booticeDb, errorMessage)
        || !resetFbinstSchema(fbinstDb, errorMessage)) {
        return false;
    }

    reportProgress(24, QStringLiteral("Creating analysis tables..."));
    if (!createPartitionTables(partitionDb, errorMessage)
        || !createBooticeTables(booticeDb, errorMessage)
        || !createFbinstTables(fbinstDb, errorMessage)) {
        return false;
    }

    reportProgress(32, QStringLiteral("Recording source metadata..."));
    if (!recordSummary(partitionDb, QStringLiteral("source_path"), QFileInfo(m_sourcePath).absoluteFilePath(), errorMessage)) {
        return false;
    }

    reportProgress(38, QStringLiteral("Opening evidence image reader..."));
    m_reader = ImageReader::create(m_sourcePath);
    if (!m_reader || !m_reader->open(errorMessage)) {
        return false;
    }
    if (!recordSummary(partitionDb, QStringLiteral("image_reader"), m_reader->backendName(), errorMessage)) {
        return false;
    }

    reportProgress(45, QStringLiteral("Enumerating partitions..."));
    if (!enumeratePartitions(partitionDb, errorMessage)) {
        return false;
    }

    reportProgress(62, QStringLiteral("Inspecting master boot record..."));
    const bool ok = readMbr(partitionDb, booticeDb, fbinstDb, errorMessage);
    if (ok) {
        reportProgress(100, QStringLiteral("Analysis data has been recorded."));
    }
    return ok;
}

bool ShowcaseAnalyzer::resetPartitionSchema(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList drops{
        QStringLiteral("DROP TABLE IF EXISTS Partitions"),
        QStringLiteral("DROP TABLE IF EXISTS AnalysisSummary"),
        QStringLiteral("DROP TABLE IF EXISTS HiddenAreaCandidates")
    };
    for (const QString &sql : drops) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::resetBooticeSchema(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList drops{
        QStringLiteral("DROP TABLE IF EXISTS Bootice"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_List"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Signatures"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Fat32_Info"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Deleted_Files"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Remaining_Clusters"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Coverage"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Carving_Candidates"),
        QStringLiteral("DROP TABLE IF EXISTS Bootice_Carved_Files")
    };
    for (const QString &sql : drops) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::resetFbinstSchema(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList drops{
        QStringLiteral("DROP TABLE IF EXISTS Fbinst"),
        QStringLiteral("DROP TABLE IF EXISTS Fbinst_List"),
        QStringLiteral("DROP TABLE IF EXISTS Fbinst_Sectors"),
        QStringLiteral("DROP TABLE IF EXISTS Fbinst_Remaining_Sectors"),
        QStringLiteral("DROP TABLE IF EXISTS Fbinst_Carving_Candidates"),
        QStringLiteral("DROP TABLE IF EXISTS Fbinst_Carved_Files")
    };
    for (const QString &sql : drops) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::createPartitionTables(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList creates{
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Partitions ("
            "Number INTEGER,"
            "Type TEXT,"
            "Start_LBA_Address INTEGER,"
            "Total_Sector_Count INTEGER,"
            "Partition_Size INTEGER,"
            "Partition_Size_MB_GB TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS AnalysisSummary ("
            "Summary_Key TEXT PRIMARY KEY,"
            "Summary_Value TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS HiddenAreaCandidates ("
            "Candidate_ID INTEGER PRIMARY KEY AUTOINCREMENT,"
            "Tool TEXT NOT NULL,"
            "Base_LBA INTEGER NOT NULL,"
            "Signature_Run INTEGER NOT NULL,"
            "Signature_Lead_Gap INTEGER NOT NULL,"
            "Counter_Run INTEGER NOT NULL,"
            "Distance_Run INTEGER NOT NULL,"
            "AA55_Run INTEGER NOT NULL,"
            "Normal_Partition_Run INTEGER NOT NULL,"
            "Detection_Mode TEXT NOT NULL,"
            "Signature_Evidence TEXT NOT NULL,"
            "Structural_Anchor TEXT NOT NULL,"
            "Topology_Status TEXT NOT NULL,"
            "Metadata_Chain TEXT NOT NULL,"
            "Filesystem_Chain TEXT NOT NULL,"
            "Structure_Status TEXT NOT NULL,"
            "Final_Status TEXT NOT NULL,"
            "Reason TEXT)")
    };
    for (const QString &sql : creates) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::createBooticeTables(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList creates{
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice ("
            "Type TEXT,"
            "Start_LBA_Address TEXT,"
            "Start_LBA_Offset TEXT,"
            "Total_Sector_Count TEXT,"
            "Partition_Size TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_List ("
            "Name TEXT,"
            "Type TEXT,"
            "Size TEXT,"
            "Create_Date TEXT,"
            "Modify_Date TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Signatures ("
            "Bootice_Signature TEXT,"
            "EasyBoot_Signature TEXT,"
            "Classification TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Fat32_Info ("
            "Volume_Start_LBA INTEGER,"
            "Volume_Sector_Count INTEGER,"
            "Bytes_Per_Sector INTEGER,"
            "Sectors_Per_Cluster INTEGER,"
            "Reserved_Sectors INTEGER,"
            "FAT_Count INTEGER,"
            "FAT_Size_Sectors INTEGER,"
            "Root_Cluster INTEGER,"
            "FAT_Start_LBA INTEGER,"
            "Data_Start_LBA INTEGER,"
            "Cluster_Count INTEGER)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Deleted_Files ("
            "Directory_Cluster INTEGER,"
            "Entry_Offset INTEGER,"
            "Name_83 TEXT,"
            "Attributes TEXT,"
            "Start_Cluster INTEGER,"
            "File_Size INTEGER,"
            "Recovery_Method TEXT,"
            "Validation_Status TEXT,"
            "Notes TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Remaining_Clusters ("
            "Start_Cluster INTEGER,"
            "End_Cluster INTEGER,"
            "Start_LBA INTEGER,"
            "End_LBA INTEGER,"
            "Cluster_Count INTEGER,"
            "Byte_Count INTEGER)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Coverage ("
            "Coverage_Type TEXT,"
            "Start_Cluster INTEGER,"
            "End_Cluster INTEGER,"
            "Cluster_Count INTEGER,"
            "Notes TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Carving_Candidates ("
            "Id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "Source_Start_Cluster INTEGER,"
            "Source_End_Cluster INTEGER,"
            "Source_Start_LBA INTEGER,"
            "Source_End_LBA INTEGER,"
            "Logical_Image_Path TEXT,"
            "Logical_Offset INTEGER,"
            "Signature_Family TEXT,"
            "Signature_Hex TEXT,"
            "Expected_Extension TEXT,"
            "Expected_Type TEXT,"
            "Candidate_Status TEXT,"
            "Parser_Result TEXT,"
            "Carved_File_Id INTEGER,"
            "Attempted_Methods TEXT,"
            "Selected_Method TEXT,"
            "Reject_Reason TEXT,"
            "Notes TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Bootice_Carved_Files ("
            "Id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "Source_Start_Cluster INTEGER,"
            "Source_End_Cluster INTEGER,"
            "Source_Start_LBA INTEGER,"
            "Source_End_LBA INTEGER,"
            "Logical_Image_Path TEXT,"
            "Logical_Start_Offset INTEGER,"
            "Logical_End_Offset INTEGER,"
            "File_Name TEXT,"
            "File_Extension TEXT,"
            "File_Size INTEGER,"
            "Sha256 TEXT,"
            "Output_Path TEXT,"
            "Carver TEXT,"
            "Validation_Result TEXT,"
            "Confidence TEXT,"
            "Status TEXT,"
            "Notes TEXT)")
    };
    for (const QString &sql : creates) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::createFbinstTables(QSqlDatabase &database, QString *errorMessage) const
{
    const QStringList creates{
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst ("
            "Fbinst_Version TEXT,"
            "List_Used INTEGER,"
            "List_Size INTEGER,"
            "Primary_Size INTEGER,"
            "Extended_Size INTEGER)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst_List ("
            "File_Names TEXT,"
            "Type_Of_DataArea TEXT,"
            "File_Start_Sector TEXT,"
            "File_Start_Offset TEXT,"
            "File_Size TEXT,"
            "Modified_Time TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst_Sectors ("
            "Area_Type TEXT,"
            "Sector_Number INTEGER)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst_Remaining_Sectors ("
            "Area_Type TEXT,"
            "Sector_Number INTEGER)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst_Carving_Candidates ("
            "Id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "Area_Type TEXT,"
            "Source_Start_Sector INTEGER,"
            "Source_End_Sector INTEGER,"
            "Logical_Image_Path TEXT,"
            "Logical_Offset INTEGER,"
            "Signature_Family TEXT,"
            "Signature_Hex TEXT,"
            "Expected_Extension TEXT,"
            "Expected_Type TEXT,"
            "Candidate_Status TEXT,"
            "Parser_Result TEXT,"
            "Carved_File_Id INTEGER,"
            "Attempted_Methods TEXT,"
            "Selected_Method TEXT,"
            "Reject_Reason TEXT,"
            "Notes TEXT)"),
        QStringLiteral(
            "CREATE TABLE IF NOT EXISTS Fbinst_Carved_Files ("
            "Id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "Area_Type TEXT,"
            "Source_Start_Sector INTEGER,"
            "Source_End_Sector INTEGER,"
            "Logical_Image_Path TEXT,"
            "Logical_Start_Offset INTEGER,"
            "Logical_End_Offset INTEGER,"
            "File_Name TEXT,"
            "File_Extension TEXT,"
            "File_Size INTEGER,"
            "Sha256 TEXT,"
            "Output_Path TEXT,"
            "Carver TEXT,"
            "Validation_Result TEXT,"
            "Confidence TEXT,"
            "Status TEXT,"
            "Notes TEXT)")
    };
    for (const QString &sql : creates) {
        if (!execSql(database, sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

bool ShowcaseAnalyzer::recordSummary(QSqlDatabase &database, const QString &key, const QString &value, QString *errorMessage) const
{
    QSqlQuery query(database);
    query.prepare(QStringLiteral("INSERT OR REPLACE INTO AnalysisSummary(Summary_Key, Summary_Value) VALUES(?, ?)"));
    query.addBindValue(key);
    query.addBindValue(value);
    return execQuery(query, errorMessage);
}

QByteArray ShowcaseAnalyzer::readBytes(ImageReader &reader, quint64 offset, quint64 size, QString *errorMessage) const
{
    const QByteArray data = reader.read(offset, size, errorMessage);
    if (quint64(data.size()) != size && reader.lastReadFailure() == ImageReader::ReadFailure::Io) {
        m_resourceIoFailure = true;
    }
    return data;
}

quint16 ShowcaseAnalyzer::readLe16(const QByteArray &data, int offset)
{
    const uchar *base = reinterpret_cast<const uchar *>(data.constData()) + offset;
    return quint16(base[0]) | (quint16(base[1]) << 8);
}

quint32 ShowcaseAnalyzer::readLe32(const QByteArray &data, int offset)
{
    const uchar *base = reinterpret_cast<const uchar *>(data.constData()) + offset;
    return quint32(base[0])
        | (quint32(base[1]) << 8)
        | (quint32(base[2]) << 16)
        | (quint32(base[3]) << 24);
}

quint64 ShowcaseAnalyzer::readLe64(const QByteArray &data, int offset)
{
    const uchar *base = reinterpret_cast<const uchar *>(data.constData()) + offset;
    return quint64(base[0])
        | (quint64(base[1]) << 8)
        | (quint64(base[2]) << 16)
        | (quint64(base[3]) << 24)
        | (quint64(base[4]) << 32)
        | (quint64(base[5]) << 40)
        | (quint64(base[6]) << 48)
        | (quint64(base[7]) << 56);
}

QString ShowcaseAnalyzer::formatUnixTime(quint64 value)
{
    if (value == 0) {
        return {};
    }
    return QDateTime::fromSecsSinceEpoch(static_cast<qint64>(value)).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
}

QString ShowcaseAnalyzer::formatFbinstVersion(quint16 value)
{
    const quint8 major = static_cast<quint8>(value & 0x00FF);
    const quint8 minor = static_cast<quint8>((value >> 8) & 0x00FF);
    return QStringLiteral("%1.%2").arg(major).arg(minor);
}
QString ShowcaseAnalyzer::partitionTypeToString(quint8 type)
{
    static const QMap<quint8, QString> types{
        {0x00, QStringLiteral("Empty")}, {0x01, QStringLiteral("FAT12, CHS")}, {0x04, QStringLiteral("FAT16 16-32MB, CHS")},
        {0x05, QStringLiteral("Microsoft Extended")}, {0x06, QStringLiteral("FAT16 32MB, CHS")}, {0x07, QStringLiteral("NTFS")},
        {0x0b, QStringLiteral("FAT32, CHS")}, {0x0c, QStringLiteral("FAT32, LBA")}, {0x0e, QStringLiteral("FAT16, LBA")},
        {0x0f, QStringLiteral("Microsoft Extended, LBA")}, {0x27, QStringLiteral("PQservice")}, {0x39, QStringLiteral("Plan 9")},
        {0x42, QStringLiteral("Dynamic Disk")}, {0x44, QStringLiteral("GoBack")}, {0x63, QStringLiteral("Unix System V")},
        {0x82, QStringLiteral("Linux Swap")}, {0x83, QStringLiteral("Linux")}, {0x84, QStringLiteral("Hibernation")},
        {0x85, QStringLiteral("Linux Extended")}, {0x8e, QStringLiteral("Linux LVM")}, {0xaf, QStringLiteral("Apple HFS/HFS+")},
        {0xeb, QStringLiteral("BeOS BFS")}, {0xee, QStringLiteral("EFI GPT Disk")}, {0xef, QStringLiteral("EFI System Partition")}
    };
    return types.value(type, QStringLiteral("Unknown (0x%1)").arg(type, 2, 16, QLatin1Char('0')));
}

QString ShowcaseAnalyzer::dataAreaToString(quint8 area)
{
    return area == 0 ? QStringLiteral("Primary") : QStringLiteral("Extended");
}

QString ShowcaseAnalyzer::candidateToolName(CandidateTool tool)
{
    return tool == CandidateTool::Bootice ? QStringLiteral("Bootice/EasyBoot") : QStringLiteral("FbinstTool");
}

bool booticePartitionEntriesMatch(const QByteArray &first, const QByteArray &second)
{
    return first.size() >= ShowcaseAnalyzer::SectorSize && second.size() >= ShowcaseAnalyzer::SectorSize
        && first.mid(BooticePartitionEntryOffset, BooticePartitionEntrySize)
            == second.mid(BooticePartitionEntryOffset, BooticePartitionEntrySize);
}

bool ShowcaseAnalyzer::isStrongCandidate(const CandidateEvidence &evidence)
{
    if (evidence.signatureRun < MinimumSignatureRunSectors
        || evidence.signatureLeadGap > MaxRecoverableSignatureLeadGapSectors
        || evidence.signatureLeadGap + evidence.signatureRun < RepeatedSignatureCoverageSectors
        || evidence.aa55Run < RepeatedSignatureCoverageSectors) {
        return false;
    }
    return evidence.tool == CandidateTool::Fbinst
        ? evidence.counterRun >= RepeatedSignatureCoverageSectors
        : evidence.counterRun >= RepeatedSignatureCoverageSectors
            && evidence.distanceRun >= MinimumSignatureRunSectors
            && evidence.normalPartitionRun >= RepeatedSignatureCoverageSectors;
}

bool ShowcaseAnalyzer::isSignatureAt(CandidateTool tool, quint64 lba, QString *errorMessage) const
{
    if (!m_reader || lba >= m_reader->size() / SectorSize) {
        return false;
    }
    const QByteArray sector = readBytes(*m_reader, lba * SectorSize, SectorSize, errorMessage);
    const int offset = tool == CandidateTool::Bootice ? 0x47 : 0x1B4;
    const QByteArray signature = tool == CandidateTool::Bootice ? QByteArrayLiteral("-ELM") : QByteArrayLiteral("FBBF");
    return sector.size() == SectorSize && sector.mid(offset, signature.size()) == signature;
}

ShowcaseAnalyzer::CandidateEvidence ShowcaseAnalyzer::measureCandidate(CandidateTool tool, quint64 baseLba, const QByteArray &sectors) const
{
    CandidateEvidence evidence;
    evidence.tool = tool;
    evidence.baseLba = baseLba;

    const int signatureOffset = tool == CandidateTool::Bootice ? 0x47 : 0x1B4;
    const QByteArray signature = tool == CandidateTool::Bootice ? QByteArrayLiteral("-ELM") : QByteArrayLiteral("FBBF");
    const int counterOffset = tool == CandidateTool::Bootice ? 0x1BC : 0x1AE;
    const int distanceOffset = 0x1C;
    const quint16 firstFbinstCounter = readLe16(sectors, counterOffset);
    const quint8 firstBooticeCounter = static_cast<quint8>(sectors[counterOffset]);
    const quint16 firstDistance = readLe16(sectors, distanceOffset);
    const int sectorCount = sectors.size() / int(SectorSize);
    const quint64 imageSectors = m_reader ? m_reader->size() / SectorSize : 0;

    quint32 currentSignatureRun = 0;
    quint32 currentSignatureStart = 0;
    for (int index = 0; index < sectorCount; ++index) {
        const int offset = index * int(SectorSize);
        if (sectors.mid(offset + signatureOffset, signature.size()) == signature) {
            if (currentSignatureRun == 0) {
                currentSignatureStart = quint32(index);
            }
            ++currentSignatureRun;
            if (currentSignatureRun > evidence.signatureRun) {
                evidence.signatureRun = currentSignatureRun;
                evidence.signatureLeadGap = currentSignatureStart;
            }
        } else {
            currentSignatureRun = 0;
        }
        const bool counterMatches = tool == CandidateTool::Bootice
            ? static_cast<quint8>(sectors[offset + counterOffset]) == quint8(firstBooticeCounter + index)
            : readLe16(sectors, offset + counterOffset) == quint16(firstFbinstCounter + index);
        if (counterMatches && evidence.counterRun == quint32(index)) {
            ++evidence.counterRun;
        }
        if (tool == CandidateTool::Bootice
            && readLe16(sectors, offset + distanceOffset) == quint16(firstDistance - index)
            && evidence.distanceRun == quint32(index)) {
            ++evidence.distanceRun;
        }
        if (readLe16(sectors, offset + 510) == 0xAA55 && evidence.aa55Run == quint32(index)) {
            ++evidence.aa55Run;
        }
        if (tool == CandidateTool::Bootice) {
            const quint8 partitionType = static_cast<quint8>(sectors[offset + MbrPartitionEntryOffset + 4]);
            const quint32 partitionStart = readLe32(sectors, offset + MbrPartitionEntryOffset + 8);
            const quint32 partitionSectors = readLe32(sectors, offset + MbrPartitionEntryOffset + 12);
            const bool normalPartitionMatches = partitionType != 0 && partitionStart != 0 && partitionSectors != 0
                && quint64(partitionStart) < imageSectors
                && quint64(partitionSectors) <= imageSectors - quint64(partitionStart);
            if (normalPartitionMatches && evidence.normalPartitionRun == quint32(index)) {
                ++evidence.normalPartitionRun;
            }
        }
    }

    if (isStrongCandidate(evidence)) {
        evidence.signatureEvidence = QStringLiteral("Present");
        evidence.topologyStatus = QStringLiteral("StrongCandidate");
        evidence.reason = evidence.signatureLeadGap == 0
            ? QStringLiteral("64-sector signature coverage, counter, AA55, and normal MBR partition runs are consistent.")
            : QStringLiteral("64-sector signature coverage begins after %1 damaged leading sector(s); counter, AA55, and normal MBR partition topology remain anchored at the recovered base.")
                .arg(evidence.signatureLeadGap);
    } else if (evidence.signatureRun >= 2) {
        evidence.signatureEvidence = QStringLiteral("Partial");
        evidence.topologyStatus = QStringLiteral("Suspected");
        evidence.reason = QStringLiteral("Repeated signature exists, but the 64-sector coverage requirement is not met.");
    } else if (evidence.counterRun >= MinimumSignatureRunSectors || evidence.aa55Run >= MinimumSignatureRunSectors) {
        evidence.signatureEvidence = evidence.signatureRun == 1 ? QStringLiteral("Partial") : QStringLiteral("Absent");
        evidence.topologyStatus = QStringLiteral("Suspected");
        evidence.reason = QStringLiteral("Only a partial signature remains while a core repeated structure persists.");
    } else {
        evidence.signatureEvidence = evidence.signatureRun == 1 ? QStringLiteral("Partial") : QStringLiteral("Absent");
        evidence.topologyStatus = QStringLiteral("WeakCandidate");
        evidence.reason = QStringLiteral("Only one tool signature was found.");
    }
    return evidence;
}

ShowcaseAnalyzer::ScanRanges ShowcaseAnalyzer::buildScanRanges() const
{
    ScanRanges ranges;
    if (!m_reader || !m_reader->isOpen()) {
        return ranges;
    }
    const quint64 totalSectors = m_reader->size() / SectorSize;
    if (totalSectors == 0) {
        return ranges;
    }

    // Without a usable partition table there is nothing to prioritise by, so fall
    // back to the whole medium rather than scanning nothing.
    QString readError;
    const QByteArray mbr = readBytes(*m_reader, 0, SectorSize, &readError);
    if (mbr.size() != int(SectorSize) || readLe16(mbr, 510) != 0xAA55) {
        ranges.unallocated.append({0, totalSectors});
        return ranges;
    }

    QVector<ScanRange> allocated;
    for (int slot = 0; slot < 4; ++slot) {
        const int offset = MbrPartitionEntryOffset + slot * 16;
        const quint64 start = readLe32(mbr, offset + 8);
        const quint64 count = readLe32(mbr, offset + 12);
        if (count == 0 || start == 0 || start >= totalSectors || count > totalSectors - start) {
            continue;
        }
        allocated.append({start, start + count});
    }
    std::sort(allocated.begin(), allocated.end(),
        [](const ScanRange &left, const ScanRange &right) { return left.start < right.start; });

    QVector<ScanRange> merged;
    for (const ScanRange &range : allocated) {
        if (merged.isEmpty() || range.start > merged.last().end) {
            merged.append(range);
        } else {
            merged.last().end = qMax(merged.last().end, range.end);
        }
    }

    // Sector 0 belongs to the unallocated sweep here.  An unallocated *dump*
    // excludes it because it is the MBR, but the scan must see it: that is where
    // the tools write their primary signature.
    QVector<ScanRange> unallocated;
    quint64 cursor = 0;
    for (const ScanRange &range : merged) {
        if (cursor < range.start) {
            unallocated.append({cursor, range.start});
        }
        cursor = qMax(cursor, range.end);
    }
    if (cursor < totalSectors) {
        unallocated.append({cursor, totalSectors});
    }

    ranges.unallocated = unallocated;
    ranges.allocated = merged;
    if (ranges.unallocated.isEmpty() && ranges.allocated.isEmpty()) {
        ranges.unallocated.append({0, totalSectors});
    }
    return ranges;
}

QVector<ShowcaseAnalyzer::CandidateEvidence> ShowcaseAnalyzer::scanRepeatedSignatureCandidates(const QVector<ScanRange> &ranges, QString *errorMessage) const
{
    QVector<CandidateEvidence> candidates;
    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return candidates;
    }

    constexpr quint64 ChunkBytes = 4ULL * 1024ULL * 1024ULL;
    const quint64 totalSectors = m_reader->size() / SectorSize;
    QSet<QString> observedCandidates;
    const auto appendCandidate = [&](CandidateTool tool, quint64 baseLba) -> bool {
        const QString key = QStringLiteral("%1:%2").arg(static_cast<int>(tool)).arg(baseLba);
        if (observedCandidates.contains(key)) {
            return true;
        }
        observedCandidates.insert(key);

        const quint64 evidenceSectors = qMin<quint64>(
            RepeatedSignatureCoverageSectors + MaxRecoverableSignatureLeadGapSectors,
            totalSectors - baseLba);
        const QByteArray evidenceBytes = readBytes(*m_reader, baseLba * SectorSize, evidenceSectors * SectorSize, errorMessage);
        if (quint64(evidenceBytes.size()) != evidenceSectors * SectorSize) {
            return false;
        }
        candidates.append(measureCandidate(tool, baseLba, evidenceBytes));
        return true;
    };
    int lastProgress = -1;
    quint64 plannedSectors = 0;
    for (const ScanRange &range : ranges) {
        plannedSectors += range.end - range.start;
    }
    quint64 scannedSectors = 0;
    for (const ScanRange &range : ranges) {
    for (quint64 chunkLba = range.start; chunkLba < range.end; chunkLba += ChunkBytes / SectorSize) {
        const quint64 sectorsToRead = qMin(ChunkBytes / SectorSize, range.end - chunkLba);
        const QByteArray chunk = readBytes(*m_reader, chunkLba * SectorSize, sectorsToRead * SectorSize, errorMessage);
        if (quint64(chunk.size()) != sectorsToRead * SectorSize) {
            return {};
        }

        for (quint64 index = 0; index < sectorsToRead; ++index) {
            const quint64 lba = chunkLba + index;
            const int offset = int(index * SectorSize);
            for (const CandidateTool tool : {CandidateTool::Bootice, CandidateTool::Fbinst}) {
                const int signatureOffset = tool == CandidateTool::Bootice ? 0x47 : 0x1B4;
                const QByteArray signature = tool == CandidateTool::Bootice ? QByteArrayLiteral("-ELM") : QByteArrayLiteral("FBBF");
                if (chunk.mid(offset + signatureOffset, signature.size()) != signature) {
                    continue;
                }

                bool previousMatches = false;
                if (index > 0) {
                    const int previousOffset = offset - int(SectorSize) + signatureOffset;
                    previousMatches = chunk.mid(previousOffset, signature.size()) == signature;
                } else if (lba > 0) {
                    QString previousError;
                    previousMatches = isSignatureAt(tool, lba - 1, &previousError);
                    if (!previousError.isEmpty()) {
                        if (errorMessage) {
                            *errorMessage = previousError;
                        }
                        return {};
                    }
                }
                if (previousMatches) {
                    continue;
                }

                const quint64 backtrackLimit = qMin<quint64>(MaxRecoverableSignatureLeadGapSectors, lba);
                for (quint64 backtrack = 0; backtrack <= backtrackLimit; ++backtrack) {
                    if (!appendCandidate(tool, lba - backtrack)) {
                        return {};
                    }
                }
            }
        }

        scannedSectors += sectorsToRead;
        const int progress = 62 + int(scannedSectors * 12ULL / qMax<quint64>(1, plannedSectors));
        if (progress != lastProgress) {
            reportProgress(progress, QStringLiteral("Scanning MBR-unallocated ranges first, then allocated ranges, for repeated hidden-area signatures..."));
            lastProgress = progress;
        }
    }
    }
    return candidates;
}

QVector<ShowcaseAnalyzer::CandidateEvidence> ShowcaseAnalyzer::scanStructuralCandidates(const QVector<ScanRange> &ranges, QString *errorMessage) const
{
    QVector<CandidateEvidence> candidates;
    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return candidates;
    }

    constexpr quint64 ChunkBytes = 64ULL * 1024ULL * 1024ULL;
    constexpr quint64 ChunkSectors = ChunkBytes / SectorSize;
    constexpr quint64 BooticeLookaheadSectors = BooticeSecondMetadataGroupStart + BooticeMetadataGroupSectors - 1;
    const quint64 totalSectors = m_reader->size() / SectorSize;
    QSet<QString> observed;
    const auto append = [&](CandidateTool tool, quint64 baseLba, const QString &anchor, const QString &reason) {
        const QString key = QStringLiteral("%1:%2").arg(static_cast<int>(tool)).arg(baseLba);
        if (observed.contains(key)) {
            return;
        }
        observed.insert(key);
        CandidateEvidence candidate;
        candidate.tool = tool;
        candidate.baseLba = baseLba;
        candidate.signatureEvidence = QStringLiteral("Absent");
        candidate.structuralAnchor = anchor;
        candidate.topologyStatus = QStringLiteral("StructureCandidate");
        candidate.reason = reason;
        candidates.append(candidate);
    };

    int lastProgress = -1;
    quint64 plannedSectors = 0;
    for (const ScanRange &range : ranges) {
        plannedSectors += range.end - range.start;
    }
    quint64 scannedSectors = 0;
    for (const ScanRange &range : ranges) {
    for (quint64 chunkLba = range.start; chunkLba < range.end; chunkLba += ChunkSectors) {
        const quint64 baseSectors = qMin(ChunkSectors, range.end - chunkLba);
        const quint64 sectorsToRead = qMin(baseSectors + BooticeLookaheadSectors, totalSectors - chunkLba);
        const QByteArray chunk = readBytes(*m_reader, chunkLba * SectorSize, sectorsToRead * SectorSize, errorMessage);
        if (quint64(chunk.size()) != sectorsToRead * SectorSize) {
            return {};
        }
        const auto *bytes = reinterpret_cast<const uchar *>(chunk.constData());
        const auto read16 = [](const uchar *data) {
            return quint16(data[0]) | (quint16(data[1]) << 8);
        };
        const auto read32 = [](const uchar *data) {
            return quint32(data[0]) | (quint32(data[1]) << 8)
                | (quint32(data[2]) << 16) | (quint32(data[3]) << 24);
        };

        for (quint64 index = 0; index < baseSectors; ++index) {
            const quint64 lba = chunkLba + index;
            const auto *sector = bytes + index * SectorSize;

            // A valid Fbinst Sub-MBR at sector S identifies its MBR base as S - 64.
            if (lba >= 64) {
                const quint16 version = read16(sector + 4);
                const quint16 listUsed = read16(sector + 6);
                const quint16 listSize = read16(sector + 8);
                const quint32 primarySize = read16(sector + 10);
                const quint32 extendedSize = read32(sector + 12);
                const quint8 major = static_cast<quint8>(version & 0x00FF);
                const quint8 minor = static_cast<quint8>((version >> 8) & 0x00FF);
                const quint64 baseLba = lba - 64ULL;
                const quint64 totalArea = quint64(primarySize) + extendedSize;
                // A structure-only match must contain an actual file-list record.  An empty
                // list is valid for a signed image but too weak to identify an unsigned one.
                const bool firstFileListEntryPresent = index + 4ULL < sectorsToRead
                    && sector[4ULL * SectorSize] != 0;
                if (major > 0 && major <= 9 && minor <= 99
                    && listUsed > 0 && listUsed <= listSize && firstFileListEntryPresent
                    && primarySize >= 68ULL + listSize
                    && totalArea > 0 && totalArea <= totalSectors - baseLba) {
                    append(CandidateTool::Fbinst, baseLba, QStringLiteral("FbinstSubMBR"),
                        QStringLiteral("Sector %1 is a plausible Fbinst Sub-MBR; base LBA was derived as sector - 64.").arg(lba));
                } else if (read32(sector) == 4 && read32(sector + 12) != 0
                    && listUsed >= 1 && listUsed <= FbinstDefaultListSize
                    && firstFileListEntryPresent) {
                    // A5-class path (2026-11-30): the Sub-MBR fields +4/+8/+0x0A are erased or
                    // unusable, but +0 (4 sectors), +6 (file-list sectors), +0x0C (Extended size),
                    // the MBR's normal partition start and the file list itself survive.  The cheap
                    // filters above keep this to a handful of reads; the recovery itself is strict
                    // (see recoverFbinstSubMbr) and rejects anything ambiguous.
                    FbinstRecovery recovered;
                    if (recoverFbinstSubMbr(baseLba, &recovered, nullptr)) {
                        append(CandidateTool::Fbinst, baseLba, QStringLiteral("FbinstSubMBRRecovered"),
                            QStringLiteral("Sector %1 is a Fbinst Sub-MBR whose erased fields were recovered from the surviving structure; base LBA was derived as sector - 64. %2")
                                .arg(lba).arg(recovered.note));
                    }
                }
            }

            // Bootice metadata is grouped at +96..+98 and +249..+251; +99 is its marker sector.
            if (lba + BooticeLookaheadSectors < totalSectors) {
                const auto *sector96 = sector + BooticeFirstMetadataGroupStart * SectorSize;
                const auto *sector249 = sector + BooticeSecondMetadataGroupStart * SectorSize;
                const quint8 type = sector96[BooticePartitionEntryOffset + 4];
                const quint32 relativeStart = read32(sector96 + BooticePartitionEntryOffset + 8);
                const quint32 sectorCount = read32(sector96 + BooticePartitionEntryOffset + 12);
                const quint64 volumeStart = lba + quint64(relativeStart);
                const bool rangeValid = type != 0 && relativeStart != 0 && sectorCount != 0
                    && volumeStart < totalSectors && quint64(sectorCount) <= totalSectors - volumeStart;
                const bool duplicateMatches = std::equal(
                    sector96 + BooticePartitionEntryOffset,
                    sector96 + BooticePartitionEntryOffset + BooticePartitionEntrySize,
                    sector249 + BooticePartitionEntryOffset);
                if (rangeValid && duplicateMatches) {
                    append(CandidateTool::Bootice, lba, QStringLiteral("BooticeMetadataGroups96_98_99_249_251"),
                        QStringLiteral("Bootice metadata groups +96..+98 and +249..+251 are present; the full 16-byte hidden-partition entries at +96/+249 match and FAT32 validation is pending."));
                } else if (!duplicateMatches) {
                    // A5-class path (2026-11-30): exactly one of the two entries is erased
                    // (all 16 bytes zero) and the other is valid.  The survivor counts only if
                    // the hidden VBR it points to carries HiddenSectors == start and
                    // TotalSectors == size.  Two erased entries, or two different non-zero
                    // entries, never reach this branch's acceptance (evaluateBooticeEntries rejects).
                    const auto *entry96 = sector96 + BooticePartitionEntryOffset;
                    const auto *entry249 = sector249 + BooticePartitionEntryOffset;
                    const bool zero96 = std::all_of(entry96, entry96 + BooticePartitionEntrySize, [](uchar b) { return b == 0; });
                    const bool zero249 = std::all_of(entry249, entry249 + BooticePartitionEntrySize, [](uchar b) { return b == 0; });
                    if (zero96 != zero249) {
                        const BooticeEntryEvidence evidence = evaluateBooticeEntries(entry96, entry249, lba, totalSectors);
                        if (evidence.valid) {
                            append(CandidateTool::Bootice, lba, QStringLiteral("BooticeMetadataSingleEntryCorroborated"),
                                QStringLiteral("Bootice metadata: %1; FAT validation is pending.").arg(evidence.note));
                        }
                    }
                }
            }
        }

        scannedSectors += baseSectors;
        const int progress = 74 + int(scannedSectors * 10ULL / qMax<quint64>(1, plannedSectors));
        if (progress != lastProgress) {
            reportProgress(progress, QStringLiteral("Scanning structural hidden-area anchors regardless of signature evidence..."));
            lastProgress = progress;
        }
    }
    }
    return candidates;
}

ShowcaseAnalyzer::StructureProbe ShowcaseAnalyzer::probeBooticeStructure(quint64 baseLba) const
{
    StructureProbe probe;
    if (!m_reader || !m_reader->isOpen()) {
        probe.reason = QStringLiteral("Image reader is not open.");
        return probe;
    }

    QString readError;
    const QByteArray sector64 = readBytes(*m_reader, (baseLba + 64ULL) * SectorSize, SectorSize, &readError);
    const QByteArray sector96 = readBytes(*m_reader, (baseLba + BooticeFirstMetadataGroupStart) * SectorSize, SectorSize, &readError);
    const QByteArray sector249 = readBytes(*m_reader, (baseLba + BooticeSecondMetadataGroupStart) * SectorSize, SectorSize, &readError);
    if (sector64.size() != SectorSize || sector96.size() != SectorSize || sector249.size() != SectorSize) {
        probe.reason = readError.isEmpty() ? QStringLiteral("Bootice metadata sectors could not be read.") : readError;
        return probe;
    }

    const quint64 imageSectors = m_reader->size() / SectorSize;
    // Path (a), unchanged: the full 16-byte entries at +96 and +249 match and are in range.
    // Path (b), A5-class (2026-11-30): exactly one entry is erased, the other is valid, and the
    // hidden VBR it points to corroborates it (HiddenSectors == start, TotalSectors == size).
    const BooticeEntryEvidence entries = evaluateBooticeEntries(
        reinterpret_cast<const uchar *>(sector96.constData()) + BooticePartitionEntryOffset,
        reinterpret_cast<const uchar *>(sector249.constData()) + BooticePartitionEntryOffset,
        baseLba, imageSectors);
    const bool sector64Mbr = readLe16(sector64, 510) == 0xAA55;
    const bool metadataBaseChain = sector64Mbr && entries.valid;
    if (!metadataBaseChain) {
        probe.reason = QStringLiteral("Bootice structural metadata chain failed: sector 64 MBR, full sector 96/249 partition-entry consistency, or hidden range is invalid.");
        return probe;
    }
    const quint32 relativeStartLba = entries.relativeStart;
    const quint32 sectorCount = entries.sectorCount;
    const quint64 startLba = baseLba + quint64(relativeStartLba);
    if (entries.singleEntry) {
        probe.recoveryNote = entries.note;
    }

    const QByteArray bootSector = readBytes(*m_reader, startLba * SectorSize, SectorSize, &readError);
    if (bootSector.size() != SectorSize) {
        probe.reason = readError.isEmpty() ? QStringLiteral("Bootice hidden FAT32 boot sector could not be read.") : readError;
        return probe;
    }
    // FAT12/16 support (2026-11-30): geometry by BPB form; the FAT32 form is computed exactly as before.
    const FatGeometry geometry = readFatGeometry(bootSector, sectorCount);
    const quint16 bytesPerSector = geometry.bytesPerSector;
    const quint8 sectorsPerCluster = geometry.sectorsPerCluster;
    const quint16 reservedSectors = geometry.reservedSectors;
    const quint8 fatCount = geometry.fatCount;
    const quint32 fatSize = geometry.fatSize;
    const quint32 rootCluster = geometry.rootCluster;
    const quint64 fatStartLba = startLba + reservedSectors;
    const quint64 clusterCount = geometry.clusterCount;
    const quint64 vbrWindowSectors = BooticeVbrWindowEnd - BooticeVbrWindowStart + 1;
    const QByteArray vbrWindow = readBytes(*m_reader, (baseLba + BooticeVbrWindowStart) * SectorSize,
        vbrWindowSectors * SectorSize, &readError);
    // The VBR window holds three kinds of evidence and they are measured separately.
    // Only the normal 0x1BE partition entry gates the metadata chain: it is an invariant
    // the Bootice layout needs and an evasion that edits BPB fields does not touch.
    // The -ELM run is a tool marker an adversary can erase, and the Reserved-Area-to-FAT
    // relationship (Reserved != 0 and position + Reserved == FAT start) lives in a BPB
    // field the evasion rewrites (Reserved Sector Count -> 0).  Both are therefore
    // recorded as supporting evidence in the reason string and do not gate.
    int vbrSignatureRun = 0;
    int vbrEntryRun = 0;
    int vbrGeometryRun = 0;
    if (vbrWindow.size() == int(vbrWindowSectors * SectorSize)) {
        for (quint64 index = 0; index < vbrWindowSectors; ++index) {
            const int offset = int(index * SectorSize);
            const quint8 type = static_cast<quint8>(vbrWindow[offset + MbrPartitionEntryOffset + 4]);
            const quint32 partitionStart = readLe32(vbrWindow, offset + MbrPartitionEntryOffset + 8);
            const quint32 partitionSectors = readLe32(vbrWindow, offset + MbrPartitionEntryOffset + 12);
            const quint16 visibleReserved = readLe16(vbrWindow, offset + 0x0E);
            if (vbrWindow.mid(offset + 0x47, 4) == QByteArrayLiteral("-ELM")) {
                ++vbrSignatureRun;
            }
            const bool entryValid = type != 0 && partitionStart != 0 && partitionSectors != 0
                && quint64(partitionStart) < imageSectors
                && quint64(partitionSectors) <= imageSectors - quint64(partitionStart);
            if (entryValid) {
                ++vbrEntryRun;
                if (visibleReserved != 0
                    && baseLba + BooticeVbrWindowStart + index + visibleReserved == fatStartLba) {
                    ++vbrGeometryRun;
                }
            }
        }
    }
    probe.metadataChain = vbrEntryRun == int(vbrWindowSectors);
    if (!probe.metadataChain) {
        probe.reason = QStringLiteral("Bootice VBR window 0x3F..0x5F failed: %1 of %2 sectors carry a valid normal partition entry (Reserved-to-FAT geometry %3, -ELM marker %4).")
            .arg(vbrEntryRun)
            .arg(vbrWindowSectors)
            .arg(vbrGeometryRun)
            .arg(vbrSignatureRun);
        return probe;
    }
    const bool commonBpb = static_cast<quint8>(bootSector[510]) == 0x55
        && static_cast<quint8>(bootSector[511]) == 0xAA
        && bytesPerSector == SectorSize
        && isPowerOfTwo(sectorsPerCluster)
        && reservedSectors > 0
        && fatCount > 0
        && fatSize > 0
        && clusterCount > 0;
    probe.fatBits = geometry.fatBits;
    if (geometry.fatBits == 32) {
        // FAT32: unchanged — the root directory is a cluster chain inside the data area.
        probe.filesystemChain = commonBpb && rootCluster >= 2 && rootCluster <= clusterCount + 1;
    } else if (geometry.fatBits == 16) {
        // FAT16: a fixed root directory (BPB_RootEntCnt > 0) and a cluster count in the FAT16 range.
        probe.filesystemChain = commonBpb && geometry.rootEntryCount > 0 && clusterCount < 65525;
    } else {
        probe.filesystemChain = false;   // FAT12 is not supported
    }
    const QString fsName = geometry.fatBits == 16 ? QStringLiteral("FAT16")
        : geometry.fatBits == 12 ? QStringLiteral("FAT12") : QStringLiteral("FAT32");
    probe.reason = probe.filesystemChain
        ? QStringLiteral("Bootice metadata and %5 BPB/layout chains passed (VBR window entries %1 of %2, Reserved-to-FAT geometry %3 of %2, -ELM marker %4).")
            .arg(vbrEntryRun)
            .arg(vbrWindowSectors)
            .arg(vbrGeometryRun)
            .arg(vbrSignatureRun)
            .arg(fsName)
        : QStringLiteral("Bootice metadata passed, but the hidden %1 BPB/layout chain failed.").arg(fsName);
    if (!probe.recoveryNote.isEmpty()) {
        probe.reason += QStringLiteral(" Path: %1.").arg(probe.recoveryNote);
    }
    return probe;
}

ShowcaseAnalyzer::BooticeEntryEvidence ShowcaseAnalyzer::evaluateBooticeEntries(const uchar *entry96, const uchar *entry249, quint64 baseLba, quint64 imageSectors) const
{
    BooticeEntryEvidence evidence;
    const auto le32 = [](const uchar *data) {
        return quint32(data[0]) | (quint32(data[1]) << 8) | (quint32(data[2]) << 16) | (quint32(data[3]) << 24);
    };
    const auto isZero = [](const uchar *data) {
        return std::all_of(data, data + BooticePartitionEntrySize, [](uchar b) { return b == 0; });
    };
    // A candidate entry is usable when it is non-empty and lies inside the medium (the same
    // condition the original rule applies to the matching pair).
    const auto entryValid = [&](const uchar *data) {
        const quint8 type = data[4];
        const quint32 start = le32(data + 8);
        const quint32 count = le32(data + 12);
        const quint64 volumeStart = baseLba + quint64(start);
        return type != 0 && start != 0 && count != 0
            && volumeStart < imageSectors && quint64(count) <= imageSectors - volumeStart;
    };

    if (std::equal(entry96, entry96 + BooticePartitionEntrySize, entry249)) {
        // Path (a): both entries present and identical.  Two erased entries are equal and
        // zero, which entryValid() rejects.
        if (entryValid(entry96)) {
            evidence.valid = true;
            evidence.type = entry96[4];
            evidence.relativeStart = le32(entry96 + 8);
            evidence.sectorCount = le32(entry96 + 12);
        }
        return evidence;
    }

    const bool zero96 = isZero(entry96);
    const bool zero249 = isZero(entry249);
    if (zero96 == zero249) {
        return evidence;   // two non-zero entries that differ (zero96 == zero249 == false)
    }
    const uchar *survivor = zero96 ? entry249 : entry96;
    if (!entryValid(survivor)) {
        return evidence;
    }
    const quint32 start = le32(survivor + 8);
    const quint32 count = le32(survivor + 12);
    QString readError;
    const QByteArray vbr = readBytes(*m_reader, (baseLba + quint64(start)) * SectorSize, SectorSize, &readError);
    if (vbr.size() != int(SectorSize)) {
        return evidence;
    }
    const quint16 bytesPerSector = readLe16(vbr, 11);
    const quint32 hiddenSectors = readLe32(vbr, 0x1C);
    const quint16 totalSectors16 = readLe16(vbr, 0x13);
    const quint32 totalSectors32 = readLe32(vbr, 0x20);
    const quint64 totalSectors = totalSectors16 != 0 ? quint64(totalSectors16) : quint64(totalSectors32);
    const bool vbrOk = readLe16(vbr, 510) == 0xAA55 && bytesPerSector == SectorSize
        && hiddenSectors == start && totalSectors == count;
    if (!vbrOk) {
        return evidence;
    }
    evidence.valid = true;
    evidence.singleEntry = true;
    evidence.survivingSector = zero96 ? 249 : 96;
    evidence.type = survivor[4];
    evidence.relativeStart = start;
    evidence.sectorCount = count;
    evidence.note = QStringLiteral("partition entry at +%1 only; +%2 erased; corroborated by hidden VBR HiddenSectors=%3 and TotalSectors=%4 (55AA, 512 bytes/sector)")
        .arg(evidence.survivingSector).arg(zero96 ? 96 : 249).arg(hiddenSectors).arg(totalSectors);
    return evidence;
}

bool ShowcaseAnalyzer::validateFbinstFileList(ImageReader &reader, quint64 baseLba, quint16 fbinstVersion, const FbinstHeader &header, quint32 primarySize, quint32 extendedSize, QString *errorMessage) const
{
    if (header.listUsed == 0) {
        return true;
    }
    const QByteArray fileListSectors = readBytes(reader, SectorSize * (baseLba + 68ULL), SectorSize * quint64(header.listUsed), errorMessage);
    if (fileListSectors.size() != int(SectorSize * quint64(header.listUsed))) {
        return false;
    }
    QByteArray fileList;
    fileList.reserve(int(quint64(header.listUsed) * 510ULL));
    for (quint16 index = 0; index < header.listUsed; ++index) {
        fileList.append(fileListSectors.constData() + int(index) * int(SectorSize), 510);
    }

    const quint8 versionMajor = static_cast<quint8>(fbinstVersion & 0x00FF);
    const quint8 versionMinor = static_cast<quint8>((fbinstVersion >> 8) & 0x00FF);
    const int entryHeaderSize = (versionMajor > 1 || (versionMajor == 1 && versionMinor >= 7)) ? 18 : 14;
    const quint64 primaryDataStart = 68ULL + header.listSize;
    const quint64 extendedStart = primarySize;
    const quint64 extendedEnd = extendedStart + extendedSize;
    int offset = 0;
    while (offset < fileList.size() && static_cast<quint8>(fileList[offset]) != 0) {
        if (offset + entryHeaderSize > fileList.size()) {
            if (errorMessage) *errorMessage = QStringLiteral("Fbinst file-list entry header is truncated.");
            return false;
        }
        const quint8 areaType = static_cast<quint8>(fileList[offset + 1]);
        const quint32 fileStart = readLe32(fileList, offset + 2);
        const quint32 fileSize = readLe32(fileList, offset + 6);
        if ((areaType != 0 && areaType != 1) || fileSize == 0) {
            if (errorMessage) *errorMessage = QStringLiteral("Fbinst file-list entry has an invalid area type or zero size.");
            return false;
        }
        const quint64 sectorsUsed = areaType == 0 ? (quint64(fileSize) + 509ULL) / 510ULL : (quint64(fileSize) + 511ULL) / 512ULL;
        const quint64 fileEnd = quint64(fileStart) + sectorsUsed;
        const bool rangeValid = areaType == 0
            ? quint64(fileStart) >= primaryDataStart && fileEnd <= primarySize
            : quint64(fileStart) >= extendedStart && fileEnd <= extendedEnd;
        if (!rangeValid) {
            if (errorMessage) *errorMessage = QStringLiteral("Fbinst file-list entry points outside its declared data area.");
            return false;
        }
        offset += entryHeaderSize;
        const int nameStart = offset;
        while (offset < fileList.size() && fileList[offset] != '\0') ++offset;
        if (offset == nameStart || offset >= fileList.size()) {
            if (errorMessage) *errorMessage = QStringLiteral("Fbinst file-list entry has an empty or unterminated file name.");
            return false;
        }
        ++offset;
    }
    return true;
}

ShowcaseAnalyzer::StructureProbe ShowcaseAnalyzer::probeFbinstStructure(quint64 baseLba) const
{
    StructureProbe probe;
    if (!m_reader || !m_reader->isOpen()) {
        probe.reason = QStringLiteral("Image reader is not open.");
        return probe;
    }
    QString readError;
    const QByteArray subMbr = readBytes(*m_reader, SectorSize * (baseLba + 64ULL), SectorSize * 4ULL, &readError);
    if (subMbr.size() != SectorSize * 4) {
        probe.reason = readError.isEmpty() ? QStringLiteral("Fbinst Sub-MBR could not be read.") : readError;
        return probe;
    }
    const quint16 version = readLe16(subMbr, 4);
    const FbinstHeader header{readLe16(subMbr, 6), readLe16(subMbr, 8)};
    const quint32 primarySize = readLe16(subMbr, 10);
    const quint32 extendedSize = readLe32(subMbr, 12);
    const quint8 major = static_cast<quint8>(version & 0x00FF);
    const quint8 minor = static_cast<quint8>((version >> 8) & 0x00FF);
    const quint64 imageSectors = m_reader->size() / SectorSize;
    const quint64 totalArea = quint64(primarySize) + extendedSize;
    probe.metadataChain = major > 0 && major <= 9 && minor <= 99
        && header.listSize > 0 && header.listUsed <= header.listSize
        && primarySize >= 68ULL + header.listSize
        && baseLba < imageSectors && totalArea > 0 && totalArea <= imageSectors - baseLba;
    if (!probe.metadataChain) {
        // A5-class path (2026-11-30): the Sub-MBR fields are erased.  Recover them from the
        // surviving structure; recoverFbinstSubMbr() rejects anything ambiguous and already
        // runs the file-list/area-layout chain with the recovered values.
        FbinstRecovery recovered;
        if (recoverFbinstSubMbr(baseLba, &recovered, nullptr)) {
            probe.metadataChain = true;
            probe.filesystemChain = true;
            probe.recoveryNote = recovered.note;
            probe.reason = QStringLiteral("Fbinst Sub-MBR recovered path: %1; the file-list/area-layout chain passed with the recovered values.").arg(recovered.note);
            return probe;
        }
        probe.reason = QStringLiteral("Fbinst Sub-MBR/version/list-size/area-boundary chain failed.");
        return probe;
    }
    probe.filesystemChain = validateFbinstFileList(*m_reader, baseLba, version, header, primarySize, extendedSize, &readError);
    probe.reason = probe.filesystemChain
        ? QStringLiteral("Fbinst Sub-MBR and file-list/area-layout chains passed.")
        : QStringLiteral("Fbinst Sub-MBR passed, but the file-list/area-layout chain failed: %1").arg(readError);
    return probe;
}

bool ShowcaseAnalyzer::recoverFbinstSubMbr(quint64 baseLba, FbinstRecovery *recovered, QString *whyNot) const
{
    // A5 zeroes Sub-MBR +4 (version), +8 (file-list size) and +0x0A (Primary boundary).  The fields
    // below survive: +0 (4 sectors), +6 (file-list sectors used), +0x0C (Extended size), the MBR's
    // normal partition start L (0x1C6) and the file list at +68.  The Primary boundary is
    // B = L - Extended size.  Every check rejects rather than guesses.
    const auto fail = [&](const QString &why) {
        if (whyNot) {
            *whyNot = why;
        }
        return false;
    };
    if (!m_reader || !m_reader->isOpen()) {
        return fail(QStringLiteral("Image reader is not open."));
    }
    const quint64 imageSectors = m_reader->size() / SectorSize;
    if (baseLba + 68ULL >= imageSectors) {
        return fail(QStringLiteral("Sub-MBR lies outside the image."));
    }
    QString readError;
    const QByteArray mbr = readBytes(*m_reader, SectorSize * baseLba, SectorSize, &readError);
    const QByteArray subMbr = readBytes(*m_reader, SectorSize * (baseLba + 64ULL), SectorSize * 4ULL, &readError);
    if (mbr.size() != int(SectorSize) || subMbr.size() != int(SectorSize * 4)) {
        return fail(QStringLiteral("MBR or Sub-MBR could not be read."));
    }

    // (1) +0 is 4 (32-bit compare: the more conservative reading of the field width).
    if (readLe32(subMbr, 0) != 4) {
        return fail(QStringLiteral("Sub-MBR +0 is not 4."));
    }
    // (2) Extended size E at +0x0C is non-zero.
    const quint32 extendedSize = readLe32(subMbr, 12);
    if (extendedSize == 0) {
        return fail(QStringLiteral("Extended size is zero."));
    }
    // (3) MBR normal partition start L (relative to the MBR at baseLba) exceeds E; B = L - E.
    const quint8 normalType = static_cast<quint8>(mbr[MbrPartitionEntryOffset + 4]);
    const quint64 normalStart = readLe32(mbr, MbrPartitionEntryOffset + 8);
    if (normalType == 0 || normalStart == 0 || normalStart <= extendedSize
        || normalStart > imageSectors - baseLba) {
        return fail(QStringLiteral("MBR normal partition start does not bracket the Extended area."));
    }
    const quint64 boundary = normalStart - extendedSize;
    if (boundary > 0xFFFFULL) {
        return fail(QStringLiteral("Recovered Primary boundary does not fit the 16-bit field."));
    }
    // (4) File-list sectors used U at +6: 1 <= U <= default list size.
    const quint16 listUsed = readLe16(subMbr, 6);
    if (listUsed < 1 || listUsed > FbinstDefaultListSize) {
        return fail(QStringLiteral("File-list sectors used is out of range."));
    }
    if (boundary <= 68ULL + listUsed || boundary < 68ULL + FbinstDefaultListSize
        || baseLba + 68ULL + listUsed > imageSectors) {
        return fail(QStringLiteral("Recovered Primary boundary is too small for the file list."));
    }

    // (5) Parse the file list in both entry formats; exactly one may be valid.
    const QByteArray fileListSectors = readBytes(*m_reader, SectorSize * (baseLba + 68ULL), SectorSize * quint64(listUsed), &readError);
    if (fileListSectors.size() != int(SectorSize * quint64(listUsed))) {
        return fail(QStringLiteral("File list could not be read."));
    }
    QByteArray fileList;
    fileList.reserve(int(quint64(listUsed) * 510ULL));
    for (quint16 index = 0; index < listUsed; ++index) {
        fileList.append(fileListSectors.constData() + int(index) * int(SectorSize), 510);
    }
    // Names must be printable ASCII; this is what separates the 14- and 18-byte formats, because
    // the 14-byte parse of an 18-byte entry reads timestamp bytes as part of the name.
    bool hasPrimaryEntry = false;
    quint64 firstPrimaryStart = std::numeric_limits<quint64>::max();
    // Tie-break support: Unix time plausible range 2000-01-01 .. 2099-12-31.
    constexpr quint64 MinPlausibleUnix = 946684800ULL;
    constexpr quint64 MaxPlausibleUnix = 4102444799ULL;
    const auto parse = [&](int headerSize, bool *anyPrimary, quint64 *minPrimaryStart, bool *timesPlausible, quint64 *firstSeconds) -> bool {
        int offset = 0;
        int count = 0;
        *anyPrimary = false;
        *minPrimaryStart = std::numeric_limits<quint64>::max();
        *timesPlausible = true;
        *firstSeconds = 0;
        while (offset < fileList.size() && static_cast<quint8>(fileList[offset]) != 0) {
            if (offset + headerSize > fileList.size()) {
                return false;
            }
            const quint8 areaType = static_cast<quint8>(fileList[offset + 1]);
            const quint64 fileStart = readLe32(fileList, offset + 2);
            const quint64 fileSize = readLe32(fileList, offset + 6);
            if ((areaType != 0 && areaType != 1) || fileSize == 0) {
                return false;
            }
            const quint64 sectorsUsed = areaType == 0 ? (fileSize + 509ULL) / 510ULL : (fileSize + 511ULL) / 512ULL;
            if (fileStart < 68ULL + listUsed || fileStart + sectorsUsed > normalStart) {
                return false;
            }
            if (areaType == 0) {
                *anyPrimary = true;
                *minPrimaryStart = qMin(*minPrimaryStart, fileStart);
            }
            {
                // Modified time at +0x0A: 4 bytes in the 14-byte format, 8 bytes in the 18-byte format.
                // The existing parser passes the whole 8-byte value to formatUnixTime as seconds, but
                // the real v1.701 images carry the seconds in the HIGH dword with the low dword 0, so
                // a zero low dword is read as seconds = value >> 32 here (tie-break only).
                const quint64 rawTime = headerSize == 18 ? readLe64(fileList, offset + 10) : quint64(readLe32(fileList, offset + 10));
                const quint64 seconds = (headerSize == 18 && (rawTime & 0xFFFFFFFFULL) == 0) ? (rawTime >> 32) : rawTime;
                if (seconds < MinPlausibleUnix || seconds > MaxPlausibleUnix) {
                    *timesPlausible = false;
                }
                if (count == 0) {
                    *firstSeconds = seconds;
                }
            }
            offset += headerSize;
            const int nameStart = offset;
            while (offset < fileList.size() && fileList[offset] != '\0') {
                const quint8 c = static_cast<quint8>(fileList[offset]);
                if (c < 0x20 || c > 0x7E) {
                    return false;
                }
                ++offset;
            }
            if (offset == nameStart || offset >= fileList.size()) {
                return false;
            }
            ++offset;
            ++count;
        }
        return count >= 1;
    };
    bool primary18 = false, primary14 = false;
    quint64 minStart18 = 0, minStart14 = 0;
    bool plausible18 = false, plausible14 = false;
    quint64 firstSeconds18 = 0, firstSeconds14 = 0;
    const bool valid18 = parse(18, &primary18, &minStart18, &plausible18, &firstSeconds18);
    const bool valid14 = parse(14, &primary14, &minStart14, &plausible14, &firstSeconds14);
    if (!valid18 && !valid14) {
        return fail(QStringLiteral("File list parses in neither entry format."));
    }
    bool format18 = valid18;
    QString tieBreakNote;
    if (valid18 && valid14) {
        // Both formats validate (the 14-byte reading of an 18-byte entry takes timestamp bytes as
        // name characters).  Tie-break by the modified time: a format survives only if every entry's
        // time is a plausible Unix time (2000-01-01..2099-12-31).  Exactly one survivor decides.
        const auto describe = [](quint64 seconds) {
            return QDateTime::fromSecsSinceEpoch(static_cast<qint64>(seconds), Qt::UTC).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        };
        if (plausible18 == plausible14) {
            return fail(QStringLiteral("File list parses in both entry formats and the modified-time tie-break does not decide (18-byte plausible=%1, 14-byte plausible=%2).")
                .arg(plausible18).arg(plausible14));
        }
        format18 = plausible18;
        tieBreakNote = QStringLiteral("; both entry formats parsed, modified-time tie-break decided the %1-byte format (first entry time %2 UTC [%3 s]; the other format gave %4 s, implausible)")
            .arg(format18 ? 18 : 14)
            .arg(describe(format18 ? firstSeconds18 : firstSeconds14))
            .arg(format18 ? firstSeconds18 : firstSeconds14)
            .arg(format18 ? firstSeconds14 : firstSeconds18);
    }
    hasPrimaryEntry = format18 ? primary18 : primary14;
    firstPrimaryStart = format18 ? minStart18 : minStart14;

    // The file-list size is recovered only as the default 0x380 and only when the data agrees:
    // the lowest Primary file must start exactly at 68 + 0x380.  No Primary entry means no
    // corroboration, so recovery fails.
    if (!hasPrimaryEntry || firstPrimaryStart != 68ULL + FbinstDefaultListSize) {
        return fail(QStringLiteral("Default file-list size 0x380 is not corroborated by the Primary file starts."));
    }

    // Surviving non-zero fields must agree with the recovered values.
    const quint16 currentVersion = readLe16(subMbr, 4);
    const quint16 currentListSize = readLe16(subMbr, 8);
    const quint16 currentPrimary = readLe16(subMbr, 10);
    if (currentListSize != 0 && currentListSize != FbinstDefaultListSize) {
        return fail(QStringLiteral("Surviving file-list size contradicts the default."));
    }
    if (currentPrimary != 0 && quint64(currentPrimary) != boundary) {
        return fail(QStringLiteral("Surviving Primary boundary contradicts the recovered one."));
    }
    quint16 version = format18 ? 0x0701 : 0x0601;
    if (currentVersion != 0) {
        const quint8 major = static_cast<quint8>(currentVersion & 0x00FF);
        const quint8 minor = static_cast<quint8>((currentVersion >> 8) & 0x00FF);
        const bool currentIs18 = major > 1 || (major == 1 && minor >= 7);
        if (major == 0 || major > 9 || minor > 99 || currentIs18 != format18) {
            return fail(QStringLiteral("Surviving version contradicts the file-list entry format."));
        }
        version = currentVersion;
    }

    FbinstRecovery result;
    result.version = version;
    result.listUsed = listUsed;
    result.listSize = FbinstDefaultListSize;
    result.primarySize = quint32(boundary);
    result.extendedSize = extendedSize;
    // Final gate: the ordinary file-list/area-layout chain with the recovered values.
    if (!validateFbinstFileList(*m_reader, baseLba, version, FbinstHeader{listUsed, FbinstDefaultListSize},
            result.primarySize, extendedSize, &readError)) {
        return fail(QStringLiteral("File-list/area-layout chain failed with the recovered values: %1").arg(readError));
    }
    result.note = QStringLiteral("Sub-MBR version/file-list size/primary boundary recovered from MBR normal-partition start, extended size and file-list parse "
        "(version 0x%1 [%2-byte entry format; +4 was 0x%3], file-list size 0x%4 [default, first Primary file at sector %5; +8 was 0x%6], "
        "primary boundary 0x%7 [= MBR start 0x%8 - extended 0x%9; +0x0A was 0x%10])%11")
        .arg(version, 4, 16, QLatin1Char('0'))
        .arg(format18 ? 18 : 14)
        .arg(currentVersion, 4, 16, QLatin1Char('0'))
        .arg(FbinstDefaultListSize, 0, 16)
        .arg(firstPrimaryStart)
        .arg(currentListSize, 0, 16)
        .arg(boundary, 0, 16)
        .arg(normalStart, 0, 16)
        .arg(extendedSize, 0, 16)
        .arg(currentPrimary, 0, 16)
        .arg(tieBreakNote);
    if (recovered) {
        *recovered = result;
    }
    return true;
}

ShowcaseAnalyzer::StructureProbe ShowcaseAnalyzer::probeCandidate(const CandidateEvidence &candidate) const
{
    return candidate.tool == CandidateTool::Bootice
        ? probeBooticeStructure(candidate.baseLba)
        : probeFbinstStructure(candidate.baseLba);
}

bool ShowcaseAnalyzer::persistCandidateEvidence(QSqlDatabase &partitionDb, const CandidateEvidence &evidence, qint64 *candidateId, QString *errorMessage) const
{
    QSqlQuery query(partitionDb);
    const QString detectionMode = evidence.structuralAnchor == QStringLiteral("None")
        ? QStringLiteral("SignatureCandidate")
        : evidence.signatureEvidence == QStringLiteral("Absent")
            ? QStringLiteral("StructureOnly")
            : QStringLiteral("SignatureAndStructure");
    query.prepare(QStringLiteral(
        "INSERT INTO HiddenAreaCandidates(Tool, Base_LBA, Signature_Run, Signature_Lead_Gap, Counter_Run, Distance_Run, AA55_Run, Normal_Partition_Run, Detection_Mode, Signature_Evidence, Structural_Anchor, Topology_Status, Metadata_Chain, Filesystem_Chain, Structure_Status, Final_Status, Reason) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    query.addBindValue(candidateToolName(evidence.tool));
    query.addBindValue(evidence.baseLba);
    query.addBindValue(evidence.signatureRun);
    query.addBindValue(evidence.signatureLeadGap);
    query.addBindValue(evidence.counterRun);
    query.addBindValue(evidence.distanceRun);
    query.addBindValue(evidence.aa55Run);
    query.addBindValue(evidence.normalPartitionRun);
    query.addBindValue(detectionMode);
    query.addBindValue(evidence.signatureEvidence);
    query.addBindValue(evidence.structuralAnchor);
    query.addBindValue(evidence.topologyStatus);
    query.addBindValue(QStringLiteral("NotEvaluated"));
    query.addBindValue(QStringLiteral("NotEvaluated"));
    query.addBindValue(QStringLiteral("NotEvaluated"));
    query.addBindValue(evidence.topologyStatus);
    query.addBindValue(evidence.reason);
    if (!execQuery(query, errorMessage)) {
        return false;
    }
    if (candidateId) {
        *candidateId = query.lastInsertId().toLongLong();
    }
    return true;
}

bool ShowcaseAnalyzer::updateCandidateStatus(QSqlDatabase &partitionDb, qint64 candidateId, const QString &status, const StructureProbe &probe, const QString &reason, QString *errorMessage) const
{
    QSqlQuery query(partitionDb);
    query.prepare(QStringLiteral("UPDATE HiddenAreaCandidates SET Metadata_Chain = ?, Filesystem_Chain = ?, Structure_Status = ?, Final_Status = ?, Reason = ? WHERE Candidate_ID = ?"));
    query.addBindValue(probe.metadataChain ? QStringLiteral("Passed") : QStringLiteral("Failed"));
    query.addBindValue(probe.filesystemChain ? QStringLiteral("Passed") : QStringLiteral("Failed"));
    query.addBindValue(status == QStringLiteral("Confirmed") ? QStringLiteral("Passed")
        : status == QStringLiteral("Rejected") ? QStringLiteral("Failed")
        : QStringLiteral("Partial"));
    query.addBindValue(status);
    query.addBindValue(reason);
    query.addBindValue(candidateId);
    return execQuery(query, errorMessage);
}

bool ShowcaseAnalyzer::readMbr(QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QSqlDatabase &fbinstDb, QString *errorMessage)
{
    const QByteArray mbr = readBytes(*m_reader, 0, SectorSize, errorMessage);
    if (mbr.size() != SectorSize) {
        return false;
    }
    if (!recordSummary(partitionDb, QStringLiteral("mbr_signature"), QStringLiteral("0x%1").arg(readLe16(mbr, 510), 4, 16, QLatin1Char('0')), errorMessage)) {
        return false;
    }

    // Phase 1 sweeps the MBR-unallocated ranges, where both tools place the hidden
    // area by construction.  Phase 2 continues into the allocated ranges, and runs
    // only when phase 1 produced nothing whose structure chains both hold -- an
    // adversary who covers the area with a forged partition entry lands there.
    const ScanRanges scanRanges = buildScanRanges();
    const bool runSignaturePath = m_candidatePaths != CandidatePaths::StructureOnly;
    const bool runStructuralPath = m_candidatePaths != CandidatePaths::SignatureOnly;
    QVector<CandidateEvidence> signatureCandidates;
    if (runSignaturePath) {
        signatureCandidates = scanRepeatedSignatureCandidates(scanRanges.unallocated, errorMessage);
        if (errorMessage && !errorMessage->isEmpty()) {
            return false;
        }
    }
    QVector<CandidateEvidence> structuralCandidates;
    if (runStructuralPath) {
        structuralCandidates = scanStructuralCandidates(scanRanges.unallocated, errorMessage);
        if (errorMessage && !errorMessage->isEmpty()) {
            return false;
        }
    }

    bool conclusive = false;
    for (const QVector<CandidateEvidence> *set : {&signatureCandidates, &structuralCandidates}) {
        for (const CandidateEvidence &candidate : *set) {
            if (candidate.structuralAnchor == QStringLiteral("None") && candidate.topologyStatus == QStringLiteral("WeakCandidate")) {
                continue;
            }
            const StructureProbe probe = probeCandidate(candidate);
            if (probe.metadataChain && probe.filesystemChain) {
                conclusive = true;
                break;
            }
        }
        if (conclusive) {
            break;
        }
    }

    const bool escalated = !conclusive && !scanRanges.allocated.isEmpty();
    if (escalated) {
        if (runSignaturePath) {
            signatureCandidates += scanRepeatedSignatureCandidates(scanRanges.allocated, errorMessage);
            if (errorMessage && !errorMessage->isEmpty()) {
                return false;
            }
        }
        if (runStructuralPath) {
            structuralCandidates += scanStructuralCandidates(scanRanges.allocated, errorMessage);
            if (errorMessage && !errorMessage->isEmpty()) {
                return false;
            }
        }
    }
    if (!recordSummary(partitionDb, QStringLiteral("scan_scope"), escalated
            ? QStringLiteral("MBR-unallocated ranges, then allocated ranges (phase 1 inconclusive)")
            : QStringLiteral("MBR-unallocated ranges only (phase 1 conclusive)"), errorMessage)) {
        return false;
    }
    if (!recordSummary(partitionDb, QStringLiteral("candidate_paths"),
            m_candidatePaths == CandidatePaths::SignatureOnly ? QStringLiteral("signature")
            : m_candidatePaths == CandidatePaths::StructureOnly ? QStringLiteral("structure")
            : QStringLiteral("both"), errorMessage)) {
        return false;
    }
    if (!recordSummary(partitionDb, QStringLiteral("repeated_signature_candidates"), QString::number(signatureCandidates.size()), errorMessage)) {
        return false;
    }
    if (!recordSummary(partitionDb, QStringLiteral("structural_candidates"), QString::number(structuralCandidates.size()), errorMessage)) {
        return false;
    }

    QMap<QString, CandidateEvidence> mergedCandidates;
    const auto candidateKey = [](const CandidateEvidence &candidate) {
        return QStringLiteral("%1:%2").arg(static_cast<int>(candidate.tool)).arg(candidate.baseLba);
    };
    for (const CandidateEvidence &candidate : signatureCandidates) {
        mergedCandidates.insert(candidateKey(candidate), candidate);
    }
    for (const CandidateEvidence &candidate : structuralCandidates) {
        const QString key = candidateKey(candidate);
        if (mergedCandidates.contains(key)) {
            CandidateEvidence merged = mergedCandidates.value(key);
            merged.structuralAnchor = candidate.structuralAnchor;
            mergedCandidates.insert(key, merged);
        } else {
            mergedCandidates.insert(key, candidate);
        }
    }
    QVector<CandidateEvidence> candidates;
    candidates.reserve(mergedCandidates.size());
    for (auto it = mergedCandidates.cbegin(); it != mergedCandidates.cend(); ++it) {
        candidates.append(it.value());
    }
    if (!recordSummary(partitionDb, QStringLiteral("merged_hidden_area_candidates"), QString::number(candidates.size()), errorMessage)) {
        return false;
    }

    bool hasAnalystCandidate = false;
    QString analystReason;
    QStringList confirmedNames;
    QStringList incompleteNames;
    for (const CandidateEvidence &candidate : candidates) {
        qint64 candidateId = -1;
        if (!persistCandidateEvidence(partitionDb, candidate, &candidateId, errorMessage)) {
            return false;
        }
        const bool structuralCandidate = candidate.structuralAnchor != QStringLiteral("None");
        if (!structuralCandidate && candidate.topologyStatus == QStringLiteral("WeakCandidate")) {
            continue;
        }

        const StructureProbe probe = probeCandidate(candidate);
        if (!probe.metadataChain || !probe.filesystemChain) {
            QString status = structuralCandidate || isStrongCandidate(candidate)
                ? QStringLiteral("Rejected")
                : candidate.topologyStatus;
            QString reason = probe.reason;
            if (candidate.signatureRun >= 2 && candidate.signatureRun < MinimumSignatureRunSectors) {
                status = QStringLiteral("Suspected");
                reason = QStringLiteral("Partial repeated signature with surviving topology, but a required structure chain is destroyed: %1").arg(probe.reason);
            }
            if (!updateCandidateStatus(partitionDb, candidateId, status, probe, reason, errorMessage)) {
                return false;
            }
            if (!hasAnalystCandidate && status == QStringLiteral("Suspected")) {
                hasAnalystCandidate = true;
                analystReason = reason;
            }
            continue;
        }

        QString validationError;
        m_resourceIoFailure = false;
        const bool valid = candidate.tool == CandidateTool::Bootice
            ? analyzeUltraIso(candidate.baseLba, partitionDb, booticeDb, &validationError)
            : analyzeFbinst(candidate.baseLba, partitionDb, fbinstDb, &validationError);
        if (!valid && m_resourceIoFailure) {
            // Both structure chains passed; only the final tool-specific stage could not run to the
            // end because of a resource or I/O failure.  That is not evidence against the candidate.
            const QString reason = QStringLiteral("Analysis incomplete (resource/I-O error): %1")
                .arg(validationError.isEmpty() ? QStringLiteral("Tool-specific structure validation could not complete.") : validationError);
            if (!updateCandidateStatus(partitionDb, candidateId, QStringLiteral("Incomplete"), probe, reason, errorMessage)) {
                return false;
            }
            incompleteNames.append(QStringLiteral("%1 at LBA %2 (Incomplete)").arg(candidateToolName(candidate.tool)).arg(candidate.baseLba));
            continue;
        }
        if (!valid) {
            const QString reason = validationError.isEmpty() ? QStringLiteral("Tool-specific structure validation failed.") : validationError;
            if (!updateCandidateStatus(partitionDb, candidateId, QStringLiteral("Rejected"), probe, reason, errorMessage)) {
                return false;
            }
            continue;
        }

        const QString name = candidateToolName(candidate.tool);
        const bool confirmedBySignature = isStrongCandidate(candidate);
        const QString status = QStringLiteral("Confirmed");
        QString validation = confirmedBySignature && candidate.tool == CandidateTool::Bootice
            ? QStringLiteral("64-sector -ELM coverage, normal MBR partition entries, VBR window 0x3F..0x5F, sector 64 MBR, full sector 96/249 partition-entry consistency, and %1 structures validated.")
                .arg(probe.fatBits == 16 ? QStringLiteral("FAT16") : QStringLiteral("FAT32"))
            : confirmedBySignature
                ? QStringLiteral("64-sector FBBF coverage, sector 64 Sub-MBR, file-list metadata, and area layout validated.")
                : QStringLiteral("Signature evidence is absent or insufficient; independent metadata and filesystem structure chains validated.");
        if (!probe.recoveryNote.isEmpty()) {
            // A5-class path: say which reduced-evidence path passed and what was recovered.
            validation = QStringLiteral("Structure chains validated through the A5-class reduced-evidence path (%1): %2")
                .arg(candidate.tool == CandidateTool::Bootice ? QStringLiteral("one erased Bootice partition entry corroborated by the hidden VBR")
                                                              : QStringLiteral("Fbinst Sub-MBR field recovery"))
                .arg(probe.recoveryNote);
        }
        if (!updateCandidateStatus(partitionDb, candidateId, status, probe, validation, errorMessage)) {
            return false;
        }
        confirmedNames.append(QStringLiteral("%1 at LBA %2 (%3)").arg(name).arg(candidate.baseLba).arg(status));
    }

    if (!incompleteNames.isEmpty()) {
        // An unfinished candidate keeps the whole run from being reported as complete, whatever else
        // was confirmed or flagged for review.
        const QStringList detail = confirmedNames + incompleteNames;
        return recordSummary(partitionDb, QStringLiteral("hidden_boot_type"),
                confirmedNames.isEmpty() ? QStringLiteral("Analysis incomplete")
                    : QStringLiteral("Confirmed %1 hidden area(s); analysis incomplete for %2").arg(confirmedNames.size()).arg(incompleteNames.size()), errorMessage)
            && recordSummary(partitionDb, QStringLiteral("hidden_boot_validation"), detail.join(QStringLiteral("; ")), errorMessage)
            && recordSummary(partitionDb, QStringLiteral("verification_status"), QStringLiteral("Incomplete"), errorMessage);
    }

    if (!confirmedNames.isEmpty()) {
        return recordSummary(partitionDb, QStringLiteral("hidden_boot_type"), QStringLiteral("Confirmed %1 hidden area(s)").arg(confirmedNames.size()), errorMessage)
            && recordSummary(partitionDb, QStringLiteral("hidden_boot_validation"), confirmedNames.join(QStringLiteral("; ")), errorMessage)
            && recordSummary(partitionDb, QStringLiteral("verification_status"), QStringLiteral("Passed"), errorMessage);
    }

    reportProgress(90, QStringLiteral("Recording repeated-signature detection outcome..."));
    if (hasAnalystCandidate) {
        return recordSummary(partitionDb, QStringLiteral("hidden_boot_type"), QStringLiteral("Candidate requires analyst review"), errorMessage)
            && recordSummary(partitionDb, QStringLiteral("hidden_boot_validation"), analystReason, errorMessage)
            && recordSummary(partitionDb, QStringLiteral("verification_status"), QStringLiteral("Needs analyst review"), errorMessage);
    }
    return recordSummary(partitionDb, QStringLiteral("hidden_boot_type"), QStringLiteral("No confirmed hidden area"), errorMessage)
        && recordSummary(partitionDb, QStringLiteral("verification_status"), QStringLiteral("Not applicable"), errorMessage);
}

bool ShowcaseAnalyzer::analyzeUltraIso(quint64 baseLba, QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QString *errorMessage)
{
    Q_UNUSED(partitionDb)

    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return false;
    }

    QByteArray booticeSector = readBytes(*m_reader, SectorSize * (baseLba + 96ULL), SectorSize, errorMessage);
    if (booticeSector.size() != SectorSize) {
        return false;
    }
    // A5-class path (2026-11-30): when exactly one of the +96/+249 entries is erased and the
    // survivor is corroborated by the hidden VBR, take the entry from the surviving sector.
    bool singleEntryPath = false;
    {
        const QByteArray sector249Probe = readBytes(*m_reader, SectorSize * (baseLba + 249ULL), SectorSize, errorMessage);
        if (sector249Probe.size() != SectorSize) {
            return false;
        }
        const BooticeEntryEvidence evidence = evaluateBooticeEntries(
            reinterpret_cast<const uchar *>(booticeSector.constData()) + BooticePartitionEntryOffset,
            reinterpret_cast<const uchar *>(sector249Probe.constData()) + BooticePartitionEntryOffset,
            baseLba, m_reader->size() / SectorSize);
        if (evidence.valid && evidence.singleEntry) {
            singleEntryPath = true;
            if (evidence.survivingSector == 249) {
                booticeSector = sector249Probe;
            }
        }
    }

    const quint8 partitionType = static_cast<quint8>(booticeSector[BooticePartitionEntryOffset + 4]);
    const quint32 relativeStartLba = readLe32(booticeSector, BooticePartitionEntryOffset + 8);
    const quint32 sectorCount = readLe32(booticeSector, BooticePartitionEntryOffset + 12);
    const quint64 startLba = baseLba + quint64(relativeStartLba);
    const quint64 size = quint64(sectorCount) * SectorSize;
    const quint64 imageSectors = m_reader->size() / SectorSize;
    if (partitionType == 0 || relativeStartLba == 0 || sectorCount == 0) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice sector 96 partition metadata is empty or invalid.");
        }
        return false;
    }
    if (imageSectors > 0 && (startLba >= imageSectors || startLba + quint64(sectorCount) > imageSectors)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice partition range is outside the evidence image: start LBA %1, sectors %2, image sectors %3.")
                .arg(relativeStartLba)
                .arg(sectorCount)
                .arg(imageSectors);
        }
        return false;
    }

    QSqlQuery insert(booticeDb);
    insert.prepare(QStringLiteral("INSERT INTO Bootice(Type, Start_LBA_Address, Start_LBA_Offset, Total_Sector_Count, Partition_Size) VALUES(?, ?, ?, ?, ?)"));
    insert.addBindValue(partitionTypeToString(partitionType));
    insert.addBindValue(formatHexDecimal(startLba, 8));
    insert.addBindValue(formatHexDecimal(quint64(startLba) * SectorSize, 8));
    insert.addBindValue(formatHexDecimal(sectorCount, 8));
    insert.addBindValue(formatHexDecimal(size, 8));
    if (!execQuery(insert, errorMessage)) {
        return false;
    }

    reportProgress(82, QStringLiteral("Reading Bootice signature sectors..."));
    const QByteArray easyBootSector = readBytes(*m_reader, SectorSize * (baseLba + BooticeMarkerSector), SectorSize, errorMessage);
    if (easyBootSector.size() != SectorSize) {
        return false;
    }

    const QString booticeSignature = formatSignatureBytes(easyBootSector.mid(71, 4));
    const QString easyBootSignature = formatSignatureBytes(easyBootSector.mid(480, 4));

    const QByteArray duplicateSector = readBytes(*m_reader, SectorSize * (baseLba + 249ULL), SectorSize, errorMessage);
    if (duplicateSector.size() != SectorSize) {
        return false;
    }
    if (!singleEntryPath && !booticePartitionEntriesMatch(booticeSector, duplicateSector)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice sector 249 full partition entry does not match sector 96.");
        }
        return false;
    }
    const bool easyBootPresent = easyBootSector.mid(480, 4) == QByteArrayLiteral("-ELC");
    const bool booticeMarkerPresent = easyBootSector.mid(71, 4) == QByteArrayLiteral("-ELM");
    const QString classification = easyBootPresent ? QStringLiteral("EasyBoot(Deep_Hidden)")
        : booticeMarkerPresent ? QStringLiteral("Bootice(Deep_Hidden)")
        : QStringLiteral("Bootice/EasyBoot(Structural_Hidden)");

    QSqlQuery sigInsert(booticeDb);
    sigInsert.prepare(QStringLiteral("INSERT INTO Bootice_Signatures(Bootice_Signature, EasyBoot_Signature, Classification) VALUES(?, ?, ?)"));
    sigInsert.addBindValue(booticeSignature);
    sigInsert.addBindValue(easyBootSignature);
    sigInsert.addBindValue(classification);
    if (!execQuery(sigInsert, errorMessage)) {
        return false;
    }

    reportProgress(90, QStringLiteral("Analyzing Bootice FAT32 metadata..."));
    if (!analyzeBooticeFat32(startLba, sectorCount, booticeDb, errorMessage)) {
        return false;
    }

    reportProgress(96, QStringLiteral("Enumerating Bootice root directory..."));
    return enumerateBooticeRoot(startLba, booticeDb, errorMessage);
}

void ShowcaseAnalyzer::recordPrimaryAreaSectors(quint64 start, quint32 fileSize)
{
    const quint32 sectorCount = fileSize > 510 ? quint32((fileSize + 509) / 510) : 1;
    for (quint32 i = 0; i < sectorCount; ++i) {
        m_primarySectors.append(start + i);
    }
}

void ShowcaseAnalyzer::recordExtendedAreaSectors(quint64 start, quint32 fileSize)
{
    const quint32 sectorCount = qMax<quint32>(1, quint32((fileSize + (SectorSize - 1)) / SectorSize));
    for (quint32 i = 0; i < sectorCount; ++i) {
        m_extendedSectors.append(start + i);
    }
}

bool ShowcaseAnalyzer::persistRemainingSectors(QSqlDatabase &fbinstDb, const QVector<quint64> &sectors, const QString &areaType, quint64 areaStart, quint64 areaEnd, QString *errorMessage)
{
    if (areaEnd < areaStart) {
        return true;
    }

    constexpr int BatchSize = 4096;
    QVariantList areaTypes;
    QVariantList sectorNumbers;

    auto flushBatch = [&]() -> bool {
        if (sectorNumbers.isEmpty()) {
            return true;
        }

        QSqlQuery insert(fbinstDb);
        insert.prepare(QStringLiteral("INSERT INTO Fbinst_Remaining_Sectors(Area_Type, Sector_Number) VALUES(?, ?)"));
        insert.addBindValue(areaTypes);
        insert.addBindValue(sectorNumbers);
        if (!insert.execBatch()) {
            if (errorMessage) {
                *errorMessage = insert.lastError().text();
            }
            return false;
        }

        areaTypes.clear();
        sectorNumbers.clear();
        return true;
    };

    int coveredIndex = 0;
    for (quint64 sector = areaStart; sector <= areaEnd; ++sector) {
        while (coveredIndex < sectors.size() && quint64(sectors[coveredIndex]) < sector) {
            ++coveredIndex;
        }
        if (coveredIndex < sectors.size() && quint64(sectors[coveredIndex]) == sector) {
            continue;
        }
        areaTypes.append(areaType);
        sectorNumbers.append(sector);
        if (sectorNumbers.size() >= BatchSize && !flushBatch()) {
            return false;
        }
    }

    return flushBatch();
}

bool ShowcaseAnalyzer::persistFbinstSectors(QSqlDatabase &fbinstDb, quint64 baseLba, const FbinstHeader &header, quint32 primarySize, quint32 extendedSize, QString *errorMessage)
{
    auto rollbackWithError = [&](const QString &message) -> bool {
        if (fbinstDb.isOpen()) {
            fbinstDb.rollback();
        }
        if (errorMessage) {
            *errorMessage = message;
        }
        return false;
    };

    if (!fbinstDb.transaction()) {
        if (errorMessage) {
            *errorMessage = fbinstDb.lastError().text();
        }
        return false;
    }

    const quint64 primaryDataStart = 68ULL + quint64(header.listSize);
    const quint64 primarySectorCount = quint64(primarySize);
    const quint64 primaryStart = baseLba + qMin(primaryDataStart, primarySectorCount);
    const quint64 primaryEnd = primarySectorCount == 0 ? baseLba : baseLba + primarySectorCount - 1;
    const quint64 extendedStart = baseLba + primarySectorCount;
    const quint64 extendedSectorCount = quint64(extendedSize);
    const quint64 extendedEnd = extendedSectorCount == 0 ? extendedStart - 1 : extendedStart + extendedSectorCount - 1;

    auto persistArea = [&](const QVector<quint64> &sectors, const QString &areaType, quint64 areaStart, quint64 areaEnd, int progressValue, const QString &progressMessage) -> bool {
        QVector<quint64> unique = sectors;
        std::sort(unique.begin(), unique.end());
        unique.erase(std::unique(unique.begin(), unique.end()), unique.end());

        if (!unique.isEmpty()) {
            constexpr int BatchSize = 4096;
            QVariantList areaTypes;
            QVariantList sectorNumbers;

            auto flushBatch = [&]() -> bool {
                if (sectorNumbers.isEmpty()) {
                    return true;
                }

                QSqlQuery insert(fbinstDb);
                insert.prepare(QStringLiteral("INSERT INTO Fbinst_Sectors(Area_Type, Sector_Number) VALUES(?, ?)"));
                insert.addBindValue(areaTypes);
                insert.addBindValue(sectorNumbers);
                if (!insert.execBatch()) {
                    if (errorMessage) {
                        *errorMessage = insert.lastError().text();
                    }
                    return false;
                }

                areaTypes.clear();
                sectorNumbers.clear();
                return true;
            };

            for (quint64 sector : unique) {
                areaTypes.append(areaType);
                sectorNumbers.append(sector);
                if (sectorNumbers.size() >= BatchSize && !flushBatch()) {
                    return false;
                }
            }

            if (!flushBatch()) {
                return false;
            }
        }

        reportProgress(progressValue, progressMessage);
        return persistRemainingSectors(fbinstDb, unique, areaType, areaStart, areaEnd, errorMessage);
    };

    if (!persistArea(m_primarySectors, QStringLiteral("Primary"), primaryStart, primaryEnd, 96, QStringLiteral("Recording Primary remaining sectors..."))) {
        fbinstDb.rollback();
        return false;
    }

    if (!persistArea(m_extendedSectors, QStringLiteral("Extended"), extendedStart, extendedEnd, 98, QStringLiteral("Recording Extended remaining sectors..."))) {
        fbinstDb.rollback();
        return false;
    }

    if (!fbinstDb.commit()) {
        return rollbackWithError(fbinstDb.lastError().text());
    }

    return true;
}

bool ShowcaseAnalyzer::analyzeFbinst(quint64 baseLba, QSqlDatabase &partitionDb, QSqlDatabase &fbinstDb, QString *errorMessage)
{
    Q_UNUSED(partitionDb)

    m_primarySectors.clear();
    m_extendedSectors.clear();

    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return false;
    }

    const QByteArray subMbr = readBytes(*m_reader, SectorSize * (baseLba + 64ULL), SectorSize * 4ULL, errorMessage);
    if (subMbr.size() != SectorSize * 4) {
        return false;
    }

    quint16 fbinstVersion = readLe16(subMbr, 4);
    FbinstHeader header{readLe16(subMbr, 6), readLe16(subMbr, 8)};
    quint32 primarySize = readLe16(subMbr, 10);
    quint32 extendedSize = readLe32(subMbr, 12);
    {
        // A5-class path (2026-11-30): if the Sub-MBR fails the original metadata test, use the
        // recovered fields (recoverFbinstSubMbr rejects anything ambiguous).  An intact Sub-MBR
        // keeps the original values untouched.
        const quint8 major0 = static_cast<quint8>(fbinstVersion & 0x00FF);
        const quint8 minor0 = static_cast<quint8>((fbinstVersion >> 8) & 0x00FF);
        const quint64 imageSectors0 = m_reader->size() / SectorSize;
        const quint64 totalArea0 = quint64(primarySize) + extendedSize;
        const bool intact = major0 > 0 && major0 <= 9 && minor0 <= 99
            && header.listSize > 0 && header.listUsed <= header.listSize
            && primarySize >= 68ULL + header.listSize
            && baseLba < imageSectors0 && totalArea0 > 0 && totalArea0 <= imageSectors0 - baseLba;
        if (!intact) {
            FbinstRecovery recovered;
            if (recoverFbinstSubMbr(baseLba, &recovered, nullptr)) {
                fbinstVersion = recovered.version;
                header = FbinstHeader{recovered.listUsed, recovered.listSize};
                primarySize = recovered.primarySize;
                extendedSize = recovered.extendedSize;
            }
        }
    }
    const QString version = formatFbinstVersion(fbinstVersion);
    const quint8 versionMajor = static_cast<quint8>(fbinstVersion & 0x00FF);
    const quint8 versionMinor = static_cast<quint8>((fbinstVersion >> 8) & 0x00FF);
    const quint64 imageSectors = m_reader->size() / SectorSize;
    const quint64 primaryDataStart = 68ULL + quint64(header.listSize);
    const quint64 totalFbinstSectors = quint64(primarySize) + quint64(extendedSize);

    if (versionMajor == 0 || versionMajor > 9 || versionMinor > 99) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Fbinst SubMBR version field is outside supported bounds: raw=0x%1, formatted=%2.")
                .arg(fbinstVersion, 4, 16, QLatin1Char('0'))
                .arg(version);
        }
        return false;
    }
    if (header.listSize == 0 || header.listUsed > header.listSize) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Fbinst file-list metadata is invalid: List_Used=%1, List_Size=%2.")
                .arg(header.listUsed)
                .arg(header.listSize);
        }
        return false;
    }
    if (primarySize == 0 || primarySize < primaryDataStart) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Fbinst Primary area is too small for the declared file-list layout: Primary_Size=%1, required data start sector=%2.")
                .arg(primarySize)
                .arg(primaryDataStart);
        }
        return false;
    }
    if (totalFbinstSectors == 0 || (imageSectors > 0 && (baseLba >= imageSectors || totalFbinstSectors > imageSectors - baseLba))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Fbinst declared area exceeds the evidence image: Primary_Size=%1, Extended_Size=%2, image sectors=%3.")
                .arg(primarySize)
                .arg(extendedSize)
                .arg(imageSectors - baseLba);
        }
        return false;
    }
    if (!validateFbinstFileList(*m_reader, baseLba, fbinstVersion, header, primarySize, extendedSize, errorMessage)) {
        return false;
    }

    QSqlQuery insert(fbinstDb);
    insert.prepare(QStringLiteral("INSERT INTO Fbinst(Fbinst_Version, List_Used, List_Size, Primary_Size, Extended_Size) VALUES(?, ?, ?, ?, ?)"));
    insert.addBindValue(version);
    insert.addBindValue(header.listUsed);
    insert.addBindValue(header.listSize);
    insert.addBindValue(primarySize);
    insert.addBindValue(extendedSize);
    if (!execQuery(insert, errorMessage)) {
        return false;
    }

    reportProgress(84, QStringLiteral("Parsing Fbinst file list..."));
    if (!analyzeFbinstFileList(*m_reader, baseLba, fbinstVersion, header, fbinstDb, errorMessage)) {
        return false;
    }

    reportProgress(94, QStringLiteral("Recording Fbinst sector coverage..."));
    return persistFbinstSectors(fbinstDb, baseLba, header, primarySize, extendedSize, errorMessage);
}

bool ShowcaseAnalyzer::analyzeFbinstFileList(ImageReader &reader, quint64 baseLba, quint16 fbinstVersion, const FbinstHeader &header, QSqlDatabase &fbinstDb, QString *errorMessage)
{
    if (header.listUsed == 0) {
        return true;
    }

    const QByteArray fileListSectors = readBytes(reader, SectorSize * (baseLba + 68ULL), SectorSize * quint64(header.listUsed), errorMessage);
    if (fileListSectors.isEmpty()) {
        return false;
    }

    QByteArray fileList;
    fileList.reserve(int(quint64(header.listUsed) * 510ULL));
    for (quint16 sectorIndex = 0; sectorIndex < header.listUsed; ++sectorIndex) {
        const int sectorOffset = int(sectorIndex) * int(SectorSize);
        if (sectorOffset + int(SectorSize) > fileListSectors.size()) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Corrupted Fbinst file list sector stream.");
            }
            return false;
        }
        fileList.append(fileListSectors.constData() + sectorOffset, 510);
    }

    const quint8 versionMajor = static_cast<quint8>(fbinstVersion & 0x00FF);
    const quint8 versionMinor = static_cast<quint8>((fbinstVersion >> 8) & 0x00FF);
    const bool has64BitModifiedTime = versionMajor > 1 || (versionMajor == 1 && versionMinor >= 7);
    const int entryHeaderSize = has64BitModifiedTime ? 18 : 14;

    int offset = 0;
    while (offset < fileList.size() && static_cast<quint8>(fileList[offset]) != 0) {
        if (offset + entryHeaderSize > fileList.size()) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Corrupted Fbinst file list.");
            }
            return false;
        }

        const quint8 areaType = static_cast<quint8>(fileList[offset + 1]);
        const quint32 fileStart = readLe32(fileList, offset + 2);
        const quint32 fileSize = readLe32(fileList, offset + 6);
        quint64 modifiedTime = has64BitModifiedTime ? readLe64(fileList, offset + 10) : readLe32(fileList, offset + 10);
        // v1.701 stores the 8-byte modified time with the low dword 0 and the Unix seconds in the
        // high dword; decode those as seconds = value >> 32.  Any other 8-byte value, and every
        // 4-byte (v1.607) value, keeps the plain reading.
        if (has64BitModifiedTime && (modifiedTime & 0xFFFFFFFFULL) == 0) {
            modifiedTime >>= 32;
        }
        if (areaType != 0 && areaType != 1) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Corrupted Fbinst file list: invalid data area type %1 at offset %2.")
                    .arg(areaType)
                    .arg(offset);
            }
            return false;
        }
        if (fileSize == 0) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Corrupted Fbinst file list: zero-sized file entry at offset %1.").arg(offset);
            }
            return false;
        }
        offset += entryHeaderSize;

        QByteArray nameBytes;
        while (offset < fileList.size() && fileList[offset] != '\0') {
            nameBytes.append(fileList[offset]);
            ++offset;
        }
        if (offset < fileList.size()) {
            ++offset;
        }
        if (nameBytes.isEmpty()) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Corrupted Fbinst file list: empty file name.");
            }
            return false;
        }

        QSqlQuery insert(fbinstDb);
        insert.prepare(QStringLiteral("INSERT INTO Fbinst_List(File_Names, Type_Of_DataArea, File_Start_Sector, File_Start_Offset, File_Size, Modified_Time) VALUES(?, ?, ?, ?, ?, ?)"));
        insert.addBindValue(QString::fromLatin1(nameBytes));
        insert.addBindValue(dataAreaToString(areaType));
        const quint64 absoluteFileStart = baseLba + quint64(fileStart);
        insert.addBindValue(formatHexDecimal(absoluteFileStart, 8));
        insert.addBindValue(formatHexDecimal(absoluteFileStart * SectorSize, 8));
        insert.addBindValue(formatHexDecimal(fileSize, 8));
        insert.addBindValue(formatUnixTime(modifiedTime));
        if (!execQuery(insert, errorMessage)) {
            return false;
        }

        if (areaType == 0) {
            recordPrimaryAreaSectors(absoluteFileStart, fileSize);
        } else if (areaType == 1) {
            recordExtendedAreaSectors(absoluteFileStart, fileSize);
        }
    }

    return true;
}

bool ShowcaseAnalyzer::enumeratePartitions(QSqlDatabase &partitionDb, QString *errorMessage)
{
    if (QFileInfo(m_sourcePath).suffix().compare(QStringLiteral("e01"), Qt::CaseInsensitive) == 0) {
        return enumerateMbrPartitionsFromReader(partitionDb, errorMessage);
    }

    TSK_IMG_INFO *image = tsk_img_open_utf8_sing(m_sourcePath.toUtf8().constData(), TSK_IMG_TYPE_DETECT, 0);
    if (!image) {
        return enumerateMbrPartitionsFromReader(partitionDb, errorMessage);
    }

    TSK_VS_INFO *volumeSystem = tsk_vs_open(image, 0, TSK_VS_TYPE_DETECT);
    if (!volumeSystem) {
        tsk_img_close(image);
        return enumerateMbrPartitionsFromReader(partitionDb, errorMessage);
    }

    quint64 totalBytes = 0;
    for (TSK_PNUM_T index = 0; index < volumeSystem->part_count; ++index) {
        const TSK_VS_PART_INFO *part = tsk_vs_part_get(volumeSystem, index);
        if (!part) {
            continue;
        }
        totalBytes += quint64(part->len) * SectorSize;
        QSqlQuery insert(partitionDb);
        insert.prepare(QStringLiteral("INSERT INTO Partitions(Number, Type, Start_LBA_Address, Total_Sector_Count, Partition_Size, Partition_Size_MB_GB) VALUES(?, ?, ?, ?, ?, ?)"));
        const quint64 partitionSize = quint64(part->len) * SectorSize;
        insert.addBindValue(int(part->addr));
        insert.addBindValue(QString::fromUtf8(part->desc));
        insert.addBindValue(quint64(part->start));
        insert.addBindValue(quint64(part->len));
        insert.addBindValue(partitionSize);
        insert.addBindValue(formatPartitionSize(partitionSize));
        if (!execQuery(insert, errorMessage)) {
            tsk_vs_close(volumeSystem);
            tsk_img_close(image);
            return false;
        }
    }

    tsk_vs_close(volumeSystem);
    tsk_img_close(image);
    return recordSummary(partitionDb, QStringLiteral("total_partition_bytes"), QString::number(totalBytes), errorMessage);
}

bool ShowcaseAnalyzer::enumerateMbrPartitionsFromReader(QSqlDatabase &partitionDb, QString *errorMessage)
{
    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return false;
    }

    const QByteArray mbr = readBytes(*m_reader, 0, SectorSize, errorMessage);
    if (mbr.size() != SectorSize) {
        return false;
    }

    for (int slot = 0; slot < 4; ++slot) {
        const int offset = 446 + slot * 16;
        const quint8 partitionType = static_cast<quint8>(mbr[offset + 4]);
        if (partitionType == 0xee) {
            return enumerateGptPartitionsFromReader(partitionDb, errorMessage);
        }
    }

    quint64 totalBytes = 0;
    for (int slot = 0; slot < 4; ++slot) {
        const int offset = 446 + slot * 16;
        const quint8 partitionType = static_cast<quint8>(mbr[offset + 4]);
        const quint32 startLba = readLe32(mbr, offset + 8);
        const quint32 sectorCount = readLe32(mbr, offset + 12);
        if (partitionType == 0 && startLba == 0 && sectorCount == 0) {
            continue;
        }

        const quint64 partitionSize = quint64(sectorCount) * SectorSize;
        const quint64 readableBytes = m_reader ? m_reader->size() : 0;
        const quint64 partitionStartBytes = quint64(startLba) * SectorSize;
        const quint64 boundedSize = readableBytes > partitionStartBytes
            ? qMin(partitionSize, readableBytes - partitionStartBytes)
            : partitionSize;
        totalBytes += boundedSize;

        QSqlQuery insert(partitionDb);
        insert.prepare(QStringLiteral("INSERT INTO Partitions(Number, Type, Start_LBA_Address, Total_Sector_Count, Partition_Size, Partition_Size_MB_GB) VALUES(?, ?, ?, ?, ?, ?)"));
        insert.addBindValue(slot + 1);
        insert.addBindValue(partitionTypeToString(partitionType));
        insert.addBindValue(quint64(startLba));
        insert.addBindValue(quint64(sectorCount));
        insert.addBindValue(partitionSize);
        insert.addBindValue(formatPartitionSize(partitionSize));
        if (!execQuery(insert, errorMessage)) {
            return false;
        }
    }

    return recordSummary(partitionDb, QStringLiteral("total_partition_bytes"), QString::number(totalBytes), errorMessage)
        && recordSummary(partitionDb, QStringLiteral("partition_enumerator"), QStringLiteral("MBR parser via ImageReader"), errorMessage);
}

bool ShowcaseAnalyzer::enumerateGptPartitionsFromReader(QSqlDatabase &partitionDb, QString *errorMessage)
{
    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return false;
    }

    const QByteArray header = readBytes(*m_reader, SectorSize, SectorSize, errorMessage);
    if (header.size() != SectorSize) {
        return false;
    }
    if (header.left(8) != QByteArrayLiteral("EFI PART")) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Protective MBR was found, but GPT header signature is missing.");
        }
        return false;
    }

    const quint64 entriesStartLba = readLe64(header, 72);
    const quint32 numberOfEntries = readLe32(header, 80);
    const quint32 entrySize = readLe32(header, 84);
    if (entriesStartLba == 0 || numberOfEntries == 0 || entrySize < 128 || entrySize > 4096 || numberOfEntries > 16384) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("GPT partition entry metadata is outside supported bounds.");
        }
        return false;
    }

    const quint64 entriesSize = quint64(numberOfEntries) * entrySize;
    if (entriesSize > 64ULL * 1024ULL * 1024ULL) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("GPT partition entry array is too large to read safely.");
        }
        return false;
    }

    const QByteArray entries = readBytes(*m_reader, entriesStartLba * SectorSize, entriesSize, errorMessage);
    if (quint64(entries.size()) != entriesSize) {
        return false;
    }

    quint64 totalBytes = 0;
    int visibleIndex = 1;
    for (quint32 index = 0; index < numberOfEntries; ++index) {
        const int offset = static_cast<int>(quint64(index) * entrySize);
        if (offset + int(entrySize) > entries.size() || isZeroGuid(entries, offset)) {
            continue;
        }

        const QByteArray entry = entries.mid(offset, static_cast<int>(entrySize));
        const quint64 firstLba = readLe64(entry, 32);
        const quint64 lastLba = readLe64(entry, 40);
        if (lastLba < firstLba) {
            continue;
        }

        const quint64 sectorCount = lastLba - firstLba + 1;
        const quint64 partitionSize = sectorCount * SectorSize;
        totalBytes += partitionSize;

        const QString name = readGptName(entry);
        QSqlQuery insert(partitionDb);
        insert.prepare(QStringLiteral("INSERT INTO Partitions(Number, Type, Start_LBA_Address, Total_Sector_Count, Partition_Size, Partition_Size_MB_GB) VALUES(?, ?, ?, ?, ?, ?)"));
        insert.addBindValue(visibleIndex++);
        insert.addBindValue(name.isEmpty() ? QStringLiteral("GPT Partition") : QStringLiteral("GPT: %1").arg(name));
        insert.addBindValue(firstLba);
        insert.addBindValue(sectorCount);
        insert.addBindValue(partitionSize);
        insert.addBindValue(formatPartitionSize(partitionSize));
        if (!execQuery(insert, errorMessage)) {
            return false;
        }
    }

    return recordSummary(partitionDb, QStringLiteral("total_partition_bytes"), QString::number(totalBytes), errorMessage)
        && recordSummary(partitionDb, QStringLiteral("partition_enumerator"), QStringLiteral("GPT parser via ImageReader"), errorMessage);
}

bool ShowcaseAnalyzer::persistBooticeFat32Info(const BooticeFat32Info &info, QSqlDatabase &booticeDb, QString *errorMessage) const
{
    QSqlQuery insert(booticeDb);
    insert.prepare(QStringLiteral(
        "INSERT INTO Bootice_Fat32_Info("
        "Volume_Start_LBA, Volume_Sector_Count, Bytes_Per_Sector, Sectors_Per_Cluster, Reserved_Sectors, FAT_Count, "
        "FAT_Size_Sectors, Root_Cluster, FAT_Start_LBA, Data_Start_LBA, Cluster_Count"
        ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    insert.addBindValue(info.volumeStartLba);
    insert.addBindValue(info.volumeSectorCount);
    insert.addBindValue(info.bytesPerSector);
    insert.addBindValue(info.sectorsPerCluster);
    insert.addBindValue(info.reservedSectors);
    insert.addBindValue(info.fatCount);
    insert.addBindValue(info.fatSizeSectors);
    insert.addBindValue(info.rootCluster);
    insert.addBindValue(info.fatStartLba);
    insert.addBindValue(info.dataStartLba);
    insert.addBindValue(info.clusterCount);
    return execQuery(insert, errorMessage);
}

bool ShowcaseAnalyzer::persistBooticeFat32Ranges(const BooticeFat32Info &info, const QByteArray &fat, QSqlDatabase &booticeDb, QString *errorMessage)
{
    if (info.clusterCount == 0 || info.clusterCount > quint64(std::numeric_limits<quint32>::max()) - 2ULL) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice FAT32 cluster count is outside supported bounds: %1.").arg(info.clusterCount);
        }
        return false;
    }

    auto insertCoverageRange = [&](const QString &type, quint32 startCluster, quint32 endCluster, const QString &notes) -> bool {
        QSqlQuery insert(booticeDb);
        insert.prepare(QStringLiteral(
            "INSERT INTO Bootice_Coverage(Coverage_Type, Start_Cluster, End_Cluster, Cluster_Count, Notes) "
            "VALUES(?, ?, ?, ?, ?)"));
        insert.addBindValue(type);
        insert.addBindValue(startCluster);
        insert.addBindValue(endCluster);
        insert.addBindValue(quint64(endCluster) - quint64(startCluster) + 1ULL);
        insert.addBindValue(notes);
        return execQuery(insert, errorMessage);
    };

    auto insertRemainingRange = [&](quint32 startCluster, quint32 endCluster) -> bool {
        const quint64 clusterCount = quint64(endCluster) - quint64(startCluster) + 1ULL;
        const quint64 startLba = info.dataStartLba + (quint64(startCluster) - 2ULL) * info.sectorsPerCluster;
        const quint64 endLba = info.dataStartLba + (quint64(endCluster) - 1ULL) * info.sectorsPerCluster - 1ULL;
        QSqlQuery insert(booticeDb);
        insert.prepare(QStringLiteral(
            "INSERT INTO Bootice_Remaining_Clusters(Start_Cluster, End_Cluster, Start_LBA, End_LBA, Cluster_Count, Byte_Count) "
            "VALUES(?, ?, ?, ?, ?, ?)"));
        insert.addBindValue(startCluster);
        insert.addBindValue(endCluster);
        insert.addBindValue(startLba);
        insert.addBindValue(endLba);
        insert.addBindValue(clusterCount);
        insert.addBindValue(clusterCount * info.sectorsPerCluster * info.bytesPerSector);
        return execQuery(insert, errorMessage);
    };

    bool haveFreeRange = false;
    bool haveAllocatedRange = false;
    quint32 freeStart = 0;
    quint32 freeEnd = 0;
    quint32 allocatedStart = 0;
    quint32 allocatedEnd = 0;

    auto flushFree = [&]() -> bool {
        if (!haveFreeRange) {
            return true;
        }
        const bool ok = insertRemainingRange(freeStart, freeEnd);
        haveFreeRange = false;
        return ok;
    };
    auto flushAllocated = [&]() -> bool {
        if (!haveAllocatedRange) {
            return true;
        }
        const bool ok = insertCoverageRange(QStringLiteral("Allocated"), allocatedStart, allocatedEnd, QStringLiteral("FAT32 cluster currently allocated by FAT."));
        haveAllocatedRange = false;
        return ok;
    };

    const quint32 lastCluster = quint32(info.clusterCount + 1ULL);
    for (quint32 cluster = 2; cluster <= lastCluster; ++cluster) {
        const bool free = fatEntry(fat, cluster, info.fatBits) == 0;   // FAT16 or FAT32 entry width
        if (free) {
            if (!flushAllocated()) {
                return false;
            }
            if (!haveFreeRange) {
                freeStart = cluster;
                freeEnd = cluster;
                haveFreeRange = true;
            } else {
                freeEnd = cluster;
            }
        } else {
            if (!flushFree()) {
                return false;
            }
            if (!haveAllocatedRange) {
                allocatedStart = cluster;
                allocatedEnd = cluster;
                haveAllocatedRange = true;
            } else {
                allocatedEnd = cluster;
            }
        }
    }

    return flushFree() && flushAllocated();
}

bool ShowcaseAnalyzer::scanBooticeDeletedFiles(const BooticeFat32Info &info, const QByteArray &fat, QSqlDatabase &booticeDb, QString *errorMessage)
{
    auto clusterToOffset = [&](quint32 cluster) -> quint64 {
        return (info.dataStartLba + (quint64(cluster) - 2ULL) * info.sectorsPerCluster) * info.bytesPerSector;
    };
    auto validCluster = [&](quint32 cluster) -> bool {
        return cluster >= 2 && quint64(cluster) <= info.clusterCount + 1ULL;
    };

    QVector<quint32> pendingDirs;
    QSet<quint32> visitedDirs;
    int deletedCount = 0;
    const bool fat16 = info.fatBits == 16;
    const QString fsName = fat16 ? QStringLiteral("FAT16") : QStringLiteral("FAT32");

    // Records deleted entries found in one directory's bytes and queues its subdirectories.
    // directoryCluster is 0 for the FAT16 fixed root-directory region.
    auto scanEntries = [&](const QByteArray &data, quint32 directoryCluster) -> bool {
        for (int offset = 0; offset + 32 <= data.size(); offset += 32) {
            const QByteArray entry = data.mid(offset, 32);
            const quint8 first = static_cast<quint8>(entry[0]);
            const quint8 attributes = static_cast<quint8>(entry[11]);
            if (first == 0x00) {
                continue;
            }
            if (attributes == 0x0F || (attributes & 0x08)) {
                continue;
            }

            // FAT32 keeps the high word at 0x14; on FAT16 that field is not part of the cluster number.
            const quint32 startCluster = fat16
                ? quint32(readLe16(entry, 26))
                : (quint32(readLe16(entry, 20)) << 16) | readLe16(entry, 26);
            const quint32 fileSize = readLe32(entry, 28);
            const bool isDirectory = (attributes & 0x10) != 0;

            if (first == 0xE5) {
                if (!looksLikeDirectoryEntry(entry)) {
                    continue;
                }
                const QString name = decodeFatShortName(entry.left(11), true);
                QSqlQuery insert(booticeDb);
                insert.prepare(QStringLiteral(
                    "INSERT INTO Bootice_Deleted_Files("
                    "Directory_Cluster, Entry_Offset, Name_83, Attributes, Start_Cluster, File_Size, Recovery_Method, Validation_Status, Notes"
                    ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"));
                insert.addBindValue(directoryCluster);
                insert.addBindValue(offset);
                insert.addBindValue(name);
                insert.addBindValue(fatAttributesToString(attributes));
                insert.addBindValue(startCluster);
                insert.addBindValue(fileSize);
                insert.addBindValue(isDirectory ? QStringLiteral("Directory metadata only") : QStringLiteral("%1 deleted directory entry; data clusters are free candidates").arg(fsName));
                insert.addBindValue(validCluster(startCluster) ? QStringLiteral("Candidate") : QStringLiteral("Rejected"));
                insert.addBindValue(validCluster(startCluster)
                    ? QStringLiteral("Deleted entry found. File data should be recovered from remaining free clusters and validated by format carver.")
                    : QStringLiteral("Deleted entry start cluster is outside %1 data area.").arg(fsName));
                if (!execQuery(insert, errorMessage)) {
                    return false;
                }
                ++deletedCount;
                continue;
            }

            if (isDirectory && validCluster(startCluster)) {
                const QString name = decodeFatShortName(entry.left(11), false);
                if (name != QStringLiteral(".") && name != QStringLiteral("..")) {
                    pendingDirs.append(startCluster);
                }
            }
        }
        return true;
    };

    if (fat16) {
        // FAT16: the root directory is a fixed region between the FATs and the data area.
        const quint64 rootBytes = quint64(info.rootDirSectors) * info.bytesPerSector;
        const QByteArray rootData = readBytes(*m_reader, info.rootDirStartLba * info.bytesPerSector, rootBytes, errorMessage);
        if (quint64(rootData.size()) != rootBytes) {
            return false;
        }
        if (!scanEntries(rootData, 0)) {
            return false;
        }
    } else {
        pendingDirs.append(info.rootCluster);
    }

    while (!pendingDirs.isEmpty()) {
        const quint32 directoryCluster = pendingDirs.takeLast();
        if (!validCluster(directoryCluster) || visitedDirs.contains(directoryCluster)) {
            continue;
        }
        visitedDirs.insert(directoryCluster);

        quint32 currentCluster = directoryCluster;
        QSet<quint32> chainGuard;
        while (validCluster(currentCluster) && !chainGuard.contains(currentCluster)) {
            chainGuard.insert(currentCluster);
            const quint64 clusterBytes = quint64(info.sectorsPerCluster) * info.bytesPerSector;
            const QByteArray clusterData = readBytes(*m_reader, clusterToOffset(currentCluster), clusterBytes, errorMessage);
            if (quint64(clusterData.size()) != clusterBytes) {
                return false;
            }
            if (!scanEntries(clusterData, directoryCluster)) {
                return false;
            }

            const quint32 nextCluster = fatEntry(fat, currentCluster, info.fatBits);
            if (isFatEndOfChain(nextCluster, info.fatBits) || !validCluster(nextCluster)) {
                break;
            }
            currentCluster = nextCluster;
        }
    }

    Q_UNUSED(deletedCount)
    return true;
}

bool ShowcaseAnalyzer::analyzeBooticeFat32(quint64 startLba, quint64 sectorCount, QSqlDatabase &booticeDb, QString *errorMessage)
{
    if (!m_reader || !m_reader->isOpen()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Image reader is not open.");
        }
        return false;
    }

    const QByteArray bootSector = readBytes(*m_reader, startLba * SectorSize, SectorSize, errorMessage);
    if (bootSector.size() != SectorSize) {
        return false;
    }
    if (static_cast<quint8>(bootSector[510]) != 0x55 || static_cast<quint8>(bootSector[511]) != 0xAA) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice hidden volume does not contain a valid FAT boot-sector signature.");
        }
        return false;
    }

    // FAT12/16 support (2026-11-30): FAT32 values are computed exactly as before; FAT16 adds the
    // fixed root-directory region between the FATs and the data area.
    const FatGeometry geometry = readFatGeometry(bootSector, sectorCount);
    BooticeFat32Info info;
    info.volumeStartLba = startLba;
    info.bytesPerSector = geometry.bytesPerSector;
    info.sectorsPerCluster = geometry.sectorsPerCluster;
    info.reservedSectors = geometry.reservedSectors;
    info.fatCount = geometry.fatCount;
    info.fatSizeSectors = geometry.fatSize;
    info.rootCluster = geometry.rootCluster;
    info.fatBits = geometry.fatBits;
    info.rootEntryCount = geometry.rootEntryCount;
    info.rootDirSectors = geometry.rootDirSectors;
    info.volumeSectorCount = geometry.totalSectors;
    if (info.volumeSectorCount == 0 || info.volumeSectorCount > sectorCount) {
        info.volumeSectorCount = sectorCount;
    }

    const bool rootValid = info.fatBits == 32 ? info.rootCluster >= 2
        : info.fatBits == 16 ? info.rootEntryCount > 0
        : false;   // FAT12 is not supported
    if ((info.bytesPerSector != 512 && info.bytesPerSector != 1024 && info.bytesPerSector != 2048 && info.bytesPerSector != 4096)
        || !isPowerOfTwo(info.sectorsPerCluster)
        || info.reservedSectors == 0
        || info.fatCount == 0
        || info.fatSizeSectors == 0
        || !rootValid) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice hidden volume %1 BPB is invalid or unsupported.")
                .arg(info.fatBits == 16 ? QStringLiteral("FAT16") : info.fatBits == 12 ? QStringLiteral("FAT12") : QStringLiteral("FAT32"));
        }
        return false;
    }

    info.fatStartLba = startLba + info.reservedSectors;
    info.rootDirStartLba = info.fatStartLba + quint64(info.fatCount) * info.fatSizeSectors;
    info.dataStartLba = info.rootDirStartLba + info.rootDirSectors;   // rootDirSectors == 0 for FAT32
    const quint64 dataStartRelative = info.dataStartLba - startLba;
    if (dataStartRelative >= info.volumeSectorCount) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice FAT32 data area starts outside the hidden volume.");
        }
        return false;
    }
    info.clusterCount = (info.volumeSectorCount - dataStartRelative) / info.sectorsPerCluster;
    if (info.clusterCount == 0) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice FAT32 data area contains no clusters.");
        }
        return false;
    }

    const quint64 fatBytes = quint64(info.fatSizeSectors) * info.bytesPerSector;
    if (fatBytes == 0 || fatBytes > quint64(std::numeric_limits<qsizetype>::max())) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Bootice FAT32 table is too large to read safely: %1 bytes.").arg(fatBytes);
        }
        return false;
    }
    const QByteArray fat = readBytes(*m_reader, info.fatStartLba * info.bytesPerSector, fatBytes, errorMessage);
    if (quint64(fat.size()) != fatBytes) {
        return false;
    }

    if (!booticeDb.transaction()) {
        if (errorMessage) {
            *errorMessage = booticeDb.lastError().text();
        }
        return false;
    }

    auto rollback = [&]() -> bool {
        booticeDb.rollback();
        return false;
    };

    if (!persistBooticeFat32Info(info, booticeDb, errorMessage)) {
        return rollback();
    }
    reportProgress(91, QStringLiteral("Recording Bootice FAT32 remaining clusters..."));
    if (!persistBooticeFat32Ranges(info, fat, booticeDb, errorMessage)) {
        return rollback();
    }
    reportProgress(94, QStringLiteral("Scanning Bootice FAT32 deleted directory entries..."));
    if (!scanBooticeDeletedFiles(info, fat, booticeDb, errorMessage)) {
        return rollback();
    }

    if (!booticeDb.commit()) {
        if (errorMessage) {
            *errorMessage = booticeDb.lastError().text();
        }
        return false;
    }
    return true;
}

bool ShowcaseAnalyzer::enumerateBooticeRoot(quint64 startLba, QSqlDatabase &booticeDb, QString *errorMessage)
{
    QString tskSourcePath = m_sourcePath;
    QTemporaryFile temporaryRaw;
    if (QFileInfo(m_sourcePath).suffix().compare(QStringLiteral("e01"), Qt::CaseInsensitive) == 0) {
        if (!m_reader || !m_reader->isOpen()) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Image reader is not open.");
            }
            return false;
        }
        reportProgress(78, QStringLiteral("Preparing E01 image for Bootice filesystem listing..."));
        if (!materializeReaderToRawFile(*m_reader, temporaryRaw, errorMessage, &m_resourceIoFailure)) {
            return false;
        }
        tskSourcePath = temporaryRaw.fileName();
    }

    TSK_IMG_INFO *image = tsk_img_open_utf8_sing(tskSourcePath.toUtf8().constData(), TSK_IMG_TYPE_DETECT, 0);
    if (!image) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("libtsk could not open the Bootice image.");
        }
        return false;
    }

    TSK_FS_INFO *filesystem = tsk_fs_open_img(image, startLba * SectorSize, TSK_FS_TYPE_DETECT);
    if (!filesystem) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("libtsk could not open the Bootice filesystem.");
        }
        tsk_img_close(image);
        return false;
    }

    TSK_FS_DIR *rootDir = tsk_fs_dir_open(filesystem, "/");
    if (!rootDir) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("libtsk could not open the Bootice root directory.");
        }
        tsk_fs_close(filesystem);
        tsk_img_close(image);
        return false;
    }

    for (size_t i = 0; i < tsk_fs_dir_getsize(rootDir); ++i) {
        const TSK_FS_FILE *entry = tsk_fs_dir_get(rootDir, i);
        if (!entry || !entry->name || !entry->meta) {
            continue;
        }

        const char *name = entry->name->name;
        if (!name || name[0] == '\0' || QByteArray(name) == QByteArrayLiteral(".") || QByteArray(name) == QByteArrayLiteral("..")) {
            continue;
        }

        QSqlQuery insert(booticeDb);
        insert.prepare(QStringLiteral("INSERT INTO Bootice_List(Name, Type, Size, Create_Date, Modify_Date) VALUES(?, ?, ?, ?, ?)"));
        insert.addBindValue(QString::fromUtf8(name));
        insert.addBindValue(entry->meta->type == TSK_FS_META_TYPE_DIR ? QStringLiteral("DIR") : QStringLiteral("FILE"));
        insert.addBindValue(formatHexDecimal(quint64(entry->meta->size), 8));
        insert.addBindValue(formatUnixTime(static_cast<quint32>(entry->meta->crtime)));
        insert.addBindValue(formatUnixTime(static_cast<quint32>(entry->meta->mtime)));
        if (!execQuery(insert, errorMessage)) {
            tsk_fs_dir_close(rootDir);
            tsk_fs_close(filesystem);
            tsk_img_close(image);
            return false;
        }
    }

    tsk_fs_dir_close(rootDir);
    tsk_fs_close(filesystem);
    tsk_img_close(image);
    return true;
}








