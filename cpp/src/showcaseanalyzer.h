#pragma once

#include "imagereader.h"

#include <QDateTime>
#include <QSet>
#include <QSqlDatabase>
#include <QString>
#include <QVector>

#include <functional>
#include <memory>

class ShowcaseAnalyzer
{
public:
    static constexpr quint32 SectorSize = 512;
    static constexpr quint32 ClusterSize = 4096;

    explicit ShowcaseAnalyzer(const QString &sourcePath);

    // Which candidate-generation path(s) the hidden-area sweep runs (A/B separation experiment).
    // Both is the production behaviour; the other two leave the skipped path's vector empty.
    enum class CandidatePaths
    {
        Both,
        SignatureOnly,
        StructureOnly
    };

    void setProgressCallback(std::function<void(int, const QString &)> callback);
    void setCandidatePaths(CandidatePaths paths) { m_candidatePaths = paths; }
    bool analyze(QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QSqlDatabase &fbinstDb, QString *errorMessage = nullptr);

private:
    struct FbinstHeader
    {
        quint16 listUsed = 0;
        quint16 listSize = 0;
    };

    struct BooticeFat32Info
    {
        quint64 volumeStartLba = 0;
        quint64 volumeSectorCount = 0;
        quint16 bytesPerSector = 0;
        quint8 sectorsPerCluster = 0;
        quint16 reservedSectors = 0;
        quint8 fatCount = 0;
        quint32 fatSizeSectors = 0;
        quint32 rootCluster = 0;
        quint64 fatStartLba = 0;
        quint64 dataStartLba = 0;
        quint64 clusterCount = 0;
        // FAT12/16 support (2026-11-30): FAT width and the fixed root-directory region.
        // For FAT32, rootEntryCount and rootDirSectors are 0 and the root is rootCluster.
        int fatBits = 32;
        quint32 rootEntryCount = 0;
        quint32 rootDirSectors = 0;
        quint64 rootDirStartLba = 0;
    };

    void reportProgress(int value, const QString &message) const;

    QString m_sourcePath;
    std::unique_ptr<ImageReader> m_reader;
    enum class CandidateTool
    {
        Bootice,
        Fbinst
    };

    struct CandidateEvidence
    {
        CandidateTool tool = CandidateTool::Bootice;
        quint64 baseLba = 0;
        quint32 signatureRun = 0;
        quint32 signatureLeadGap = 0;
        quint32 counterRun = 0;
        quint32 distanceRun = 0;
        quint32 aa55Run = 0;
        quint32 normalPartitionRun = 0;
        QString signatureEvidence = QStringLiteral("Absent");
        QString structuralAnchor = QStringLiteral("None");
        QString topologyStatus;
        QString reason;
    };

    struct StructureProbe
    {
        bool metadataChain = false;
        bool filesystemChain = false;
        QString reason;
        int fatBits = 0;   // Bootice hidden volume FAT width once the filesystem chain is evaluated (16 or 32)
        // A5-class detection (2026-11-30): non-empty only when a chain passed through a
        // reduced-evidence path (one Bootice entry erased, or Fbinst Sub-MBR fields recovered).
        QString recoveryNote;
    };

    // Bootice sector +96 / +249 partition-entry evidence.  `singleEntry` is set when exactly
    // one of the two entries survives and the hidden VBR corroborates it.
    struct BooticeEntryEvidence
    {
        bool valid = false;
        bool singleEntry = false;
        int survivingSector = 0;      // 96 or 249 when singleEntry
        quint8 type = 0;
        quint32 relativeStart = 0;
        quint32 sectorCount = 0;
        QString note;
    };

    // Fbinst Sub-MBR fields recovered from the surviving structure.
    struct FbinstRecovery
    {
        quint16 version = 0;
        quint16 listUsed = 0;
        quint16 listSize = 0;
        quint32 primarySize = 0;
        quint32 extendedSize = 0;
        QString note;
    };

    // Half-open [start, end) sector range.
    struct ScanRange
    {
        quint64 start = 0;
        quint64 end = 0;
    };

    // The medium split by MBR allocation state.  The hidden area is unallocated
    // by construction, so `unallocated` is swept first and `allocated` only when
    // that sweep is inconclusive.
    struct ScanRanges
    {
        QVector<ScanRange> unallocated;
        QVector<ScanRange> allocated;
    };

    QVector<quint64> m_primarySectors;
    QVector<quint64> m_extendedSectors;
    // Set (never by message matching) at the site where a resource or I/O failure happens: temporary
    // raw image creation/write failure, or an ImageReader read that failed with ReadFailure::Io.
    // The candidate loop clears it before the tool-specific stage and reads it after a failure.
    mutable bool m_resourceIoFailure = false;
    CandidatePaths m_candidatePaths = CandidatePaths::Both;
    std::function<void(int, const QString &)> m_progressCallback;

    bool resetPartitionSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool resetBooticeSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool resetFbinstSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool createPartitionTables(QSqlDatabase &database, QString *errorMessage) const;
    bool createBooticeTables(QSqlDatabase &database, QString *errorMessage) const;
    bool createFbinstTables(QSqlDatabase &database, QString *errorMessage) const;
    bool recordSummary(QSqlDatabase &database, const QString &key, const QString &value, QString *errorMessage) const;

    bool readMbr(QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QSqlDatabase &fbinstDb, QString *errorMessage);
    QVector<CandidateEvidence> scanRepeatedSignatureCandidates(const QVector<ScanRange> &ranges, QString *errorMessage) const;
    QVector<CandidateEvidence> scanStructuralCandidates(const QVector<ScanRange> &ranges, QString *errorMessage) const;
    CandidateEvidence measureCandidate(CandidateTool tool, quint64 baseLba, const QByteArray &sectors) const;
    bool isSignatureAt(CandidateTool tool, quint64 lba, QString *errorMessage) const;
    bool persistCandidateEvidence(QSqlDatabase &partitionDb, const CandidateEvidence &evidence, qint64 *candidateId, QString *errorMessage) const;
    bool updateCandidateStatus(QSqlDatabase &partitionDb, qint64 candidateId, const QString &status, const StructureProbe &probe, const QString &reason, QString *errorMessage) const;
    ScanRanges buildScanRanges() const;
    StructureProbe probeCandidate(const CandidateEvidence &candidate) const;
    StructureProbe probeBooticeStructure(quint64 baseLba) const;
    StructureProbe probeFbinstStructure(quint64 baseLba) const;
    BooticeEntryEvidence evaluateBooticeEntries(const uchar *entry96, const uchar *entry249, quint64 baseLba, quint64 imageSectors) const;
    bool recoverFbinstSubMbr(quint64 baseLba, FbinstRecovery *recovered, QString *whyNot) const;
    bool validateFbinstFileList(ImageReader &reader, quint64 baseLba, quint16 fbinstVersion, const FbinstHeader &header, quint32 primarySize, quint32 extendedSize, QString *errorMessage) const;
    static QString candidateToolName(CandidateTool tool);
    static bool isStrongCandidate(const CandidateEvidence &evidence);

    bool analyzeUltraIso(quint64 baseLba, QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QString *errorMessage);
    bool analyzeFbinst(quint64 baseLba, QSqlDatabase &partitionDb, QSqlDatabase &fbinstDb, QString *errorMessage);
    bool analyzeFbinstFileList(ImageReader &reader, quint64 baseLba, quint16 fbinstVersion, const FbinstHeader &header, QSqlDatabase &fbinstDb, QString *errorMessage);

    bool enumeratePartitions(QSqlDatabase &partitionDb, QString *errorMessage);
    bool enumerateMbrPartitionsFromReader(QSqlDatabase &partitionDb, QString *errorMessage);
    bool enumerateGptPartitionsFromReader(QSqlDatabase &partitionDb, QString *errorMessage);
    bool enumerateBooticeRoot(quint64 startLba, QSqlDatabase &booticeDb, QString *errorMessage);
    bool analyzeBooticeFat32(quint64 startLba, quint64 sectorCount, QSqlDatabase &booticeDb, QString *errorMessage);
    bool persistBooticeFat32Info(const BooticeFat32Info &info, QSqlDatabase &booticeDb, QString *errorMessage) const;
    bool persistBooticeFat32Ranges(const BooticeFat32Info &info, const QByteArray &fat, QSqlDatabase &booticeDb, QString *errorMessage);
    bool scanBooticeDeletedFiles(const BooticeFat32Info &info, const QByteArray &fat, QSqlDatabase &booticeDb, QString *errorMessage);

    void recordPrimaryAreaSectors(quint64 start, quint32 fileSize);
    void recordExtendedAreaSectors(quint64 start, quint32 fileSize);
    bool persistFbinstSectors(QSqlDatabase &fbinstDb, quint64 baseLba, const FbinstHeader &header, quint32 primarySize, quint32 extendedSize, QString *errorMessage);
    bool persistRemainingSectors(QSqlDatabase &fbinstDb, const QVector<quint64> &sectors, const QString &areaType, quint64 areaStart, quint64 areaEnd, QString *errorMessage);

    QByteArray readBytes(ImageReader &reader, quint64 offset, quint64 size, QString *errorMessage) const;
    static quint16 readLe16(const QByteArray &data, int offset);
    static quint32 readLe32(const QByteArray &data, int offset);
    static quint64 readLe64(const QByteArray &data, int offset);
    static QString formatUnixTime(quint64 value);
    static QString formatFbinstVersion(quint16 value);
    static QString partitionTypeToString(quint8 type);
    static QString dataAreaToString(quint8 area);
};


