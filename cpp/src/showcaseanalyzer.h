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

    void setProgressCallback(std::function<void(int, const QString &)> callback);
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
    };

    QVector<quint64> m_primarySectors;
    QVector<quint64> m_extendedSectors;
    std::function<void(int, const QString &)> m_progressCallback;

    bool resetPartitionSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool resetBooticeSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool resetFbinstSchema(QSqlDatabase &database, QString *errorMessage) const;
    bool createPartitionTables(QSqlDatabase &database, QString *errorMessage) const;
    bool createBooticeTables(QSqlDatabase &database, QString *errorMessage) const;
    bool createFbinstTables(QSqlDatabase &database, QString *errorMessage) const;
    bool recordSummary(QSqlDatabase &database, const QString &key, const QString &value, QString *errorMessage) const;

    bool readMbr(QSqlDatabase &partitionDb, QSqlDatabase &booticeDb, QSqlDatabase &fbinstDb, QString *errorMessage);
    QVector<CandidateEvidence> scanRepeatedSignatureCandidates(QString *errorMessage) const;
    QVector<CandidateEvidence> scanStructuralCandidates(QString *errorMessage) const;
    CandidateEvidence measureCandidate(CandidateTool tool, quint64 baseLba, const QByteArray &sectors) const;
    bool isSignatureAt(CandidateTool tool, quint64 lba, QString *errorMessage) const;
    bool persistCandidateEvidence(QSqlDatabase &partitionDb, const CandidateEvidence &evidence, qint64 *candidateId, QString *errorMessage) const;
    bool updateCandidateStatus(QSqlDatabase &partitionDb, qint64 candidateId, const QString &status, const StructureProbe &probe, const QString &reason, QString *errorMessage) const;
    StructureProbe probeCandidate(const CandidateEvidence &candidate) const;
    StructureProbe probeBooticeStructure(quint64 baseLba) const;
    StructureProbe probeFbinstStructure(quint64 baseLba) const;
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


