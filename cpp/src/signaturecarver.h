#pragma once

#include <QVector>
#include <QString>
#include <QtGlobal>

#include <functional>
#include <optional>

class QByteArray;

struct CarvedFile
{
    QString fileType;
    QString extension;
    quint64 logicalStart = 0;
    quint64 logicalEnd = 0;
    QByteArray data;
    QString carvingMethod;
    QString validationResult;
    QString confidence;
    QString notes;
    qint64 candidateId = -1;
    QString attemptedMethods;
    QString selectedMethod;
    QString rejectReason;
};

struct CarveCandidateInfo
{
    quint64 logicalOffset = 0;
    QString family;
    QString signatureHex;
    QString expectedExtension;
    QString expectedType;
};

// Where sectors start inside a logical carving stream. The first primaryBytes bytes hold the 510 data bytes of each
// FbinstTool Primary Area sector (the last two are the sector number); the rest holds 512-byte sectors. The default
// describes a stream of 512-byte sectors only.
struct SectorLayout
{
    quint64 primaryBytes = 0;
    quint64 baseOffset = 0; // position of the passed buffer inside the logical stream

    bool isSectorStart(quint64 offset) const
    {
        const quint64 position = baseOffset + offset;
        return position < primaryBytes ? position % 510 == 0 : (position - primaryBytes) % 512 == 0;
    }

    // First sector start at or after offset, both relative to the passed buffer.
    quint64 nextSectorStart(quint64 offset) const
    {
        const quint64 position = baseOffset + offset;
        const quint64 aligned = position < primaryBytes
            ? qMin((position + 509) / 510 * 510, primaryBytes)
            : primaryBytes + (position - primaryBytes + 511) / 512 * 512;
        return aligned - baseOffset;
    }
};

class SignatureCarver
{
public:
    using LogCallback = std::function<void(const QString &)>;

    QVector<CarvedFile> carve(const QByteArray &stream, qsizetype scanStride = 512) const;
    QVector<CarvedFile> carve(const QByteArray &stream, qsizetype scanStride, quint64 logicalBaseOffset) const;
    QVector<CarvedFile> carve(const QByteArray &stream, qsizetype scanStride, quint64 logicalBaseOffset, const LogCallback &logCallback, quint64 primaryBytes = 0) const;
    QVector<CarveCandidateInfo> scan(const QByteArray &stream, qsizetype scanStride, quint64 logicalBaseOffset = 0, quint64 primaryBytes = 0) const;
    std::optional<CarvedFile> validate(const QByteArray &stream, const CarveCandidateInfo &candidate, quint64 logicalBaseOffset = 0, quint64 primaryBytes = 0) const;

private:
    struct CarveCandidate;
    struct FormatCarver;

    static QVector<CarveCandidate> scanCandidates(const QByteArray &stream, qsizetype scanStride, qsizetype windowStart, qsizetype windowEnd, const SectorLayout &layout);
    static QVector<FormatCarver> carvers(const SectorLayout &layout);
};
