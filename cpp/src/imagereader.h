#pragma once

#include <QByteArray>
#include <QString>

#include <memory>

class ImageReader
{
public:
    virtual ~ImageReader() = default;

    virtual bool open(QString *errorMessage = nullptr) = 0;
    virtual void close() = 0;
    virtual bool isOpen() const = 0;
    virtual quint64 size() const = 0;
    virtual QByteArray read(quint64 offset, quint64 size, QString *errorMessage = nullptr) = 0;
    virtual QString backendName() const = 0;

    // Why the most recent read() returned fewer bytes than asked.  Reset to None at the start of
    // every read().  Io = the medium or library failed to deliver bytes that should exist (seek/read
    // failure); OutOfRange = the request itself lies outside the logical media (a structural
    // problem of the caller's offsets, not a resource or I/O failure).
    enum class ReadFailure { None, OutOfRange, Io };
    ReadFailure lastReadFailure() const { return m_lastReadFailure; }

    static std::unique_ptr<ImageReader> create(const QString &sourcePath);

protected:
    ReadFailure m_lastReadFailure = ReadFailure::None;
};

