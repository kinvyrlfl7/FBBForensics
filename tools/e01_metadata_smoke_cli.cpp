#include <windows.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace
{
using Error = void *;
using Handle = void *;
using GlobFn = int(__cdecl *)(const char *, size_t, uint8_t, char ***, int *, Error *);
using GlobFreeFn = int(__cdecl *)(char **, int, Error *);
using HandleInitializeFn = int(__cdecl *)(Handle *, Error *);
using HandleOpenFn = int(__cdecl *)(Handle, char **, int, int, Error *);
using HandleGetMediaSizeFn = int(__cdecl *)(Handle, uint64_t *, Error *);
using HandleReadRandomFn = int64_t(__cdecl *)(Handle, void *, size_t, int64_t, Error *);
using HandleCloseFn = int(__cdecl *)(Handle, Error *);
using HandleFreeFn = int(__cdecl *)(Handle *, Error *);
using ErrorFreeFn = int(__cdecl *)(Error *);

uint16_t le16(const std::vector<uint8_t> &data, size_t offset)
{
    return uint16_t(data.at(offset)) | (uint16_t(data.at(offset + 1)) << 8);
}

uint32_t le32(const std::vector<uint8_t> &data, size_t offset)
{
    return uint32_t(data.at(offset))
        | (uint32_t(data.at(offset + 1)) << 8)
        | (uint32_t(data.at(offset + 2)) << 16)
        | (uint32_t(data.at(offset + 3)) << 24);
}

std::string narrow(const wchar_t *value)
{
    const int length = WideCharToMultiByte(CP_ACP, 0, value, -1, nullptr, 0, nullptr, nullptr);
    std::string result(size_t(length > 0 ? length : 0), '\0');
    if (length > 0) {
        WideCharToMultiByte(CP_ACP, 0, value, -1, result.data(), length, nullptr, nullptr);
        result.resize(size_t(length - 1));
    }
    return result;
}

template <typename T>
T load(HMODULE module, const char *name)
{
    return reinterpret_cast<T>(GetProcAddress(module, name));
}

bool readExact(HandleReadRandomFn readRandom, Handle handle, uint64_t offset, size_t size, std::vector<uint8_t> *result)
{
    result->assign(size, 0);
    Error error = nullptr;
    return readRandom(handle, result->data(), size, static_cast<int64_t>(offset), &error) == static_cast<int64_t>(size);
}
}

int wmain(int argc, wchar_t *argv[])
{
    if (argc != 3) {
        std::cerr << "Usage: e01_metadata_smoke_cli <libewf.dll> <source.E01>\n";
        return 64;
    }

    HMODULE module = LoadLibraryW(argv[1]);
    if (!module) {
        std::cerr << "Unable to load libewf.dll: " << GetLastError() << '\n';
        return 66;
    }
    const auto glob = load<GlobFn>(module, "libewf_glob");
    const auto globFree = load<GlobFreeFn>(module, "libewf_glob_free");
    const auto handleInitialize = load<HandleInitializeFn>(module, "libewf_handle_initialize");
    const auto handleOpen = load<HandleOpenFn>(module, "libewf_handle_open");
    const auto getMediaSize = load<HandleGetMediaSizeFn>(module, "libewf_handle_get_media_size");
    const auto readRandom = load<HandleReadRandomFn>(module, "libewf_handle_read_random");
    const auto handleClose = load<HandleCloseFn>(module, "libewf_handle_close");
    const auto handleFree = load<HandleFreeFn>(module, "libewf_handle_free");
    const auto errorFree = load<ErrorFreeFn>(module, "libewf_error_free");
    if (!glob || !globFree || !handleInitialize || !handleOpen || !getMediaSize || !readRandom || !handleClose || !handleFree || !errorFree) {
        std::cerr << "libewf.dll does not expose the required reader API.\n";
        FreeLibrary(module);
        return 69;
    }

    const std::string source = narrow(argv[2]);
    char **segments = nullptr;
    int segmentCount = 0;
    Error error = nullptr;
    if (glob(source.c_str(), source.size(), 0, &segments, &segmentCount, &error) != 1) {
        std::cerr << "libewf_glob failed.\n";
        if (error) errorFree(&error);
        FreeLibrary(module);
        return 65;
    }
    Handle handle = nullptr;
    uint64_t mediaSize = 0;
    std::vector<uint8_t> mbr;
    const bool opened = handleInitialize(&handle, &error) == 1
        && handleOpen(handle, segments, segmentCount, 1, &error) == 1
        && getMediaSize(handle, &mediaSize, &error) == 1
        && readExact(readRandom, handle, 0, 2048, &mbr);
    if (!opened) {
        std::cerr << "Unable to open or read E01 image.\n";
        if (handle) {
            handleClose(handle, &error);
            handleFree(&handle, &error);
        }
        globFree(segments, segmentCount, &error);
        if (error) errorFree(&error);
        FreeLibrary(module);
        return 65;
    }

    const bool bootice = std::string(reinterpret_cast<const char *>(mbr.data() + 71), 4) == "-ELM";
    const bool fbinst = std::string(reinterpret_cast<const char *>(mbr.data() + 436), 4) == "FBBF";
    std::cout << "RESULT segments=" << segmentCount << " media_size=" << mediaSize
              << " mbr_signature=" << std::hex << unsigned(mbr[510]) << unsigned(mbr[511]) << std::dec
              << " bootice=" << (bootice ? "true" : "false")
              << " fbinst=" << (fbinst ? "true" : "false");

    if (bootice) {
        std::vector<uint8_t> sector96;
        std::vector<uint8_t> sector99;
        if (!readExact(readRandom, handle, 96ULL * 512, 512, &sector96)
            || !readExact(readRandom, handle, 99ULL * 512, 512, &sector99)) {
            std::cerr << "\nUnable to read Bootice follow-up sectors.\n";
        } else {
            std::cout << " bootice_type=0x" << std::hex << unsigned(sector96[498]) << std::dec
                      << " bootice_start_lba=" << le32(sector96, 502)
                      << " bootice_sector_count=" << le32(sector96, 506)
                      << " easyboot=" << (std::string(reinterpret_cast<const char *>(sector99.data() + 480), 4) == "-ELC" ? "true" : "false");
            const uint64_t startLba = le32(sector96, 502);
            std::vector<uint8_t> bootSector;
            if (readExact(readRandom, handle, startLba * 512, 512, &bootSector)) {
                const uint16_t bytesPerSector = le16(bootSector, 11);
                const uint8_t sectorsPerCluster = bootSector[13];
                const uint16_t reservedSectors = le16(bootSector, 14);
                const uint8_t fatCount = bootSector[16];
                const uint32_t fatSize = le32(bootSector, 36) ? le32(bootSector, 36) : le16(bootSector, 22);
                const uint32_t rootCluster = le32(bootSector, 44);
                const uint64_t dataStartLba = startLba + reservedSectors + uint64_t(fatCount) * fatSize;
                const size_t clusterBytes = size_t(bytesPerSector) * sectorsPerCluster;
                std::vector<uint8_t> rootDirectory;
                if (clusterBytes > 0 && readExact(readRandom, handle, (dataStartLba + uint64_t(rootCluster - 2) * sectorsPerCluster) * bytesPerSector, clusterBytes, &rootDirectory)) {
                    int liveEntries = 0;
                    int deletedEntries = 0;
                    for (size_t offset = 0; offset + 32 <= rootDirectory.size(); offset += 32) {
                        const uint8_t first = rootDirectory[offset];
                        const uint8_t attributes = rootDirectory[offset + 11];
                        if (first == 0 || attributes == 0x0F || (attributes & 0x08)) continue;
                        if (first == 0xE5) ++deletedEntries;
                        else ++liveEntries;
                    }
                    std::cout << " bootice_root_live=" << liveEntries << " bootice_root_deleted=" << deletedEntries;
                }
            }
        }
    }
    if (fbinst) {
        std::vector<uint8_t> subMbr;
        if (!readExact(readRandom, handle, 64ULL * 512, 2048, &subMbr)) {
            std::cerr << "\nUnable to read Fbinst SubMBR.\n";
        } else {
            const uint16_t version = le16(subMbr, 4);
            std::cout << " fbinst_version=" << unsigned(version & 0xFF) << '.' << unsigned(version >> 8)
                      << " fbinst_list_used=" << le16(subMbr, 6)
                      << " fbinst_list_size=" << le16(subMbr, 8)
                      << " fbinst_primary_size=" << le16(subMbr, 10)
                      << " fbinst_extended_size=" << le32(subMbr, 12);
            const uint16_t listUsed = le16(subMbr, 6);
            std::vector<uint8_t> listSectors;
            if (listUsed > 0 && readExact(readRandom, handle, 68ULL * 512, size_t(listUsed) * 512, &listSectors)) {
                std::vector<uint8_t> list;
                for (size_t offset = 0; offset + 510 <= listSectors.size(); offset += 512) {
                    list.insert(list.end(), listSectors.begin() + static_cast<ptrdiff_t>(offset), listSectors.begin() + static_cast<ptrdiff_t>(offset + 510));
                }
                const uint8_t major = version & 0xFF;
                const uint8_t minor = version >> 8;
                const size_t headerSize = (major > 1 || (major == 1 && minor >= 7)) ? 18 : 14;
                size_t offset = 0;
                int entries = 0;
                while (offset < list.size() && list[offset] != 0 && offset + headerSize <= list.size()) {
                    offset += headerSize;
                    while (offset < list.size() && list[offset] != 0) ++offset;
                    if (offset < list.size()) ++offset;
                    ++entries;
                }
                std::cout << " fbinst_entries=" << entries;
            }
        }
    }
    std::cout << '\n';

    handleClose(handle, &error);
    handleFree(&handle, &error);
    globFree(segments, segmentCount, &error);
    if (error) errorFree(&error);
    FreeLibrary(module);
    return 0;
}
