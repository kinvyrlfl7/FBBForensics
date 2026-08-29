# FBBForensics C/C++ (Qt)

The separate Python implementation is documented in
[`../python/README.md`](../python/README.md).

FBBForensics is a Qt Widgets-based forensic analysis tool for examining FbinstTool and Bootice structures in disk images and physical drives.

It records partition metadata, Bootice-related artifacts, FbinstTool metadata, Fbinst file lists, sector coverage, and internally carved files into separate SQLite databases.

## Supported Input Types

The tool reads three input types in read-only mode and selects the backend automatically by file extension:

- **Live USB / physical drive** (for example `\\.\PhysicalDrive2`), read via Windows `DeviceIoControl`.
- **Raw disk image** (`.dd` and other non-E01 files), read via Qt `QFile`.
- **EWF forensic image** (`.E01`), read via the `libewf` library.

The Sleuth Kit (`libtsk`) is used afterwards for file-system and partition analysis of the opened image; it is not used to open the image itself.

## Opening The Project

Open the following solution file in Visual Studio 2022:

- `FBBForensics.sln`

## Command-Line Interface

`FBBForensicsCLI` is a separate console executable that uses the same read-only analyzers, extractors, and carving workers as the Qt GUI. It supports raw images, E01 images, and elevated read-only physical-drive analysis.

```powershell
# Create or refresh the case databases.
.\bin\Release\FBBForensicsCLI.exe analyze --source C:\Evidence\image.E01 --case-dir C:\Cases\Case01

# Inspect analysis summary or any SQLite result table.
.\bin\Release\FBBForensicsCLI.exe summary --case-dir C:\Cases\Case01
.\bin\Release\FBBForensicsCLI.exe list --case-dir C:\Cases\Case01 --db fbinst --table Fbinst_List

# Extract files identified in analysis tables.
.\bin\Release\FBBForensicsCLI.exe extract-fbinst --source C:\Evidence\image.E01 --case-dir C:\Cases\Case01 --output C:\Cases\Case01\Extracted --id 1
.\bin\Release\FBBForensicsCLI.exe extract-bootice --source C:\Evidence\image.E01 --case-dir C:\Cases\Case01 --output C:\Cases\Case01\Extracted --id 1

# Run the internal validated carvers.
.\bin\Release\FBBForensicsCLI.exe carve-fbinst --source C:\Evidence\image.E01 --case-dir C:\Cases\Case01
.\bin\Release\FBBForensicsCLI.exe carve-bootice --source C:\Evidence\image.E01 --case-dir C:\Cases\Case01
```

Run `FBBForensicsCLI.exe --help` to display the command reference. Physical-drive input (`\\.\PhysicalDriveN`) is rejected unless the console is elevated; all evidence access remains read-only.

## Default Qt Path

The project is configured to use the following Qt installation by default:

- `C:\Qt\6.10.2\msvc2022_64`

If your Qt installation is in a different location, update `QtInstallDir` in `FBBForensics.props`.

## Required libtsk Configuration

This project requires The Sleuth Kit (`libtsk`). Update the following properties in `FBBForensics.props` to match your local environment:

- `TskIncludeDir`: the include root that contains `tsk/libtsk.h`
- `TskLibraryDir`: the Release directory containing `libtsk.lib`
- `TskDebugLibraryDir`: the Debug directory containing `libtsk.lib`

The default values use the physical `third-party\sleuthkit` directory under this C/C++ project root. It contains a local dependency snapshot, not a symbolic link to the original project. Keep that directory when copying or archiving `cpp`.

## Additional Dependencies

The V2 directory already contains the following local binary dependency snapshot:

- The Sleuth Kit (`libtsk`) Debug and Release builds
- libewf (Debug and Release) for EWF/E01 forensic image support
- zlib Debug and Release libraries and DLLs
- bzip2 Debug and Release libraries

Install Qt 6.10.2 MSVC 2022 x64 separately, then set `QtInstallDir` in `FBBForensics.props` when it differs from the default path. Test images, recovered files, and case SQLite databases remain local analysis data.

`FBBForensics.props` explicitly disables Visual Studio's optional vcpkg integration because all required native forensic libraries are resolved from V2's local `third-party` snapshot.

## Output Database Layout

Analysis results are written to three SQLite database files in the selected output directory:

- `partition.db`
- `bootice.db`
- `fbinsttool.db`

## Database Roles

- `partition.db`: basic partition information, storage/image metadata, and analysis summary records
- `bootice.db`: Bootice, EasyBoot, and UltraISO-related records
- `fbinsttool.db`: FbinstTool metadata, file list records, sector coverage, remaining sector information, and internal carving results

## Internal FbinstTool Carving

Use `Carve Remaining Sectors` from the `Fbinst Remaining Sectors` view to carve data from unallocated or remaining FbinstTool sectors.

- `Primary`: builds a logical stream from the first 510 bytes of each 512-byte sector.
- `Extended`: builds a raw stream from all 512 bytes of each sector.
- The internal carver validates supported formats using format-aware strategies such as header/footer, header/length, structure parsing, and validation-based checks.
- Supported formats include `7z`, `au`, `avi`, `bmp`, `bz2`, `docx`, `flv`, `gif`, `gz`, `jpg`, `mov`, `mp3`, `mp4`, `mpg`, `pcx`, `pdf`, `png`, `pptx`, `rar`, `tar`, `tif`, `wav`, `wim`, `wma`, `wmv`, `xlsx`, and `zip`.
- Recovered files are stored under `fbinsttool_carving`, and metadata is recorded in the `Fbinst_Carved_Files` table.

## Read-Only Evidence Handling

- Disk images and physical drives are opened read-only.
- The application requests administrator privileges when launched from Visual Studio 2022.
- Output is written only to the selected output directory and consists of SQLite databases and extracted/recovered files.

## GitHub Storage Policy

The `.gitignore` file excludes files that should not be committed:

- Build output: `.vs`, `bin`, `obj`, `out`
- Analysis output: `partition.db`, `bootice.db`, `fbinsttool.db`, WAL/SHM files
- Evidence and test images: `*.001`, `*.dd`
- Recovered files: `ExtractResult_*`, `fbinsttool_carving`
- Large binary dependencies and tools: `third-party`, `testdisk-7.2`, `testdisk-*.zip`. The physical V2 dependency snapshot is intentionally ignored by standard Git commits because it contains large binary artifacts; preserve it when transferring the V2 directory, or publish it through an approved binary/LFS release channel.

## Notes

- Bootice partition and file-system parsing is performed through `libtsk`; image bytes are read through the input backends described in "Supported Input Types" (E01 via `libewf`, raw images and physical drives via direct file/device access).
- Debug builds use `/MTd`, and Release builds use `/MT` to match the current local `libtsk.lib` build configuration.
- Debug builds copy `qsqlited.dll`; Release builds copy `qsqlite.dll`.
