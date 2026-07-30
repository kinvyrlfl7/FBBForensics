# FBBForensics

FBBForensics is a Qt Widgets-based forensic analysis tool for examining FbinstTool and Bootice structures in disk images and physical drives.

It records partition metadata, Bootice-related artifacts, FbinstTool metadata, Fbinst file lists, sector coverage, and internally carved files into separate SQLite databases.

## Opening The Project

Open the following solution file in Visual Studio 2022:

- `FBBForensics.sln`

For CMake builds, configure with `FBBFORENSICS_THIRD_PARTY_ROOT` pointing to the dependency bundle and use a build folder beneath this repository (for example `cmake -S . -B out/release`). CMake builds the GUI and the command-line validation tools from the same core source set.

### Workspace-Local Dependency Bootstrap

The forensic dependency bundle can be provisioned automatically, but only from an approved immutable ZIP artifact. CMake downloads it, verifies its SHA-256, and extracts it below `out/<preset>/deps`; it does not install packages globally or write dependency output to `C:`.

1. Publish a ZIP that contains `sleuthkit/` and `bzip2/` at its root (or below one `third-party/` directory). It must retain the current library layout expected by this project, including libewf and zlib.
2. Set its version, HTTPS URL, and SHA-256 in `cmake/forensics-deps.lock.cmake`, or supply the same cache variables from CI.
3. Configure and build with:

```powershell
cmake --preset release-bootstrap
cmake --build --preset release-bootstrap-release
```

`FBBFORENSICS_AUTO_BOOTSTRAP_DEPS` is off by default. Set `FBBFORENSICS_OFFLINE=ON` to prohibit downloads and use only an already extracted bundle. A successful extraction writes a version/hash/URL stamp, so a changed artifact is not silently reused.

The bundled Qt SDK remains an explicit developer prerequisite. The current Qt installation is used for headers and build tools, not copied into the repository.

## Command-Line Analysis

`fbbforensics_cli` performs the same metadata analysis as the GUI without opening a window.

```text
fbbforensics_cli --metadata-only <source-image> <output-directory>
fbbforensics_cli --full <source-image> <output-directory>
fbbforensics_cli --test-all <source-image> <output-directory>
```

`--metadata-only` is the default and is recommended for large E01 evidence: it parses the MBR, partition map, Bootice/FAT32 metadata, FbinstTool metadata, and file lists without creating a full temporary raw image merely to enumerate the Bootice root directory. `--full` enables that libtsk root-directory enumeration and may require temporary disk space equal to the logical evidence size.

`--extract-all` extracts every Fbinst file-list entry to `<output-directory>/extracted/fbinst`. `--carve` invokes the same format-aware remaining-sector carver as the GUI for the detected Fbinst or Bootice structure. `--test-all` enables both options after detection, so it is the required CLI command for an end-to-end detection, extraction, and carving test. It also writes the analysis databases, benchmark database, carved files, and temporary files below the selected output directory.

`fbbforensics_e01_smoke_cli` is a dependency-light E01 reader smoke-test CLI. It opens an E01 image with a supplied `libewf.dll` and validates the MBR plus Bootice/Fbinst follow-up metadata without creating output files. Build it independently with `cmake -S . -B out/smoke -DFBBFORENSICS_BUILD_APPLICATION=OFF`, then run `fbbforensics_e01_smoke_cli <libewf.dll> <source.E01>`.

## Default Qt Path

The project is configured to use the following Qt installation by default:

- `C:\Qt\6.10.2\msvc2022_64`

If your Qt installation is in a different location, update `QtInstallDir` in `FBBForensics.props`.

## Required libtsk Configuration

This project requires The Sleuth Kit (`libtsk`). Update the following properties in `FBBForensics.props` to match your local environment:

- `TskIncludeDir`: the include root that contains `tsk/libtsk.h`
- `TskLibraryDir`: the Release directory containing `libtsk.lib`
- `TskDebugLibraryDir`: the Debug directory containing `libtsk.lib`

The default values expect `third-party\sleuthkit` under the repository root. The `third-party` directory is intentionally excluded from Git because it contains large binary dependencies.

## Additional Dependencies

Only source code and Visual Studio project files are stored in this repository. Prepare the following dependencies locally:

- Qt 6.10.2 MSVC 2022 x64
- The Sleuth Kit (`libtsk`) Debug and Release builds
- zlib Debug and Release libraries and DLLs
- bzip2 Debug and Release libraries
- Test images, recovered files, and SQLite analysis databases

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
- Output is written only to the selected output directory and consists of SQLite databases, extracted/recovered files, and an `fbbforensics_temp` workspace.
- When E01 processing requires a temporary raw stream for libtsk, it is created in `fbbforensics_temp` and configured for automatic removal after use. The selected path is also recorded in `partition.db`.
- If no output directory is configured, the application uses a workspace adjacent to the executable rather than the Windows system temporary directory.

## GitHub Storage Policy

The `.gitignore` file excludes files that should not be committed:

- Build output: `.vs`, `bin`, `obj`, `out`
- Analysis output: `partition.db`, `bootice.db`, `fbinsttool.db`, WAL/SHM files
- Evidence and test images: `*.001`, `*.dd`
- Recovered files: `ExtractResult_*`, `fbinsttool_carving`
- Large binary dependencies and tools: `third-party`, `testdisk-7.2`, `testdisk-*.zip`

## Reproducible Carving Test Fixtures

`FileCarving_TestImages` is versioned with Git LFS and contains the five standard `.dd` images and their `Original_Files` reference set. Install Git LFS before cloning the repository, then download and validate the fixtures:

```powershell
git lfs install
$env:GIT_CLONE_PROTECTION_ACTIVE = "false"
git clone https://github.com/kinvyrlfl7/FBBForensics.git
Remove-Item Env:\GIT_CLONE_PROTECTION_ACTIVE
Set-Location FBBForensics
git lfs pull
git lfs fsck
```

The temporary `GIT_CLONE_PROTECTION_ACTIVE` setting works around a Git 2.45-era compatibility issue between clone protection and the standard Git LFS `post-checkout` hook. Remove it immediately after cloning as shown above. `git lfs fsck` verifies the downloaded fixture objects before running the carving regression tools.

## Notes

- Bootice internal file parsing is performed through `libtsk`.
- If `libtsk` cannot open an image, the analysis fails without falling back to a non-libtsk parser.
- Debug builds use `/MTd`, and Release builds use `/MT` to match the current local `libtsk.lib` build configuration.
- Debug builds copy `qsqlited.dll`; Release builds copy `qsqlite.dll`.
