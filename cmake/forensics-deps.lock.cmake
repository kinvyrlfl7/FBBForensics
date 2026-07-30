# Approved forensic dependency bundle lock file.
#
# Keep the archive outside Git (for example, as a protected release artifact),
# then replace these values with its immutable HTTPS URL and SHA-256 checksum.
# CMake cache values with the same names take precedence, so CI can inject a
# different approved bundle without modifying this file.

set(FBBFORENSICS_DEPS_BUNDLE_VERSION "unconfigured" CACHE STRING
    "Human-readable version recorded in the dependency stamp")
set(FBBFORENSICS_DEPS_BUNDLE_URL "" CACHE STRING
    "HTTPS or file URL for the approved forensic dependency bundle (.zip)")
set(FBBFORENSICS_DEPS_BUNDLE_SHA256 "" CACHE STRING
    "Required SHA-256 checksum for FBBFORENSICS_DEPS_BUNDLE_URL")
