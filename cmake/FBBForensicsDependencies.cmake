include_guard(GLOBAL)

# The project intentionally keeps binary dependencies out of source control.  This
# module can provision an approved, prebuilt dependency bundle without touching a
# global package store or a system drive.  The bundle is expected to contain the
# existing third-party layout (sleuthkit/, bzip2/, and their nested zlib/libewf
# builds) at its root, or beneath a single third-party/ directory.

option(FBBFORENSICS_AUTO_BOOTSTRAP_DEPS
    "Download and install the approved forensic dependency bundle into the build tree" OFF)
option(FBBFORENSICS_OFFLINE
    "Forbid dependency downloads; use an existing local bundle only" OFF)

set(FBBFORENSICS_DEPS_ROOT "${CMAKE_BINARY_DIR}/deps/forensics-deps" CACHE PATH
    "Workspace-local directory for the extracted forensic dependency bundle")
set(FBBFORENSICS_DEPS_BUNDLE_URL "" CACHE STRING
    "HTTPS or file URL for the approved forensic dependency bundle (.zip)")
set(FBBFORENSICS_DEPS_BUNDLE_SHA256 "" CACHE STRING
    "Required SHA-256 checksum for FBBFORENSICS_DEPS_BUNDLE_URL")
set(FBBFORENSICS_DEPS_BUNDLE_VERSION "unconfigured" CACHE STRING
    "Human-readable version recorded in the dependency stamp")

function(_fbbforensics_dependency_error _reason)
    message(FATAL_ERROR
        "${_reason}\n"
        "Provide FBBFORENSICS_THIRD_PARTY_ROOT, or enable "
        "FBBFORENSICS_AUTO_BOOTSTRAP_DEPS with an approved bundle URL and SHA-256. "
        "See cmake/forensics-deps.lock.cmake and README.md.")
endfunction()

function(_fbbforensics_bundle_root _extracted_root _out_root)
    if(EXISTS "${_extracted_root}/sleuthkit" AND EXISTS "${_extracted_root}/bzip2")
        set(${_out_root} "${_extracted_root}" PARENT_SCOPE)
    elseif(EXISTS "${_extracted_root}/third-party/sleuthkit" AND EXISTS "${_extracted_root}/third-party/bzip2")
        set(${_out_root} "${_extracted_root}/third-party" PARENT_SCOPE)
    else()
        set(${_out_root} "" PARENT_SCOPE)
    endif()
endfunction()

function(fbbforensics_prepare_forensic_dependencies _out_root)
    if(EXISTS "${FBBFORENSICS_THIRD_PARTY_ROOT}")
        set(${_out_root} "${FBBFORENSICS_THIRD_PARTY_ROOT}" PARENT_SCOPE)
        return()
    endif()

    if(NOT FBBFORENSICS_AUTO_BOOTSTRAP_DEPS)
        set(${_out_root} "${FBBFORENSICS_THIRD_PARTY_ROOT}" PARENT_SCOPE)
        return()
    endif()

    if(FBBFORENSICS_OFFLINE)
        _fbbforensics_bundle_root("${FBBFORENSICS_DEPS_ROOT}" _fbbforensics_existing_root)
        if(_fbbforensics_existing_root)
            set(${_out_root} "${_fbbforensics_existing_root}" PARENT_SCOPE)
            return()
        endif()
        _fbbforensics_dependency_error(
            "FBBFORENSICS_OFFLINE is ON and no extracted dependency bundle exists at ${FBBFORENSICS_DEPS_ROOT}.")
    endif()

    if(FBBFORENSICS_DEPS_BUNDLE_URL STREQUAL "")
        _fbbforensics_dependency_error("FBBFORENSICS_DEPS_BUNDLE_URL is required when automatic bootstrapping is enabled.")
    endif()
    string(LENGTH "${FBBFORENSICS_DEPS_BUNDLE_SHA256}" _fbbforensics_hash_length)
    if(NOT _fbbforensics_hash_length EQUAL 64
       OR NOT FBBFORENSICS_DEPS_BUNDLE_SHA256 MATCHES "^[A-Fa-f0-9]+$")
        _fbbforensics_dependency_error("FBBFORENSICS_DEPS_BUNDLE_SHA256 must be a 64-character SHA-256 value.")
    endif()

    get_filename_component(_fbbforensics_bundle_name "${FBBFORENSICS_DEPS_BUNDLE_URL}" NAME)
    if(_fbbforensics_bundle_name STREQUAL "")
        set(_fbbforensics_bundle_name "forensics-deps.zip")
    endif()
    if(NOT _fbbforensics_bundle_name MATCHES "\\.zip$")
        _fbbforensics_dependency_error("The forensic dependency bundle must be a .zip archive.")
    endif()

    set(_fbbforensics_download_dir "${CMAKE_BINARY_DIR}/deps/downloads")
    set(_fbbforensics_archive "${_fbbforensics_download_dir}/${_fbbforensics_bundle_name}")
    set(_fbbforensics_stamp "${FBBFORENSICS_DEPS_ROOT}/.fbbforensics-deps-sha256")
    set(_fbbforensics_expected_stamp
        "version=${FBBFORENSICS_DEPS_BUNDLE_VERSION}\nsha256=${FBBFORENSICS_DEPS_BUNDLE_SHA256}\nurl=${FBBFORENSICS_DEPS_BUNDLE_URL}\n")

    set(_fbbforensics_stamp_matches FALSE)
    if(EXISTS "${_fbbforensics_stamp}")
        file(READ "${_fbbforensics_stamp}" _fbbforensics_actual_stamp)
        if(_fbbforensics_actual_stamp STREQUAL _fbbforensics_expected_stamp)
            set(_fbbforensics_stamp_matches TRUE)
        endif()
    endif()

    _fbbforensics_bundle_root("${FBBFORENSICS_DEPS_ROOT}" _fbbforensics_existing_root)
    if(_fbbforensics_stamp_matches AND _fbbforensics_existing_root)
        set(${_out_root} "${_fbbforensics_existing_root}" PARENT_SCOPE)
        return()
    endif()

    file(MAKE_DIRECTORY "${_fbbforensics_download_dir}")
    file(DOWNLOAD "${FBBFORENSICS_DEPS_BUNDLE_URL}" "${_fbbforensics_archive}"
        EXPECTED_HASH "SHA256=${FBBFORENSICS_DEPS_BUNDLE_SHA256}"
        TLS_VERIFY ON
        STATUS _fbbforensics_download_status
        SHOW_PROGRESS)
    list(GET _fbbforensics_download_status 0 _fbbforensics_download_code)
    list(GET _fbbforensics_download_status 1 _fbbforensics_download_message)
    if(NOT _fbbforensics_download_code EQUAL 0)
        _fbbforensics_dependency_error(
            "Dependency bundle download failed (${_fbbforensics_download_code}): ${_fbbforensics_download_message}")
    endif()

    set(_fbbforensics_staging_root "${CMAKE_BINARY_DIR}/deps/.forensics-deps-staging")
    file(REMOVE_RECURSE "${_fbbforensics_staging_root}")
    file(MAKE_DIRECTORY "${_fbbforensics_staging_root}")
    file(ARCHIVE_EXTRACT INPUT "${_fbbforensics_archive}" DESTINATION "${_fbbforensics_staging_root}")
    _fbbforensics_bundle_root("${_fbbforensics_staging_root}" _fbbforensics_staged_root)
    if(NOT _fbbforensics_staged_root)
        file(REMOVE_RECURSE "${_fbbforensics_staging_root}")
        _fbbforensics_dependency_error(
            "The dependency bundle does not contain the expected third-party layout (sleuthkit/ and bzip2/).")
    endif()

    file(REMOVE_RECURSE "${FBBFORENSICS_DEPS_ROOT}")
    file(MAKE_DIRECTORY "${FBBFORENSICS_DEPS_ROOT}")
    file(COPY "${_fbbforensics_staged_root}/" DESTINATION "${FBBFORENSICS_DEPS_ROOT}")
    file(WRITE "${_fbbforensics_stamp}" "${_fbbforensics_expected_stamp}")
    file(REMOVE_RECURSE "${_fbbforensics_staging_root}")

    set(${_out_root} "${FBBFORENSICS_DEPS_ROOT}" PARENT_SCOPE)
endfunction()
