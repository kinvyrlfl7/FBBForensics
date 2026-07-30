cmake_minimum_required(VERSION 3.21)

project(FBBForensics LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

if(NOT WIN32)
    message(FATAL_ERROR "FBBForensics currently supports Windows only.")
endif()

option(FBBFORENSICS_BUILD_APPLICATION "Build the Qt GUI, integrated CLI, and validation tools" ON)
option(FBBFORENSICS_BUILD_E01_SMOKE_CLI "Build the standalone libewf E01 metadata smoke-test CLI" ON)

if(FBBFORENSICS_BUILD_E01_SMOKE_CLI)
    add_executable(fbbforensics_e01_smoke_cli tools/e01_metadata_smoke_cli.cpp)
    set_target_properties(fbbforensics_e01_smoke_cli PROPERTIES AUTOMOC OFF)
endif()

if(NOT FBBFORENSICS_BUILD_APPLICATION)
    return()
endif()

set(FBBFORENSICS_QT_ROOT "C:/Qt/6.10.2/msvc2022_64" CACHE PATH "Qt 6 MSVC x64 root")
set(FBBFORENSICS_THIRD_PARTY_ROOT "${CMAKE_SOURCE_DIR}/third-party" CACHE PATH "Root directory for forensic dependencies")

include(cmake/forensics-deps.lock.cmake)
include(cmake/FBBForensicsDependencies.cmake)
fbbforensics_prepare_forensic_dependencies(FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT)
message(STATUS "FBBForensics forensic dependency root: ${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}")

if(EXISTS "${FBBFORENSICS_QT_ROOT}/lib/cmake/Qt6/Qt6Config.cmake")
    list(PREPEND CMAKE_PREFIX_PATH "${FBBFORENSICS_QT_ROOT}")
elseif(NOT Qt6_DIR)
    file(GLOB _qt_versions LIST_DIRECTORIES true "C:/Qt/6.*")
    list(SORT _qt_versions COMPARE NATURAL ORDER DESCENDING)
    foreach(_qt_version IN LISTS _qt_versions)
        if(EXISTS "${_qt_version}/msvc2022_64/lib/cmake/Qt6/Qt6Config.cmake")
            list(PREPEND CMAKE_PREFIX_PATH "${_qt_version}/msvc2022_64")
            break()
        endif()
    endforeach()
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Sql)
find_program(FBBFORENSICS_WINDEPLOYQT NAMES windeployqt
    HINTS "${FBBFORENSICS_QT_ROOT}/bin")

find_path(TSK_INCLUDE_DIR tsk/libtsk.h
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit")
find_library(TSK_LIBRARY NAMES tsk libtsk
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/x64/Release_NoLibs")
find_path(LIBEWF_INCLUDE_DIR libewf.h
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/sleuthkit-libewf.20130416.0.0/build/native/include")
find_library(LIBEWF_LIBRARY NAMES ewf libewf
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/sleuthkit-libewf.20130416.0.0/build/native/msvscpp/x64/Release")
find_file(LIBEWF_RUNTIME_DLL NAMES libewf.dll
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/sleuthkit-libewf.20130416.0.0/build/native/msvscpp/x64/Release")
find_file(LIBEWF_ZLIB_RUNTIME_DLL NAMES zlib.dll
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/sleuthkit-libewf.20130416.0.0/build/native/msvscpp/x64/Release")
find_path(BZIP2_INCLUDE_DIR bzlib.h
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/bzip2/include")
find_library(BZIP2_LIBRARY NAMES bz2 libbz2
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/bzip2/lib/x64/Release")
find_path(FBBFORENSICS_ZLIB_INCLUDE_DIR zlib.h
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/zlib_native.1.2.11/build/native/include")
find_library(FBBFORENSICS_ZLIB_LIBRARY NAMES zlib zlibd
    HINTS "${FBBFORENSICS_EFFECTIVE_THIRD_PARTY_ROOT}/sleuthkit/win32/packages/zlib_native.1.2.11/build/native/lib/x64/Release")

foreach(_dependency
    TSK_INCLUDE_DIR TSK_LIBRARY
    LIBEWF_INCLUDE_DIR LIBEWF_LIBRARY LIBEWF_RUNTIME_DLL LIBEWF_ZLIB_RUNTIME_DLL
    BZIP2_INCLUDE_DIR BZIP2_LIBRARY
    FBBFORENSICS_ZLIB_INCLUDE_DIR FBBFORENSICS_ZLIB_LIBRARY)
    if(NOT DEFINED ${_dependency}
       OR "${${_dependency}}" STREQUAL ""
       OR "${${_dependency}}" MATCHES "-NOTFOUND$")
        message(FATAL_ERROR "Missing required dependency: ${_dependency}. Set FBBFORENSICS_THIRD_PARTY_ROOT, or configure an approved workspace-local bootstrap bundle.")
    endif()
endforeach()

set(FBBFORENSICS_CORE_SOURCES
    src/benchmarkrecorder.cpp
    src/booticecarvingworker.cpp
    src/fbinstcarvingworker.cpp
    src/imagereader.cpp
    src/signaturecarver.cpp
    src/showcaseanalyzer.cpp
)

add_library(fbbforensics_core STATIC ${FBBFORENSICS_CORE_SOURCES})
target_compile_definitions(fbbforensics_core PRIVATE NOMINMAX)
target_include_directories(fbbforensics_core PUBLIC
    src
    "${TSK_INCLUDE_DIR}"
    "${LIBEWF_INCLUDE_DIR}"
    "${BZIP2_INCLUDE_DIR}"
    "${FBBFORENSICS_ZLIB_INCLUDE_DIR}")
target_link_libraries(fbbforensics_core PUBLIC
    Qt6::Core
    Qt6::Sql
    "${TSK_LIBRARY}"
    "${LIBEWF_LIBRARY}"
    "${BZIP2_LIBRARY}"
    "${FBBFORENSICS_ZLIB_LIBRARY}"
    Psapi)

function(fbbforensics_deploy_runtime_dependencies target_name)
    foreach(_runtime_dll IN ITEMS "${LIBEWF_RUNTIME_DLL}" "${LIBEWF_ZLIB_RUNTIME_DLL}")
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "${_runtime_dll}" "$<TARGET_FILE_DIR:${target_name}>"
            VERBATIM)
    endforeach()
    if(FBBFORENSICS_WINDEPLOYQT)
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND "${FBBFORENSICS_WINDEPLOYQT}" --no-translations --no-opengl-sw
                --dir "$<TARGET_FILE_DIR:${target_name}>" "$<TARGET_FILE:${target_name}>"
            VERBATIM)
    endif()
endfunction()

add_executable(FBBForensics
    src/main.cpp
    src/rawdevice.cpp
    src/showcaseapp.cpp)
target_link_libraries(FBBForensics PRIVATE fbbforensics_core Qt6::Gui Qt6::Widgets Shell32)
fbbforensics_deploy_runtime_dependencies(FBBForensics)

option(FBBFORENSICS_BUILD_TOOLS "Build command-line validation tools" ON)
if(FBBFORENSICS_BUILD_TOOLS)
    add_executable(current_carving_hash_test tools/current_carving_hash_test.cpp)
    add_executable(targeted_signature_validation tools/targeted_signature_validation.cpp)
    add_executable(fbinst_hidden_hash_test tools/fbinst_hidden_hash_test.cpp)
    add_executable(fbbforensics_cli tools/fbbforensics_cli.cpp)
    foreach(_tool current_carving_hash_test targeted_signature_validation fbinst_hidden_hash_test fbbforensics_cli)
        target_link_libraries(${_tool} PRIVATE fbbforensics_core)
        fbbforensics_deploy_runtime_dependencies(${_tool})
    endforeach()
endif()
