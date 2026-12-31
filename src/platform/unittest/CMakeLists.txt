# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set(SOURCES
    main.cpp
    AllocTest.cpp
    CryptTest.cpp
    DataPathTest.cpp
    PlatformTest.cpp
    # StorageTest.cpp
    ToeplitzTest.cpp
    TlsTest.cpp
)

if(QUIC_TLS_LIB STREQUAL "openssl")
    list(APPEND SOURCES TlsOpenSslTest.cpp)
endif()

add_executable(msquicplatformtest ${SOURCES})

target_include_directories(msquicplatformtest PRIVATE ${PROJECT_SOURCE_DIR}/src/core)

set_property(TARGET msquicplatformtest PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}tests")
set_property(TARGET msquicplatformtest APPEND PROPERTY BUILD_RPATH "$ORIGIN")

target_link_libraries(msquicplatformtest msquic)

if (BUILD_SHARED_LIBS)
    target_link_libraries(msquicplatformtest msquic_platform)
endif()

target_link_libraries(msquicplatformtest inc gtest warnings logging base_link)

if (WIN32)
    target_link_libraries(msquicplatformtest oldnames)
endif()

add_test(NAME msquicplatformtest
         COMMAND msquicplatformtest
         WORKING_DIRECTORY ${QUIC_OUTPUT_DIR})

# A program of its own, because it replaces free() and calls glibc's. Only with MsQuic's own
# OpenSSL, whose allocator MsQuic sets; under renamed symbols the program could not call it.
include(CheckSymbolExists)
check_symbol_exists(__GLIBC__ "features.h" QUIC_HAVE_GLIBC)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND QUIC_HAVE_GLIBC AND NOT ANDROID AND
   NOT QUIC_SANITIZER_ACTIVE AND NOT QUIC_OPENSSL_SYMBOL_PREFIX AND
   (QUIC_TLS_LIB STREQUAL "quictls" OR QUIC_TLS_LIB STREQUAL "openssl") AND
   NOT "CXPLAT_SYSTEM_CRYPTO" IN_LIST QUIC_COMMON_DEFINES)
    add_executable(msquicfreedkeytest FreedKeyTest.cpp)
    target_include_directories(msquicfreedkeytest PRIVATE
        ${PROJECT_SOURCE_DIR}/src/core ${PROJECT_SOURCE_DIR}/src/platform)
    set_property(TARGET msquicfreedkeytest PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}tests")
    set_property(TARGET msquicfreedkeytest APPEND PROPERTY BUILD_RPATH "$ORIGIN")
    target_link_libraries(msquicfreedkeytest msquic)
    if (BUILD_SHARED_LIBS)
        target_link_libraries(msquicfreedkeytest msquic_platform)
    else()
        # The program calls OpenSSL itself; a static msquic passes no include directory on.
        target_link_libraries(msquicfreedkeytest OpenSSL)
    endif()
    target_link_libraries(msquicfreedkeytest inc gtest warnings logging base_link)
    add_test(NAME msquicfreedkeytest
             COMMAND msquicfreedkeytest
             WORKING_DIRECTORY ${QUIC_OUTPUT_DIR})
endif()
