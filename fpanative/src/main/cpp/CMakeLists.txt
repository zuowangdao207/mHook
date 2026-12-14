cmake_minimum_required(VERSION 3.22.1)
project("fpacore")

set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--exclude-libs,ALL")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Oz -flto")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--gc-sections")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fvisibility=hidden")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fdata-sections -ffunction-sections")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Oz -flto")


set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -s")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -s")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--strip-all")

add_definitions("-fvisibility=hidden")

set(CMAKE_CXX_STANDARD 20)
macro(SET_OPTION option value)
    set(${option} ${value} CACHE INTERNAL "" FORCE)
endmacro()

SET_OPTION(DOBBY_GENERATE_SHARED OFF)
SET_OPTION(Plugin.SymbolResolver ON)

add_subdirectory(dobby)

set(XZ_SOURCES xzutils/xz_crc32.c xzutils/xz_crc64.c xzutils/xz_dec_lzma2.c xzutils/xz_dec_stream.c)

aux_source_directory(xzutils SRC_LIST)



add_library(xz_static STATIC ${XZ_SOURCES})

if (NOT DEFINED FPA_EXPECTED_SIGN_CERT_SHA256)
    set(FPA_EXPECTED_SIGN_CERT_SHA256 "")
endif()

add_library(fpacore SHARED
        fpacore.cpp
        sign_bypass.cpp
        sign_bypass_binder.cpp
        sign_bypass_mix.cpp
        invoke_helper.cpp
        art_cc.cpp
        elfutils/elf_util.cpp
        md5.cpp
        sigkiller/xhook.c
        sigkiller/xh_core.c
        sigkiller/xh_elf.c
        sigkiller/xh_log.c
        sigkiller/xh_util.c
        sigkiller/xh_version.c
)

target_compile_definitions(fpacore PRIVATE FPA_EXPECTED_SIGN_CERT_SHA256="${FPA_EXPECTED_SIGN_CERT_SHA256}")

target_link_libraries(fpacore log dobby_static  z xz_static)
