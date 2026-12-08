cmake_minimum_required(VERSION 3.14...3.23)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Has to be set before `project()`, and ignored on non-macos:
set(CMAKE_OSX_DEPLOYMENT_TARGET 10.15 CACHE STRING "macOS deployment target (Apple clang only)")

set(LANGS C CXX)
find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
  foreach(lang ${LANGS})
    if(NOT DEFINED CMAKE_${lang}_COMPILER_LAUNCHER AND NOT CMAKE_${lang}_COMPILER MATCHES ".*/ccache")
      message(STATUS "Enabling ccache for ${lang}")
      set(CMAKE_${lang}_COMPILER_LAUNCHER ${CCACHE_PROGRAM} CACHE STRING "")
    endif()
  endforeach()
endif()

project(libsession-util
    VERSION 2.0.0
    DESCRIPTION "Session client utility library"
    LANGUAGES ${LANGS})

message(STATUS "${PROJECT_NAME} v${PROJECT_VERSION}")

set(LIBSESSION_LIBVERSION ${PROJECT_VERSION})

include(GNUInstallDirs)

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
include(SessionSchema)

# No in-source building
include(MacroEnsureOutOfSourceBuild)
macro_ensure_out_of_source_build("${PROJECT_NAME} requires an out-of-source build.  Create a build directory and run 'cmake ${PROJECT_SOURCE_DIR} [options]'.")

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    set(libsession_IS_TOPLEVEL_PROJECT TRUE)
else()
    set(libsession_IS_TOPLEVEL_PROJECT FALSE)
endif()


# 20 is what this is written against, but it has to go in the cache rather than be a plain `set`:
# a normal variable shadows the cache, so `-DCMAKE_CXX_STANDARD=23` would be accepted and then
# silently ignored.  Building at 23 is how `session::Expected` is checked against the real
# `std::expected` (see include/session/expected.hpp), so that has to actually take effect.
#
# Claiming the entry here also settles it before `external/date` does: it sets the same cache
# variable to 17, and whichever of the two runs first wins, since neither uses FORCE.
set(CMAKE_CXX_STANDARD 20 CACHE STRING "C++ standard to build with")
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

set(default_static_libstd OFF)
if(WIN32)
    set(default_static_libstd ON)
endif()

option(BUILD_SHARED_LIBS "Build as shared library" OFF)

if(BUILD_SHARED_LIBS)
    set(static_default OFF)
else()
    set(static_default ON)
endif()

# Override the default OFF value set in cmake/session-deps/Deps.cmake so that BUILD_STATIC_DEPS
# defaults to the same value as BUILD_SHARED_LIBS (i.e. static by default).
set(BUILD_STATIC_DEPS ${static_default} CACHE BOOL "Build all dependencies statically rather than trying to link to them on the system")

# Each of our shared libraries, and anything linking them, is a separate final link, so every one of
# them that uses a static dependency gets its own copy: gnutls ends up in libsession-crypto.so and
# again in an executable that links oxen::quic through libsession-network.so.  The copies export the
# same symbols, so in one process they bind to each other's globals: the second gnutls finds its
# ASN.1 tables already filled in by the first and fails to initialize.
if(BUILD_SHARED_LIBS AND BUILD_STATIC_DEPS)
    message(FATAL_ERROR "BUILD_SHARED_LIBS is incompatible with BUILD_STATIC_DEPS: shared libraries "
        "need shared (system) dependencies.  Configure with -DBUILD_STATIC_DEPS=OFF, or build static "
        "libraries.")
endif()

include(cmake/session-deps/Deps.cmake)

option(STATIC_BUNDLE "Build a single static .a containing everything (both code and dependencies)" OFF)

if(STATIC_BUNDLE AND NOT BUILD_STATIC_DEPS)
    message(FATAL_ERROR "STATIC_BUNDLE requires BUILD_STATIC_DEPS to be enabled")
endif()

# A shared build has no static archives for our own libraries, and the bundle walk only collects
# static ones: the bundle would come out holding only the dependencies, which only shows up as
# undefined libsession symbols when something links against it.
if(STATIC_BUNDLE AND BUILD_SHARED_LIBS)
    message(FATAL_ERROR "STATIC_BUNDLE is incompatible with BUILD_SHARED_LIBS")
endif()

if(BUILD_SHARED_LIBS OR libsession_IS_TOPLEVEL_PROJECT)
    set(install_default ON)
else()
    set(install_default OFF)
endif()

option(LIBSESSION_INSTALL "Install libsession-util libraries and headers to cmake install target; defaults to ON if BUILD_SHARED_LIBS is enabled or when building the top-level project" ${install_default})

if(MINGW OR ANDROID OR IOS) # OR STATIC_BUNDLE)
  set(use_lto_default OFF)
else()
  set(use_lto_default ON)
endif()

option(WARN_UNUSED_PARAMETERS "Enabled unused parameter warnings" ON)
option(WARNINGS_AS_ERRORS "Treat all compiler warnings as errors" OFF)
option(FATAL_MISSING_DECLARATIONS "Developer/CI option: fatal error on non-static definitions without prior declarations (-Werror=missing-declarations)" OFF)

option(STATIC_LIBSTD "Statically link libstdc++/libgcc" ${default_static_libstd})

option(USE_LTO "Use Link-Time Optimization" ${use_lto_default})

# jpegli produces standard JPEGs around 10-15% smaller than libjpeg-turbo at the same perceived
# quality, and about as fast.  Off, libvips' own (libjpeg-turbo) encoder is used instead.  Either
# way libjpeg-turbo does all JPEG decoding.
option(SESSION_ENABLE_JPEGLI "Encode JPEGs with jpegli rather than libjpeg-turbo" ON)

# Push notification handling (libsession::push).  Only mobile clients receive pushes, so a desktop
# or command-line build can turn this off and leave the code out.
option(ENABLE_PUSH "Build push notification support (libsession::push)" ON)

# Off by default: it adds ~1.8MB of database to the binary, and a client that already ships its own
# geo data wants nothing to do with it.  With it off the lookup API still exists and reports every
# address as unknown, so nothing needs an #ifdef.
option(WITH_IP_GEOLOCATION "Build with the bundled DB-IP IP-to-country database" OFF)

if(USE_LTO)
  include(CheckIPOSupported)
  check_ipo_supported(RESULT IPO_ENABLED OUTPUT ipo_error)
  if(IPO_ENABLED)
    message(STATUS "LTO enabled")
  else()
    message(WARNING "LTO not supported by compiler: ${ipo_error}")
  endif()
else()
  message(STATUS "LTO disabled")
  set(IPO_ENABLED OFF)
endif()

if(IPO_ENABLED AND NOT DEFINED CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ON)
endif()

# USE_LTO is the single LTO knob.  Two submodule-provided options default ON independently of it:
# SESSIONDEPS_LTO (session-deps, several copies sharing one cache variable) controls LTO for static
# dependency builds, and WITH_LTO (session-router's enable_lto.cmake) controls LTO for session-router's
# own targets.  Leaving either ON in a non-LTO build breaks the link: LTO'd static archives can't be
# consumed by a non-LTO link -- clang in particular emits pure bitcode archives that a plain bfd link
# reports as "file format not recognized", or silently drops the members (undefined references).  Force
# both to follow USE_LTO, seeding these shared cache variables before any submodule evaluates its own
# option() so there is exactly one LTO switch.
set(SESSIONDEPS_LTO ${USE_LTO} CACHE BOOL "Use LTO for static dependency builds, where supported" FORCE)
set(WITH_LTO ${USE_LTO} CACHE BOOL "enable lto on compile time" FORCE)

# The same for plain subdirectories: one whose cmake_minimum_required predates 3.9 (protobuf's is
# 3.5) has CMP0069 OLD, which makes CMake ignore CMAKE_INTERPROCEDURAL_OPTIMIZATION and build it
# without LTO.  A link that pulls such an archive's members in late then fails on the inline std::
# functions they reference.
set(CMAKE_POLICY_DEFAULT_CMP0069 NEW)

if(STATIC_LIBSTD)
    add_link_options(-static-libstdc++)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES Clang)
        add_link_options(-static-libgcc)
    endif()
    if(MINGW)
        add_link_options(-static -lwinpthread)
    endif()
endif()

include(AddStaticBundleLib)

# Always build PIC
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# For a static-deps build we build everything from source; don't let oxen-logging pick up system
# fmt/spdlog via find_package.  Beyond the usual reasons to prefer our own versions, a system
# fmt/spdlog is built against libstdc++ and cannot be linked into a libc++ build (undefined
# std::__1 symbols), so force the bundled submodules which build with our toolchain.
if(BUILD_STATIC_DEPS)
    set(OXEN_LOGGING_FORCE_SUBMODULES ON CACHE INTERNAL "")
endif()


add_subdirectory(external)

session_dep(nettle 3)
# Unicode normalisation and case folding for mnemonic input; see src/mnemonics/mnemonics.cpp.
session_dep(libutf8proc 2.5)

add_subdirectory(src)
add_subdirectory(proto)

if(STATIC_BUNDLE)

    include(combine_archives)

    # Threads::Threads comes from find_package() calls in subdirectories, which make it visible only
    # there; the bundle walk has to be able to see it.
    find_package(Threads REQUIRED)
    libsession_static_bundle_libs(bundle_archives bundle_system_libs ${libsession_export_targets})
    message(STATUS "Static bundle libsession-util.a combines: ${bundle_archives}")
    message(STATUS "Static bundle libsession-util.a also needs: ${bundle_system_libs}")
    combine_archives(session-util libsession-static-bundle ${bundle_archives})

    # Links the bundle and only what the walk says it needs from the system, so that a library
    # missing from the bundle fails here rather than in whatever consumes it.  Headers come from our
    # targets' usage requirements, without linking them.
    add_executable(static-bundle-test tests/static_bundle.cpp)
    foreach(header_target network image)
        target_include_directories(static-bundle-test PRIVATE
            $<TARGET_PROPERTY:${header_target},INTERFACE_INCLUDE_DIRECTORIES>)
        target_compile_definitions(static-bundle-test PRIVATE
            $<TARGET_PROPERTY:${header_target},INTERFACE_COMPILE_DEFINITIONS>)
    endforeach()
    target_link_libraries(static-bundle-test PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}/libsession-util.a" ${bundle_system_libs})
    add_dependencies(static-bundle-test session-util)

    # On Apple, a call to a function newer than the deployment target links without complaint and
    # crashes only on the older OS.  session-deps' CI checks the archives it builds, but not for a
    # macOS deployment target as old as ours, and the bundle is what ships: it also holds our own
    # code and the submodules'.  So the bundle's test includes checking it, with whatever SDK this
    # build uses.  Off Apple the target does nothing.
    sessiondep_check_weak_imports(check-weak-imports
        ARCHIVES "${CMAKE_CURRENT_BINARY_DIR}/libsession-util.a" DEPENDS session-util)
    add_dependencies(static-bundle-test check-weak-imports)

    set(lib_folder lib)
    if(IOS)
        set(lib_folder "${lib_folder}-${ARCH}")
    endif()

    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libsession-util.a
        ARCHIVE DESTINATION ${lib_folder})
endif()


option(WITH_TESTS "Enable unit tests" ${libsession_IS_TOPLEVEL_PROJECT})
if(WITH_TESTS)
    add_subdirectory(tests)
endif()


if(LIBSESSION_INSTALL)

    install(
        TARGETS ${libsession_export_targets}
        EXPORT libsessionConfig
        DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )

    install(DIRECTORY include/session DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        FILES_MATCHING PATTERN *.hpp)

    set(libsession_target_links)
    foreach(tgt ${libsession_export_targets})
        set(libsession_target_links "${libsession_target_links} -lsession-${tgt}")
    endforeach()
    configure_file(libsession-util.pc.in libsession-util.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libsession-util.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
    )

endif()
