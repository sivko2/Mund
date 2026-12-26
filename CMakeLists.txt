cmake_minimum_required(VERSION 3.25)

# ---------------------------------------------------------------------------
# Version
#   MAJOR and MINOR are defined here.
#   BUILDRUN starts at 1 and is increased by 1 on every build
#   (stored in buildrun.txt next to this file, see cmake/BumpBuildRun.cmake).
# ---------------------------------------------------------------------------
set(MUND_VERSION_MAJOR 1)
set(MUND_VERSION_MINOR 2)

project(Mund
    VERSION ${MUND_VERSION_MAJOR}.${MUND_VERSION_MINOR}
    DESCRIPTION "Mund - Windows Protector"
    LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 REQUIRED COMPONENTS Quick QuickControls2 Widgets Network LinguistTools)

# Languages of the user interface: all official languages of the European
# Union. English is the source language (no translation file). The same list,
# with the native names, is in src/translation.cpp.
set(MUND_LANGUAGES bg cs da de el es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv)

qt_standard_project_setup(REQUIRES 6.10)

# Directory holding the compiler runtime DLLs (needed to run tools / deploy).
get_filename_component(MUND_TOOLCHAIN_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)

set(MUND_BUILDRUN_FILE "${CMAKE_CURRENT_SOURCE_DIR}/buildrun.txt")
set(MUND_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(MUND_BUILDRUN_HEADER "${MUND_GENERATED_DIR}/buildrun.h")

# Mund runs with administrator rights (needed to inspect all processes).
# Turn OFF to run/debug from a non-elevated IDE.
option(MUND_REQUIRE_ADMIN "Mund.exe requests administrator rights (UAC)" ON)
if(MUND_REQUIRE_ADMIN)
    set(MUND_EXECUTION_LEVEL requireAdministrator)
else()
    set(MUND_EXECUTION_LEVEL asInvoker)
endif()
message(STATUS "Mund execution level: ${MUND_EXECUTION_LEVEL}")

configure_file(src/version.h.in "${MUND_GENERATED_DIR}/version.h" @ONLY)
configure_file(src/mund.manifest.in "${MUND_GENERATED_DIR}/mund.manifest" @ONLY)

# The MSIX-packaged Mund.exe runs without administrator rights: the Microsoft
# Store does not grant the restricted capability allowElevation. MakeMsix.cmake
# embeds this manifest into the packaged copy of Mund.exe.
set(MUND_EXECUTION_LEVEL_INSTALLED "${MUND_EXECUTION_LEVEL}")
set(MUND_EXECUTION_LEVEL asInvoker)
configure_file(src/mund.manifest.in "${MUND_GENERATED_DIR}/mund-msix.manifest" @ONLY)
set(MUND_EXECUTION_LEVEL "${MUND_EXECUTION_LEVEL_INSTALLED}")

# Runs on every build and increments BUILDRUN.
add_custom_target(mund_buildrun
    COMMAND "${CMAKE_COMMAND}"
            -DCOUNTER_FILE=${MUND_BUILDRUN_FILE}
            -DHEADER_FILE=${MUND_BUILDRUN_HEADER}
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/BumpBuildRun.cmake"
    BYPRODUCTS "${MUND_BUILDRUN_HEADER}"
    COMMENT "Incrementing Mund build run number"
    VERBATIM)

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
qt_add_executable(appMund
    src/main.cpp
    src/appinfo.h
    src/appinfo.cpp
    src/appsettings.h
    src/appsettings.cpp
    src/offlineguard.h
    src/offlineguard.cpp
    src/networkmonitor.h
    src/networkmonitor.cpp
    src/processinfo.h
    src/processmonitor.h
    src/processmonitor.cpp
    src/processsecurity.h
    src/processsecurity.cpp
    src/processkill.h
    src/processkill.cpp
    src/processmodel.h
    src/processmodel.cpp
    src/scanner.h
    src/scanner.cpp
    src/threatdetector.h
    src/threatdetector.cpp
    src/firewall.h
    src/firewall.cpp
    src/trustlist.h
    src/trustlist.cpp
    src/youthtracker.h
    src/youthtracker.cpp
    src/startupentries.h
    src/startupentries.cpp
    src/singleinstance.h
    src/singleinstance.cpp
    src/translation.h
    src/translation.cpp
    src/mund.rc
)

set_source_files_properties(src/mund.rc PROPERTIES
    OBJECT_DEPENDS "${MUND_BUILDRUN_HEADER};${MUND_GENERATED_DIR}/version.h;${MUND_GENERATED_DIR}/mund.manifest;${CMAKE_CURRENT_SOURCE_DIR}/resources/icons/mund.ico")

add_dependencies(appMund mund_buildrun)

# Must be set before qt_add_qml_module() to take effect.
set_source_files_properties(qml/Theme.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)

# Help text: help.html (English) and one help_<language>.html per translation
set(MUND_HELP_FILES resources/help/help.html)
set(MUND_TS_FILES "")

foreach(language IN LISTS MUND_LANGUAGES)
    list(APPEND MUND_HELP_FILES resources/help/help_${language}.html)
    list(APPEND MUND_TS_FILES translations/mund_${language}.ts)
endforeach()

qt_add_qml_module(appMund
    URI Mund
    QML_FILES
        qml/Main.qml
        qml/SplashWindow.qml
        qml/MainWindow.qml
        qml/AboutDialog.qml
        qml/ExitDialog.qml
        qml/SettingsWindow.qml
        qml/HelpWindow.qml
        qml/BlockToast.qml
        qml/Theme.qml
    RESOURCES
        resources/icons/mund.svg
        resources/icons/mund.ico
        resources/icons/mund_16.png
        resources/icons/mund_24.png
        resources/icons/mund_32.png
        resources/icons/mund_48.png
        resources/icons/mund_64.png
        resources/icons/mund_128.png
        resources/icons/mund_256.png
        resources/images/pronic_apps_logo.png
        resources/icons/status_ok.svg
        resources/icons/status_notok.svg
        resources/icons/status_unknown.svg
        resources/icons/threat_red.svg
        resources/icons/threat_yellow.svg
        resources/icons/clock_red.svg
        resources/icons/clock_yellow.svg
        resources/icons/clock_green.svg
        ${MUND_HELP_FILES}
)

# Translations, built into the application as :/i18n/mund_<language>.qm.
# After changing texts, update the .ts files with the target update_translations.
qt_add_translations(appMund
    TS_FILES ${MUND_TS_FILES}
    RESOURCE_PREFIX "/i18n"
    LUPDATE_OPTIONS -no-obsolete -locations none
)

# Qt Quick Controls style configuration (Material), read from :/qtquickcontrols2.conf.
qt_add_resources(appMund "mund_style"
    PREFIX "/"
    FILES qtquickcontrols2.conf
)

set_target_properties(appMund PROPERTIES
    OUTPUT_NAME Mund
    WIN32_EXECUTABLE TRUE
)

target_include_directories(appMund PRIVATE src "${MUND_GENERATED_DIR}")

target_link_libraries(appMund
    PRIVATE Qt6::Quick Qt6::QuickControls2 Qt6::Widgets Qt6::Network
            version advapi32 wintrust crypt32 wtsapi32 ole32 oleaut32 shell32
)

install(TARGETS appMund
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# ---------------------------------------------------------------------------
# Icon generator (target "icons")
# ---------------------------------------------------------------------------
option(MUND_BUILD_TOOLS "Build the icon generator tool" ON)
if(MUND_BUILD_TOOLS)
    add_subdirectory(tools/icongen)
endif()

# ---------------------------------------------------------------------------
# Installer (target "installer"): windeployqt + Inno Setup
#   cmake --build <build-dir> --target installer
# ---------------------------------------------------------------------------
find_program(MUND_WINDEPLOYQT windeployqt HINTS "${QT6_INSTALL_PREFIX}/bin")
find_program(MUND_ISCC ISCC
    HINTS
        "$ENV{LOCALAPPDATA}/Programs/Inno Setup 6"
        "$ENV{ProgramFiles\(x86\)}/Inno Setup 6"
        "$ENV{ProgramFiles}/Inno Setup 6")

# Optional Authenticode signing of the deployed programs and the installer.
# MUND_SIGN_ARGS holds the signtool arguments without file names, e.g.
#   -DMUND_SIGN_ARGS="sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /n \"Roman Verhovšek s.p.\""
# Empty (default): nothing is signed.
set(MUND_SIGN_ARGS "" CACHE STRING
    "signtool arguments (without file names) used to sign Mund.exe and the installer; empty disables signing")
file(GLOB mund_sdk_bins LIST_DIRECTORIES true
    "$ENV{ProgramFiles\(x86\)}/Windows Kits/10/bin/10.*/x64")
list(SORT mund_sdk_bins COMPARE NATURAL ORDER DESCENDING)
find_program(MUND_SIGNTOOL signtool
    HINTS ${mund_sdk_bins} "$ENV{ProgramFiles\(x86\)}/Windows Kits/10/App Certification Kit")

if(MUND_SIGN_ARGS AND NOT MUND_SIGNTOOL)
    message(WARNING "MUND_SIGN_ARGS is set but signtool was not found (install the Windows SDK or set MUND_SIGNTOOL)")
endif()

if(MUND_WINDEPLOYQT AND MUND_ISCC)
    add_custom_target(installer
        COMMAND "${CMAKE_COMMAND}"
                -DAPP_EXE=$<TARGET_FILE:appMund>
                -DDEPLOY_DIR=${CMAKE_CURRENT_BINARY_DIR}/deploy
                -DOUTPUT_DIR=${CMAKE_CURRENT_BINARY_DIR}/installer
                -DWINDEPLOYQT=${MUND_WINDEPLOYQT}
                -DISCC=${MUND_ISCC}
                -DQML_DIR=${CMAKE_CURRENT_SOURCE_DIR}/qml
                -DISS_FILE=${CMAKE_CURRENT_SOURCE_DIR}/installer/Mund.iss
                -DRESOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/resources/icons
                -DCOUNTER_FILE=${MUND_BUILDRUN_FILE}
                -DVERSION_MAJOR=${MUND_VERSION_MAJOR}
                -DVERSION_MINOR=${MUND_VERSION_MINOR}
                -DQT_BIN_DIR=${QT6_INSTALL_PREFIX}/bin
                -DTOOLCHAIN_BIN=${MUND_TOOLCHAIN_BIN}
                -DSIGNTOOL=${MUND_SIGNTOOL}
                -DSIGN_ARGS=${MUND_SIGN_ARGS}
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/MakeInstaller.cmake"
        DEPENDS appMund
        COMMENT "Building Mund installer"
        VERBATIM)
else()
    message(STATUS "windeployqt or Inno Setup (ISCC) not found - 'installer' target disabled")
endif()

# ---------------------------------------------------------------------------
# MSIX package (target "msix"): windeployqt + MakeAppx (Windows SDK)
#   cmake --build <build-dir> --target msix
# The package identity must match the signing certificate (sideloading) or the
# values Partner Center shows under Product identity (Microsoft Store).
# ---------------------------------------------------------------------------
# Defines an MSIX identity cache value whose default is what Partner Center
# shows. A value still holding an older, rejected default is replaced.
# Parameters:
# - var: name of the cache variable
# - value: value Partner Center expects
# - old_value: older default the Microsoft Store rejects
# - doc: description of the cache variable
function(mund_msix_value var value old_value doc)
    set(${var} "${value}" CACHE STRING "${doc}")

    if("${${var}}" STREQUAL "${old_value}")
        set(${var} "${value}" CACHE STRING "${doc}" FORCE)
    endif()
endfunction()

mund_msix_value(MUND_MSIX_IDENTITY_NAME
    "PronicAppsRomanVerhoveks.Mund-WindowsProtector" "PronicApps.Mund"
    "MSIX package identity name (Partner Center: Package/Identity/Name)")
mund_msix_value(MUND_MSIX_PUBLISHER
    "CN=2276B330-BEED-441B-ABE8-56BEB5E32EF6" "CN=Pronic Apps"
    "MSIX publisher: Partner Center's Package/Identity/Publisher, or the signing certificate subject (sideloading)")
mund_msix_value(MUND_MSIX_PUBLISHER_DISPLAY_NAME
    "Pronic Apps, Roman Verhovšek s.p." "Pronic Apps"
    "MSIX publisher display name (Partner Center: Package/Properties/PublisherDisplayName)")
mund_msix_value(MUND_MSIX_DISPLAY_NAME
    "Mund - Windows Protector" "Mund"
    "MSIX display name: the app name reserved in Partner Center (Package/Properties/DisplayName)")

# The identity is handed to MakeMsix.cmake in a UTF-8 file, because Ninja
# passes command lines through the ANSI code page, which garbles non-ASCII
# characters such as the š in the publisher display name.
set(MUND_MSIX_IDENTITY_FILE "${CMAKE_CURRENT_BINARY_DIR}/MsixIdentity.cmake")
file(CONFIGURE OUTPUT "${MUND_MSIX_IDENTITY_FILE}"
    CONTENT "set(IDENTITY_NAME [==[@MUND_MSIX_IDENTITY_NAME@]==])\nset(PUBLISHER [==[@MUND_MSIX_PUBLISHER@]==])\nset(PUBLISHER_DISPLAY_NAME [==[@MUND_MSIX_PUBLISHER_DISPLAY_NAME@]==])\nset(DISPLAY_NAME [==[@MUND_MSIX_DISPLAY_NAME@]==])\n"
    @ONLY)
find_program(MUND_MAKEAPPX makeappx HINTS ${mund_sdk_bins})
find_program(MUND_MT mt HINTS ${mund_sdk_bins})

if(MUND_WINDEPLOYQT AND MUND_MAKEAPPX AND MUND_MT)
    add_custom_target(msix
        COMMAND "${CMAKE_COMMAND}"
                -DAPP_EXE=$<TARGET_FILE:appMund>
                -DDEPLOY_DIR=${CMAKE_CURRENT_BINARY_DIR}/deploy-msix
                -DOUTPUT_DIR=${CMAKE_CURRENT_BINARY_DIR}/installer
                -DWINDEPLOYQT=${MUND_WINDEPLOYQT}
                -DMAKEAPPX=${MUND_MAKEAPPX}
                -DMT=${MUND_MT}
                -DEXE_MANIFEST=${MUND_GENERATED_DIR}/mund-msix.manifest
                -DQML_DIR=${CMAKE_CURRENT_SOURCE_DIR}/qml
                -DMANIFEST_TEMPLATE=${CMAKE_CURRENT_SOURCE_DIR}/installer/AppxManifest.xml.in
                -DASSETS_DIR=${CMAKE_CURRENT_SOURCE_DIR}/resources/msix
                -DIDENTITY_FILE=${MUND_MSIX_IDENTITY_FILE}
                -DCOUNTER_FILE=${MUND_BUILDRUN_FILE}
                -DVERSION_MAJOR=${MUND_VERSION_MAJOR}
                -DVERSION_MINOR=${MUND_VERSION_MINOR}
                -DQT_BIN_DIR=${QT6_INSTALL_PREFIX}/bin
                -DTOOLCHAIN_BIN=${MUND_TOOLCHAIN_BIN}
                -DSIGNTOOL=${MUND_SIGNTOOL}
                -DSIGN_ARGS=${MUND_SIGN_ARGS}
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/MakeMsix.cmake"
        DEPENDS appMund
        COMMENT "Building Mund MSIX package"
        VERBATIM)
else()
    message(STATUS "windeployqt, MakeAppx or mt (Windows SDK) not found - 'msix' target disabled")
endif()
