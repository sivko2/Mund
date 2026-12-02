cmake_minimum_required(VERSION 3.25)

# ---------------------------------------------------------------------------
# Version
#   MAJOR and MINOR are defined here.
#   BUILDRUN starts at 1 and is increased by 1 on every build
#   (stored in buildrun.txt next to this file, see cmake/BumpBuildRun.cmake).
# ---------------------------------------------------------------------------
set(MUND_VERSION_MAJOR 0)
set(MUND_VERSION_MINOR 6)

project(Mund
    VERSION ${MUND_VERSION_MAJOR}.${MUND_VERSION_MINOR}
    DESCRIPTION "Mund - System Protector"
    LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 REQUIRED COMPONENTS Quick QuickControls2 Widgets Network)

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
    src/mund.rc
)

set_source_files_properties(src/mund.rc PROPERTIES
    OBJECT_DEPENDS "${MUND_BUILDRUN_HEADER};${MUND_GENERATED_DIR}/version.h;${MUND_GENERATED_DIR}/mund.manifest;${CMAKE_CURRENT_SOURCE_DIR}/resources/icons/mund.ico")

add_dependencies(appMund mund_buildrun)

# Must be set before qt_add_qml_module() to take effect.
set_source_files_properties(qml/Theme.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)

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
        resources/help/help.html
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
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/MakeInstaller.cmake"
        DEPENDS appMund
        COMMENT "Building Mund installer"
        VERBATIM)
else()
    message(STATUS "windeployqt or Inno Setup (ISCC) not found - 'installer' target disabled")
endif()
