# Deploys the application with windeployqt and packs it with Inno Setup.
# Invoked by the "installer" target in CMakeLists.txt.

file(READ "${COUNTER_FILE}" buildrun)
string(STRIP "${buildrun}" buildrun)

set(version_text "v${VERSION_MAJOR}.${VERSION_MINOR}-b${buildrun}")
set(version_numeric "${VERSION_MAJOR}.${VERSION_MINOR}.${buildrun}")

# windeployqt / the compiler runtime must be reachable on PATH.
set(ENV{PATH} "${QT_BIN_DIR};${TOOLCHAIN_BIN};$ENV{PATH}")

file(REMOVE_RECURSE "${DEPLOY_DIR}")
file(MAKE_DIRECTORY "${DEPLOY_DIR}" "${OUTPUT_DIR}")
file(COPY "${APP_EXE}" DESTINATION "${DEPLOY_DIR}")
get_filename_component(exe_name "${APP_EXE}" NAME)

message(STATUS "Deploying Qt runtime into ${DEPLOY_DIR}")
execute_process(
    COMMAND "${WINDEPLOYQT}"
            --qmldir "${QML_DIR}"
            --compiler-runtime
            --no-translations
            --no-system-d3d-compiler
            --no-opengl-sw
            "${DEPLOY_DIR}/${exe_name}"
    RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "windeployqt failed (${rc})")
endif()

message(STATUS "Packing installer ${version_text}")
execute_process(
    COMMAND "${ISCC}" /Q
            "/DAppVersion=${version_numeric}"
            "/DAppVersionText=${version_text}"
            "/DSourceDir=${DEPLOY_DIR}"
            "/DResourceDir=${RESOURCE_DIR}"
            "/DOutputDir=${OUTPUT_DIR}"
            "${ISS_FILE}"
    RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "Inno Setup compiler failed (${rc})")
endif()

message(STATUS "Installer: ${OUTPUT_DIR}/MundSetup-${version_text}.exe")
