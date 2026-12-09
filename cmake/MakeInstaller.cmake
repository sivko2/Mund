# Deploys the application with windeployqt (DeployMund.cmake) and packs it
# with Inno Setup. Invoked by the "installer" target in CMakeLists.txt.
# When SIGN_ARGS (MUND_SIGN_ARGS) is not empty, the unsigned programs and
# libraries of the deployment, the installer and its uninstaller are signed
# with SIGNTOOL (Authenticode).

file(READ "${COUNTER_FILE}" buildrun)
string(STRIP "${buildrun}" buildrun)

set(version_text "v${VERSION_MAJOR}.${VERSION_MINOR}-b${buildrun}")
set(version_numeric "${VERSION_MAJOR}.${VERSION_MINOR}.${buildrun}")

include("${CMAKE_CURRENT_LIST_DIR}/DeployMund.cmake")

set(iscc_sign_options "")

if(SIGN_ARGS)
    # Inno Setup sign tool command: $q is a quote, $f the file to sign.
    file(TO_NATIVE_PATH "${SIGNTOOL}" signtool_native)
    string(REPLACE "\"" "$q" iscc_sign_args "${SIGN_ARGS}")
    set(iscc_sign_options
        "/Smundsign=$q${signtool_native}$q ${iscc_sign_args} $f"
        "/DSignInstaller")
endif()

message(STATUS "Packing installer ${version_text}")
execute_process(
    COMMAND "${ISCC}" /Q
            ${iscc_sign_options}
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
