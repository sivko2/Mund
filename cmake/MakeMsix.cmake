# Deploys the application with windeployqt (DeployMund.cmake) and packs it
# into an MSIX package with MakeAppx. Invoked by the "msix" target in
# CMakeLists.txt.
#
# Inputs (besides those of DeployMund.cmake): COUNTER_FILE, VERSION_MAJOR,
# VERSION_MINOR, MAKEAPPX, MT, EXE_MANIFEST (asInvoker: the packaged Mund runs
# without administrator rights), MANIFEST_TEMPLATE, ASSETS_DIR and IDENTITY_FILE, a
# UTF-8 file written by CMakeLists.txt that sets IDENTITY_NAME, PUBLISHER and
# PUBLISHER_DISPLAY_NAME and DISPLAY_NAME.
#
# When SIGN_ARGS (MUND_SIGN_ARGS) is not empty, the deployed programs and the
# package are signed; the certificate subject must then equal PUBLISHER
# (MUND_MSIX_PUBLISHER). Without signing the package is meant for upload to
# the Microsoft Store, which signs it; it cannot be installed as it is.

include("${IDENTITY_FILE}")

file(READ "${COUNTER_FILE}" buildrun)
string(STRIP "${buildrun}" buildrun)

set(version_text "v${VERSION_MAJOR}.${VERSION_MINOR}-b${buildrun}")

# MSIX versions have four parts, each at most 65535; the Store requires the
# last part to be 0.
if(buildrun GREATER 65535)
    message(FATAL_ERROR "BUILDRUN ${buildrun} does not fit into an MSIX version (max 65535)")
endif()

set(MSIX_VERSION "${VERSION_MAJOR}.${VERSION_MINOR}.${buildrun}.0")

include("${CMAKE_CURRENT_LIST_DIR}/DeployMund.cmake")

# Escapes the XML special characters of an attribute or element value.
# Parameters:
# - out_var: variable that receives the escaped text
# - text: text to escape
function(mund_xml_escape out_var text)
    string(REPLACE "&" "&amp;" text "${text}")
    string(REPLACE "<" "&lt;" text "${text}")
    string(REPLACE ">" "&gt;" text "${text}")
    string(REPLACE "\"" "&quot;" text "${text}")
    set(${out_var} "${text}" PARENT_SCOPE)
endfunction()

mund_xml_escape(MSIX_IDENTITY_NAME "${IDENTITY_NAME}")
mund_xml_escape(MSIX_PUBLISHER "${PUBLISHER}")
mund_xml_escape(MSIX_PUBLISHER_DISPLAY_NAME "${PUBLISHER_DISPLAY_NAME}")
mund_xml_escape(MSIX_DISPLAY_NAME "${DISPLAY_NAME}")

configure_file("${MANIFEST_TEMPLATE}" "${DEPLOY_DIR}/AppxManifest.xml" @ONLY)

file(GLOB asset_files "${ASSETS_DIR}/*.png")

if(NOT asset_files)
    message(FATAL_ERROR "No MSIX logo images in ${ASSETS_DIR} (build the \"icons\" target)")
endif()

file(COPY ${asset_files} DESTINATION "${DEPLOY_DIR}/Assets")

set(package_file "${OUTPUT_DIR}/Mund-${version_text}.msix")

message(STATUS "Packing MSIX ${MSIX_VERSION}")
execute_process(
    COMMAND "${MAKEAPPX}" pack /o /h SHA256 /d "${DEPLOY_DIR}" /p "${package_file}"
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE makeappx_output
    ERROR_VARIABLE makeappx_output)

if(NOT rc EQUAL 0)
    message(FATAL_ERROR "MakeAppx failed (${rc}):\n${makeappx_output}")
endif()

if(sign_arg_list)
    message(STATUS "Signing ${package_file}")
    execute_process(
        COMMAND "${SIGNTOOL}" ${sign_arg_list} "${package_file}"
        RESULT_VARIABLE rc)

    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "signtool failed (${rc}); the certificate subject must be \"${PUBLISHER}\"")
    endif()
else()
    message(STATUS "Package is not signed (MUND_SIGN_ARGS is empty): upload it to the Microsoft Store or sign it before installing")
endif()

message(STATUS "MSIX package: ${package_file}")
