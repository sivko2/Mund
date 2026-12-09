# Deploys Mund.exe with the Qt runtime (windeployqt) into DEPLOY_DIR and, when
# SIGN_ARGS (MUND_SIGN_ARGS) is not empty, signs the deployed programs and
# libraries that have no valid signature yet with SIGNTOOL (Authenticode).
# Included by MakeInstaller.cmake (Inno Setup) and MakeMsix.cmake (MSIX).
#
# Inputs: APP_EXE, DEPLOY_DIR, OUTPUT_DIR, WINDEPLOYQT, QML_DIR, QT_BIN_DIR,
# TOOLCHAIN_BIN, SIGNTOOL, SIGN_ARGS; optionally EXE_MANIFEST and MT: the
# application manifest that replaces the one of the deployed Mund.exe, and
# mt.exe (Windows SDK) that embeds it (MSIX package: runs without
# administrator rights).
# Outputs: sign_arg_list (SIGN_ARGS as a list, empty without signing).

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

# Optional manifest replacement, before signing (it changes the file). mt.exe
# drops the MinGW COFF symbol table (debug symbols and long section names);
# Windows does not need it to load the program.
if(EXE_MANIFEST)
    message(STATUS "Embedding ${EXE_MANIFEST} into ${exe_name}")
    execute_process(
        COMMAND "${MT}" -nologo -manifest "${EXE_MANIFEST}"
                "-outputresource:${DEPLOY_DIR}/${exe_name};#1"
        RESULT_VARIABLE rc)

    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "mt failed (${rc})")
    endif()
endif()

# Optional signing: every .exe/.dll without a valid signature (Mund.exe, the
# compiler runtime, ...); files already signed by their vendor (Qt) are kept.
set(sign_arg_list "")

if(SIGN_ARGS)
    if(NOT SIGNTOOL OR SIGNTOOL MATCHES "NOTFOUND$")
        message(FATAL_ERROR "MUND_SIGN_ARGS is set but signtool was not found")
    endif()

    separate_arguments(sign_arg_list WINDOWS_COMMAND "${SIGN_ARGS}")
    file(GLOB_RECURSE deployed_binaries "${DEPLOY_DIR}/*.exe" "${DEPLOY_DIR}/*.dll")
    set(unsigned_binaries "")

    foreach(binary IN LISTS deployed_binaries)
        execute_process(
            COMMAND "${SIGNTOOL}" verify /pa /q "${binary}"
            RESULT_VARIABLE rc
            OUTPUT_QUIET ERROR_QUIET)

        if(NOT rc EQUAL 0)
            list(APPEND unsigned_binaries "${binary}")
        endif()
    endforeach()

    list(LENGTH unsigned_binaries unsigned_count)

    if(unsigned_count GREATER 0)
        message(STATUS "Signing ${unsigned_count} deployed file(s)")
        execute_process(
            COMMAND "${SIGNTOOL}" ${sign_arg_list} ${unsigned_binaries}
            RESULT_VARIABLE rc)

        if(NOT rc EQUAL 0)
            message(FATAL_ERROR "signtool failed (${rc})")
        endif()
    endif()
endif()
