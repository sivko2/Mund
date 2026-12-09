# Helper tool that renders resources/icons/mund.svg into PNGs + mund.ico and
# the MSIX package logos (resources/msix).
# Build and run the "icons" target after changing the logo:
#   cmake --build <build-dir> --target icons

find_package(Qt6 REQUIRED COMPONENTS Gui Svg)

qt_add_executable(mund_icongen main.cpp)
set_target_properties(mund_icongen PROPERTIES WIN32_EXECUTABLE FALSE)
target_link_libraries(mund_icongen PRIVATE Qt6::Gui Qt6::Svg)

add_custom_target(icons
    COMMAND "${CMAKE_COMMAND}" -E env
            "--modify" "PATH=path_list_prepend:${QT6_INSTALL_PREFIX}/bin"
            "--modify" "PATH=path_list_prepend:${MUND_TOOLCHAIN_BIN}"
            --
            "$<TARGET_FILE:mund_icongen>"
            "${PROJECT_SOURCE_DIR}/resources/icons/mund.svg"
            "${PROJECT_SOURCE_DIR}/resources/icons"
            "${PROJECT_SOURCE_DIR}/resources/msix"
    DEPENDS mund_icongen
    COMMENT "Regenerating Mund icons from mund.svg"
    VERBATIM)
