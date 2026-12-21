cmake_minimum_required(VERSION 3.24)

project(whodis_gui LANGUAGES CXX)

include(GNUInstallDirs)
include(CTest)

set(WHODIS_VERSION "dev" CACHE STRING "Whodis release version")
set(WHODIS_BUNDLE_VERSION "${WHODIS_VERSION}" CACHE STRING "Numeric macOS bundle version")
option(WHODIS_BUILD_ENGINE "Build the Go whodis-gui-engine helper binary" ON)
option(WHODIS_REQUIRE_PINNED_NUSKI "Skip sibling Nuski checkout and resolve installed or pinned Nuski" OFF)
set(NUSKI_SOURCE_DIR "" CACHE PATH "Optional explicit path to a Nuski source tree")
set(NUSKI_GIT_TAG "391a6d49eaa8bed0929b8810aaac1b88be621d87" CACHE STRING "Pinned Nuski git commit for FetchContent fallback")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Disable optional Nuski sub-targets when building Nuski from source.
set(NUSKI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(NUSKI_BUILD_GALLERY OFF CACHE BOOL "" FORCE)
set(NUSKI_INSTALL OFF CACHE BOOL "" FORCE)

if(NUSKI_SOURCE_DIR)
    if(NOT EXISTS "${NUSKI_SOURCE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "NUSKI_SOURCE_DIR does not contain CMakeLists.txt: ${NUSKI_SOURCE_DIR}")
    endif()
    add_subdirectory("${NUSKI_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/_deps/nuski" EXCLUDE_FROM_ALL)
elseif(NOT WHODIS_REQUIRE_PINNED_NUSKI AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../nuski/CMakeLists.txt")
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../nuski" "${CMAKE_BINARY_DIR}/_deps/nuski" EXCLUDE_FROM_ALL)
else()
    find_package(Nuski QUIET COMPONENTS core gfx window gpu ui agent)
    if(NOT (TARGET Nuski::core AND TARGET Nuski::gfx AND TARGET Nuski::window
            AND TARGET Nuski::gpu AND TARGET Nuski::ui AND TARGET Nuski::agent))
        include(FetchContent)
        FetchContent_Declare(
            Nuski
            GIT_REPOSITORY https://github.com/cyberfracture/nuski.git
            GIT_TAG "${NUSKI_GIT_TAG}"
        )
        FetchContent_MakeAvailable(Nuski)
    endif()
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_resources.cmake")
whodis_generate_embedded_resources(
    OUTPUT "${CMAKE_BINARY_DIR}/generated/EmbeddedResources.h"
    HELPDOCS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../v2/internal/helpdocs"
    ICON_FILE "${CMAKE_CURRENT_SOURCE_DIR}/resources/whodis-512.png"
)

add_library(whodis_gui_core STATIC
    src/JsonUtil.cpp
    src/JsonUtil.h
    src/SettingsStore.cpp
    src/SettingsStore.h
    src/Appearance.cpp
    src/Appearance.h
    src/ExternalLinks.cpp
    src/ExternalLinks.h
    src/ChildProcess.cpp
    src/ChildProcess.h
    src/EngineClient.cpp
    src/EngineClient.h
    src/ReportFormat.cpp
    src/ReportFormat.h
    src/BatchTableModel.cpp
    src/BatchTableModel.h
    src/DataGridView.cpp
    src/DataGridView.h
    src/WorkbenchControls.cpp
    src/WorkbenchControls.h
    src/ResultWidget.cpp
    src/ResultWidget.h
    src/AdvancedDialog.cpp
    src/AdvancedDialog.h
    src/CommandPaletteDialog.cpp
    src/CommandPaletteDialog.h
    src/CompareDialog.cpp
    src/CompareDialog.h
    src/HelpDialog.cpp
    src/HelpDialog.h
    src/SnapshotAuditDialog.cpp
    src/SnapshotAuditDialog.h
    src/BatchWindow.cpp
    src/BatchWindow.h
    src/MainWindow.cpp
    src/MainWindow.h
)

target_include_directories(whodis_gui_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_BINARY_DIR}/generated"
)
target_compile_definitions(whodis_gui_core PUBLIC WHODIS_GUI_VERSION="${WHODIS_VERSION}")
if(UNIX)
    set(WHODIS_ENGINE_LIBEXEC_DIR "${CMAKE_INSTALL_FULL_LIBEXECDIR}/whodis")
    target_compile_definitions(whodis_gui_core PUBLIC WHODIS_ENGINE_LIBEXEC_DIR="${WHODIS_ENGINE_LIBEXEC_DIR}")
endif()
target_link_libraries(whodis_gui_core PUBLIC Nuski::ui Nuski::gpu Nuski::agent)
if(WIN32)
    target_link_libraries(whodis_gui_core PUBLIC shell32 ws2_32)
endif()
if(MSVC)
    target_compile_options(whodis_gui_core PRIVATE /W4)
else()
    target_compile_options(whodis_gui_core PRIVATE -Wall -Wextra)
endif()

if(WHODIS_BUILD_ENGINE)
    find_program(GO_EXECUTABLE go REQUIRED)
    file(GLOB_RECURSE WHODIS_ENGINE_GO_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/../v2/*.go"
    )
    if(WIN32)
        set(WHODIS_ENGINE_FILENAME "whodis-gui-engine.exe")
    else()
        set(WHODIS_ENGINE_FILENAME "whodis-gui-engine")
    endif()
    set(WHODIS_ENGINE_OUTPUT "${CMAKE_BINARY_DIR}/bin/${WHODIS_ENGINE_FILENAME}")
    add_custom_command(
        OUTPUT "${WHODIS_ENGINE_OUTPUT}"
        COMMAND "${GO_EXECUTABLE}" build -trimpath
                "-ldflags=-s -w -X main.version=${WHODIS_VERSION} -X github.com/Alex9001/whodis/v2.version=${WHODIS_VERSION}"
                -o "${WHODIS_ENGINE_OUTPUT}"
                ./cmd/whodis-gui-engine
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../v2"
        DEPENDS
            ${WHODIS_ENGINE_GO_SOURCES}
            "${CMAKE_CURRENT_SOURCE_DIR}/../v2/go.mod"
            "${CMAKE_CURRENT_SOURCE_DIR}/../v2/go.sum"
        VERBATIM
    )
    add_custom_target(whodis-gui-engine ALL DEPENDS "${WHODIS_ENGINE_OUTPUT}")
endif()

add_executable(whodis-gui WIN32 MACOSX_BUNDLE src/main.cpp)
target_link_libraries(whodis-gui PRIVATE whodis_gui_core)
set_target_properties(whodis-gui PROPERTIES
    OUTPUT_NAME "whodis-gui"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    MACOSX_BUNDLE_BUNDLE_NAME "Whodis"
    MACOSX_BUNDLE_GUI_IDENTIFIER "net.cyberbrand.whodis"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${WHODIS_VERSION}"
    MACOSX_BUNDLE_BUNDLE_VERSION "${WHODIS_BUNDLE_VERSION}"
)
if(MSVC)
    target_compile_options(whodis-gui PRIVATE /W4)
    target_link_options(whodis-gui PRIVATE /ENTRY:mainCRTStartup)
else()
    target_compile_options(whodis-gui PRIVATE -Wall -Wextra)
endif()
if(WIN32)
    target_sources(whodis-gui PRIVATE resources/whodis.rc)
    target_include_directories(whodis-gui PRIVATE resources)
elseif(APPLE)
    set(WHODIS_MACOS_ICON "" CACHE FILEPATH "Optional Whodis bundle icon (.icns)")
    if(WHODIS_MACOS_ICON)
        get_filename_component(icon_name "${WHODIS_MACOS_ICON}" NAME)
        target_sources(whodis-gui PRIVATE "${WHODIS_MACOS_ICON}")
        set_source_files_properties("${WHODIS_MACOS_ICON}" PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
        set_target_properties(whodis-gui PROPERTIES MACOSX_BUNDLE_ICON_FILE "${icon_name}")
    endif()
endif()

install(TARGETS whodis-gui BUNDLE DESTINATION . RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
if(WHODIS_BUILD_ENGINE)
    add_dependencies(whodis-gui whodis-gui-engine)
    if(APPLE)
        set(engine_stage "$<TARGET_BUNDLE_DIR:whodis-gui>/Contents/Helpers")
    elseif(WIN32 AND CMAKE_CONFIGURATION_TYPES)
        set(engine_stage "$<TARGET_FILE_DIR:whodis-gui>")
    endif()
    if(APPLE OR (WIN32 AND CMAKE_CONFIGURATION_TYPES))
        # The engine can change without relinking the GUI.
        add_custom_target(whodis-gui-stage-engine ALL
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${engine_stage}"
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${WHODIS_ENGINE_OUTPUT}" "${engine_stage}/"
            VERBATIM)
        add_dependencies(whodis-gui-stage-engine whodis-gui whodis-gui-engine)
    endif()
    if(WIN32)
        install(PROGRAMS "${WHODIS_ENGINE_OUTPUT}" DESTINATION "${CMAKE_INSTALL_BINDIR}")
    elseif(NOT APPLE)
        install(PROGRAMS "${WHODIS_ENGINE_OUTPUT}" DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/whodis")
    endif()
endif()
if(UNIX AND NOT APPLE)
    install(FILES packaging/net.cyberbrand.whodis.desktop DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
    install(FILES packaging/net.cyberbrand.whodis.metainfo.xml DESTINATION "${CMAKE_INSTALL_DATADIR}/metainfo"
            RENAME net.cyberbrand.whodis.appdata.xml)
    install(FILES resources/whodis-512.png DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/512x512/apps"
            RENAME net.cyberbrand.whodis.png)
endif()
install(FILES ../LICENSE packaging/THIRD_PARTY_NOTICES.md packaging/Unicode-3.0.txt
        DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/whodis-gui")

if(BUILD_TESTING)
    function(whodis_add_gui_test target_name test_name source_file)
        add_executable(${target_name}
            ${source_file}
            tests/TestSupport.h
        )
        target_link_libraries(${target_name} PRIVATE whodis_gui_core)
        if(MSVC)
            target_compile_options(${target_name} PRIVATE /W4)
        else()
            target_compile_options(${target_name} PRIVATE -Wall -Wextra)
        endif()
        add_test(NAME ${test_name} COMMAND ${target_name})
    endfunction()

    whodis_add_gui_test(whodis-gui-appearance-tests whodis-gui-appearance tests/AppearanceTest.cpp)
    whodis_add_gui_test(whodis-gui-foundation-tests whodis-gui-foundation tests/FoundationTest.cpp)
    whodis_add_gui_test(whodis-gui-engine-tests whodis-gui-engine tests/EngineClientTest.cpp)
    whodis_add_gui_test(whodis-gui-models-tests whodis-gui-models tests/ModelsTest.cpp)
    whodis_add_gui_test(whodis-gui-widgets-tests whodis-gui-widgets tests/WidgetsTest.cpp)
    whodis_add_gui_test(whodis-gui-result-tests whodis-gui-result tests/ResultViewTest.cpp)
    whodis_add_gui_test(whodis-gui-dialogs-a-tests whodis-gui-dialogs-a tests/DialogsATest.cpp)
    whodis_add_gui_test(whodis-gui-help-tests whodis-gui-help tests/HelpDialogTest.cpp)
    whodis_add_gui_test(whodis-gui-audit-tests whodis-gui-audit tests/SnapshotAuditTest.cpp)
    whodis_add_gui_test(whodis-gui-batch-tests whodis-gui-batch tests/BatchWindowTest.cpp)
    whodis_add_gui_test(whodis-gui-mainwindow-tests whodis-gui-mainwindow tests/ResultWidgetTest.cpp)
    add_test(NAME whodis-gui-headless-audit COMMAND $<TARGET_FILE:whodis-gui> --headless-audit)
endif()
