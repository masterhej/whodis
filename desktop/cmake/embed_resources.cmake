# Generates a C++20 header embedding Whodis help documentation and icon bytes
# at CMake configure time so static analyzers and builds see it immediately.

function(_whodis_file_to_cpp_bytes input_path out_bytes_var out_size_var)
    if(NOT EXISTS "${input_path}")
        message(FATAL_ERROR "Missing embedded resource file: ${input_path}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input_path}")

    file(READ "${input_path}" _hex HEX)
    string(LENGTH "${_hex}" _hex_len)
    math(EXPR _byte_len "${_hex_len} / 2")

    if(_byte_len EQUAL 0)
        set(${out_bytes_var} "0x00" PARENT_SCOPE)
        set(${out_size_var} 0 PARENT_SCOPE)
        return()
    endif()

    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," _formatted "${_hex}")
    string(REGEX REPLACE
        "(0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,0x..,)"
        "\\1\n    "
        _formatted
        "${_formatted}")
    string(REGEX REPLACE ",[ \n]*$" "" _formatted "${_formatted}")

    set(${out_bytes_var} "${_formatted}" PARENT_SCOPE)
    set(${out_size_var} "${_byte_len}" PARENT_SCOPE)
endfunction()

function(whodis_generate_embedded_resources)
    cmake_parse_arguments(ARG "" "OUTPUT;HELPDOCS_DIR;ICON_FILE" "" ${ARGN})
    if(NOT ARG_OUTPUT OR NOT ARG_HELPDOCS_DIR OR NOT ARG_ICON_FILE)
        message(FATAL_ERROR
            "whodis_generate_embedded_resources requires OUTPUT, HELPDOCS_DIR, and ICON_FILE")
    endif()

    set(_help_rel_paths
        "catalog.json"
        "topics/overview.md"
        "topics/registration.md"
        "topics/dns.md"
        "topics/diagnose.md"
        "topics/investigate.md"
        "topics/batch.md"
        "topics/snapshots.md"
        "topics/privacy.md"
        "topics/troubleshooting.md"
    )

    set(_arrays_code "")
    set(_table_entries "")
    set(_index 0)
    foreach(_rel IN LISTS _help_rel_paths)
        set(_abs "${ARG_HELPDOCS_DIR}/${_rel}")
        _whodis_file_to_cpp_bytes("${_abs}" _bytes _size)
        set(_sym "kHelpFile_${_index}")
        string(APPEND _arrays_code
            "inline constexpr std::uint8_t ${_sym}[] = {\n    ${_bytes}\n};\n\n")
        string(APPEND _table_entries
            "    {\"${_rel}\", ${_sym}, ${_size}u},\n")
        math(EXPR _index "${_index} + 1")
    endforeach()

    _whodis_file_to_cpp_bytes("${ARG_ICON_FILE}" _icon_bytes _icon_size)

    set(_header_content
"// Generated at CMake configure time by desktop/cmake/embed_resources.cmake.
// Do not edit manually.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace WhodisResources {

namespace detail {

struct HelpEntry {
    std::string_view path;
    const std::uint8_t* data;
    std::size_t size;
};

${_arrays_code}inline constexpr HelpEntry kHelpFiles[] = {
${_table_entries}};

inline constexpr std::uint8_t kAppIconPng[] = {
    ${_icon_bytes}
};
inline constexpr std::size_t kAppIconPngSize = ${_icon_size}u;

} // namespace detail

inline std::optional<std::string_view> helpFile(std::string_view relPath) noexcept
{
    for (const auto& entry : detail::kHelpFiles) {
        if (entry.path == relPath) {
            return std::string_view(
                reinterpret_cast<const char*>(entry.data), entry.size);
        }
    }
    return std::nullopt;
}

inline std::span<const std::uint8_t> appIconPng() noexcept
{
    return {detail::kAppIconPng, detail::kAppIconPngSize};
}

} // namespace WhodisResources
")

    get_filename_component(_out_dir "${ARG_OUTPUT}" DIRECTORY)
    file(MAKE_DIRECTORY "${_out_dir}")

    set(_write_file TRUE)
    if(EXISTS "${ARG_OUTPUT}")
        file(READ "${ARG_OUTPUT}" _existing_content)
        if(_existing_content STREQUAL _header_content)
            set(_write_file FALSE)
        endif()
    endif()
    if(_write_file)
        file(WRITE "${ARG_OUTPUT}" "${_header_content}")
    endif()
endfunction()
