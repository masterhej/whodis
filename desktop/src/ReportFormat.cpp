#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif

#include "ReportFormat.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <limits>
#include <locale>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <unordered_map>

#include <nuski/core/url.h>
#include <nuski/gfx/text_layout.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace ReportView {
namespace {

using namespace JsonUtil;
using Keys = std::initializer_list<std::string_view>;
using Strings = std::vector<std::string>;

const JsonObject& object(const JsonValue& value)
{
    static const JsonObject empty;
    const auto* result = asObject(value);
    return result ? *result : empty;
}

const JsonValue& field(const JsonObject& obj, std::string_view key)
{
    static const JsonValue empty;
    const auto* result = JsonUtil::find(obj, key);
    return result ? *result : empty;
}

const JsonObject& child(const JsonObject& obj, std::string_view key)
{
    return object(field(obj, key));
}

const JsonArray& array(const JsonObject& obj, std::string_view key)
{
    static const JsonArray empty;
    const auto* result = getArray(obj, key);
    return result ? *result : empty;
}

std::string fixedOne(double number)
{
    std::ostringstream stream;
    stream.imbue(std::locale::classic());
    stream << std::fixed << std::setprecision(1) << number;
    return stream.str();
}

// Older libc++ releases provide only integer overloads of to_chars.
template <typename T>
std::string formatNumber(T number)
{
    char buffer[64];
    if constexpr (requires { std::to_chars(buffer, buffer + sizeof(buffer), number); }) {
        const auto result = std::to_chars(buffer, buffer + sizeof(buffer), number);
        if (result.ec == std::errc{})
            return std::string(buffer, result.ptr);
    }
    std::ostringstream stream;
    stream.imbue(std::locale::classic());
    stream << std::setprecision(std::numeric_limits<T>::max_digits10) << number;
    return stream.str();
}

// Unicode 16.0 general categories L* and N*. Each pair of boundaries is a
// half-open range. These are the points at which the category predicate changes,
// independent of the process locale and the platform width of wchar_t.
constexpr char32_t letterBounds[]{
    0x41, 0x5b, 0x61, 0x7b, 0xaa, 0xab, 0xb5, 0xb6, 0xba, 0xbb, 0xc0, 0xd7, 0xd8, 0xf7, 0xf8, 0x2c2,
    0x2c6, 0x2d2, 0x2e0, 0x2e5, 0x2ec, 0x2ed, 0x2ee, 0x2ef, 0x370, 0x375, 0x376, 0x378, 0x37a, 0x37e,
    0x37f, 0x380, 0x386, 0x387, 0x388, 0x38b, 0x38c, 0x38d, 0x38e, 0x3a2, 0x3a3, 0x3f6, 0x3f7, 0x482,
    0x48a, 0x530, 0x531, 0x557, 0x559, 0x55a, 0x560, 0x589, 0x5d0, 0x5eb, 0x5ef, 0x5f3, 0x620, 0x64b,
    0x66e, 0x670, 0x671, 0x6d4, 0x6d5, 0x6d6, 0x6e5, 0x6e7, 0x6ee, 0x6f0, 0x6fa, 0x6fd, 0x6ff, 0x700,
    0x710, 0x711, 0x712, 0x730, 0x74d, 0x7a6, 0x7b1, 0x7b2, 0x7ca, 0x7eb, 0x7f4, 0x7f6, 0x7fa, 0x7fb,
    0x800, 0x816, 0x81a, 0x81b, 0x824, 0x825, 0x828, 0x829, 0x840, 0x859, 0x860, 0x86b, 0x870, 0x888,
    0x889, 0x88f, 0x8a0, 0x8ca, 0x904, 0x93a, 0x93d, 0x93e, 0x950, 0x951, 0x958, 0x962, 0x971, 0x981,
    0x985, 0x98d, 0x98f, 0x991, 0x993, 0x9a9, 0x9aa, 0x9b1, 0x9b2, 0x9b3, 0x9b6, 0x9ba, 0x9bd, 0x9be,
    0x9ce, 0x9cf, 0x9dc, 0x9de, 0x9df, 0x9e2, 0x9f0, 0x9f2, 0x9fc, 0x9fd, 0xa05, 0xa0b, 0xa0f, 0xa11,
    0xa13, 0xa29, 0xa2a, 0xa31, 0xa32, 0xa34, 0xa35, 0xa37, 0xa38, 0xa3a, 0xa59, 0xa5d, 0xa5e, 0xa5f,
    0xa72, 0xa75, 0xa85, 0xa8e, 0xa8f, 0xa92, 0xa93, 0xaa9, 0xaaa, 0xab1, 0xab2, 0xab4, 0xab5, 0xaba,
    0xabd, 0xabe, 0xad0, 0xad1, 0xae0, 0xae2, 0xaf9, 0xafa, 0xb05, 0xb0d, 0xb0f, 0xb11, 0xb13, 0xb29,
    0xb2a, 0xb31, 0xb32, 0xb34, 0xb35, 0xb3a, 0xb3d, 0xb3e, 0xb5c, 0xb5e, 0xb5f, 0xb62, 0xb71, 0xb72,
    0xb83, 0xb84, 0xb85, 0xb8b, 0xb8e, 0xb91, 0xb92, 0xb96, 0xb99, 0xb9b, 0xb9c, 0xb9d, 0xb9e, 0xba0,
    0xba3, 0xba5, 0xba8, 0xbab, 0xbae, 0xbba, 0xbd0, 0xbd1, 0xc05, 0xc0d, 0xc0e, 0xc11, 0xc12, 0xc29,
    0xc2a, 0xc3a, 0xc3d, 0xc3e, 0xc58, 0xc5b, 0xc5d, 0xc5e, 0xc60, 0xc62, 0xc80, 0xc81, 0xc85, 0xc8d,
    0xc8e, 0xc91, 0xc92, 0xca9, 0xcaa, 0xcb4, 0xcb5, 0xcba, 0xcbd, 0xcbe, 0xcdd, 0xcdf, 0xce0, 0xce2,
    0xcf1, 0xcf3, 0xd04, 0xd0d, 0xd0e, 0xd11, 0xd12, 0xd3b, 0xd3d, 0xd3e, 0xd4e, 0xd4f, 0xd54, 0xd57,
    0xd5f, 0xd62, 0xd7a, 0xd80, 0xd85, 0xd97, 0xd9a, 0xdb2, 0xdb3, 0xdbc, 0xdbd, 0xdbe, 0xdc0, 0xdc7,
    0xe01, 0xe31, 0xe32, 0xe34, 0xe40, 0xe47, 0xe81, 0xe83, 0xe84, 0xe85, 0xe86, 0xe8b, 0xe8c, 0xea4,
    0xea5, 0xea6, 0xea7, 0xeb1, 0xeb2, 0xeb4, 0xebd, 0xebe, 0xec0, 0xec5, 0xec6, 0xec7, 0xedc, 0xee0,
    0xf00, 0xf01, 0xf40, 0xf48, 0xf49, 0xf6d, 0xf88, 0xf8d, 0x1000, 0x102b, 0x103f, 0x1040, 0x1050,
    0x1056, 0x105a, 0x105e, 0x1061, 0x1062, 0x1065, 0x1067, 0x106e, 0x1071, 0x1075, 0x1082, 0x108e,
    0x108f, 0x10a0, 0x10c6, 0x10c7, 0x10c8, 0x10cd, 0x10ce, 0x10d0, 0x10fb, 0x10fc, 0x1249, 0x124a,
    0x124e, 0x1250, 0x1257, 0x1258, 0x1259, 0x125a, 0x125e, 0x1260, 0x1289, 0x128a, 0x128e, 0x1290,
    0x12b1, 0x12b2, 0x12b6, 0x12b8, 0x12bf, 0x12c0, 0x12c1, 0x12c2, 0x12c6, 0x12c8, 0x12d7, 0x12d8,
    0x1311, 0x1312, 0x1316, 0x1318, 0x135b, 0x1380, 0x1390, 0x13a0, 0x13f6, 0x13f8, 0x13fe, 0x1401,
    0x166d, 0x166f, 0x1680, 0x1681, 0x169b, 0x16a0, 0x16eb, 0x16f1, 0x16f9, 0x1700, 0x1712, 0x171f,
    0x1732, 0x1740, 0x1752, 0x1760, 0x176d, 0x176e, 0x1771, 0x1780, 0x17b4, 0x17d7, 0x17d8, 0x17dc,
    0x17dd, 0x1820, 0x1879, 0x1880, 0x1885, 0x1887, 0x18a9, 0x18aa, 0x18ab, 0x18b0, 0x18f6, 0x1900,
    0x191f, 0x1950, 0x196e, 0x1970, 0x1975, 0x1980, 0x19ac, 0x19b0, 0x19ca, 0x1a00, 0x1a17, 0x1a20,
    0x1a55, 0x1aa7, 0x1aa8, 0x1b05, 0x1b34, 0x1b45, 0x1b4d, 0x1b83, 0x1ba1, 0x1bae, 0x1bb0, 0x1bba,
    0x1be6, 0x1c00, 0x1c24, 0x1c4d, 0x1c50, 0x1c5a, 0x1c7e, 0x1c80, 0x1c8b, 0x1c90, 0x1cbb, 0x1cbd,
    0x1cc0, 0x1ce9, 0x1ced, 0x1cee, 0x1cf4, 0x1cf5, 0x1cf7, 0x1cfa, 0x1cfb, 0x1d00, 0x1dc0, 0x1e00,
    0x1f16, 0x1f18, 0x1f1e, 0x1f20, 0x1f46, 0x1f48, 0x1f4e, 0x1f50, 0x1f58, 0x1f59, 0x1f5a, 0x1f5b,
    0x1f5c, 0x1f5d, 0x1f5e, 0x1f5f, 0x1f7e, 0x1f80, 0x1fb5, 0x1fb6, 0x1fbd, 0x1fbe, 0x1fbf, 0x1fc2,
    0x1fc5, 0x1fc6, 0x1fcd, 0x1fd0, 0x1fd4, 0x1fd6, 0x1fdc, 0x1fe0, 0x1fed, 0x1ff2, 0x1ff5, 0x1ff6,
    0x1ffd, 0x2071, 0x2072, 0x207f, 0x2080, 0x2090, 0x209d, 0x2102, 0x2103, 0x2107, 0x2108, 0x210a,
    0x2114, 0x2115, 0x2116, 0x2119, 0x211e, 0x2124, 0x2125, 0x2126, 0x2127, 0x2128, 0x2129, 0x212a,
    0x212e, 0x212f, 0x213a, 0x213c, 0x2140, 0x2145, 0x214a, 0x214e, 0x214f, 0x2183, 0x2185, 0x2c00,
    0x2ce5, 0x2ceb, 0x2cef, 0x2cf2, 0x2cf4, 0x2d00, 0x2d26, 0x2d27, 0x2d28, 0x2d2d, 0x2d2e, 0x2d30,
    0x2d68, 0x2d6f, 0x2d70, 0x2d80, 0x2d97, 0x2da0, 0x2da7, 0x2da8, 0x2daf, 0x2db0, 0x2db7, 0x2db8,
    0x2dbf, 0x2dc0, 0x2dc7, 0x2dc8, 0x2dcf, 0x2dd0, 0x2dd7, 0x2dd8, 0x2ddf, 0x2e2f, 0x2e30, 0x3005,
    0x3007, 0x3031, 0x3036, 0x303b, 0x303d, 0x3041, 0x3097, 0x309d, 0x30a0, 0x30a1, 0x30fb, 0x30fc,
    0x3100, 0x3105, 0x3130, 0x3131, 0x318f, 0x31a0, 0x31c0, 0x31f0, 0x3200, 0x3400, 0x4dc0, 0x4e00,
    0xa48d, 0xa4d0, 0xa4fe, 0xa500, 0xa60d, 0xa610, 0xa620, 0xa62a, 0xa62c, 0xa640, 0xa66f, 0xa67f,
    0xa69e, 0xa6a0, 0xa6e6, 0xa717, 0xa720, 0xa722, 0xa789, 0xa78b, 0xa7ce, 0xa7d0, 0xa7d2, 0xa7d3,
    0xa7d4, 0xa7d5, 0xa7dd, 0xa7f2, 0xa802, 0xa803, 0xa806, 0xa807, 0xa80b, 0xa80c, 0xa823, 0xa840,
    0xa874, 0xa882, 0xa8b4, 0xa8f2, 0xa8f8, 0xa8fb, 0xa8fc, 0xa8fd, 0xa8ff, 0xa90a, 0xa926, 0xa930,
    0xa947, 0xa960, 0xa97d, 0xa984, 0xa9b3, 0xa9cf, 0xa9d0, 0xa9e0, 0xa9e5, 0xa9e6, 0xa9f0, 0xa9fa,
    0xa9ff, 0xaa00, 0xaa29, 0xaa40, 0xaa43, 0xaa44, 0xaa4c, 0xaa60, 0xaa77, 0xaa7a, 0xaa7b, 0xaa7e,
    0xaab0, 0xaab1, 0xaab2, 0xaab5, 0xaab7, 0xaab9, 0xaabe, 0xaac0, 0xaac1, 0xaac2, 0xaac3, 0xaadb,
    0xaade, 0xaae0, 0xaaeb, 0xaaf2, 0xaaf5, 0xab01, 0xab07, 0xab09, 0xab0f, 0xab11, 0xab17, 0xab20,
    0xab27, 0xab28, 0xab2f, 0xab30, 0xab5b, 0xab5c, 0xab6a, 0xab70, 0xabe3, 0xac00, 0xd7a4, 0xd7b0,
    0xd7c7, 0xd7cb, 0xd7fc, 0xf900, 0xfa6e, 0xfa70, 0xfada, 0xfb00, 0xfb07, 0xfb13, 0xfb18, 0xfb1d,
    0xfb1e, 0xfb1f, 0xfb29, 0xfb2a, 0xfb37, 0xfb38, 0xfb3d, 0xfb3e, 0xfb3f, 0xfb40, 0xfb42, 0xfb43,
    0xfb45, 0xfb46, 0xfbb2, 0xfbd3, 0xfd3e, 0xfd50, 0xfd90, 0xfd92, 0xfdc8, 0xfdf0, 0xfdfc, 0xfe70,
    0xfe75, 0xfe76, 0xfefd, 0xff21, 0xff3b, 0xff41, 0xff5b, 0xff66, 0xffbf, 0xffc2, 0xffc8, 0xffca,
    0xffd0, 0xffd2, 0xffd8, 0xffda, 0xffdd, 0x10000, 0x1000c, 0x1000d, 0x10027, 0x10028, 0x1003b, 0x1003c,
    0x1003e, 0x1003f, 0x1004e, 0x10050, 0x1005e, 0x10080, 0x100fb, 0x10280, 0x1029d, 0x102a0, 0x102d1,
    0x10300, 0x10320, 0x1032d, 0x10341, 0x10342, 0x1034a, 0x10350, 0x10376, 0x10380, 0x1039e, 0x103a0,
    0x103c4, 0x103c8, 0x103d0, 0x10400, 0x1049e, 0x104b0, 0x104d4, 0x104d8, 0x104fc, 0x10500, 0x10528,
    0x10530, 0x10564, 0x10570, 0x1057b, 0x1057c, 0x1058b, 0x1058c, 0x10593, 0x10594, 0x10596, 0x10597,
    0x105a2, 0x105a3, 0x105b2, 0x105b3, 0x105ba, 0x105bb, 0x105bd, 0x105c0, 0x105f4, 0x10600, 0x10737,
    0x10740, 0x10756, 0x10760, 0x10768, 0x10780, 0x10786, 0x10787, 0x107b1, 0x107b2, 0x107bb, 0x10800,
    0x10806, 0x10808, 0x10809, 0x1080a, 0x10836, 0x10837, 0x10839, 0x1083c, 0x1083d, 0x1083f, 0x10856,
    0x10860, 0x10877, 0x10880, 0x1089f, 0x108e0, 0x108f3, 0x108f4, 0x108f6, 0x10900, 0x10916, 0x10920,
    0x1093a, 0x10980, 0x109b8, 0x109be, 0x109c0, 0x10a00, 0x10a01, 0x10a10, 0x10a14, 0x10a15, 0x10a18,
    0x10a19, 0x10a36, 0x10a60, 0x10a7d, 0x10a80, 0x10a9d, 0x10ac0, 0x10ac8, 0x10ac9, 0x10ae5, 0x10b00,
    0x10b36, 0x10b40, 0x10b56, 0x10b60, 0x10b73, 0x10b80, 0x10b92, 0x10c00, 0x10c49, 0x10c80, 0x10cb3,
    0x10cc0, 0x10cf3, 0x10d00, 0x10d24, 0x10d4a, 0x10d66, 0x10d6f, 0x10d86, 0x10e80, 0x10eaa, 0x10eb0,
    0x10eb2, 0x10ec2, 0x10ec5, 0x10f00, 0x10f1d, 0x10f27, 0x10f28, 0x10f30, 0x10f46, 0x10f70, 0x10f82,
    0x10fb0, 0x10fc5, 0x10fe0, 0x10ff7, 0x11003, 0x11038, 0x11071, 0x11073, 0x11075, 0x11076, 0x11083,
    0x110b0, 0x110d0, 0x110e9, 0x11103, 0x11127, 0x11144, 0x11145, 0x11147, 0x11148, 0x11150, 0x11173,
    0x11176, 0x11177, 0x11183, 0x111b3, 0x111c1, 0x111c5, 0x111da, 0x111db, 0x111dc, 0x111dd, 0x11200,
    0x11212, 0x11213, 0x1122c, 0x1123f, 0x11241, 0x11280, 0x11287, 0x11288, 0x11289, 0x1128a, 0x1128e,
    0x1128f, 0x1129e, 0x1129f, 0x112a9, 0x112b0, 0x112df, 0x11305, 0x1130d, 0x1130f, 0x11311, 0x11313,
    0x11329, 0x1132a, 0x11331, 0x11332, 0x11334, 0x11335, 0x1133a, 0x1133d, 0x1133e, 0x11350, 0x11351,
    0x1135d, 0x11362, 0x11380, 0x1138a, 0x1138b, 0x1138c, 0x1138e, 0x1138f, 0x11390, 0x113b6, 0x113b7,
    0x113b8, 0x113d1, 0x113d2, 0x113d3, 0x113d4, 0x11400, 0x11435, 0x11447, 0x1144b, 0x1145f, 0x11462,
    0x11480, 0x114b0, 0x114c4, 0x114c6, 0x114c7, 0x114c8, 0x11580, 0x115af, 0x115d8, 0x115dc, 0x11600,
    0x11630, 0x11644, 0x11645, 0x11680, 0x116ab, 0x116b8, 0x116b9, 0x11700, 0x1171b, 0x11740, 0x11747,
    0x11800, 0x1182c, 0x118a0, 0x118e0, 0x118ff, 0x11907, 0x11909, 0x1190a, 0x1190c, 0x11914, 0x11915,
    0x11917, 0x11918, 0x11930, 0x1193f, 0x11940, 0x11941, 0x11942, 0x119a0, 0x119a8, 0x119aa, 0x119d1,
    0x119e1, 0x119e2, 0x119e3, 0x119e4, 0x11a00, 0x11a01, 0x11a0b, 0x11a33, 0x11a3a, 0x11a3b, 0x11a50,
    0x11a51, 0x11a5c, 0x11a8a, 0x11a9d, 0x11a9e, 0x11ab0, 0x11af9, 0x11bc0, 0x11be1, 0x11c00, 0x11c09,
    0x11c0a, 0x11c2f, 0x11c40, 0x11c41, 0x11c72, 0x11c90, 0x11d00, 0x11d07, 0x11d08, 0x11d0a, 0x11d0b,
    0x11d31, 0x11d46, 0x11d47, 0x11d60, 0x11d66, 0x11d67, 0x11d69, 0x11d6a, 0x11d8a, 0x11d98, 0x11d99,
    0x11ee0, 0x11ef3, 0x11f02, 0x11f03, 0x11f04, 0x11f11, 0x11f12, 0x11f34, 0x11fb0, 0x11fb1, 0x12000,
    0x1239a, 0x12480, 0x12544, 0x12f90, 0x12ff1, 0x13000, 0x13430, 0x13441, 0x13447, 0x13460, 0x143fb,
    0x14400, 0x14647, 0x16100, 0x1611e, 0x16800, 0x16a39, 0x16a40, 0x16a5f, 0x16a70, 0x16abf, 0x16ad0,
    0x16aee, 0x16b00, 0x16b30, 0x16b40, 0x16b44, 0x16b63, 0x16b78, 0x16b7d, 0x16b90, 0x16d40, 0x16d6d,
    0x16e40, 0x16e80, 0x16f00, 0x16f4b, 0x16f50, 0x16f51, 0x16f93, 0x16fa0, 0x16fe0, 0x16fe2, 0x16fe3,
    0x16fe4, 0x17000, 0x187f8, 0x18800, 0x18cd6, 0x18cff, 0x18d09, 0x1aff0, 0x1aff4, 0x1aff5, 0x1affc,
    0x1affd, 0x1afff, 0x1b000, 0x1b123, 0x1b132, 0x1b133, 0x1b150, 0x1b153, 0x1b155, 0x1b156, 0x1b164,
    0x1b168, 0x1b170, 0x1b2fc, 0x1bc00, 0x1bc6b, 0x1bc70, 0x1bc7d, 0x1bc80, 0x1bc89, 0x1bc90, 0x1bc9a,
    0x1d400, 0x1d455, 0x1d456, 0x1d49d, 0x1d49e, 0x1d4a0, 0x1d4a2, 0x1d4a3, 0x1d4a5, 0x1d4a7, 0x1d4a9,
    0x1d4ad, 0x1d4ae, 0x1d4ba, 0x1d4bb, 0x1d4bc, 0x1d4bd, 0x1d4c4, 0x1d4c5, 0x1d506, 0x1d507, 0x1d50b,
    0x1d50d, 0x1d515, 0x1d516, 0x1d51d, 0x1d51e, 0x1d53a, 0x1d53b, 0x1d53f, 0x1d540, 0x1d545, 0x1d546,
    0x1d547, 0x1d54a, 0x1d551, 0x1d552, 0x1d6a6, 0x1d6a8, 0x1d6c1, 0x1d6c2, 0x1d6db, 0x1d6dc, 0x1d6fb,
    0x1d6fc, 0x1d715, 0x1d716, 0x1d735, 0x1d736, 0x1d74f, 0x1d750, 0x1d76f, 0x1d770, 0x1d789, 0x1d78a,
    0x1d7a9, 0x1d7aa, 0x1d7c3, 0x1d7c4, 0x1d7cc, 0x1df00, 0x1df1f, 0x1df25, 0x1df2b, 0x1e030, 0x1e06e,
    0x1e100, 0x1e12d, 0x1e137, 0x1e13e, 0x1e14e, 0x1e14f, 0x1e290, 0x1e2ae, 0x1e2c0, 0x1e2ec, 0x1e4d0,
    0x1e4ec, 0x1e5d0, 0x1e5ee, 0x1e5f0, 0x1e5f1, 0x1e7e0, 0x1e7e7, 0x1e7e8, 0x1e7ec, 0x1e7ed, 0x1e7ef,
    0x1e7f0, 0x1e7ff, 0x1e800, 0x1e8c5, 0x1e900, 0x1e944, 0x1e94b, 0x1e94c, 0x1ee00, 0x1ee04, 0x1ee05,
    0x1ee20, 0x1ee21, 0x1ee23, 0x1ee24, 0x1ee25, 0x1ee27, 0x1ee28, 0x1ee29, 0x1ee33, 0x1ee34, 0x1ee38,
    0x1ee39, 0x1ee3a, 0x1ee3b, 0x1ee3c, 0x1ee42, 0x1ee43, 0x1ee47, 0x1ee48, 0x1ee49, 0x1ee4a, 0x1ee4b,
    0x1ee4c, 0x1ee4d, 0x1ee50, 0x1ee51, 0x1ee53, 0x1ee54, 0x1ee55, 0x1ee57, 0x1ee58, 0x1ee59, 0x1ee5a,
    0x1ee5b, 0x1ee5c, 0x1ee5d, 0x1ee5e, 0x1ee5f, 0x1ee60, 0x1ee61, 0x1ee63, 0x1ee64, 0x1ee65, 0x1ee67,
    0x1ee6b, 0x1ee6c, 0x1ee73, 0x1ee74, 0x1ee78, 0x1ee79, 0x1ee7d, 0x1ee7e, 0x1ee7f, 0x1ee80, 0x1ee8a,
    0x1ee8b, 0x1ee9c, 0x1eea1, 0x1eea4, 0x1eea5, 0x1eeaa, 0x1eeab, 0x1eebc, 0x20000, 0x2a6e0, 0x2a700,
    0x2b73a, 0x2b740, 0x2b81e, 0x2b820, 0x2cea2, 0x2ceb0, 0x2ebe1, 0x2ebf0, 0x2ee5e, 0x2f800, 0x2fa1e,
    0x30000, 0x3134b, 0x31350, 0x323b0,
};

constexpr char32_t numberBounds[]{
    0x30, 0x3a, 0xb2, 0xb4, 0xb9, 0xba, 0xbc, 0xbf, 0x660, 0x66a, 0x6f0, 0x6fa, 0x7c0, 0x7ca, 0x966,
    0x970, 0x9e6, 0x9f0, 0x9f4, 0x9fa, 0xa66, 0xa70, 0xae6, 0xaf0, 0xb66, 0xb70, 0xb72, 0xb78, 0xbe6,
    0xbf3, 0xc66, 0xc70, 0xc78, 0xc7f, 0xce6, 0xcf0, 0xd58, 0xd5f, 0xd66, 0xd79, 0xde6, 0xdf0, 0xe50,
    0xe5a, 0xed0, 0xeda, 0xf20, 0xf34, 0x1040, 0x104a, 0x1090, 0x109a, 0x1369, 0x137d, 0x16ee, 0x16f1,
    0x17e0, 0x17ea, 0x17f0, 0x17fa, 0x1810, 0x181a, 0x1946, 0x1950, 0x19d0, 0x19db, 0x1a80, 0x1a8a,
    0x1a90, 0x1a9a, 0x1b50, 0x1b5a, 0x1bb0, 0x1bba, 0x1c40, 0x1c4a, 0x1c50, 0x1c5a, 0x2070, 0x2071,
    0x2074, 0x207a, 0x2080, 0x208a, 0x2150, 0x2183, 0x2185, 0x218a, 0x2460, 0x249c, 0x24ea, 0x2500,
    0x2776, 0x2794, 0x2cfd, 0x2cfe, 0x3007, 0x3008, 0x3021, 0x302a, 0x3038, 0x303b, 0x3192, 0x3196,
    0x3220, 0x322a, 0x3248, 0x3250, 0x3251, 0x3260, 0x3280, 0x328a, 0x32b1, 0x32c0, 0xa620, 0xa62a,
    0xa6e6, 0xa6f0, 0xa830, 0xa836, 0xa8d0, 0xa8da, 0xa900, 0xa90a, 0xa9d0, 0xa9da, 0xa9f0, 0xa9fa,
    0xaa50, 0xaa5a, 0xabf0, 0xabfa, 0xff10, 0xff1a, 0x10107, 0x10134, 0x10140, 0x10179, 0x1018a, 0x1018c,
    0x102e1, 0x102fc, 0x10320, 0x10324, 0x10341, 0x10342, 0x1034a, 0x1034b, 0x103d1, 0x103d6, 0x104a0,
    0x104aa, 0x10858, 0x10860, 0x10879, 0x10880, 0x108a7, 0x108b0, 0x108fb, 0x10900, 0x10916, 0x1091c,
    0x109bc, 0x109be, 0x109c0, 0x109d0, 0x109d2, 0x10a00, 0x10a40, 0x10a49, 0x10a7d, 0x10a7f, 0x10a9d,
    0x10aa0, 0x10aeb, 0x10af0, 0x10b58, 0x10b60, 0x10b78, 0x10b80, 0x10ba9, 0x10bb0, 0x10cfa, 0x10d00,
    0x10d30, 0x10d3a, 0x10d40, 0x10d4a, 0x10e60, 0x10e7f, 0x10f1d, 0x10f27, 0x10f51, 0x10f55, 0x10fc5,
    0x10fcc, 0x11052, 0x11070, 0x110f0, 0x110fa, 0x11136, 0x11140, 0x111d0, 0x111da, 0x111e1, 0x111f5,
    0x112f0, 0x112fa, 0x11450, 0x1145a, 0x114d0, 0x114da, 0x11650, 0x1165a, 0x116c0, 0x116ca, 0x116d0,
    0x116e4, 0x11730, 0x1173c, 0x118e0, 0x118f3, 0x11950, 0x1195a, 0x11bf0, 0x11bfa, 0x11c50, 0x11c6d,
    0x11d50, 0x11d5a, 0x11da0, 0x11daa, 0x11f50, 0x11f5a, 0x11fc0, 0x11fd5, 0x12400, 0x1246f, 0x16130,
    0x1613a, 0x16a60, 0x16a6a, 0x16ac0, 0x16aca, 0x16b50, 0x16b5a, 0x16b5b, 0x16b62, 0x16d70, 0x16d7a,
    0x16e80, 0x16e97, 0x1ccf0, 0x1ccfa, 0x1d2c0, 0x1d2d4, 0x1d2e0, 0x1d2f4, 0x1d360, 0x1d379, 0x1d7ce,
    0x1d800, 0x1e140, 0x1e14a, 0x1e2f0, 0x1e2fa, 0x1e4f0, 0x1e4fa, 0x1e5f1, 0x1e5fb, 0x1e8c7, 0x1e8d0,
    0x1e950, 0x1e95a, 0x1ec71, 0x1ecac, 0x1ecad, 0x1ecb0, 0x1ecb1, 0x1ecb5, 0x1ed01, 0x1ed2e, 0x1ed2f,
    0x1ed3e, 0x1f100, 0x1f10d, 0x1fbf0, 0x1fbfa,
};


// Consecutive or alternating single-codepoint mappings with a common delta.
// Expanding mappings are excluded to preserve single-character comparisons.
struct CaseRange {
    char32_t first;
    char32_t last;
    int stride;
    int delta;
};

constexpr CaseRange foldRanges[]{
    {0x41, 0x5a, 1, 32}, {0xb5, 0xb5, 1, 775}, {0xc0, 0xd6, 1, 32}, {0xd8, 0xde, 1, 32},
    {0x100, 0x12e, 2, 1}, {0x132, 0x136, 2, 1}, {0x139, 0x147, 2, 1}, {0x14a, 0x176, 2, 1},
    {0x178, 0x178, 1, -121}, {0x179, 0x17d, 2, 1}, {0x17f, 0x17f, 1, -268}, {0x181, 0x181, 1, 210},
    {0x182, 0x184, 2, 1}, {0x186, 0x186, 1, 206}, {0x187, 0x187, 1, 1}, {0x189, 0x18a, 1, 205},
    {0x18b, 0x18b, 1, 1}, {0x18e, 0x18e, 1, 79}, {0x18f, 0x18f, 1, 202}, {0x190, 0x190, 1, 203},
    {0x191, 0x191, 1, 1}, {0x193, 0x193, 1, 205}, {0x194, 0x194, 1, 207}, {0x196, 0x196, 1, 211},
    {0x197, 0x197, 1, 209}, {0x198, 0x198, 1, 1}, {0x19c, 0x19c, 1, 211}, {0x19d, 0x19d, 1, 213},
    {0x19f, 0x19f, 1, 214}, {0x1a0, 0x1a4, 2, 1}, {0x1a6, 0x1a6, 1, 218}, {0x1a7, 0x1a7, 1, 1},
    {0x1a9, 0x1a9, 1, 218}, {0x1ac, 0x1ac, 1, 1}, {0x1ae, 0x1ae, 1, 218}, {0x1af, 0x1af, 1, 1},
    {0x1b1, 0x1b2, 1, 217}, {0x1b3, 0x1b5, 2, 1}, {0x1b7, 0x1b7, 1, 219}, {0x1b8, 0x1b8, 1, 1},
    {0x1bc, 0x1bc, 1, 1}, {0x1c4, 0x1c4, 1, 2}, {0x1c5, 0x1c5, 1, 1}, {0x1c7, 0x1c7, 1, 2},
    {0x1c8, 0x1c8, 1, 1}, {0x1ca, 0x1ca, 1, 2}, {0x1cb, 0x1db, 2, 1}, {0x1de, 0x1ee, 2, 1},
    {0x1f1, 0x1f1, 1, 2}, {0x1f2, 0x1f4, 2, 1}, {0x1f6, 0x1f6, 1, -97}, {0x1f7, 0x1f7, 1, -56},
    {0x1f8, 0x21e, 2, 1}, {0x220, 0x220, 1, -130}, {0x222, 0x232, 2, 1}, {0x23a, 0x23a, 1, 10795},
    {0x23b, 0x23b, 1, 1}, {0x23d, 0x23d, 1, -163}, {0x23e, 0x23e, 1, 10792}, {0x241, 0x241, 1, 1},
    {0x243, 0x243, 1, -195}, {0x244, 0x244, 1, 69}, {0x245, 0x245, 1, 71}, {0x246, 0x24e, 2, 1},
    {0x345, 0x345, 1, 116}, {0x370, 0x372, 2, 1}, {0x376, 0x376, 1, 1}, {0x37f, 0x37f, 1, 116},
    {0x386, 0x386, 1, 38}, {0x388, 0x38a, 1, 37}, {0x38c, 0x38c, 1, 64}, {0x38e, 0x38f, 1, 63},
    {0x391, 0x3a1, 1, 32}, {0x3a3, 0x3ab, 1, 32}, {0x3c2, 0x3c2, 1, 1}, {0x3cf, 0x3cf, 1, 8},
    {0x3d0, 0x3d0, 1, -30}, {0x3d1, 0x3d1, 1, -25}, {0x3d5, 0x3d5, 1, -15}, {0x3d6, 0x3d6, 1, -22},
    {0x3d8, 0x3ee, 2, 1}, {0x3f0, 0x3f0, 1, -54}, {0x3f1, 0x3f1, 1, -48}, {0x3f4, 0x3f4, 1, -60},
    {0x3f5, 0x3f5, 1, -64}, {0x3f7, 0x3f7, 1, 1}, {0x3f9, 0x3f9, 1, -7}, {0x3fa, 0x3fa, 1, 1},
    {0x3fd, 0x3ff, 1, -130}, {0x400, 0x40f, 1, 80}, {0x410, 0x42f, 1, 32}, {0x460, 0x480, 2, 1},
    {0x48a, 0x4be, 2, 1}, {0x4c0, 0x4c0, 1, 15}, {0x4c1, 0x4cd, 2, 1}, {0x4d0, 0x52e, 2, 1},
    {0x531, 0x556, 1, 48}, {0x10a0, 0x10c5, 1, 7264}, {0x10c7, 0x10c7, 1, 7264},
    {0x10cd, 0x10cd, 1, 7264}, {0x13f8, 0x13fd, 1, -8}, {0x1c80, 0x1c80, 1, -6222},
    {0x1c81, 0x1c81, 1, -6221}, {0x1c82, 0x1c82, 1, -6212}, {0x1c83, 0x1c84, 1, -6210},
    {0x1c85, 0x1c85, 1, -6211}, {0x1c86, 0x1c86, 1, -6204}, {0x1c87, 0x1c87, 1, -6180},
    {0x1c88, 0x1c88, 1, 35267}, {0x1c89, 0x1c89, 1, 1}, {0x1c90, 0x1cba, 1, -3008},
    {0x1cbd, 0x1cbf, 1, -3008}, {0x1e00, 0x1e94, 2, 1}, {0x1e9b, 0x1e9b, 1, -58},
    {0x1e9e, 0x1e9e, 1, -7615}, {0x1ea0, 0x1efe, 2, 1}, {0x1f08, 0x1f0f, 1, -8}, {0x1f18, 0x1f1d, 1, -8},
    {0x1f28, 0x1f2f, 1, -8}, {0x1f38, 0x1f3f, 1, -8}, {0x1f48, 0x1f4d, 1, -8}, {0x1f59, 0x1f5f, 2, -8},
    {0x1f68, 0x1f6f, 1, -8}, {0x1f88, 0x1f8f, 1, -8}, {0x1f98, 0x1f9f, 1, -8}, {0x1fa8, 0x1faf, 1, -8},
    {0x1fb8, 0x1fb9, 1, -8}, {0x1fba, 0x1fbb, 1, -74}, {0x1fbc, 0x1fbc, 1, -9},
    {0x1fbe, 0x1fbe, 1, -7173}, {0x1fc8, 0x1fcb, 1, -86}, {0x1fcc, 0x1fcc, 1, -9},
    {0x1fd8, 0x1fd9, 1, -8}, {0x1fda, 0x1fdb, 1, -100}, {0x1fe8, 0x1fe9, 1, -8},
    {0x1fea, 0x1feb, 1, -112}, {0x1fec, 0x1fec, 1, -7}, {0x1ff8, 0x1ff9, 1, -128},
    {0x1ffa, 0x1ffb, 1, -126}, {0x1ffc, 0x1ffc, 1, -9}, {0x2126, 0x2126, 1, -7517},
    {0x212a, 0x212a, 1, -8383}, {0x212b, 0x212b, 1, -8262}, {0x2132, 0x2132, 1, 28},
    {0x2160, 0x216f, 1, 16}, {0x2183, 0x2183, 1, 1}, {0x24b6, 0x24cf, 1, 26}, {0x2c00, 0x2c2f, 1, 48},
    {0x2c60, 0x2c60, 1, 1}, {0x2c62, 0x2c62, 1, -10743}, {0x2c63, 0x2c63, 1, -3814},
    {0x2c64, 0x2c64, 1, -10727}, {0x2c67, 0x2c6b, 2, 1}, {0x2c6d, 0x2c6d, 1, -10780},
    {0x2c6e, 0x2c6e, 1, -10749}, {0x2c6f, 0x2c6f, 1, -10783}, {0x2c70, 0x2c70, 1, -10782},
    {0x2c72, 0x2c72, 1, 1}, {0x2c75, 0x2c75, 1, 1}, {0x2c7e, 0x2c7f, 1, -10815}, {0x2c80, 0x2ce2, 2, 1},
    {0x2ceb, 0x2ced, 2, 1}, {0x2cf2, 0x2cf2, 1, 1}, {0xa640, 0xa66c, 2, 1}, {0xa680, 0xa69a, 2, 1},
    {0xa722, 0xa72e, 2, 1}, {0xa732, 0xa76e, 2, 1}, {0xa779, 0xa77b, 2, 1}, {0xa77d, 0xa77d, 1, -35332},
    {0xa77e, 0xa786, 2, 1}, {0xa78b, 0xa78b, 1, 1}, {0xa78d, 0xa78d, 1, -42280}, {0xa790, 0xa792, 2, 1},
    {0xa796, 0xa7a8, 2, 1}, {0xa7aa, 0xa7aa, 1, -42308}, {0xa7ab, 0xa7ab, 1, -42319},
    {0xa7ac, 0xa7ac, 1, -42315}, {0xa7ad, 0xa7ad, 1, -42305}, {0xa7ae, 0xa7ae, 1, -42308},
    {0xa7b0, 0xa7b0, 1, -42258}, {0xa7b1, 0xa7b1, 1, -42282}, {0xa7b2, 0xa7b2, 1, -42261},
    {0xa7b3, 0xa7b3, 1, 928}, {0xa7b4, 0xa7c2, 2, 1}, {0xa7c4, 0xa7c4, 1, -48},
    {0xa7c5, 0xa7c5, 1, -42307}, {0xa7c6, 0xa7c6, 1, -35384}, {0xa7c7, 0xa7c9, 2, 1},
    {0xa7cb, 0xa7cb, 1, -42343}, {0xa7cc, 0xa7cc, 1, 1}, {0xa7d0, 0xa7d0, 1, 1}, {0xa7d6, 0xa7da, 2, 1},
    {0xa7dc, 0xa7dc, 1, -42561}, {0xa7f5, 0xa7f5, 1, 1}, {0xab70, 0xabbf, 1, -38864},
    {0xff21, 0xff3a, 1, 32}, {0x10400, 0x10427, 1, 40}, {0x104b0, 0x104d3, 1, 40},
    {0x10570, 0x1057a, 1, 39}, {0x1057c, 0x1058a, 1, 39}, {0x1058c, 0x10592, 1, 39},
    {0x10594, 0x10595, 1, 39}, {0x10c80, 0x10cb2, 1, 64}, {0x10d50, 0x10d65, 1, 32},
    {0x118a0, 0x118bf, 1, 32}, {0x16e40, 0x16e5f, 1, 32}, {0x1e900, 0x1e921, 1, 34},
};

constexpr CaseRange upperRanges[]{
    {0x61, 0x7a, 1, -32}, {0xb5, 0xb5, 1, 743}, {0xe0, 0xf6, 1, -32}, {0xf8, 0xfe, 1, -32},
    {0xff, 0xff, 1, 121}, {0x101, 0x12f, 2, -1}, {0x131, 0x131, 1, -232}, {0x133, 0x137, 2, -1},
    {0x13a, 0x148, 2, -1}, {0x14b, 0x177, 2, -1}, {0x17a, 0x17e, 2, -1}, {0x17f, 0x17f, 1, -300},
    {0x180, 0x180, 1, 195}, {0x183, 0x185, 2, -1}, {0x188, 0x188, 1, -1}, {0x18c, 0x18c, 1, -1},
    {0x192, 0x192, 1, -1}, {0x195, 0x195, 1, 97}, {0x199, 0x199, 1, -1}, {0x19a, 0x19a, 1, 163},
    {0x19b, 0x19b, 1, 42561}, {0x19e, 0x19e, 1, 130}, {0x1a1, 0x1a5, 2, -1}, {0x1a8, 0x1a8, 1, -1},
    {0x1ad, 0x1ad, 1, -1}, {0x1b0, 0x1b0, 1, -1}, {0x1b4, 0x1b6, 2, -1}, {0x1b9, 0x1b9, 1, -1},
    {0x1bd, 0x1bd, 1, -1}, {0x1bf, 0x1bf, 1, 56}, {0x1c5, 0x1c5, 1, -1}, {0x1c6, 0x1c6, 1, -2},
    {0x1c8, 0x1c8, 1, -1}, {0x1c9, 0x1c9, 1, -2}, {0x1cb, 0x1cb, 1, -1}, {0x1cc, 0x1cc, 1, -2},
    {0x1ce, 0x1dc, 2, -1}, {0x1dd, 0x1dd, 1, -79}, {0x1df, 0x1ef, 2, -1}, {0x1f2, 0x1f2, 1, -1},
    {0x1f3, 0x1f3, 1, -2}, {0x1f5, 0x1f5, 1, -1}, {0x1f9, 0x21f, 2, -1}, {0x223, 0x233, 2, -1},
    {0x23c, 0x23c, 1, -1}, {0x23f, 0x240, 1, 10815}, {0x242, 0x242, 1, -1}, {0x247, 0x24f, 2, -1},
    {0x250, 0x250, 1, 10783}, {0x251, 0x251, 1, 10780}, {0x252, 0x252, 1, 10782}, {0x253, 0x253, 1, -210},
    {0x254, 0x254, 1, -206}, {0x256, 0x257, 1, -205}, {0x259, 0x259, 1, -202}, {0x25b, 0x25b, 1, -203},
    {0x25c, 0x25c, 1, 42319}, {0x260, 0x260, 1, -205}, {0x261, 0x261, 1, 42315}, {0x263, 0x263, 1, -207},
    {0x264, 0x264, 1, 42343}, {0x265, 0x265, 1, 42280}, {0x266, 0x266, 1, 42308}, {0x268, 0x268, 1, -209},
    {0x269, 0x269, 1, -211}, {0x26a, 0x26a, 1, 42308}, {0x26b, 0x26b, 1, 10743}, {0x26c, 0x26c, 1, 42305},
    {0x26f, 0x26f, 1, -211}, {0x271, 0x271, 1, 10749}, {0x272, 0x272, 1, -213}, {0x275, 0x275, 1, -214},
    {0x27d, 0x27d, 1, 10727}, {0x280, 0x280, 1, -218}, {0x282, 0x282, 1, 42307}, {0x283, 0x283, 1, -218},
    {0x287, 0x287, 1, 42282}, {0x288, 0x288, 1, -218}, {0x289, 0x289, 1, -69}, {0x28a, 0x28b, 1, -217},
    {0x28c, 0x28c, 1, -71}, {0x292, 0x292, 1, -219}, {0x29d, 0x29d, 1, 42261}, {0x29e, 0x29e, 1, 42258},
    {0x345, 0x345, 1, 84}, {0x371, 0x373, 2, -1}, {0x377, 0x377, 1, -1}, {0x37b, 0x37d, 1, 130},
    {0x3ac, 0x3ac, 1, -38}, {0x3ad, 0x3af, 1, -37}, {0x3b1, 0x3c1, 1, -32}, {0x3c2, 0x3c2, 1, -31},
    {0x3c3, 0x3cb, 1, -32}, {0x3cc, 0x3cc, 1, -64}, {0x3cd, 0x3ce, 1, -63}, {0x3d0, 0x3d0, 1, -62},
    {0x3d1, 0x3d1, 1, -57}, {0x3d5, 0x3d5, 1, -47}, {0x3d6, 0x3d6, 1, -54}, {0x3d7, 0x3d7, 1, -8},
    {0x3d9, 0x3ef, 2, -1}, {0x3f0, 0x3f0, 1, -86}, {0x3f1, 0x3f1, 1, -80}, {0x3f2, 0x3f2, 1, 7},
    {0x3f3, 0x3f3, 1, -116}, {0x3f5, 0x3f5, 1, -96}, {0x3f8, 0x3f8, 1, -1}, {0x3fb, 0x3fb, 1, -1},
    {0x430, 0x44f, 1, -32}, {0x450, 0x45f, 1, -80}, {0x461, 0x481, 2, -1}, {0x48b, 0x4bf, 2, -1},
    {0x4c2, 0x4ce, 2, -1}, {0x4cf, 0x4cf, 1, -15}, {0x4d1, 0x52f, 2, -1}, {0x561, 0x586, 1, -48},
    {0x10d0, 0x10fa, 1, 3008}, {0x10fd, 0x10ff, 1, 3008}, {0x13f8, 0x13fd, 1, -8},
    {0x1c80, 0x1c80, 1, -6254}, {0x1c81, 0x1c81, 1, -6253}, {0x1c82, 0x1c82, 1, -6244},
    {0x1c83, 0x1c84, 1, -6242}, {0x1c85, 0x1c85, 1, -6243}, {0x1c86, 0x1c86, 1, -6236},
    {0x1c87, 0x1c87, 1, -6181}, {0x1c88, 0x1c88, 1, 35266}, {0x1c8a, 0x1c8a, 1, -1},
    {0x1d79, 0x1d79, 1, 35332}, {0x1d7d, 0x1d7d, 1, 3814}, {0x1d8e, 0x1d8e, 1, 35384},
    {0x1e01, 0x1e95, 2, -1}, {0x1e9b, 0x1e9b, 1, -59}, {0x1ea1, 0x1eff, 2, -1}, {0x1f00, 0x1f07, 1, 8},
    {0x1f10, 0x1f15, 1, 8}, {0x1f20, 0x1f27, 1, 8}, {0x1f30, 0x1f37, 1, 8}, {0x1f40, 0x1f45, 1, 8},
    {0x1f51, 0x1f57, 2, 8}, {0x1f60, 0x1f67, 1, 8}, {0x1f70, 0x1f71, 1, 74}, {0x1f72, 0x1f75, 1, 86},
    {0x1f76, 0x1f77, 1, 100}, {0x1f78, 0x1f79, 1, 128}, {0x1f7a, 0x1f7b, 1, 112},
    {0x1f7c, 0x1f7d, 1, 126}, {0x1f80, 0x1f87, 1, 8}, {0x1f90, 0x1f97, 1, 8}, {0x1fa0, 0x1fa7, 1, 8},
    {0x1fb0, 0x1fb1, 1, 8}, {0x1fb3, 0x1fb3, 1, 9}, {0x1fbe, 0x1fbe, 1, -7205}, {0x1fc3, 0x1fc3, 1, 9},
    {0x1fd0, 0x1fd1, 1, 8}, {0x1fe0, 0x1fe1, 1, 8}, {0x1fe5, 0x1fe5, 1, 7}, {0x1ff3, 0x1ff3, 1, 9},
    {0x214e, 0x214e, 1, -28}, {0x2170, 0x217f, 1, -16}, {0x2184, 0x2184, 1, -1}, {0x24d0, 0x24e9, 1, -26},
    {0x2c30, 0x2c5f, 1, -48}, {0x2c61, 0x2c61, 1, -1}, {0x2c65, 0x2c65, 1, -10795},
    {0x2c66, 0x2c66, 1, -10792}, {0x2c68, 0x2c6c, 2, -1}, {0x2c73, 0x2c73, 1, -1},
    {0x2c76, 0x2c76, 1, -1}, {0x2c81, 0x2ce3, 2, -1}, {0x2cec, 0x2cee, 2, -1}, {0x2cf3, 0x2cf3, 1, -1},
    {0x2d00, 0x2d25, 1, -7264}, {0x2d27, 0x2d27, 1, -7264}, {0x2d2d, 0x2d2d, 1, -7264},
    {0xa641, 0xa66d, 2, -1}, {0xa681, 0xa69b, 2, -1}, {0xa723, 0xa72f, 2, -1}, {0xa733, 0xa76f, 2, -1},
    {0xa77a, 0xa77c, 2, -1}, {0xa77f, 0xa787, 2, -1}, {0xa78c, 0xa78c, 1, -1}, {0xa791, 0xa793, 2, -1},
    {0xa794, 0xa794, 1, 48}, {0xa797, 0xa7a9, 2, -1}, {0xa7b5, 0xa7c3, 2, -1}, {0xa7c8, 0xa7ca, 2, -1},
    {0xa7cd, 0xa7cd, 1, -1}, {0xa7d1, 0xa7d1, 1, -1}, {0xa7d7, 0xa7db, 2, -1}, {0xa7f6, 0xa7f6, 1, -1},
    {0xab53, 0xab53, 1, -928}, {0xab70, 0xabbf, 1, -38864}, {0xff41, 0xff5a, 1, -32},
    {0x10428, 0x1044f, 1, -40}, {0x104d8, 0x104fb, 1, -40}, {0x10597, 0x105a1, 1, -39},
    {0x105a3, 0x105b1, 1, -39}, {0x105b3, 0x105b9, 1, -39}, {0x105bb, 0x105bc, 1, -39},
    {0x10cc0, 0x10cf2, 1, -64}, {0x10d70, 0x10d85, 1, -32}, {0x118c0, 0x118df, 1, -32},
    {0x16e60, 0x16e7f, 1, -32}, {0x1e922, 0x1e943, 1, -34},
};

bool unicodeLetter(char32_t cp)
{
    return (std::ranges::upper_bound(letterBounds, cp) - letterBounds) % 2 != 0;
}

bool unicodeNumber(char32_t cp)
{
    return (std::ranges::upper_bound(numberBounds, cp) - numberBounds) % 2 != 0;
}

char32_t mapped(char32_t cp, const auto& ranges)
{
    const auto it = std::ranges::lower_bound(ranges, cp, {}, &CaseRange::last);
    if (it == std::end(ranges) || cp < it->first || (cp - it->first) % it->stride != 0)
        return cp;
    return static_cast<char32_t>(static_cast<std::int32_t>(cp) + it->delta);
}

void appendUtf8(std::string& result, char32_t cp)
{
    if (cp < 0x80) {
        result.push_back(static_cast<char>(cp));
        return;
    }
    const int extra = cp < 0x800 ? 1 : (cp < 0x10000 ? 2 : 3);
    result.push_back(static_cast<char>((0xff << (7 - extra)) | (cp >> (extra * 6))));
    for (int i = extra - 1; i >= 0; --i)
        result.push_back(static_cast<char>(0x80 | ((cp >> (6 * i)) & 0x3f)));
}

std::string title(std::string_view key)
{
    std::string label(key);
    std::replace(label.begin(), label.end(), '_', ' ');
    if (!label.empty()) {
        const auto [cp, next] = nuski::gfx::decodeUtf8(label, 0);
        std::string first;
        appendUtf8(first, mapped(cp, upperRanges));
        label.replace(0, next, first);
    }
    return label;
}

} // namespace

std::string caseFold(std::string_view text)
{
    std::string result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size();) {
        const auto [cp, next] = nuski::gfx::decodeUtf8(text, i);
        appendUtf8(result, mapped(cp, foldRanges));
        i = next;
    }
    return result;
}

std::string fieldLabel(std::string_view key)
{
    static const std::map<std::string_view, std::string_view> labels{
        {"dns_names", "SANs"}, {"not_after", "NotAfter"}, {"not_before", "NotBefore"},
        {"ocsp_stapled", "OCSP stapled"}, {"sct_count", "SCT count"}, {"http3", "Alt-Svc HTTP/3"},
        {"hsts_max_age", "HSTS max age"}, {"hsts_include_subdomains", "HSTS includeSubDomains"},
        {"hsts_preload", "HSTS preload"}, {"alt_svc", "Alt-Svc"}, {"starttls", "STARTTLS"},
        {"mta_sts", "MTA-STS"}, {"mta_sts_policy", "MTA-STS policy"}, {"null_mx", "Null MX"},
        {"spf", "SPF"}, {"dmarc", "DMARC"}, {"tlsa", "TLSA"}, {"tls_rpt", "TLS-RPT"},
        {"fcrdns", "FCrDNS"}, {"origin_asn", "Origin ASN"}, {"rpki_status", "RPKI status"},
        {"ipv6_available", "IPv6 available"}, {"parent_ns", "Parent NS"}, {"soa_serials", "SOA serials"},
        {"tcp_failures", "TCP failures"}, {"weak_ds_digests", "Weak DS digests"}, {"cds_consistency", "CDS consistency"},
        {"max_nsec3_iterations", "Max NSEC3 iterations"}, {"excessive_nsec3_iterations", "Excessive NSEC3 iterations"},
        {"ds_data", "DS data"}, {"key_data", "DNSKEY data"}, {"alpn", "ALPN"}
    };
    const auto it = labels.find(key);
    return it == labels.end() ? title(key) : std::string(it->second);
}

std::string details(const JsonValue& value)
{
    Strings lines;
    if (const auto* fields = asObject(value)) {
        for (const auto& [key, entry] : *fields)
            lines.push_back(fieldLabel(key) + " = " + details(entry));
        return joinStrings(lines, "\n");
    }
    if (const auto* entries = asArray(value)) {
        for (const auto& entry : *entries)
            lines.push_back(details(entry));
        return joinStrings(lines, !entries->empty() && isObject(entries->front()) ? "\n—\n" : ", ");
    }
    if (auto text = asString(value))
        return std::string(*text);
    if (auto number = asDouble(value))
        return formatNumber(*number);
    return isNull(value) ? "" : value.serialize();
}

std::string joined(const JsonValue& value)
{
    if (auto text = asString(value))
        return std::string(*text);
    Strings values;
    if (const auto* list = asArray(value)) {
        for (const auto& entry : *list) {
            if (auto text = asString(entry); text && !text->empty())
                values.emplace_back(*text);
        }
    }
    return joinStrings(values, ", ");
}

std::string byteCount(std::int64_t value)
{
    if (value >= 1024 * 1024)
        return fixedOne(value / (1024.0 * 1024.0)) + " MiB";
    if (value >= 1024)
        return fixedOne(value / 1024.0) + " KiB";
    return std::to_string(value) + " B";
}

std::string yesNo(bool value)
{
    return value ? "yes" : "no";
}

std::string technologyGroupKey(const JsonObject& component)
{
    const auto& traits = array(component, "traits");
    const auto has = [&](std::string_view name) {
        return std::ranges::any_of(traits, [name](const JsonValue& v) {
            return equalsIgnoreCaseAscii(asString(v).value_or(""), name);
        });
    };
    if (has("WordPress themes"))
        return "themes";
    if (has("Ecommerce"))
        return "commerce";
    if (has("Caching") || has("Performance"))
        return "optimization";
    if (has("WordPress plugins") || has("Form builders") || has("Page builders"))
        return "extensions";
    return caseFold(trimAscii(getStringOr(component, "category")));
}

std::string technologyGroupLabel(std::string_view key)
{
    static const std::map<std::string_view, std::string_view> labels{
        {"web_application", "Web applications"}, {"framework", "Frameworks"},
        {"extensions", "Plugins and forms"}, {"commerce", "Commerce"},
        {"themes", "Themes"}, {"optimization", "Optimization"}
    };
    const auto it = labels.find(key);
    return it == labels.end() ? title(key) : std::string(it->second);
}

std::string findingEvidence(const JsonObject& finding)
{
    Strings lines{"Evidence — " + getStringOr(finding, "title"), getStringOr(finding, "subject"),
                  joined(field(finding, "evidence_refs")), details(field(finding, "evidence"))};
    std::erase(lines, "");
    if (lines.size() == 1)
        lines.push_back(getStringOr(finding, "summary"));
    return joinStrings(lines, "\n");
}

const JsonObject& reportDNS(const JsonObject& report)
{
    const auto& dns = child(report, "dns");
    return dns.empty() ? child(child(report, "diagnosis"), "dns") : dns;
}

JsonArray findings(const JsonObject& report)
{
    const auto& dns = reportDNS(report);
    const auto& diagnosis = child(report, "diagnosis");
    JsonArray result;
    for (const auto* source : {&report, &diagnosis, &child(report, "investigation"),
                               &child(dns, "dnssec_hygiene"), &child(dns, "delegation_health"),
                               &child(child(diagnosis, "delegation"), "delegation_health")}) {
        for (const auto& finding : array(*source, "findings")) {
            if (std::ranges::find(result, finding) == result.end())
                result.push_back(finding);
        }
    }
    return result;
}

namespace {

int ttl(const JsonObject& record)
{
    const auto value = getNumberOr(record, "ttl");
    if (value < (std::numeric_limits<int>::min)() || value > (std::numeric_limits<int>::max)()
        || value != std::trunc(value))
        return 0;
    return static_cast<int>(value);
}

std::string recordKey(const JsonObject& record)
{
    auto name = caseFold(trimAscii(getStringOr(record, "name")));
    while (name.ends_with('.'))
        name.pop_back();
    return name + '\0' + toUpperAscii(trimAscii(getStringOr(record, "type"))) + '\0'
        + getStringOr(record, "value");
}

} // namespace

JsonArray operationRecords(const JsonObject& dns)
{
    JsonArray records;
    std::unordered_map<std::string, std::size_t> indexes;
    const auto collect = [&](const JsonArray& values) {
        for (const auto& value : values) {
            const auto& record = object(value);
            auto [it, inserted] = indexes.try_emplace(recordKey(record), records.size());
            if (inserted)
                records.emplace_back(record);
            else if (ttl(record) > ttl(object(records[it->second])))
                records[it->second] = record;
        }
    };
    collect(array(child(dns, "inventory"), "records"));
    collect(array(child(dns, "transfer"), "records"));
    for (const auto& message : array(dns, "messages")) {
        for (const auto key : {"answer", "authority", "additional"})
            collect(array(object(message), key));
    }
    for (const auto& remote : array(dns, "remote"))
        collect(array(object(remote), "answers"));
    return records;
}

std::string comparisonQueryKey(const JsonObject& value)
{
    return caseFold(trimAscii(getStringOr(value, "name"))) + '\0'
        + toUpperAscii(trimAscii(getStringOr(value, "type"))) + '\0'
        + toUpperAscii(trimAscii(getStringOr(value, "class")));
}

std::string comparisonKey(const JsonObject& value)
{
    return getStringOr(value, "resolver") + '\0' + comparisonQueryKey(value);
}

std::string differenceDetails(const JsonObject& difference)
{
    Strings parts;
    if (auto missing = joined(field(difference, "missing")); !missing.empty())
        parts.push_back("Missing: " + missing);
    if (auto extra = joined(field(difference, "extra")); !extra.empty())
        parts.push_back("Extra: " + extra);
    return joinStrings(parts, " · ");
}

std::string comparisonDetails(const JsonObject& message)
{
    Strings parts{getStringOr(message, "rcode"), toUpperAscii(getStringOr(message, "transport")),
                  getStringOr(message, "dnssec")};
    std::erase(parts, "");
    if (const double duration = getNumberOr(message, "duration_ns"); duration > 0)
        parts.push_back(fixedOne(duration / 1000000.0) + " ms");
    return joinStrings(parts, " · ");
}

namespace {

std::string actionClass(std::string action)
{
    action = caseFold(action);
    std::erase_if(action, [](char c) { return c == ' ' || c == '-' || c == '_' || c == '.'; });
    if (action == "registration" || action == "registered" || action == "creation"
        || action == "created" || action == "registrarregistration")
        return "registration";
    if (action == "expiration" || action == "expiry" || action == "expires"
        || action == "registryexpiration" || action == "registryexpiry" || action == "registrarexpiration")
        return "expiration";
    if (action == "lastchanged" || action == "lastupdate" || action == "updated" || action == "changed")
        return "lastchanged";
    if (action == "lastupdateofrdapdatabase" || action == "rdapdatabaseupdated")
        return "rdapupdated";
    return action.empty() ? "event" : action;
}

std::string actionLabel(const std::string& key, const std::string& original)
{
    if (key == "registration" || key == "expiration")
        return key;
    if (key == "lastchanged")
        return "last changed";
    if (key == "rdapupdated")
        return "RDAP database updated";
    return original.empty() ? "Event" : original;
}

bool digits(std::string_view text)
{
    return !text.empty() && text.find_first_not_of("0123456789") == std::string_view::npos;
}

int decimal(std::string_view text)
{
    if (!digits(text))
        return -1;
    int number = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), number);
    return result.ec == std::errc{} ? number : -1;
}

using namespace std::chrono;

std::optional<minutes> zoneOffset(std::string_view zone)
{
    if (zone.empty() || zone == "Z" || zone == "z")
        return minutes{0};
    if (!(zone.starts_with('+') || zone.starts_with('-')))
        return {};
    zone.remove_prefix(1);
    if (zone.size() != 2 && zone.size() != 4 && !(zone.size() == 5 && zone[2] == ':'))
        return {};
    const int h = decimal(zone.substr(0, 2));
    const int m = zone.size() == 2 ? 0 : decimal(zone.substr(zone.size() - 2));
    if (h < 0 || h > 23 || m < 0 || m > 59)
        return {};
    return hours{h} + minutes{m};
}

std::optional<sys_days> parseDay(std::string_view text)
{
    if (text.size() < 10 || text[4] != '-' || text[7] != '-')
        return {};
    const int y = decimal(text.substr(0, 4));
    const int m = decimal(text.substr(5, 2));
    const int d = decimal(text.substr(8, 2));
    const year_month_day date = year{y} / m / d;
    if (y < 1 || !date.ok())
        return {};
    return sys_days{date};
}

struct DateKey {
    bool parsed;
    sys_seconds instant{};
    std::string fraction;
    std::string fallback;

    bool preferredTo(const DateKey& current, bool earliest) const
    {
        if (parsed != current.parsed)
            return parsed;
        const auto order = parsed ? std::tie(instant, fraction) <=> std::tie(current.instant, current.fraction)
                                  : fallback <=> current.fallback;
        return earliest ? order < 0 : order > 0;
    }
};

std::optional<seconds> parseClock(std::string_view& text)
{
    if (text.size() < 6 || (text[0] != 'T' && text[0] != 't' && text[0] != ' ') || text[3] != ':')
        return {};
    const int h = decimal(text.substr(1, 2));
    const int m = decimal(text.substr(4, 2));
    text.remove_prefix(6);
    int s = 0;
    if (text.starts_with(':')) {
        if (text.size() < 3)
            return {};
        s = decimal(text.substr(1, 2));
        text.remove_prefix(3);
    }
    if (h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 59)
        return {};
    return hours{h} + minutes{m} + seconds{s};
}

DateKey dateKey(std::string_view text)
{
    const auto fallback = [text] { return DateKey{false, {}, {}, caseFold(text)}; };
    const auto date = parseDay(text);
    if (!date)
        return fallback();
    text.remove_prefix(10);
    if (text.empty())
        return {true, *date, {}, {}};
    const auto time = parseClock(text);
    if (!time)
        return fallback();
    std::string fraction;
    if (text.starts_with('.') || text.starts_with(',')) {
        text.remove_prefix(1);
        const auto part = text.substr(0, text.find_first_not_of("0123456789"));
        if (part.empty())
            return fallback();
        // Ignore trailing zeros so equivalent fractional seconds compare equal.
        if (const auto last = part.find_last_not_of('0'); last != std::string_view::npos)
            fraction = part.substr(0, last + 1);
        text.remove_prefix(part.size());
    }
    const auto offset = zoneOffset(text);
    if (!offset)
        return fallback();
    const auto instant = *date + *time;
    return {true, text.starts_with('-') ? instant + *offset : instant - *offset, std::move(fraction), {}};
}

} // namespace

std::vector<Event> consolidatedEvents(const JsonArray& events)
{
    std::vector<Event> rows;
    std::map<std::string, std::pair<std::size_t, DateKey>> selected;
    for (const auto& entry : events) {
        const auto action = trimAscii(getStringOr(object(entry), "action"));
        auto date = trimAscii(getStringOr(object(entry), "date"));
        if (action.empty() && date.empty())
            continue;
        if (date.empty())
            date = "unknown";
        const auto key = actionClass(action);
        const auto when = dateKey(date);
        auto [it, inserted] = selected.try_emplace(key, rows.size(), when);
        auto& [index, current] = it->second;
        if (inserted) {
            rows.emplace_back(actionLabel(key, action), date);
        } else if (when.preferredTo(current, key == "registration")) {
            rows[index].second = date;
            current = when;
        }
    }
    return rows;
}

namespace {

bool hasText(const JsonObject& obj, Keys keys)
{
    return std::ranges::any_of(keys, [&](auto key) {
        return !trimAscii(getStringOr(obj, key)).empty();
    });
}

bool hasArray(const JsonObject& obj, Keys keys)
{
    return std::ranges::any_of(keys, [&](auto key) { return !array(obj, key).empty(); });
}

bool populatedRegistration(const JsonObject& registration)
{
    const auto& info = child(registration, "object");
    return hasArray(registration, {"sources"})
        || hasText(child(registration, "route"), {"protocol", "endpoint"})
        || hasText(info, {"name", "handle", "registrar", "registry", "asn", "asn_name",
                          "start_address", "end_address", "country"})
        || hasArray(info, {"events", "nameservers", "entities", "status", "cidr", "notices"})
        || !child(info, "extras").empty();
}

bool hasResponse(const JsonObject& obj, Keys keys)
{
    return !hasText(obj, {"error"}) && hasText(obj, keys);
}

bool populatedDNS(const JsonObject& dns)
{
    if (dns.empty())
        return false;
    if (hasArray(dns, {"differences"}) || hasArray(child(dns, "inventory"), {"records", "nameservers"})
        || hasArray(child(dns, "transfer"), {"records", "nameservers"}))
        return true;
    for (const auto& value : array(dns, "messages")) {
        if (hasArray(object(value), {"answer", "authority", "additional"}) || hasResponse(object(value), {"rcode"}))
            return true;
    }
    for (const auto& value : array(dns, "trace")) {
        if (hasArray(object(value), {"nameservers", "addresses"}) || hasResponse(object(value), {"rcode", "server"}))
            return true;
    }
    for (const auto& value : array(dns, "remote")) {
        if (hasArray(object(value), {"answers"}) || hasResponse(object(value), {"status"}))
            return true;
    }
    return false;
}

bool populatedDiagnosis(const JsonObject& diagnosis)
{
    return populatedDNS(child(diagnosis, "dns")) || populatedDNS(child(diagnosis, "delegation"))
        || hasArray(diagnosis, {"reachability", "http", "tls", "mail", "services", "path", "findings"})
        || !child(diagnosis, "policies").empty();
}

bool populatedInvestigation(const JsonObject& investigation)
{
    return hasText(investigation, {"summary"})
        || hasArray(investigation, {"components", "networks", "related", "links", "findings"})
        || !child(investigation, "homepage").empty();
}

} // namespace

bool hasPopulatedResults(const JsonObject& report)
{
    return populatedRegistration(child(report, "registration"))
        || populatedDNS(child(report, "dns"))
        || populatedDiagnosis(child(report, "diagnosis"))
        || populatedInvestigation(child(report, "investigation"))
        || hasArray(report, {"findings"});
}

namespace {

std::string fields(const JsonObject& obj, Keys keys)
{
    Strings lines;
    for (const auto& [key, value] : obj) {
        if (std::ranges::find(keys, key) != keys.end())
            lines.push_back(fieldLabel(key) + " = " + details(value));
    }
    return joinStrings(lines, "\n");
}

using Section = std::set<std::string>;

std::string sorted(const Section& values)
{
    return joinStrings(Strings(values.begin(), values.end()), "\n");
}

std::string nameserver(std::string_view name)
{
    auto normalized = caseFold(trimAscii(name));
    if (normalized.ends_with('.'))
        normalized.pop_back();
    return normalized;
}

std::array<std::string, 9> summarize(const JsonObject& report)
{
    const auto& info = child(child(report, "registration"), "object");
    const auto& dns = reportDNS(report);
    const auto& diagnosis = child(report, "diagnosis");
    const auto& investigation = child(report, "investigation");
    Section expiration, nameservers, records, stack, checks, tls;
    for (const auto& value : array(info, "events")) {
        if (toLowerAscii(getStringOr(object(value), "action")).find("expir") != std::string::npos)
            expiration.insert(getStringOr(object(value), "date"));
    }
    for (const auto& value : array(info, "nameservers"))
        nameservers.insert(nameserver(asString(value).value_or("")));
    for (const auto& value : operationRecords(dns)) {
        const auto& record = object(value);
        auto data = getStringOr(record, "value");
        const auto type = getStringOr(record, "type");
        if (type == "NS") {
            data = nameserver(data);
            nameservers.insert(data);
        }
        records.insert(getStringOr(record, "name") + " " + type + " " + data);
    }
    for (const auto& value : array(diagnosis, "tls"))
        tls.insert(fields(object(value), {"server_name", "version", "issuer", "subject", "not_after",
                                          "verified", "error", "dns_names"}));
    for (const auto& value : array(investigation, "components"))
        stack.insert(fields(object(value), {"name", "version", "role"}));
    for (const auto& value : array(investigation, "networks"))
        stack.insert(fields(object(value), {"address", "provider", "cloud_provider", "cloud_service",
                                            "cloud_region", "cloud_prefix", "origin_asn", "rpki_status"}));
    for (const auto& value : findings(report))
        checks.insert(fields(object(value), {"id", "severity", "title", "summary"}));
    auto hygiene = child(dns, "dnssec_hygiene");
    hygiene.erase("findings");
    return {fields(info, {"registrar", "registrar_iana_id", "registry", "name", "handle", "status"}),
            sorted(expiration), trimAscii(fields(info, {"dnssec", "secure_dns"}) + "\n" + details(std::move(hygiene))),
            sorted(nameservers), sorted(records), sorted(tls),
            fields(diagnosis, {"spf", "dmarc", "policies", "null_mx", "tlsa", "mta_sts"}),
            sorted(stack), sorted(checks)};
}

} // namespace

std::array<CompareSection, 9> compareSections(const JsonObject& leftItem, const JsonObject& rightItem)
{
    static constexpr const char* labels[]{"Registration", "Expiration", "DNSSEC", "Nameservers",
                                          "DNS Records", "TLS", "Mail Auth", "Stack / Cloud", "Findings"};
    const auto left = summarize(child(leftItem, "report"));
    const auto right = summarize(child(rightItem, "report"));
    std::array<CompareSection, 9> sections;
    for (std::size_t i = 0; i < sections.size(); ++i) {
        sections[i] = {labels[i], left[i].empty() ? "—" : left[i], right[i].empty() ? "—" : right[i],
                       left[i] != right[i]};
    }
    return sections;
}

namespace {

bool metadataKey(std::string_view token)
{
    static constexpr std::string_view keys[]{
        "security.txt", "ct.history", "delegation.lame", "change.completeness",
        "dns.available", "dns.compare", "dns.delegation", "dns.dnssec", "dns.inventory",
        "dns.nameservers", "dns.query", "dns.remote", "dns.tlsa", "dns.trace", "dns.transfer",
        "mail.smtp", "mail.null_mx", "mail.dmarc.alignment", "mail.dmarc.external",
        "mail.dmarc.invalid", "mail.dmarc.missing", "mail.dmarc.policy", "mail.spf.analysis",
        "mail.mta_sts.mx", "mail.mta_sts.policy", "network.reachability", "network.rpki.invalid",
        "registration.available", "registration.expiration", "tls.expiry", "tls.expiration",
        "tls.caa.mismatch", "web.http", "web.tls", "web.accessibility.forms",
        "web.accessibility.images", "web.accessibility.language", "web.delivery.assets",
        "web.delivery.compression", "web.delivery.html_minification", "web.delivery.third_party",
        "web.homepage.html", "web.homepage.response", "web.security.headers", "web.security.transport",
        "web.security_txt.expired", "web.seo.indexing", "web.seo.metadata"
    };
    return std::ranges::find(keys, toLowerAscii(token)) != std::end(keys);
}

bool asciiLetter(char32_t cp)
{
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z');
}

bool punycodeSuffix(std::string_view label)
{
    return label.size() >= 5 && label.size() <= 63
        && std::ranges::all_of(label.substr(4), [](unsigned char c) {
            return asciiLetter(c) || (c >= '0' && c <= '9') || c == '-';
        });
}

bool validLabel(std::string_view label, bool suffix)
{
    if (suffix && startsWithIgnoreCaseAscii(label, "xn--"))
        return punycodeSuffix(label);
    if (label.empty() || label.starts_with('-') || label.ends_with('-'))
        return false;
    int count = 0;
    for (std::size_t i = 0; i < label.size();) {
        const auto [cp, next] = nuski::gfx::decodeUtf8(label, i);
        if (++count > 63)
            return false;
        if (!unicodeLetter(cp) && (suffix || !(cp == '_' || cp == '-' || unicodeNumber(cp))))
            return false;
        i = next;
    }
    return !suffix || count >= 2;
}

bool hostName(std::string_view name)
{
    if (name.find('.') == std::string_view::npos)
        return false;
    for (auto dot = name.find('.'); dot != std::string_view::npos; dot = name.find('.')) {
        if (!validLabel(name.substr(0, dot), false))
            return false;
        name.remove_prefix(dot + 1);
    }
    return validLabel(name, true);
}

std::string urlHost(std::string_view token)
{
    const auto url = nuski::core::Url::parse(token);
    if (!url || !url->hasAuthority)
        return {};
    auto host = nuski::core::Url::percentDecode(url->host).value_or("");
    if (host.starts_with('[') && host.ends_with(']'))
        host = host.substr(1, host.size() - 2);
    return caseFold(host);
}

std::string_view removePrefix(std::string_view token)
{
    auto part = token;
    if (part.find_first_of("+?~-") == 0)
        part.remove_prefix(1);
    for (std::string_view prefix : {"include:", "ip4:", "ip6:", "a:", "mx:", "mailto:", "dns:"}) {
        if (startsWithIgnoreCaseAscii(part, prefix))
            return part.substr(prefix.size());
    }
    return token;
}

bool validAsn(std::string_view text)
{
    if (text.starts_with('+'))
        text.remove_prefix(1);
    if (!digits(text))
        return false;
    std::uint32_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    return result.ec == std::errc{} && value != 0;
}

bool validIpv4(std::string_view address)
{
    for (int part = 1; part <= 4; ++part) {
        const auto dot = address.find('.');
        const auto octet = address.substr(0, dot);
        if (octet.size() > 3 || (octet.size() > 1 && octet.starts_with('0')))
            return false;
        const int value = decimal(octet);
        if (value < 0 || value > 255)
            return false;
        if (dot == std::string_view::npos)
            return part == 4;
        address.remove_prefix(dot + 1);
    }
    return false;
}

} // namespace

bool isIpAddress(std::string_view token)
{
    if (token.empty() || token.size() >= INET6_ADDRSTRLEN || token.find('\0') != std::string_view::npos)
        return false;
    const auto colon = token.rfind(':');
    if (colon == std::string_view::npos)
        return validIpv4(token);
    // Apply the same decimal rules to dotted IPv6 tails before platform parsing.
    if (token.find('.') != std::string_view::npos && !validIpv4(token.substr(colon + 1)))
        return false;
    const std::string address(token);
    in6_addr ipv6{};
    return inet_pton(AF_INET6, address.c_str(), &ipv6) == 1;
}

bool isPivotTarget(std::string_view token)
{
    if (startsWithIgnoreCaseAscii(token, "as") && digits(token.substr(2)))
        return true;
    if (token.find(':') != std::string_view::npos || token.find_first_not_of("0123456789.") == std::string_view::npos)
        return isIpAddress(token);
    return hostName(token) && !metadataKey(token);
}

std::string pivotToken(std::string_view token)
{
    if (token.find("://") != std::string_view::npos)
        return urlHost(token);
    token = removePrefix(token);
    if (const auto at = token.rfind('@'); at != std::string_view::npos)
        token.remove_prefix(at + 1);
    const auto mask = token.rfind('/');
    if (mask != std::string_view::npos && token.size() - mask <= 4 && digits(token.substr(mask + 1)))
        token = token.substr(0, mask);
    const auto colon = token.find(':');
    if (colon != std::string_view::npos && colon == token.rfind(':')
        && token.size() - colon <= 6 && digits(token.substr(colon + 1)))
        token = token.substr(0, colon);
    if (token.starts_with("*."))
        token.remove_prefix(2);
    if (token.ends_with('.'))
        token.remove_suffix(1);
    return std::string(token);
}

std::vector<std::string> pivotTargets(std::string_view text, bool handle, bool asn)
{
    if (handle || asn) {
        const auto cell = trimAscii(text);
        if (handle && !cell.empty())
            return {cell};
        if (asn && validAsn(cell))
            return {"AS" + cell};
    }
    static constexpr std::string_view separators = " \t\r\n\f\v,;=()[]\"<>";
    Strings targets;
    std::set<std::string> seen;
    while (!text.empty() && targets.size() < 12) {
        const auto start = text.find_first_not_of(separators);
        if (start == std::string_view::npos)
            break;
        text.remove_prefix(start);
        const auto part = text.substr(0, text.find_first_of(separators));
        text.remove_prefix(part.size());
        auto token = pivotToken(part);
        if (isPivotTarget(token) && seen.insert(caseFold(token)).second)
            targets.push_back(std::move(token));
    }
    return targets;
}

} // namespace ReportView
