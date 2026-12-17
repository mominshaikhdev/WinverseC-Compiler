// main.cpp - Winverse Compiler CLI entry point
// Copyright (c) 2026 Momin Shaikh. All rights reserved.

#define ENABLE_WIN32_LONG_PATHS 1
#include <iostream>
#include <string>
#include <string_view>
#include <filesystem>
#include <thread>
#include <chrono>
#include <atomic>
#include <vector>
#include <algorithm>
#include <execution>
#include <unordered_set>
#include <unordered_map>
#include <fstream>
#include <cstdlib>
#include <cstring>
#include <windows.h>

import winversec.types;
import winversec.attributes;
import winversec.sal;
import winversec.preprocessor;
import winversec.parser;
import winversec.resolver;
import winversec.enrich;
import winversec.emit;
import winversec.validate;
import winversec.driver;

struct SdkVersion {
    std::string dir_name;
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t build = 0;
    uint32_t revision = 0;
    bool operator<(const SdkVersion& o) const {
        if (major != o.major) return major < o.major;
        if (minor != o.minor) return minor < o.minor;
        if (build != o.build) return build < o.build;
        return revision < o.revision;
    }
};

static SdkVersion parse_version_dir(const std::string& dir_name) {
    SdkVersion v;
    v.dir_name = dir_name;
    // Parse "10.0.26100.0" format
    std::vector<uint32_t> parts;
    std::string current;
    for (char c : dir_name) {
        if (c == '.') {
            if (!current.empty()) {
                try { parts.push_back(std::stoul(current)); } catch (...) {}
                current.clear();
            }
        } else if (std::isdigit((unsigned char)c)) {
            current += c;
        }
    }
    if (!current.empty()) {
        try { parts.push_back(std::stoul(current)); } catch (...) {}
    }
    if (parts.size() >= 1) v.major = parts[0];
    if (parts.size() >= 2) v.minor = parts[1];
    if (parts.size() >= 3) v.build = parts[2];
    if (parts.size() >= 4) v.revision = parts[3];
    return v;
}

static std::string auto_detect_sdk_root() {
    namespace fs = std::filesystem;
    std::vector<char> drives;
    for (char d = 'A'; d <= 'Z'; ++d) {
        std::string prefix = std::string(1, d) + ":\\";
        DWORD attrs = GetFileAttributesA(prefix.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY))
            drives.push_back(d);
    }
    for (char d : drives) {
        std::string base = std::string(1, d) + ":\\";
        for (auto& sub : {"Program Files (x86)", "Program Files"}) {
            std::string kits = base + sub + "\\Windows Kits";
            if (!fs::exists(kits) || !fs::is_directory(kits)) continue;
            for (auto& entry : fs::directory_iterator(kits)) {
                if (!entry.is_directory()) continue;
                auto name = entry.path().filename().string();
                bool all_digits = true;
                for (char c : name) if (!std::isdigit((unsigned char)c)) { all_digits = false; break; }
                if (!all_digits || name.empty()) continue;
                auto include_dir = entry.path() / "Include";
                if (fs::exists(include_dir) && fs::is_directory(include_dir)) {
                    for (auto& ie : fs::directory_iterator(include_dir)) {
                        if (ie.is_directory()) return entry.path().string();
                    }
                }
            }
        }
    }
    return {};
}

static std::string auto_detect_sdk_version(const std::string& sdk_root) {
    namespace fs = std::filesystem;
    fs::path include_dir = fs::path(sdk_root) / "Include";
    if (!fs::exists(include_dir) || !fs::is_directory(include_dir)) return {};
    std::vector<SdkVersion> versions;
    for (auto& entry : fs::directory_iterator(include_dir)) {
        if (!entry.is_directory()) continue;
        auto name = entry.path().filename().string();
        auto v = parse_version_dir(name);
        if (v.major > 0) versions.push_back(v);
    }
    if (versions.empty()) return {};
    std::sort(versions.begin(), versions.end());
    
    // Enforce minimum version 10.0.26100.0
    SdkVersion min_ver;
    min_ver.major = 10; min_ver.minor = 0; min_ver.build = 26100; min_ver.revision = 0;
    auto latest = versions.back();
    if (latest < min_ver) {
        std::cerr << "WARNING: Latest SDK version " << latest.dir_name
                  << " is below minimum 10.0.26100.0\n";
    }
    return versions.back().dir_name;
}

static void usage() {
    std::cout << "Winverse Compiler v1.0.0.0 - Win32 & WDK API metadata compiler\n"
              << "Usage: winversec.exe [options]\n\n"
              << "Options:\n"
              << "  -sdk <path>         Windows SDK root. Default: auto-detect.\n"
              << "  -version <ver>      SDK version directory (e.g. 10.0.26100.0).\n"
              << "                      Default: latest installed.\n"
              << "  -output <path>      Output directory, file, or base name.\n"
              << "                      Default: Windows.Win32+Wdk.winmd\n"
              << "  -include_drivers    Include WDK kernel-mode APIs. Default: on.\n"
              << "  -no_drivers         Exclude WDK APIs (Win32 only).\n"
              << "  -drivers_only       Emit Windows.Wdk.winmd only (no Win32).\n"
              << "  -include_dir <dir>  Add a header directory the SDK lacks (e.g. a\n"
              << "                      Windows App SDK NuGet include folder). Repeatable;\n"
              << "                      SDK-provided headers win on name clash.\n"
              << "  -include_wasdk [exp]\n"
              << "                      Ingest Windows App SDK (WASDK) Flat-C APIs\n"
              << "                      from the NuGet cache (highest version wins).\n"
              << "                      'exp': experimental packages only\n"
              << "                      (-experimental*) for experimental Flat-C APIs.\n"
              << "                      SDK-provided headers win on name clash.\n"
              << "  -ns <h=Namespace>   Pin a header stem to a namespace. Repeatable.\n"
              << "  -coverage <file>    Write an HTML coverage report.\n"
              << "  -verbose            Verbose output.\n"
              << "  -help               Show this help.\n";
}

// Read an import library (.lib) and record exported CODE symbol -> dll/lib name.
// Properly parses COFF archive members ("!<arch>\n") and short import objects
// (IMPORT_OBJECT_HEADER: Sig1==0x0000, Sig2==0xFFFF), keeping only CODE
// exports (IMPORT_OBJECT_CODE == 0) so static archives, DATA/CONST imports,
// section names, and internal helper references never pollute the map.
// Falls back to the legacy string scan only for old long-format import libs
// that contain __IMPORT_DESCRIPTOR_ without short import headers.
// When fixed_value is non-empty it is recorded instead of the descriptor's
// dll name — the SDK scan passes the LIB FILE name ("kernel32.lib") because
// that is what the downstream linker consumes; descriptor DLLs are often
// api-set shims (api-ms-win-*.dll) whose .lib does not exist on disk.
static void scan_import_lib(const std::filesystem::path& lib,
                            std::unordered_map<std::string, std::string>& out,
                            std::string const& fixed_value = {})
{
    std::error_code ec;
    auto sz = std::filesystem::file_size(lib, ec);
    // Skip implibs/empty/corrupt/absurd files (import libs are KBs-MBs).
    if (ec || sz < 68 || sz > (64ull << 20)) return;
    std::vector<uint8_t> buf((size_t)sz);
    {
        std::ifstream f(lib, std::ios::binary);
        if (!f.read(reinterpret_cast<char*>(buf.data()), (std::streamsize)sz)) return;
    }
    if (std::memcmp(buf.data(), "!<arch>\n", 8) != 0) return;

    auto read_u16 = [&](size_t off) -> uint16_t {
        return uint16_t(buf[off]) | (uint16_t(buf[off + 1]) << 8);
    };
    auto undecorate_sym = [](std::string sym, uint16_t name_type) -> std::string {
        // IMPORT_OBJECT_NAME_NOPREFIX (2) or IMPORT_OBJECT_NAME_UNDECORATE (3):
        // strip leading '_', '@', or '?' (x86 cdecl/stdcall/fastcall) and
        // trailing '@<bytes>' for UNDECORATE.
        if (name_type == 2 || name_type == 3) {
            if (!sym.empty() && (sym[0] == '_' || sym[0] == '@' || sym[0] == '?'))
                sym.erase(0, 1);
            if (name_type == 3) {
                auto at = sym.find('@');
                if (at != std::string::npos) sym.erase(at);
            }
        }
        return sym;
    };

    size_t pos = 8;
    size_t n = buf.size();
    bool saw_short_import = false;
    while (pos + 60 <= n) {
        if (buf[pos + 58] != '`' || buf[pos + 59] != '\n') break;
        // Parse decimal member size (bytes 48..57)
        size_t msize = 0;
        bool valid_sz = false;
        for (size_t k = 48; k < 58; ++k) {
            uint8_t ch = buf[pos + k];
            if (ch >= '0' && ch <= '9') { msize = msize * 10 + (ch - '0'); valid_sz = true; }
            else if (ch != ' ') { valid_sz = false; break; }
        }
        if (!valid_sz) break;
        size_t body = pos + 60;
        size_t body_end = body + msize;
        if (body_end > n) break;

        if (msize >= 22) {
            uint16_t sig1 = read_u16(body);
            uint16_t sig2 = read_u16(body + 2);
            if (sig1 == 0x0000 && sig2 == 0xFFFF) {
                saw_short_import = true;
                uint16_t type_bits = read_u16(body + 18);
                uint16_t imp_type  = type_bits & 0x3u;        // 0 = CODE, 1 = DATA, 2 = CONST
                uint16_t name_type = (type_bits >> 2) & 0x7u; // 0 = ORDINAL, 1 = NAME, 2 = NOPREFIX, 3 = UNDECORATE
                if (imp_type == 0) {
                    // Null-terminated symbol name followed by null-terminated DLL name
                    size_t s_start = body + 20;
                    size_t s_end = s_start;
                    while (s_end < body_end && buf[s_end] != 0) ++s_end;
                    size_t d_start = s_end + 1;
                    size_t d_end = d_start;
                    while (d_end < body_end && buf[d_end] != 0) ++d_end;
                    if (s_end > s_start && d_end > d_start) {
                        std::string sym(reinterpret_cast<const char*>(buf.data() + s_start), s_end - s_start);
                        std::string dll(reinterpret_cast<const char*>(buf.data() + d_start), d_end - d_start);
                        sym = undecorate_sym(std::move(sym), name_type);
                        // Skip C++ mangled names (starting with '?') and internal linker symbols
                        if (!sym.empty() && sym[0] != '?' &&
                            sym.rfind("__imp_", 0) != 0 && sym.rfind("__NULL_IMPORT", 0) != 0 &&
                            sym.rfind("__IMPORT_DESCRIPTOR_", 0) != 0) {
                            std::string const& val = !fixed_value.empty() ? fixed_value : dll;
                            if (!val.empty() && !out.contains(sym))
                                out.emplace(std::move(sym), val);
                        }
                    }
                }
            }
        }
        pos = body_end + (msize & 1u);
    }

    if (saw_short_import) return;

    // Legacy fallback for non-short-import (long-format) import libraries only.
    std::vector<std::string> pend;
    std::string cur_dll;
    std::string fallback_dll;
    bool saw_import = false;
    auto flush = [&](std::string const& dll) {
        std::string const& value = !fixed_value.empty() ? fixed_value : dll;
        if (value.empty()) return;
        for (auto& s : pend)
            if (!out.contains(s)) out.emplace(s, value);
        pend.clear();
    };
    auto is_ident = [](std::string const& s) {
        if (s.empty() || s.size() > 512) return false;
        if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_'))
            return false;
        for (char c : s)
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_'))
                return false;
        return true;
    };
    auto is_dll_basename = [](std::string const& s) {
        if (s.empty() || s.size() > 240) return false;
        if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') ||
              (s[0] >= '0' && s[0] <= '9')))
            return false;
        for (char c : s)
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'))
                return false;
        return true;
    };
    size_t i = 0;
    while (i < buf.size())
    {
        while (i < buf.size() && buf[i] < 32) ++i;
        size_t start = i;
        while (i < buf.size() && buf[i] >= 32 && buf[i] < 127) ++i;
        if (i == start) { ++i; continue; }
        std::string s(reinterpret_cast<const char*>(buf.data() + start), i - start);
        if (s.size() > 4 && s.size() < 300)
        {
            std::string low = s;
            for (auto& ch : low) ch = (char)std::tolower((unsigned char)ch);
            if (low.rfind(".dll", low.size() - 4) == low.size() - 4 && is_dll_basename(low.substr(0, low.size() - 4)))
            {
                saw_import = true;
                if (cur_dll != s) { flush(s); cur_dll = s; }
                continue;
            }
            static const std::string desc = "__IMPORT_DESCRIPTOR_";
            if (s.rfind(desc, 0) == 0)
            {
                saw_import = true;
                std::string mod = s.substr(desc.size());
                if (is_dll_basename(mod) && fallback_dll.empty()) fallback_dll = mod + ".dll";
                continue;
            }
        }
        if (is_ident(s)) pend.push_back(std::move(s));
    }
    if (saw_import)
        flush(cur_dll.empty() ? fallback_dll : cur_dll);
}

int main(int argc, char* argv[]) {
    SetUnhandledExceptionFilter([](EXCEPTION_POINTERS* ep) -> LONG {
        fprintf(stderr, "FATAL: Unhandled exception 0x%08lX at %p\n",
                ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress);
        return EXCEPTION_EXECUTE_HANDLER;
    });
    std::string sdk;
    std::string version_dir;
    std::string output;
    bool drivers = true;
    bool drivers_only = false;
    bool verbose = false;
    std::string coverage;
    std::vector<std::string> extra_dirs;
    std::vector<std::string> ns_overrides;
    // -include_wasdk / -include_wasdk exp: single mode variable, no second flag.
    // "" = off, "std" = -include_wasdk, "exp" = -include_wasdk exp.
    std::string include_wasdk;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-sdk" && i+1 < argc) { sdk = argv[++i]; }
        else if (a == "-version" && i+1 < argc) { version_dir = argv[++i]; }
        else if (a == "-output" && i+1 < argc) { output = argv[++i]; }
        else if (a == "-include_dir" && i+1 < argc) { extra_dirs.push_back(argv[++i]); }
        else if (a == "-ns" && i+1 < argc) { ns_overrides.push_back(argv[++i]); }
        else if (a == "-include_wasdk") {
            // `-include_wasdk` (newest installed) or `-include_wasdk exp`
            // (experimental channel only). Only that exact token is consumed,
            // so a following switch like `-verbose` is never swallowed.
            include_wasdk = "std";
            if (i + 1 < argc) {
                std::string nxt = argv[i + 1];
                for (auto& ch : nxt) ch = (char)std::tolower((unsigned char)ch);
                if (nxt == "exp") {
                    include_wasdk = "exp";
                    ++i;
                }
            }
        }
        else if (a == "-include_drivers") drivers = true;
        else if (a == "-no_drivers") drivers = false;
        else if (a == "-drivers_only") { drivers_only = true; drivers = true; }
        else if (a == "-coverage" && i+1 < argc) coverage = argv[++i];
        else if (a == "-verbose") verbose = true;
        else if (a == "-help") { usage(); return 0; }
        else { std::cerr << "Unknown option: " << a << "\n"; usage(); return 1; }
    }

    // Resolve relative switch paths ("..\\out", "foo.winmd") against the
    // current directory so generation works from any launch directory.
    auto norm_path = [](std::string const& value) -> std::string {
        if (value.size() < 2) return value;
        if (value[1] == ':') return value;                      // drive-absolute
        if (value[0] == '/' || value[0] == '\\') return value;  // rooted
        std::error_code ec;
        auto abs = std::filesystem::absolute(value, ec);
        if (ec) return value;
        auto canon = std::filesystem::weakly_canonical(abs, ec);
        if (ec) return abs.string();
        return canon.string();
    };
    if (!sdk.empty()) sdk = norm_path(sdk);
    if (!output.empty()) output = norm_path(output);
    if (!coverage.empty()) coverage = norm_path(coverage);
    for (auto& d : extra_dirs) d = norm_path(d);

    // Invoked with no arguments: print help and exit (do not auto-run a full
    // SDK generation pass — an explicit option is required to compile).
    if (argc <= 1) {
        usage();
        return 0;
    }

        if (sdk.empty()) {
            sdk = auto_detect_sdk_root();
            if (sdk.empty()) {
                std::cerr << "ERROR: Could not find Windows SDK on any drive.\n"
                          << "Use -sdk <path> to specify manually.\n";
                return 1;
            }
            if (verbose) std::cout << "Auto-detected SDK: " << sdk << "\n";
        }

        if (version_dir.empty()) {
            version_dir = auto_detect_sdk_version(sdk);
            if (version_dir.empty()) {
                std::cerr << "ERROR: Could not find any SDK version under " << sdk << "\n";
                std::cerr << "Use -version <dir> to specify manually (e.g. -version 10.0.26100.0).\n";
                return 1;
            }
            if (verbose) std::cout << "Auto-detected version: " << version_dir << "\n";
        }

    auto hw = std::thread::hardware_concurrency();
    if (verbose) {
        std::cout << "Winverse Compiler v1.0.0.0\n"
                  << "SDK:  " << sdk << "\n"
                  << "Ver:  " << version_dir << "\n"
                  << "Drv:  " << (drivers_only ? "only" : drivers ? "yes" : "no") << "\n"
                  << "Core: " << hw << "\n\n";
    }

    wv::State state;
    state.include_drivers = drivers;
    state.drivers_only = drivers_only;
    state.verbose = verbose;
    // -include_wasdk: auto-locate Windows App SDK NuGet include dirs under the
    // machine's NuGet cache (NUGET_PACKAGES, then the default ~/.nuget),
    // matching any microsoft.windowsappsdk* package id, highest version
    // first. The include dir of each package is queued as an extra include
    // dir; parse_sdk's SDK-stem-first dedup guarantees that an SDK which
    // already provides the same header (builtin dynamic dependency on
    // Windows 11 22H2 / 22621+) wins and the NuGet copy is skipped, so
    // MddBootstrap.h etc. are never declared twice.
    if (!include_wasdk.empty())
    {
        namespace fs = std::filesystem;
        std::vector<fs::path> roots;
        if (const char* np = std::getenv("NUGET_PACKAGES"); np && *np) roots.emplace_back(np);
        else if (const char* hp = std::getenv("USERPROFILE"); hp && *hp) roots.emplace_back(fs::path(hp) / ".nuget" / "packages");
        else if (const char* hh = std::getenv("HOME"); hh && *hh) roots.emplace_back(fs::path(hh) / ".nuget" / "packages");
        // Enumerate candidate packages first (cheap ordered directory walk),
        // then evaluate every package on ALL CORES. Each slot records that
        // package's include-dir pick; the merge replays picks in enumeration
        // order, so include-dir order - and with it the first-wins header
        // dedup - is identical to a serial scan (byte-reproducible winmd).
        std::vector<fs::path> pkg_dirs;
        for (auto const& root : roots)
        {
            std::error_code ec;
            if (!fs::is_directory(root, ec)) continue;
            for (auto const& pkg : fs::directory_iterator(root, ec))
            {
                auto id = pkg.path().filename().string();
                for (auto& c : id) c = (char)std::tolower((unsigned char)c);
                if (id.rfind("microsoft.windowsappsdk", 0) == 0)
                    pkg_dirs.push_back(pkg.path());
            }
        }
        // Numeric-aware version order: plain lexicographic ranks "2.3.5"
        // above "2.3.12", which would pick an OLD package once a component
        // crosses a two-digit minor/patch. Hoisted so the parallel pass
        // shares one definition.
        auto ver_rank = [](const std::string& v) {
            std::vector<int> nums;
            std::string tail;
            size_t i = 0;
            while (i < v.size())
            {
                if (v[i] >= '0' && v[i] <= '9')
                {
                    int n = 0;
                    while (i < v.size() && v[i] >= '0' && v[i] <= '9')
                    {
                        n = n * 10 + (v[i] - '0');
                        ++i;
                    }
                    nums.push_back(n);
                }
                else { tail += v[i]; ++i; }  // separators + prerelease suffix
            }
            return std::make_pair(std::move(nums), std::move(tail));
        };
        std::vector<fs::path> picks(pkg_dirs.size());   // empty = no include dir
        std::vector<size_t> work(pkg_dirs.size());
        for (size_t i = 0; i < work.size(); ++i) work[i] = i;
        auto t_wasdk = std::chrono::steady_clock::now();
        std::for_each(std::execution::par, work.begin(), work.end(), [&](size_t pi) {
            std::error_code vec;
            std::vector<fs::path> vers;
            for (auto const& v : fs::directory_iterator(pkg_dirs[pi], vec))
                if (v.is_directory()) vers.push_back(v.path());
            // `-include_wasdk exp`: experimental channel only. Keep version
            // dirs tagged "-experimental" (2.5.4-experimental,
            // 2.0.250912002-experimental, ...) and skip stable releases, so
            // the newest installed EXPERIMENTAL package - the one carrying
            // experimental Flat-C APIs - is what gets ingested.
            if (include_wasdk == "exp")
            {
                std::vector<fs::path> exp_vers;
                for (auto const& v : vers)
                {
                    auto nm = v.filename().string();
                    for (auto& c : nm) c = (char)std::tolower((unsigned char)c);
                    if (nm.find("-experimental") != std::string::npos)
                        exp_vers.push_back(v);
                }
                vers = std::move(exp_vers);
            }
            std::sort(vers.begin(), vers.end(), [&](auto const& a, auto const& b) {
                return ver_rank(a.filename().string()) > ver_rank(b.filename().string());
            });
            for (auto const& v : vers)
            {
                fs::path inc = v / "include";
                if (fs::is_directory(inc))
                {
                    picks[pi] = inc;
                    break;  // highest version with an include dir wins
                }
            }
        });
        bool found_any = false;
        for (size_t pi = 0; pi < pkg_dirs.size(); ++pi)
        {
            if (picks[pi].empty()) continue;
            fs::path const& inc = picks[pi];
            state.extra_include_dirs.push_back(inc);
            // WASDK package Flat-C headers -> Windows.Win32.AppSDK
            // (nested under Windows.Win32 so the Flat-C AppSDK APIs
            // sit alongside the rest of the Win32 projection rather
            // than under a Microsoft.* root of their own)
            state.extra_include_ns[inc.lexically_normal().generic_string()] =
                "Windows.Win32.AppSDK";
            found_any = true;
            if (verbose) std::cout << "WASDK include" << (include_wasdk == "exp" ? " (exp)" : "")
                                  << ": " << inc.string() << "\n";
        }
        if (verbose)
            std::cout << "WASDK search: "
                      << std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t_wasdk).count()
                      << " ms (all-core, " << pkg_dirs.size() << " packages)\n";
        if (!found_any)
            std::cerr << "WARNING: "
                      << (include_wasdk == "exp"
                              ? "-include_wasdk exp: no experimental Windows App SDK NuGet "
                                "package found (looked in the NuGet cache; restore a "
                                "WASDK-based project first).\n"
                              : "-include_wasdk: no Windows App SDK NuGet include dir found "
                                "(looked in the NuGet cache; restore a WASDK-based project "
                                "first).\n");
    }
    for (auto const& d : extra_dirs) state.extra_include_dirs.emplace_back(d);
    // Automatic Flat-C dll discovery: scan each extra include dir's sibling
    // NuGet lib dir (<pkg>/lib/native/<arch>) and record symbol -> dll from
    // the import libraries; arch precedence x64 > x86 > arm64 > arm64ec.
    {
        namespace fs2 = std::filesystem;
        static const char* arches[] = { "x64", "x86", "arm64", "arm64ec" };
        auto t_libs = std::chrono::steady_clock::now();
        size_t nlibs = 0;
        for (auto const& incd : state.extra_include_dirs)
        {
            std::error_code ec;
            fs2::path pkg = incd.parent_path();   // <pkg>/include -> <pkg>
            for (auto const* arch : arches)
            {
                fs2::path libdir = pkg / "lib" / "native" / arch;
                if (!fs2::is_directory(libdir, ec)) continue;
                // Collect this directory's .lib files (iteration order kept),
                // scan them on ALL CORES into per-file maps, then merge in the
                // collected order - identical first-wins results to a serial
                // scan, so the winmd stays byte-reproducible.
                std::vector<fs2::path> libs;
                for (auto const& e : fs2::directory_iterator(libdir, ec))
                {
                    if (!e.is_regular_file(ec)) continue;
                    auto ext = e.path().extension().string();
                    for (auto& c : ext) c = (char)std::tolower((unsigned char)c);
                    if (ext != ".lib") continue;
                    libs.push_back(e.path());
                }
                std::vector<std::unordered_map<std::string, std::string>> per_file(libs.size());
                std::vector<size_t> work(libs.size());
                for (size_t i = 0; i < work.size(); ++i) work[i] = i;
                std::for_each(std::execution::par, work.begin(), work.end(),
                    [&](size_t i) { scan_import_lib(libs[i], per_file[i]); });
                for (size_t i = 0; i < libs.size(); ++i)
                {
                    for (auto& [sym, dll] : per_file[i])
                        if (!state.dll_imports.contains(sym))
                            state.dll_imports.emplace(sym, dll);
                    if (verbose) std::cout << "scanned import lib: " << libs[i].string()
                                           << " (" << state.dll_imports.size() << " symbols so far)\n";
                }
                nlibs += libs.size();
                break;  // first (highest-precedence) arch present wins
            }
        }
        if (verbose)
            std::cout << "import-lib discovery: "
                      << std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t_libs).count()
                      << " ms (all-core, " << nlibs << " libs, "
                      << state.dll_imports.size() << " symbols)\n";
    }
    // Automatic Windows SDK import-lib discovery: scan the SDK's own import
    // libraries (um + ucrt for user mode, km for kernel mode) and record
    // symbol -> "<lib file>.lib". The curated dll_map_ table necessarily
    // lags every new Windows release; this scan is the data-driven fallback
    // that makes FUTURE SDK/WDK APIs resolve to a linkable library with no
    // winversec table edit or rebuild — the DLL-mapping counterpart of the
    // directory-fallback namespace rule (new surface just works). Sorted
    // scan order keeps first-wins resolution deterministic across machines.
    {
        namespace fs3 = std::filesystem;
        auto lower_str = [](std::string s) {
            for (auto& c : s) c = (char)std::tolower((unsigned char)c);
            return s;
        };
        // Tiered priority for SDK import libraries:
        //   Tier 0: canonical core Win32 / WDK import libs
        //   Tier 1: normal standalone domain import libs
        //   Tier 2: umbrella / headless / enclave / downlevel / apiset libs
        // Without tiering, alphabetical order puts OneCore.Lib before
        // kernel32.Lib / User32.Lib / WS2_32.Lib / winhttp.lib / shell32.lib,
        // and windowscoreheadless.Lib before winhttp.lib, stealing thousands
        // of Win32 symbols away from their real import libraries.
        static const std::unordered_set<std::string> core_libs = {
            "kernel32.lib", "user32.lib", "gdi32.lib", "advapi32.lib",
            "ole32.lib", "oleaut32.lib", "combase.lib", "shell32.lib",
            "shlwapi.lib", "shcore.lib", "ws2_32.lib", "ntdll.lib",
            "ucrt.lib", "rpcrt4.lib", "crypt32.lib", "bcrypt.lib",
            "ncrypt.lib", "winhttp.lib", "wininet.lib", "secur32.lib",
            "setupapi.lib", "cfgmgr32.lib", "iphlpapi.lib", "dbghelp.lib",
            "psapi.lib", "version.lib", "winmm.lib", "winspool.lib",
            "comctl32.lib", "comdlg32.lib", "d3d11.lib", "d3d12.lib",
            "dxgi.lib", "d2d1.lib", "dwrite.lib", "mfplat.lib", "mf.lib",
            "evr.lib", "propsys.lib", "userenv.lib", "mpr.lib",
            "dnsapi.lib", "wlanapi.lib", "opengl32.lib", "wintrust.lib",
            "msi.lib", "runtimeobject.lib", "wsock32.lib", "mswsock.lib",
            "ntoskrnl.lib", "hal.lib", "ndis.lib", "fltmgr.lib",
            "storport.lib", "wdfldr.lib", "wdmsec.lib", "ksecdd.lib",
            "netio.lib", "fwpkclnt.lib",
        };
        auto lib_tier = [&](std::string const& low_name) -> int {
            if (core_libs.contains(low_name)) return 0;
            if (low_name.rfind("onecore", 0) == 0 ||
                low_name.rfind("mincore", 0) == 0 ||
                low_name.rfind("windowsapp", 0) == 0 ||
                low_name.rfind("windowscoreheadless", 0) == 0 ||
                low_name.rfind("nanocore", 0) == 0 ||
                low_name.rfind("api-ms-win-", 0) == 0 ||
                low_name.rfind("ext-ms-win-", 0) == 0 ||
                low_name == "vertdll.lib" ||
                low_name.find("_apiset.") != std::string::npos ||
                low_name.find("_downlevel.") != std::string::npos)
                return 2;
            return 1;
        };
        auto is_debug_crt_lib = [](std::string const& low_name) -> bool {
            return low_name == "ucrtd.lib" || low_name == "libucrtd.lib" ||
                   low_name == "msvcrtd.lib" || low_name == "vcruntimed.lib" ||
                   low_name == "msvcprtd.lib";
        };
        auto scan_dir = [&](fs3::path const& dir, auto& map, char const* tag)
        {
            std::error_code ec;
            if (!fs3::is_directory(dir, ec)) return;
            std::vector<std::pair<fs3::path, std::string>> libs;
            for (auto const& e : fs3::directory_iterator(dir, ec))
            {
                if (!e.is_regular_file(ec)) continue;
                std::string ext = lower_str(e.path().extension().string());
                if (ext != ".lib") continue;
                std::string low_name = lower_str(e.path().filename().string());
                if (is_debug_crt_lib(low_name)) continue;
                libs.emplace_back(e.path(), std::move(low_name));
            }
            std::sort(libs.begin(), libs.end(), [&](auto const& a, auto const& b) {
                int ta = lib_tier(a.second), tb = lib_tier(b.second);
                if (ta != tb) return ta < tb;
                return a.second < b.second;
            });
            for (auto const& [p, low_name] : libs)
                scan_import_lib(p, map, low_name);
            if (verbose)
                std::cout << "scanned SDK " << tag << " libs: " << libs.size()
                          << " files, " << map.size() << " symbols\n";
        };
        fs3::path lib_root = fs3::path(sdk) / "Lib" / version_dir;
        if (!drivers_only)
        {
            scan_dir(lib_root / "um" / "x64", state.sdk_lib_imports, "um");
            scan_dir(lib_root / "ucrt" / "x64", state.sdk_lib_imports, "ucrt");
        }
        if (drivers)
            scan_dir(lib_root / "km" / "x64", state.km_lib_imports, "km");
    }
    // -ns <header=Namespace>: pin any header's items to any namespace.
    // Header stem is lowercased for matching; namespace is taken verbatim
    // (dots allowed). Later flags win on duplicate stems.
    for (auto const& ov : ns_overrides)
    {
        auto eq = ov.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 == ov.size())
        {
            std::cerr << "WARNING: -ns expects <header=Namespace>, got: " << ov << "\n";
            continue;
        }
        std::string stem = ov.substr(0, eq);
        for (auto& c : stem) c = (char)std::tolower((unsigned char)c);
        state.ns_overrides[stem] = ov.substr(eq + 1);
    }

    // Resolve output path
    namespace fs = std::filesystem;
    if (output.empty()) {
        output = drivers_only ? "Windows.Wdk.winmd" : drivers ? "Windows.Win32+Wdk.winmd" : "Windows.Win32.winmd";
    } else {
        if (output.size() >= 6 && output.substr(output.size() - 6) == ".winmd") {
            // exact file path provided
        } else if (fs::is_directory(fs::path(output))) {
            auto fname = drivers_only ? "Windows.Wdk.winmd" : drivers ? "Windows.Win32+Wdk.winmd" : "Windows.Win32.winmd";
            output = (fs::path(output) / fname).string();
        } else {
            output += ".winmd";
        }
    }
    if (drivers_only) state.asm_name = "Windows.Wdk";
    else if (drivers) state.asm_name = "Windows.Win32+Wdk";
    else state.asm_name = "Windows.Win32";
    std::cout << "Out:  " << output << "\n\n";
    auto total_start = std::chrono::steady_clock::now();

    std::cout << "[1/5] Parsing headers...\n" << std::flush;
    wv::Preprocessor pp(state);
    wv::parse::Parser parser(state, pp);

    std::atomic<bool> parsing_done{false};
    std::thread progress_thread([&]() {
        size_t last = 0;
        while (!parsing_done.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            auto f = state.files_parsed_atomic.load();
            auto t = state.types_found_atomic.load();
            auto fn = state.funcs_found_atomic.load();
            if (f > last) {
                last = f;
                if (verbose) std::cerr << "\r    " << f << " files, " << t << " types, " << fn << " funcs   " << std::flush;
            }
        }
    });

    bool parsed = parser.parse_sdk(std::filesystem::path(sdk), version_dir);
    parsing_done.store(true);
    progress_thread.join();
    auto t1 = std::chrono::steady_clock::now();
    if (verbose) std::cerr << "\n    Parsed " << state.items.size() << " types in "
              << std::chrono::duration_cast<std::chrono::seconds>(t1 - total_start).count() << "s\n";

    // Deduplicate types by namespace+name. Headers are parsed standalone
    // and in parallel, so the same typedef/struct name is discovered many
    // times — and a broken duplicate (targetless alias, opaque fwd-decl) can
    // finish before the real definition and poison it under keep-first
    // semantics. Definition beats declaration regardless of parse order:
    //   - an alias carrying a real target (named ref / fnptr) beats a
    //     targetless one;
    //   - a struct/union with fields/methods beats an empty one;
    //   - otherwise first wins.
    {
        auto alias_has_target = [](wv::TDef const& d) {
            return !d.alias_ref.name.empty() || d.alias_ref.fnptr;
        };
        // A PRIMITIVE-alias duplicate (elem set, no named ref: 'typedef
        // unsigned __int64 ULONG64' -> u8) must beat a named-alias duplicate
        // ('typedef ULONG64 X' leaves a Class with alias_ref=Class ULONG64
        // whose own item may have lost to a targetless dup) — otherwise
        // consumers of the primitive shape encode garbage classes (the
        // WinSock/USBIOCTL ULONG64). Rank primitive-alias highest for
        // Class-kind items with no members.
        auto is_primitive_alias = [](wv::TDef const& d) {
            return d.kind == wv::Kind::Class && d.alias_elem != wv::ET::Void
                && d.alias_elem != wv::ET::Class && d.alias_ref.name.empty()
                && d.fields.empty() && d.meths.empty();
        };
        auto item_score = [&](wv::Item const& it) {
            int s = 0;
            if (is_primitive_alias(it.def)) s += 4;
            if (it.def.kind == wv::Kind::Class && alias_has_target(it.def)) s += 2;
            if (!it.def.fields.empty() || !it.def.meths.empty()) s += 1;
            // A COM interface (Kind::Iface) carries its vtable methods and
            // IID; the C forward declaration `typedef interface IFoo IFoo;`
            // is a memberless Kind::Class alias whose +2 alias-target bonus
            // would otherwise beat the real interface, dropping every
            // ComMethod/vtable row for that interface.
            if (it.def.kind == wv::Kind::Iface) s += 3;
            return s;
        };
        // KMDF vs UMDF flavor tie-break: both WDF trees declare the same
        // Wdf* names into the same namespace, so equal-score duplicates
        // would otherwise let the parallel arrival order decide which
        // flavor survives (run-to-run nondeterminism). The kernel flavor
        // (Include\wdf\kmdf\) wins every tie.
        auto is_kmdf_flavor = [](wv::Item const& it) {
            auto const& h = it.def.source_header;
            return h.find("\\wdf\\kmdf\\") != std::string::npos ||
                   h.find("/wdf/kmdf/") != std::string::npos;
        };
        std::unordered_map<std::string, size_t> seen_idx;
        seen_idx.reserve(state.items.size());
        std::vector<wv::Item> unique;
        unique.reserve(state.items.size());
        for (auto& item : state.items) {
            auto key = item.def.ns + "." + item.def.name;
            auto [it, inserted] = seen_idx.emplace(key, unique.size());
            if (inserted) {
                unique.push_back(std::move(item));
            }
            else {
                // A COM coclass duplicate carries an irreplaceable CLSID
                // (class DECLSPEC_UUID("...")). Whichever duplicate wins
                // the dedup, graft the UUID onto the survivor — dropping
                // it left 1850 of 1858 coclasses without ComCoClass (a
                // targetless empty Class alias of the same name typically
                // finishes first and wins the tie).
                auto& w = unique[it->second].def;
                auto& d = item.def;
                if (d.kind == wv::Kind::Class && !d.com_iid.empty()
                    && w.kind == wv::Kind::Class && w.com_iid.empty()) {
                    w.com_iid = d.com_iid;
                    w.is_com_interface = true;
                }
                else if (w.kind == wv::Kind::Class && !w.com_iid.empty()
                         && d.kind == wv::Kind::Class && d.com_iid.empty()) {
                    d.com_iid = w.com_iid;
                    d.is_com_interface = true;
                }
                if (item_score(item) > item_score(unique[it->second]) ||
                    (item_score(item) == item_score(unique[it->second]) &&
                     is_kmdf_flavor(item) && !is_kmdf_flavor(unique[it->second]))) {
                    unique[it->second] = std::move(item); // definition beats declaration; kernel flavor beats user-mode
                }
            }
        }
        state.items = std::move(unique);
        if (verbose) std::cerr << "  Deduped: " << state.items.size() << " unique types\n";
    }

    // Field-less struct/union after dedup = opaque handle. In C an empty
    // struct cannot exist and every `typedef struct TAG {} *TAG;` /
    // pointer-to-incomplete shape is an opaque handle
    // (RO_REGISTRATION_COOKIE, CO_MTA_USAGE_COOKIE, PACKAGEDEPENDENCY_CONTEXT).
    // Leaving them Kind::Struct makes downstream projections skip the empty
    // body while signatures still reference the type -> C2039/C2230
    // cascades. Promote to Class so consumers emit `using X = void*;` and
    // the metadata stays language-agnostic (any projection handles an
    // opaque handle; nobody can handle a valueless struct).
    {
        size_t promoted = 0;
        for (auto& item : state.items) {
            if ((item.def.kind == wv::Kind::Struct || item.def.kind == wv::Kind::Union)
                && item.def.fields.empty() && item.def.meths.empty()) {
                item.def.kind = wv::Kind::Class;
                item.def.is_union = false;
                ++promoted;
            }
        }
        if (verbose) std::cerr << "  Promoted " << promoted << " field-less structs/unions to opaque classes\n";
    }

    // Filter out items with empty names — metadata artifacts
    {
        size_t before = state.items.size();
        state.items.erase(
            std::remove_if(state.items.begin(), state.items.end(),
                [](const wv::Item& it) {
                    if (it.def.name.empty()) return true;
                    if (it.def.ns.empty()) return true;
                    // Skip metadata artifact types (empty name after last dot in ns)
                    auto& n = it.def.name;
                    if (n.size() == 1 && n[0] == '.') return true;
                    return false;
                }),
            state.items.end());
        size_t filtered = before - state.items.size();
        if (filtered > 0 && verbose) std::cerr << "  Filtered: " << filtered << " empty-name types\n";
    }

    std::cout << "[2/5] Resolving types...\n";
    {
        wv::Resolver resolver(state);
        resolver.resolve_all_parallel(hw);
        resolver.compute_sizes_parallel(hw);
    }
    auto t2 = std::chrono::steady_clock::now();
    if (verbose) std::cout << "  Resolved " << state.items.size() << " types ("
              << std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count() << "ms)\n";

    std::cout << "[3/5] Enriching metadata...\n";
    {
        wv::Enricher enricher(state);
        enricher.set_sdk_version(version_dir);
        enricher.run_parallel(hw);
        if (drivers) {
            if (verbose) std::cout << "  Including driver APIs...\n";
            wv::DriverEnricher denricher(state);
            denricher.run();
        }
    }
    auto t3 = std::chrono::steady_clock::now();
    if (verbose) std::cout << "  Enriched (" << std::chrono::duration_cast<std::chrono::milliseconds>(t3 - t2).count() << "ms)\n";

    std::cout << "[4/5] Emitting .winmd...\n";
    {
        wv::WinmdEmitter emitter(state, verbose);
        bool ok = emitter.emit(output);
        if (!ok) { std::cerr << "Emit failed!\n"; return 1; }
    }
    auto t4 = std::chrono::steady_clock::now();
    if (verbose) std::cout << "  Written: " << output << " ("
              << std::chrono::duration_cast<std::chrono::milliseconds>(t4 - t3).count() << "ms)\n";

    std::cout << "[5/5] Validating coverage...\n";
    {
        wv::Validator validator(state);
        auto report = validator.run(std::filesystem::path(sdk), version_dir);
        validator.print(report);
        if (!coverage.empty()) {
            if (validator.write_html(report, coverage))
                std::cout << "Coverage report: " << coverage << "\n";
            else
                std::cerr << "Failed to write coverage report\n";
        }
    }

    auto total_end = std::chrono::steady_clock::now();
    std::cout << "\nTotal time: "
              << std::chrono::duration_cast<std::chrono::seconds>(total_end - total_start).count()
              << "s\n";

    return 0;
}
