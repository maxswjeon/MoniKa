// native_tests.cpp - dependency-free checks for MoniKa's pure helpers.
// Build and run with tests\native\run.bat; exits non-zero on any failure.
#include "../../src/profile.hpp"
#include "../../src/scanner.hpp"
#include <cstdio>

using namespace kw;

static int failures = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                            \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

static void test_high_entropy32() {
    uint8_t key[32];
    for (int i = 0; i < 32; ++i)
        key[i] = (uint8_t)(i * 37 + 11); // 32 distinct values, no zero
    CHECK(high_entropy32(key));

    key[0] = key[1] = 0; // two zeros still allowed
    CHECK(high_entropy32(key));
    key[2] = 0; // a third zero is not
    CHECK(!high_entropy32(key));

    uint8_t zeros[32] = {0};
    CHECK(!high_entropy32(zeros));

    // Four little-endian x64 heap pointers: few distinct bytes, many zeros.
    uint8_t pointers[32] = {};
    for (int p = 0; p < 4; ++p) {
        uint64_t v = 0x00000216a3c45e00ULL + (uint64_t)p * 0x40;
        memcpy(pointers + p * 8, &v, 8);
    }
    CHECK(!high_entropy32(pointers));

    const char* text = "chatLogs_18299064909023100.edb!!"; // 32 ASCII bytes, < 24 distinct
    CHECK(!high_entropy32((const uint8_t*)text));
}

static void test_is_kakao_image() {
    CHECK(is_kakao_image(L"C:\\Program Files\\Kakao\\KakaoTalk\\KakaoTalk.exe"));
    CHECK(is_kakao_image(L"C:\\Users\\u\\AppData\\Local\\Programs\\Kakao\\KakaoTalk\\bin\\KakaoTalkUI.exe"));
    CHECK(is_kakao_image(L"\\Device\\HarddiskVolume3\\x\\KAKAOTALKUI.EXE"));
    CHECK(!is_kakao_image(L"C:\\x\\KakaoTalkUpdater.exe"));
    CHECK(!is_kakao_image(L"C:\\x\\CrashReporter.exe"));
}

static void make_dirs(const wstring& path) {
    for (size_t i = path.find(L'\\', 3); i != wstring::npos; i = path.find(L'\\', i + 1))
        CreateDirectoryW(path.substr(0, i).c_str(), nullptr);
    CreateDirectoryW(path.c_str(), nullptr);
}

// Create `path` (and parents) with last-write time = 2026-01-01 + `day` days.
static void touch(const wstring& path, int day) {
    make_dirs(path.substr(0, path.find_last_of(L'\\')));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    SYSTEMTIME st{2026, 1, 0, 1, 0, 0, 0, 0};
    FILETIME ft;
    SystemTimeToFileTime(&st, &ft);
    ULARGE_INTEGER t;
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    t.QuadPart += (ULONGLONG)day * 24 * 3600 * 10000000ULL;
    ft.dwLowDateTime = t.LowPart;
    ft.dwHighDateTime = t.HighPart;
    SetFileTime(h, nullptr, nullptr, &ft);
    CloseHandle(h);
}

static void remove_tree(const wstring& dir) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            wstring name = fd.cFileName;
            if (name == L"." || name == L"..")
                continue;
            wstring full = dir + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                remove_tree(full);
            else
                DeleteFileW(full.c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

static void test_discover_user_dir() {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wstring base = wstring(tmp) + L"monika-native-tests-" + std::to_wstring(GetCurrentProcessId());
    remove_tree(base);

    const wstring legacy = base + L"\\Kakao\\KakaoTalk\\users\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const wstring qt = base + L"\\Kakao\\Talk\\users\\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    CHECK(discover_user_dir(L"").empty());
    CHECK(discover_user_dir(base).empty()); // no Kakao folders at all

    touch(legacy + L"\\keystore.bin", 10);
    CHECK(discover_user_dir(base) == legacy);

    // Qt profile: no keystore.bin, ranked by its newest chat_data file.
    touch(qt + L"\\chat_data\\chatLogs_1.edb", 5);
    CHECK(discover_user_dir(base) == legacy);
    touch(qt + L"\\chat_data\\chatLogs_2.edb", 20);
    CHECK(discover_user_dir(base) == qt);

    // Ignored: not 40 hex characters, or no chat_data files / keystore.bin.
    touch(base + L"\\Kakao\\Talk\\users\\zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\\keystore.bin", 99);
    make_dirs(base + L"\\Kakao\\Talk\\users\\cccccccccccccccccccccccccccccccccccccccc\\chat_data");
    CHECK(discover_user_dir(base) == qt);

    // A legacy profile written later wins again.
    touch(legacy + L"\\keystore.bin", 30);
    CHECK(discover_user_dir(base) == legacy);

    CHECK(profile_id_from_dir(qt) == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    remove_tree(base);
}

static void test_process_holds_file() {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wstring path = wstring(tmp) + L"monika-held-" + std::to_wstring(GetCurrentProcessId()) + L".edb";
    DWORD self = GetCurrentProcessId();
    CHECK(process_holds_file(self, path) == false); // missing file

    // Same sharing mode SQLite uses, so this mirrors KakaoTalk holding a DB open.
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(process_holds_file(self, path) == true);
    CHECK(process_holds_file(self + 4, path) == false); // held, but by another pid
    CloseHandle(h);
    CHECK(process_holds_file(self, path) == false);
    DeleteFileW(path.c_str());
}

int main() {
    test_high_entropy32();
    test_is_kakao_image();
    test_discover_user_dir();
    test_process_holds_file();
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    puts("native tests passed");
    return 0;
}
