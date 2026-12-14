// profile.cpp
#include "profile.hpp"
#include <algorithm>

namespace kw {

string profile_id_from_dir(const wstring& userDir) {
    size_t slash = userDir.find_last_of(L"\\/");
    return wide_to_utf8(userDir.substr(slash == wstring::npos ? 0 : slash + 1));
}

static bool write_time(const wstring& path, ULONGLONG& out) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data))
        return false;
    ULARGE_INTEGER t;
    t.LowPart = data.ftLastWriteTime.dwLowDateTime;
    t.HighPart = data.ftLastWriteTime.dwHighDateTime;
    out = t.QuadPart;
    return true;
}

// Newest write among a directory's files: the directory's own timestamp only moves
// when entries are added or removed, not when a database is written.
static bool newest_file_write(const wstring& dir, ULONGLONG& out) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    bool any = false;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        ULARGE_INTEGER t;
        t.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        t.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        if (!any || t.QuadPart > out)
            out = t.QuadPart;
        any = true;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return any;
}

wstring discover_user_dir(const wstring& base) {
    if (base.empty())
        return L"";
    wstring best;
    ULONGLONG bestWrite = 0;
    for (const wchar_t* root : {L"\\Kakao\\Talk\\users", L"\\Kakao\\KakaoTalk\\users"}) {
        wstring users = base + root;
        if (!dir_exists(users))
            continue;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((users + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                continue;
            wstring name = fd.cFileName;
            if (name.size() != 40)
                continue; // 40-hex user hash
            bool hex = true;
            for (wchar_t c : name)
                if (!iswxdigit(c)) {
                    hex = false;
                    break;
                }
            if (!hex)
                continue;
            wstring cand = users + L"\\" + name;
            ULONGLONG t = 0, keyT = 0;
            bool hasData = newest_file_write(cand + L"\\chat_data", t);
            bool hasKey = write_time(cand + L"\\keystore.bin", keyT);
            if (!hasData && !hasKey)
                continue;
            t = std::max(t, keyT);
            if (best.empty() || t > bestWrite) {
                best = cand;
                bestWrite = t;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return best;
}

} // namespace kw
