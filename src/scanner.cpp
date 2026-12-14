// scanner.cpp
#include "scanner.hpp"
#include <restartmanager.h>
#include <set>
#include <array>
#include <algorithm>
#include <cctype>
#include <atomic>
#include <mutex>
#include <thread>
#include <optional>
#pragma comment(lib, "rstrtmgr.lib")

namespace kw {

struct SecureKey32 {
    std::array<uint8_t, DEK_LEN> bytes{};
    SecureKey32() = default;
    SecureKey32(const SecureKey32&) = default;
    SecureKey32& operator=(const SecureKey32&) = default;
    ~SecureKey32() { SecureZeroMemory(bytes.data(), bytes.size()); }
    bool operator<(const SecureKey32& other) const { return bytes < other.bytes; }
};

static bool region_interesting(const MEMORY_BASIC_INFORMATION& mbi) {
    if (mbi.State != MEM_COMMIT)
        return false;
    if (mbi.Type != MEM_PRIVATE)
        return false; // heap/stack, skip images/mapped
    if (mbi.Protect & PAGE_GUARD)
        return false;
    DWORD p = mbi.Protect & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY || p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

struct Region {
    uintptr_t base;
    size_t size;
};

// Private, committed, readable regions of at least minSize bytes.
static vector<Region> readable_regions(HANDLE hp, size_t minSize) {
    vector<Region> regions;
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t addr = 0;
    while (addr < (uintptr_t)0x7FFFFFFF0000ULL && VirtualQueryEx(hp, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t base = (uintptr_t)mbi.BaseAddress;
        size_t size = mbi.RegionSize;
        if (base == 0 && size == 0)
            break;
        if (region_interesting(mbi) && size >= minSize)
            regions.push_back({base, size});
        uintptr_t next = base + size;
        if (next <= addr)
            break;
        addr = next;
    }
    return regions;
}

// Reads `r` in `chunk`-byte pieces; every piece after the first starts `overlap`
// bytes early so a pattern straddling the boundary is seen whole. Calls
// fn(pos, readPos, data, got) for each non-empty read (pos = chunk start,
// readPos = actual read start, both region-relative), then zeroes the buffer.
// Returns the number of bytes read.
template <class Fn>
static size_t read_chunks(HANDLE hp, const Region& r, size_t chunk, size_t overlap, vector<uint8_t>& buf, Fn&& fn) {
    size_t total = 0;
    for (size_t pos = 0; pos < r.size; pos += chunk) {
        size_t readPos = pos ? pos - overlap : 0;
        size_t want = std::min(chunk + (pos ? overlap : 0), r.size - readPos);
        buf.resize(want);
        SIZE_T got = 0;
        ReadProcessMemory(hp, (LPCVOID)(r.base + readPos), buf.data(), want, &got);
        if (got) {
            total += got;
            fn(pos, readPos, buf.data(), (size_t)got);
        }
        SecureZeroMemory(buf.data(), buf.size());
    }
    return total;
}

// Walk every private/committed/readable region; for each 0x88-anchored,
// low-zero 32-byte window at a verified codec-record offset, call perCand.
// The heavy validation (or not) is entirely up to perCand.
static size_t walk_anchored(HANDLE hp, const std::function<void(const uint8_t*, uintptr_t)>& perCand,
                            size_t* candCount) {
    const size_t CHUNK = 1024 * 1024, OVERLAP = DEK_MAX_OFFSET + DEK_LEN + 1;
    vector<uint8_t> buf;
    size_t scanned = 0, cands = 0;
    for (const Region& r : readable_regions(hp, DEK_LEN + 2)) {
        scanned += read_chunks(hp, r, CHUNK, OVERLAP, buf, [&](size_t pos, size_t readPos, const uint8_t* d, size_t got) {
            for (size_t i = 1; i + DEK_MAX_OFFSET + DEK_LEN <= got; ++i) {
                if (d[i] != ANCHOR_BYTE)
                    continue;
                if (d[i - 1] >= ANCHOR_TAG_MAX)
                    continue;
                for (size_t oi = 0; oi < DEK_OFFSET_COUNT; ++oi) {
                    size_t keyOffset = DEK_OFFSETS[oi];
                    uintptr_t keyVa = r.base + readPos + i + keyOffset;
                    if (pos && keyVa < r.base + pos)
                        continue; // dedupe overlap
                    const uint8_t* key = &d[i + keyOffset];
                    int zeros = 0; // cheap entropy gate
                    for (int k = 0; k < (int)DEK_LEN; ++k)
                        zeros += (key[k] == 0);
                    if (zeros > 2)
                        continue;
                    ++cands;
                    perCand(key, keyVa);
                }
            }
        });
    }
    if (candCount)
        *candCount = cands;
    return scanned;
}

int Scanner::scan_process(DWORD pid, Oracle& oracle, const HitFn& onHit) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) {
        LOGE("OpenProcess(%lu) failed: %lu (need admin / same integrity)", pid, GetLastError());
        return 0;
    }
    std::set<string> seen;
    std::set<SecureKey32> testedKeys;
    int found = 0;
    size_t cands = 0;
    DWORD t0 = GetTickCount();
    size_t scanned = walk_anchored(
        hp,
        [&](const uint8_t* key, uintptr_t va) {
            SecureKey32 candidate;
            memcpy(candidate.bytes.data(), key, candidate.bytes.size());
            if (!testedKeys.insert(candidate).second)
                return;
            auto hit = oracle.test_key(key);
            if (hit && !seen.count(hit->rel)) {
                seen.insert(hit->rel);
                ++found;
                onHit(*hit, va);
            }
        },
        &cands);
    CloseHandle(hp);
    LOGI("scan pid=%lu: %d DEKs, %zu candidates over %.0f MB in %lu ms", pid, found, cands, scanned / 1e6,
         GetTickCount() - t0);
    return found;
}

bool high_entropy32(const uint8_t* k) {
    uint8_t seen[256] = {0};
    int zeros = 0, distinct = 0;
    for (int j = 0; j < (int)DEK_LEN; ++j) {
        zeros += (k[j] == 0);
        if (!seen[k[j]]++)
            ++distinct;
    }
    return zeros <= 2 && distinct >= 24;
}

int Scanner::scan_process_entropy(DWORD pid, const vector<std::pair<wstring, string>>& files, const HitFn& onHit) {
    if (files.empty())
        return 0;
    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) {
        LOGE("OpenProcess(%lu) failed: %lu", pid, GetLastError());
        return 0;
    }
    vector<Region> regions = readable_regions(hp, DEK_LEN);

    std::atomic<size_t> nextRegion{0}, tested{0}, scanned{0};
    std::mutex hitMu;
    std::set<string> seen;
    int found = 0;
    DWORD t0 = GetTickCount();
    auto worker = [&] {
        Oracle oracle;
        if (!oracle.init()) {
            LOGE("entropy scan: BCrypt AES init failed; worker skipped");
            return;
        }
        for (const auto& f : files)
            oracle.add_edb(f.first, f.second);
        const size_t CHUNK = 4 * 1024 * 1024;
        vector<uint8_t> buf;
        for (size_t i; (i = nextRegion++) < regions.size();) {
            const Region& r = regions[i];
            // overlap by DEK_LEN-8: the previous read could not hold these 8-aligned windows whole
            scanned += read_chunks(hp, r, CHUNK, DEK_LEN - 8, buf, [&](size_t, size_t readPos, const uint8_t* d, size_t got) {
                for (size_t off = 0; off + DEK_LEN <= got; off += 8) {
                    const uint8_t* k = d + off;
                    if (!high_entropy32(k))
                        continue;
                    ++tested;
                    auto hit = oracle.test_key(k);
                    if (!hit)
                        continue;
                    std::lock_guard<std::mutex> lk(hitMu);
                    if (seen.insert(hit->rel).second) {
                        ++found;
                        onHit(*hit, r.base + readPos + off);
                    }
                    SecureZeroMemory(hit->key, sizeof(hit->key));
                }
            });
        }
    };
    unsigned nt = std::min(8u, std::max(2u, std::thread::hardware_concurrency()));
    vector<std::thread> threads;
    for (unsigned i = 0; i < nt; ++i)
        threads.emplace_back(worker);
    for (auto& t : threads)
        t.join();
    CloseHandle(hp);
    LOGI("entropy scan pid=%lu: %d DEKs, %zu windows tested against %zu open DBs over %.0f MB in %lu ms", pid, found,
         tested.load(), files.size(), scanned.load() / 1e6, GetTickCount() - t0);
    return found;
}

size_t Scanner::collect_candidates(DWORD pid, const CandFn& onCand) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) {
        LOGE("OpenProcess(%lu) failed: %lu", pid, GetLastError());
        return 0;
    }
    size_t cands = 0;
    DWORD t0 = GetTickCount();
    size_t scanned = walk_anchored(hp, [&](const uint8_t* key, uintptr_t) { onCand(key); }, &cands);
    CloseHandle(hp);
    LOGI("storm collect pid=%lu: %zu anchored candidates over %.0f MB in %lu ms", pid, cands, scanned / 1e6,
         GetTickCount() - t0);
    return cands;
}

static bool contains_bytes(const uint8_t* data, size_t size, const char* marker) {
    size_t length = strlen(marker);
    return length <= size && std::search(data, data + size, marker, marker + length) != data + size;
}

static string json_hex_field(const uint8_t* data, size_t size, const char* field) {
    string marker = string("\"") + field + "\":\"";
    const uint8_t* begin = std::search(data, data + size, marker.begin(), marker.end());
    if (begin == data + size)
        return {};
    begin += marker.size();
    const uint8_t* end = begin;
    while (end < data + size && std::isxdigit(static_cast<unsigned char>(*end)) && end - begin <= 64)
        ++end;
    if (end == data + size || *end != '"' || end - begin != 32)
        return {};
    return string(reinterpret_cast<const char*>(begin), reinterpret_cast<const char*>(end));
}

std::optional<bool> process_holds_file(DWORD pid, const wstring& path) {
    DWORD session = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1] = {};
    DWORD rc = RmStartSession(&session, 0, key);
    if (rc != ERROR_SUCCESS) {
        LOGW("RmStartSession failed: %lu", rc);
        return std::nullopt;
    }
    LPCWSTR files[] = {path.c_str()};
    UINT needed = 0, count = 16;
    RM_PROCESS_INFO info[16];
    DWORD reasons = 0;
    rc = RmRegisterResources(session, 1, files, 0, nullptr, 0, nullptr);
    if (rc == ERROR_SUCCESS)
        rc = RmGetList(session, &needed, &count, info, &reasons);
    RmEndSession(session);
    if (rc != ERROR_SUCCESS) {
        LOGW("Restart Manager query failed: %lu", rc);
        return std::nullopt;
    }
    for (UINT i = 0; i < count; ++i)
        if (info[i].Process.dwProcessId == pid)
            return true;
    return false;
}

static wstring process_image(HANDLE hp) {
    wchar_t image[MAX_PATH];
    DWORD length = MAX_PATH;
    return QueryFullProcessImageNameW(hp, 0, image, &length) ? wstring(image, length) : wstring();
}

SessionInfo Scanner::inspect_session(DWORD pid, const wstring& userDir, bool readIdentity) {
    SessionInfo info;
    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp)
        return info;

    // The Qt client's login-scene strings stay in memory while signed in, so they
    // cannot tell the states apart. It holds the chat list DB open only while signed in.
    const bool qt = iends_with(process_image(hp), L"kakaotalkui.exe");
    if (qt) {
        if (auto open = process_holds_file(pid, userDir + L"\\chat_data\\chatListInfo.edb"))
            info.state = *open ? "signed_in_candidate" : "signed_out";
        // Memory then only yields the identity, which only a signed-in session discloses.
        if (!readIdentity || info.state != "signed_in_candidate") {
            CloseHandle(hp);
            return info;
        }
    }

    const char* markers[] = {"S_LOGIN_100068", "login_img_line.png", "should_prevent_auto_login_once = no"};
    bool found[] = {false, false, false};
    const size_t chunk = 1024 * 1024, overlap = 4096;
    vector<uint8_t> buffer;
    for (const Region& r : readable_regions(hp, 0)) {
        read_chunks(hp, r, chunk, overlap, buffer, [&](size_t, size_t, const uint8_t* data, size_t got) {
            for (size_t i = 0; i < 3; ++i)
                found[i] = found[i] || contains_bytes(data, got, markers[i]);
            if (info.hashedTalkUserId.empty()) {
                const char* drawerMarker = "drawerUserInfo{";
                size_t markerLength = strlen(drawerMarker);
                const uint8_t* drawer = std::search(data, data + got, drawerMarker, drawerMarker + markerLength);
                if (drawer != data + got) {
                    size_t remaining = (size_t)(data + got - drawer);
                    info.hashedTalkUserId = json_hex_field(drawer, std::min(remaining, (size_t)4096), "hashedTalkUserId");
                }
            }
        });
    }
    CloseHandle(hp);
    if (qt)
        return info;

    bool loginScene = found[0] && found[1];
    if (loginScene && found[2])
        info.state = "signed_out";
    else if (loginScene)
        info.state = "login_interstitial";
    else if (!found[2])
        info.state = "signed_in_candidate";
    return info;
}

} // namespace kw
