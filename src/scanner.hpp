// scanner.hpp - scan a live process's private heap for anchored SQLCipher DEKs.
#pragma once
#include "common.hpp"
#include "oracle.hpp"
#include <functional>
#include <optional>

namespace kw {

struct SessionInfo {
    string state = "unknown";
    string hashedTalkUserId;
};

// Cheap pre-filter for 32-byte key candidates: at most 2 zero bytes and at least
// 24 distinct byte values, which random keys pass and pointers/text/counters fail.
bool high_entropy32(const uint8_t* key32);

// Whether process `pid` has `path` open, per Restart Manager; nullopt (logged) if
// the query fails. Read-only: the file itself is never opened, so the owner's
// sharing mode is never disturbed.
std::optional<bool> process_holds_file(DWORD pid, const wstring& path);

// Scans process `pid`: for every private, committed, readable region, finds the
// 0x88 anchor records and verifies the following 32 bytes as a DEK via `oracle`.
// Calls `onHit` for each verified DEK. Returns number of DEKs found (deduped by rel).
class Scanner {
  public:
    // onHit(hit, virtualAddress). Return value ignored.
    using HitFn = std::function<void(const DekHit&, uintptr_t)>;
    static int scan_process(DWORD pid, Oracle& oracle, const HitFn& onHit);

    // Anchor-free fallback for clients whose codec record layout is unknown
    // (Qt KakaoTalkUI 26.x): every 8-aligned, high-entropy 32-byte window is
    // validated against `files` (fullPath, rel) - pass only currently-open DBs
    // to keep it cheap. Runs on several threads, each with its own Oracle.
    static int scan_process_entropy(DWORD pid, const vector<std::pair<wstring, string>>& files, const HitFn& onHit);

    // Storm mode: fast anchor-only pass, NO AES/validation. Calls onCand for every
    // 0x88-anchored, low-zero 32-byte window. Cheap enough to run repeatedly during
    // KakaoTalk's startup open-storm; validate the accumulated candidates later.
    using CandFn = std::function<void(const uint8_t* key32)>;
    static size_t collect_candidates(DWORD pid, const CandFn& onCand);

    // Classify the session of process `pid` using the profile in `userDir`: the
    // Qt client by whether it holds the chat list DB open, the legacy client by
    // login-scene markers in memory (which also yield the cached self identity).
    // Identity can survive logout, so callers must disclose it only after
    // confirming that the returned session is signed in. Without `readIdentity`
    // the Qt client skips the memory walk and returns no identity.
    static SessionInfo inspect_session(DWORD pid, const wstring& userDir, bool readIdentity);
};

} // namespace kw
