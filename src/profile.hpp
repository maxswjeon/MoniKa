// profile.hpp - locate the signed-in KakaoTalk profile directory.
#pragma once
#include "common.hpp"

namespace kw {

// Find <localAppData>\Kakao\{Talk,KakaoTalk}\users\<40hex> with the most recent
// chat_data file or keystore.bin write (Qt client 26.x moved data to Kakao\Talk and
// has no keystore.bin). Returns an empty string when none qualifies.
wstring discover_user_dir(const wstring& localAppData);

// The trailing 40-hex directory name of a profile path.
string profile_id_from_dir(const wstring& userDir);

} // namespace kw
