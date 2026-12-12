// Password Manager feature: checks password strength and whether it has been breached (Layer 2). Modeled on WalletCheck.cpp.

#include "PasswordCheck.hpp"
#include "Crypto.hpp"      // for security::SecretBytes (adjust to your include path)
#include <algorithm>
#include <cstdint>
#include <curl/curl.h>
#include <mutex>

namespace passwords {
namespace {

// ---------- strength ----------
bool isCommon(std::string_view pw) {
    static const char* kCommon[] = {"password", "123456", "12345678", "qwerty", "letmein", "admin", "welcome"};
    for (std::string_view common : kCommon) {
        if (pw.size() != common.size()) continue;
        if (std::equal(pw.begin(), pw.end(), common.begin(), [](char c, char expected) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            return c == expected;
        })) return true;
    }
    return false;
}

// ---------- SHA-1 (HIBP needs it) ----------
std::uint32_t rol(std::uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

// Returns 40 uppercase hex characters. The padded copy of the password lives in a
// SecretBytes, so it wipes itself.
std::string sha1Hex(std::string_view in) {
    const std::size_t padded = ((in.size() + 9 + 63) / 64) * 64;
    security::SecretBytes msg(padded);
    unsigned char* m = msg.data();
    std::fill(m, m + padded, 0);
    std::copy(in.begin(), in.end(), m);
    m[in.size()] = 0x80;
    const std::uint64_t bits = static_cast<std::uint64_t>(in.size()) * 8;
    for (int i = 0; i < 8; ++i) m[padded - 1 - i] = static_cast<unsigned char>(bits >> (8 * i));

    std::uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    for (std::size_t off = 0; off < padded; off += 64) {
        std::uint32_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = (std::uint32_t(m[off + 4 * i]) << 24) | (std::uint32_t(m[off + 4 * i + 1]) << 16) |
                   (std::uint32_t(m[off + 4 * i + 2]) << 8) | std::uint32_t(m[off + 4 * i + 3]);
        for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            std::uint32_t f, k;
            if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
            std::uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (std::uint32_t word : h)
        for (int shift = 28; shift >= 0; shift -= 4) out.push_back(hex[(word >> shift) & 0xF]);
    return out;
}

std::size_t writeCb(char* data, std::size_t size, std::size_t n, void* user) {
    static_cast<std::string*>(user)->append(data, size * n);
    return size * n;
}

}  // namespace

// ------------------------------------------------------------------ strength
Strength checkStrength(std::string_view pw) {
    if (pw.empty() || isCommon(pw)) return Strength::VeryWeak;

    bool up = false, lo = false, di = false, sy = false;
    bool seen[256] = {};
    std::size_t distinct = 0;
    for (unsigned char c : pw) {
        if (c >= 'A' && c <= 'Z') up = true;
        else if (c >= 'a' && c <= 'z') lo = true;
        else if (c >= '0' && c <= '9') di = true;
        else sy = true;
        if (!seen[c]) { seen[c] = true; ++distinct; }
    }
    const int classes = up + lo + di + sy;

    int score = 0;
    if (pw.size() >= 8)  ++score;
    if (pw.size() >= 12) ++score;
    if (pw.size() >= 16) ++score;
    if (classes >= 3) ++score;
    if (classes == 4) ++score;
    if (distinct * 2 < pw.size()) score -= 2;     // mostly repeated characters

    if (score <= 1) return Strength::VeryWeak;
    if (score == 2) return Strength::Weak;
    if (score <= 4) return Strength::Fair;
    return Strength::Strong;
}

const char* strengthLabel(Strength s) {
    switch (s) {
        case Strength::VeryWeak: return "Very weak";
        case Strength::Weak:     return "Weak";
        case Strength::Fair:     return "Fair";
        case Strength::Strong:   return "Strong";
    }
    return "";
}

// ------------------------------------------------------------------ breach check
BreachStatus checkBreached(std::string_view password) {
    if (password.empty()) return BreachStatus::Unknown;

    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });

    const std::string hash = sha1Hex(password);
    const std::string prefix = hash.substr(0, 5);
    const std::string suffix = hash.substr(5);        // 35 characters, never sent

    CURL* curl = curl_easy_init();
    if (!curl) return BreachStatus::Unknown;

    std::string body;
    const std::string url = "https://api.pwnedpasswords.com/range/" + prefix;
    curl_slist* headers = curl_slist_append(nullptr, "Add-Padding: true");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "DigiWallet-EECS581");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);

    const CURLcode rc = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK || status != 200) return BreachStatus::Unknown;

    // Each line is "35-char-suffix:count". Padding lines have count 0 and don't count.
    std::size_t pos = 0;
    while (pos < body.size()) {
        std::size_t end = body.find('\n', pos);
        if (end == std::string::npos) end = body.size();
        std::string_view line(body.data() + pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.size() > 36 && line[35] == ':' && line.substr(0, 35) == std::string_view(suffix) &&
            line.substr(36) != "0")
            return BreachStatus::Found;
        pos = end + 1;
    }
    return BreachStatus::NotFound;
}

std::string breachIndicator(BreachStatus s) {
    switch (s) {
        case BreachStatus::Found:    return "\033[31m\xE2\x97\x8F\033[0m  Found in a known data breach. Don't use this one.";
        case BreachStatus::NotFound: return "\033[32m\xE2\x97\x8F\033[0m  Not found in known breaches.";
        case BreachStatus::Unknown:  return "\033[33m\xE2\x97\x8F\033[0m  Couldn't check (no connection or service error).";
    }
    return "";
}

}  // namespace passwords