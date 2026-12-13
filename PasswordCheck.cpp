// Password Manager feature: checks password strength and whether it has been breached (Layer 2). Modeled on WalletCheck.cpp.

#include "PasswordCheck.hpp"
#include "Crypto.hpp"      // for security::SecretBytes (adjust to your include path)
#include <algorithm>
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

// Returns 40 uppercase hex characters; the digest buffer wipes itself when released.
std::string sha1Hex(std::string_view in) {
    const auto digest = security::crypto::sha1(in);
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(40);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        out.push_back(hex[digest.data()[i] >> 4]);
        out.push_back(hex[digest.data()[i] & 0x0F]);
    }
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
        case BreachStatus::Found:    return "Found in a known data breach. Don't use this password.";
        case BreachStatus::NotFound: return "Not found in known breaches.";
        case BreachStatus::Unknown:  return "Could not check: no connection or service error.";
    }
    return "";
}

}  // namespace passwords