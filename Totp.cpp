// Totp.cpp - Implementation for Totp.hpp: Authenticator feature.
#include "Totp.hpp"
#include "Keys.hpp"
#include <algorithm>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <limits>

namespace {

// The first bytes of the plaintext inside authenticator.enc. Lets us reject a file that
// decrypts fine but is not an account list.
constexpr char kMagic[] = "DWAUTH01";
constexpr char kFavoriteMagic[] = "DWAUTH02";
constexpr std::size_t kMagicSize = sizeof(kMagic) - 1;  // 8, without the trailing zero

// True if the text contains an invisible control character (tab, newline, and so on).
bool hasControlChar(std::string_view text) {
    for (unsigned char c : text)
        if (c < 0x20 || c == 0x7f) return true;
    return false;
}

// Makes one ASCII letter lowercase. Used so "GitHub" and "github" count as the same name.
char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

// Case-insensitive name comparison (used to block duplicate names).
bool sameName(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return true;
}

struct WipeText {
    std::string& value;
    ~WipeText() {
        security::secureWipe(value.data(), value.size());
    }
};

// RFC 6238 / RFC 4226: 6-digit code for a given Unix time (30-second steps).
int generateOtp(const security::SecretBytes& secret, std::time_t now) {
    std::uint64_t counter = static_cast<std::uint64_t>(now) / 30;

    security::Bytes msg(8);
    for (int i = 7; i >= 0; --i) {
        msg[i] = static_cast<unsigned char>(counter & 0xFF);
        counter >>= 8;
    }

    const auto hash = security::crypto::hmacSha1(secret, msg);
    const unsigned char* digest = hash.data();

    const int offset = digest[19] & 0x0F;  // last byte of the 20-byte digest
    const std::uint32_t binCode =
        (static_cast<std::uint32_t>(digest[offset] & 0x7F) << 24) |
        (static_cast<std::uint32_t>(digest[offset + 1]) << 16) |
        (static_cast<std::uint32_t>(digest[offset + 2]) << 8) |
        static_cast<std::uint32_t>(digest[offset + 3]);
    return static_cast<int>(binCode % 1000000);
}

// File-format helper: writes a number as 4 bytes, biggest byte first ("big-endian"), and moves the write pointer forward.
void putU32(unsigned char*& out, std::size_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) *out++ = static_cast<unsigned char>(value >> shift);
}

// File-format helper: copies bytes to the write pointer and moves the pointer forward.
void putBytes(unsigned char*& out, const unsigned char* data, std::size_t size) {
    std::copy(data, data + size, out);
    out += size;
}

// Reads from a buffer without ever going past its end, so a damaged file can never make us
// read past the end of the buffer.
struct Reader {
    const unsigned char* data;
    std::size_t size;
    std::size_t pos = 0;

    bool u32(std::size_t& value) {
        if (size - pos < 4) return false;
        value = 0;
        for (int i = 0; i < 4; ++i) value = (value << 8) | data[pos++];
        return true;
    }
    bool bytes(std::size_t count, const unsigned char*& out) {
        if (size - pos < count) return false;
        out = data + pos;
        pos += count;
        return true;
    }
};

}  // namespace

// ------------------------------------------------------------------ checks

// accept a meaningful account name and a simple address with one at sign
bool Authenticator::validName(std::string_view name) {
    return !name.empty() && name.size() <= kMaxName && !hasControlChar(name) &&
        name.front() != ' ' && name.back() != ' ';
}

bool Authenticator::validEmail(std::string_view email) {
    if (email.empty() || email.size() > kMaxEmail || hasControlChar(email) ||
        email.find(' ') != std::string_view::npos) return false;
    const auto at = email.find('@');
    return at != std::string_view::npos && at > 0 && at + 1 < email.size() &&
        at == email.rfind('@');
}

// new accounts use local ten-digit numbers; legacy normalization remains readable
bool Authenticator::validPhone(std::string_view phone) {
    const auto normalized = normalizePhone(phone);
    return normalized && normalized->size() == 10 &&
        normalized->find_first_not_of("0123456789") == std::string::npos;
}

// Accepts an optional leading '+' and 7-15 digits (the international maximum). Spaces, dashes,
// dots and parentheses are skipped. Returns the cleaned number, or nothing.
std::optional<std::string> Authenticator::normalizePhone(std::string_view text) {
    std::string out;
    std::size_t digits = 0;
    for (char c : text) {
        if (c >= '0' && c <= '9') {
            out += c;
            ++digits;
        } else if (c == '+' && out.empty()) {
            out += c;
        } else if (c == ' ' || c == '-' || c == '.' || c == '(' || c == ')') {
            continue;
        } else {
            return std::nullopt;  // any other character: refuse rather than guess
        }
    }
    if (digits < 7 || digits > 15) return std::nullopt;
    return out;
}

// The shared secret must be between 10 and 64 bytes.
bool Authenticator::validSecret(const security::SecretBytes& secret) {
    return secret.size() >= kMinSecret && secret.size() <= kMaxSecret;
}

// Base32 (RFC 4648) -> bytes. Each character carries 5 bits; whenever 8 bits are collected a byte
// is written. Spaces and dashes (how services often display keys) and trailing '=' are skipped.
std::optional<security::SecretBytes> Authenticator::decodeBase32(std::string_view text) {
    std::size_t chars = 0;
    bool padding = false;
    for (char c : text) {
        if (c == ' ' || c == '-') continue;
        if (c == '=') {
            padding = true;
            continue;
        }
        if (padding || !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '2' && c <= '7')))
            return std::nullopt;
        ++chars;
    }
    if (chars > std::numeric_limits<std::size_t>::max() / 5) return std::nullopt;
    const std::size_t rest = chars % 8;
    if (chars == 0 || rest == 1 || rest == 3 || rest == 6) return std::nullopt;

    security::SecretBytes out(chars * 5 / 8);
    std::uint32_t buffer = 0;
    int bits = 0;
    std::size_t written = 0;
    for (char c : text) {
        if (c == ' ' || c == '-') continue;
        if (c == '=') continue;
        int value;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a';
        else if (c >= '2' && c <= '7') value = c - '2' + 26;
        else return std::nullopt;
        buffer = (buffer << 5) | static_cast<std::uint32_t>(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.data()[written++] = static_cast<unsigned char>((buffer >> bits) & 0xFF);
            buffer &= (1u << bits) - 1;  // keep only the bits not written yet
        }
    }
    security::secureWipe(&buffer, sizeof(buffer));
    return out;
}

AuthOtpAuthImport::AuthOtpAuthImport() = default;
AuthOtpAuthImport::~AuthOtpAuthImport() = default;
AuthOtpAuthImport::AuthOtpAuthImport(AuthOtpAuthImport&&) noexcept = default;
AuthOtpAuthImport& AuthOtpAuthImport::operator=(AuthOtpAuthImport&&) noexcept = default;

std::size_t AuthOtpAuthImport::secretSize() const {
    return secret_.size();
}

security::SecretBytes AuthOtpAuthImport::takeSecret() {
    return std::move(secret_);
}

std::optional<AuthOtpAuthImport> Authenticator::parseOtpAuthUrl(std::string_view url) {
    constexpr std::string_view prefix = "otpauth://totp/";
    if (url.size() > 4096 || url.substr(0, prefix.size()) != prefix ||
        url.find('#') != std::string_view::npos)
        return std::nullopt;

    const std::size_t queryStart = url.find('?');
    if (queryStart == std::string_view::npos || queryStart < prefix.size())
        return std::nullopt;

    const std::string_view encodedLabel = url.substr(prefix.size(), queryStart - prefix.size());
    std::string_view query = url.substr(queryStart + 1);
    if (encodedLabel.empty() || encodedLabel.find('/') != std::string_view::npos || query.empty())
        return std::nullopt;

    const auto decodePart = [](std::string_view input, std::string& output, bool queryValue) {
        const auto hexValue = [](char c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        output.clear();
        output.reserve(input.size());
        for (std::size_t i = 0; i < input.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(input[i]);
            if (c == '%') {
                if (i + 2 >= input.size()) return false;
                const int high = hexValue(input[i + 1]);
                const int low = hexValue(input[i + 2]);
                if (high < 0 || low < 0) return false;
                c = static_cast<unsigned char>((high << 4) | low);
                i += 2;
            } else if (queryValue && c == '+') {
                c = ' ';
            }
            if (c == 0 || c < 0x20 || c == 0x7f) return false;
            output.push_back(static_cast<char>(c));
        }
        return true;
    };

    std::string label;
    if (!decodePart(encodedLabel, label, false)) return std::nullopt;

    std::string secretText;
    WipeText wipeSecret{secretText};
    std::string issuer;
    bool hasSecret = false, hasIssuer = false;
    std::size_t position = 0;
    while (position < query.size()) {
        const std::size_t end = query.find('&', position);
        const std::string_view parameter =
            query.substr(position, end == std::string_view::npos ? query.size() - position
                                                                : end - position);
        if (parameter.empty()) return std::nullopt;
        const std::size_t equals = parameter.find('=');
        if (equals == std::string_view::npos) return std::nullopt;

        std::string key, value;
        WipeText wipeValue{value};
        if (!decodePart(parameter.substr(0, equals), key, true) ||
            !decodePart(parameter.substr(equals + 1), value, true))
            return std::nullopt;

        if (key == "secret") {
            if (hasSecret) return std::nullopt;
            hasSecret = true;
            secretText = std::move(value);
        } else if (key == "issuer") {
            if (hasIssuer) return std::nullopt;
            hasIssuer = true;
            issuer = value;
        } else if (key == "algorithm") {
            std::string algorithm = value;
            for (char& c : algorithm) c = lower(c);
            if (algorithm != "sha1")
                return std::nullopt;
        } else if (key == "digits") {
            if (value != "6") return std::nullopt;
        } else if (key == "period") {
            if (value != "30") return std::nullopt;
        }

        if (end == std::string_view::npos) break;
        position = end + 1;
        if (position == query.size()) return std::nullopt;
    }
    if (!hasSecret || secretText.empty()) return std::nullopt;

    std::string accountLabel = label;
    std::string labelIssuer;
    const std::size_t colon = label.find(':');
    if (colon != std::string::npos) {
        labelIssuer = label.substr(0, colon);
        accountLabel = label.substr(colon + 1);
        if (labelIssuer.empty() || accountLabel.empty()) return std::nullopt;
        if (hasIssuer && issuer != labelIssuer) return std::nullopt;
    } else if (hasIssuer) {
        labelIssuer = issuer;
    }

    auto secret = decodeBase32(secretText);
    if (!secret) return std::nullopt;
    if (!validSecret(*secret)) return std::nullopt;

    AuthOtpAuthImport imported;
    imported.name = labelIssuer.empty() ? std::move(accountLabel)
                                        : labelIssuer + ":" + accountLabel;
    imported.secret_ = std::move(*secret);
    return std::optional<AuthOtpAuthImport>(std::move(imported));
}

// report format errors through the same decoder used when adding accounts
std::string Authenticator::setupKeyProblem(std::string_view text) {
    if (text.substr(0, 10) == "otpauth://") {
        auto imported = parseOtpAuthUrl(text);
        if (!imported) return "Enter a valid TOTP setup URL using SHA1, 6 digits and a 30-second period.";
        return "";
    }
    for (char c : text) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '2' && c <= '7') || c == ' ' || c == '-' || c == '=') continue;
        return "Enter a valid setup key using letters A–Z and digits 2–7.";
    }
    auto decoded = decodeBase32(text);
    if (!decoded) return "Check the setup key’s length.";
    return validSecret(*decoded) ? "" : "Check the setup key’s length.";
}

bool Authenticator::hasName(std::string_view name) const {
    for (const auto& entry : accounts)
        if (sameName(entry.first, name)) return true;
    return false;
}

// Every check except "duplicate" and "full", in a fixed order. Used by addAccount and again when
// loading, so a bad file can never put an invalid account in the authenticator.
AuthAddResult Authenticator::checkFields(const AuthAccount& account, std::string& phoneOut) {
    phoneOut.clear();
    if (!validName(account.name)) return AuthAddResult::BadName;

    // At least one contact is required; any contact that was given must be valid.
    const bool hasEmail = !account.email.empty();
    const bool hasPhone = !account.phone.empty();
    if (!hasEmail && !hasPhone) return AuthAddResult::NoContact;
    if (hasEmail && !validEmail(account.email)) return AuthAddResult::BadEmail;
    if (hasPhone) {
        const auto phone = normalizePhone(account.phone);
        if (!phone) return AuthAddResult::BadPhone;
        phoneOut = *phone;
    }

    if (!validSecret(account.secret)) return AuthAddResult::BadSecret;
    return AuthAddResult::Added;
}

// ------------------------------------------------------------------ file format
//
// The plaintext that gets encrypted (and therefore authenticated) looks like this:
//   "DWAUTH01" | number of accounts (4 bytes) | for each account:
//   name | email | phone | secret      (each one: length in 4 bytes, then the bytes)
// DWAUTH02 appends a count followed by ordered length-prefixed favorite names
// All 4-byte numbers are big-endian.

// Accounts in memory -> one block of bytes (the format described above). This block is what gets encrypted.
security::SecretBytes Authenticator::serialize() const {
    // Work out the exact size first, so the data is written straight into one SecretBytes.
    std::size_t total = kMagicSize + 4;
    for (const auto& entry : accounts) {
        const AuthAccount& a = entry.second;
        total += 16 + a.name.size() + a.email.size() + a.phone.size() + a.secret.size();
    }

    if (!favorites_.empty()) {
        total += 4;
        for (const auto& name : favorites_) total += 4 + name.size();
    }
    security::SecretBytes out(total);
    unsigned char* p = out.data();
    const auto* magic = favorites_.empty() ? kMagic : kFavoriteMagic;
    putBytes(p, reinterpret_cast<const unsigned char*>(magic), kMagicSize);
    putU32(p, accounts.size());
    for (const auto& entry : accounts) {
        const AuthAccount& a = entry.second;
        putU32(p, a.name.size());
        putBytes(p, reinterpret_cast<const unsigned char*>(a.name.data()), a.name.size());
        putU32(p, a.email.size());
        putBytes(p, reinterpret_cast<const unsigned char*>(a.email.data()), a.email.size());
        putU32(p, a.phone.size());
        putBytes(p, reinterpret_cast<const unsigned char*>(a.phone.data()), a.phone.size());
        putU32(p, a.secret.size());
        putBytes(p, a.secret.data(), a.secret.size());
    }
    if (!favorites_.empty()) {
        putU32(p, favorites_.size());
        for (const auto& name : favorites_) {
            putU32(p, name.size());
            putBytes(p, reinterpret_cast<const unsigned char*>(name.data()), name.size());
        }
    }
    return out;
}

// The reverse of serialize(): decrypted bytes -> accounts. Any problem returns nothing for the
// whole file (all or nothing). Every field is checked again, even though the data passed the tamper check.
std::optional<std::map<std::string, AuthAccount>> Authenticator::parse(
    const security::SecretBytes& plain, std::vector<std::string>& favorites) {
    Reader in{plain.data(), plain.size()};
    const unsigned char* magic = nullptr;
    std::size_t count = 0;

    if (!in.bytes(kMagicSize, magic)) return std::nullopt;
    const bool hasFavorites = std::equal(magic, magic + kMagicSize, kFavoriteMagic);
    if ((!hasFavorites && !std::equal(magic, magic + kMagicSize, kMagic)) ||
        !in.u32(count) || count > kMaxAccounts)
        return std::nullopt;

    std::map<std::string, AuthAccount> accounts;
    auto discard = [&accounts] {
        for (auto& entry : accounts) entry.second.secret.wipe();
    };
    for (std::size_t i = 0; i < count; ++i) {
        // Read the four length-prefixed fields of one account (name, email, phone, secret).
        const unsigned char* field[4] = {};
        std::size_t length[4] = {};
        for (int f = 0; f < 4; ++f)
            if (!in.u32(length[f]) || !in.bytes(length[f], field[f])) { discard(); return std::nullopt; }

        AuthAccount account;
        account.name.assign(reinterpret_cast<const char*>(field[0]), length[0]);
        account.email.assign(reinterpret_cast<const char*>(field[1]), length[1]);
        account.phone.assign(reinterpret_cast<const char*>(field[2]), length[2]);
        account.secret = security::SecretBytes(field[3], length[3]);

        // Re-validate exactly like addAccount() would. The stored phone must already be clean.
        std::string phone;
        bool bad = checkFields(account, phone) != AuthAddResult::Added || phone != account.phone;
        // No two accounts may share a name (ignoring capitals).
        for (const auto& other : accounts)
            if (sameName(other.first, account.name)) bad = true;
        if (bad) { account.secret.wipe(); discard(); return std::nullopt; }

        const std::string key = account.name;
        accounts.emplace(key, std::move(account));
    }

    if (hasFavorites) {
        std::size_t size = 0;
        if (!in.u32(size) || size > count) { discard(); return std::nullopt; }
        for (std::size_t i = 0; i < size; ++i) {
            const unsigned char* bytes = nullptr;
            std::size_t length = 0;
            if (!in.u32(length) || length > kMaxName || !in.bytes(length, bytes)) {
                discard();
                return std::nullopt;
            }
            std::string name(reinterpret_cast<const char*>(bytes), length);
            if (!accounts.count(name) || std::find(favorites.begin(), favorites.end(), name) != favorites.end()) {
                discard();
                return std::nullopt;
            }
            favorites.push_back(std::move(name));
        }
    }
    // If there are bytes left over after the last account, this is not a file we wrote. Reject.
    if (in.pos != plain.size()) { discard(); return std::nullopt; }
    return accounts;
}

// ------------------------------------------------------------------ the authenticator

// Remembers the key manager and the file store. Starts empty and unloaded.
Authenticator::Authenticator(security::KeyManager& keys, storage::SecureFileStore& store)
    : keys_(keys), store_(store) {}

Authenticator::~Authenticator() { lock(); }

// Reads authenticator.enc. Ok = loaded (a missing file is fine: no accounts yet). Locked = vault
// not unlocked. Damaged = failed the tamper check or could not be read.
AuthLoadResult Authenticator::load() {
    lock();  // start from nothing, so a failed load never leaves old data around
    if (!keys_.unlocked()) return AuthLoadResult::Locked;
    try {
        const auto file = store_.read(kFileName);
        if (!file) {  // first use: no accounts yet
            loaded_ = true;
            return AuthLoadResult::Ok;
        }
        const auto plain = keys_.decryptFile(kFileName, *file);  // checks the tag first
        if (!plain) return AuthLoadResult::Damaged;
        std::vector<std::string> favorites;
        auto parsed = parse(*plain, favorites);
        if (!parsed) return AuthLoadResult::Damaged;
        accounts = std::move(*parsed);
        favorites_ = std::move(favorites);
        loaded_ = true;
        return AuthLoadResult::Ok;
    } catch (const std::exception&) {
        lock();
        return AuthLoadResult::Damaged;  // unreadable file, bad permissions, and so on
    }
}

// Forgets all accounts, wiping each secret first. Also used at the start of load() so a failed
// load leaves nothing behind.
void Authenticator::lock() {
    for (auto& entry : accounts) entry.second.secret.wipe();
    accounts.clear();
    favorites_.clear();
    loaded_ = false;
}

// The save pipeline: accounts -> bytes (serialize) -> locked file (encryptFile) -> disk (store.write).
void Authenticator::save() const {
    const security::SecretBytes plain = serialize();
    store_.write(kFileName, keys_.encryptFile(kFileName, plain));
}

// ------------------------------------------------------------------ operations

// Checks every field, stores the account and saves. If the save fails the account is removed
// again, so memory and disk never disagree. Nothing is stored unless the result is Added.
AuthAddResult Authenticator::addAccount(const AuthAccount& account) {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    if (!validName(account.name)) return AuthAddResult::BadName;
    if (hasName(account.name)) return AuthAddResult::DuplicateName;
    if (!account.phone.empty() && !validPhone(account.phone)) return AuthAddResult::BadPhone;

    std::string phone;
    const AuthAddResult checked = checkFields(account, phone);
    if (checked != AuthAddResult::Added) return checked;
    if (accounts.size() >= kMaxAccounts) return AuthAddResult::Full;

    // Store a copy that holds the cleaned-up phone number.
    AuthAccount stored;
    stored.name = account.name;
    stored.email = account.email;
    stored.secret = security::SecretBytes(account.secret.data(), account.secret.size());
    stored.phone = phone;
    const auto it = accounts.emplace(account.name, std::move(stored)).first;
    try {
        save();
    } catch (...) {
        it->second.secret.wipe();
        accounts.erase(it);  // the save failed, so the account was not stored: undo
        throw;
    }
    return AuthAddResult::Added;
}

void Authenticator::saveFavorites(std::vector<std::string> order) {
    favorites_.swap(order);
    try { save(); } catch (...) { favorites_.swap(order); throw; }
}

bool Authenticator::setStarred(const std::string& name, bool starred) {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    if (!accounts.count(name)) return false;
    auto order = favorites_;
    auto it = std::find(order.begin(), order.end(), name);
    if ((it != order.end()) == starred) return true;
    if (starred) order.push_back(name);
    else order.erase(it);
    saveFavorites(std::move(order));
    return true;
}

bool Authenticator::moveFavorite(std::size_t from, std::size_t to) {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    if (from >= favorites_.size() || to >= favorites_.size()) return false;
    if (from == to) return true;
    auto order = favorites_;
    order.erase(order.begin() + from);
    order.insert(order.begin() + to, favorites_[from]);
    saveFavorites(std::move(order));
    return true;
}

// only account summaries leave the feature
std::vector<AuthSummary> Authenticator::list() const {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    std::vector<AuthSummary> out;
    for (const auto& name : favorites_) {
        const auto& account = accounts.at(name);
        out.push_back({name, account.email, account.phone, true});
    }
    for (const auto& entry : accounts)
        if (std::find(favorites_.begin(), favorites_.end(), entry.first) == favorites_.end())
            out.push_back({entry.second.name, entry.second.email, entry.second.phone});
    std::sort(out.begin() + favorites_.size(), out.end(), [](const AuthSummary& a, const AuthSummary& b) {
        return std::lexicographical_compare(a.name.begin(), a.name.end(), b.name.begin(), b.name.end(),
                                            [](char x, char y) { return lower(x) < lower(y); });
    });
    return out;
}

// Removes an account and saves. If the save fails the account is put back, secret included.
bool Authenticator::removeAccount(const std::string& name) {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    for (auto it = accounts.begin(); it != accounts.end(); ++it) {
        if (!sameName(it->first, name)) continue;
        auto order = favorites_;
        order.erase(std::remove(order.begin(), order.end(), it->first), order.end());
        auto removed = accounts.extract(it);  // take it out of the map without copying it
        try {
            saveFavorites(std::move(order));
        } catch (...) {
            accounts.insert(std::move(removed));  // the save failed, so the account stays: put it back
            throw;
        }
        removed.mapped().secret.wipe();
        return true;
    }
    return false;
}

// find the account internally so callers never need its secret to request a code
std::optional<std::string> Authenticator::currentCode(std::string_view name, std::time_t now) const {
    if (!loaded_) throw std::runtime_error("Authenticator is not loaded");
    for (const auto& entry : accounts) {
        if (!sameName(entry.first, name)) continue;
        char buffer[8];
        std::snprintf(buffer, sizeof(buffer), "%06d", generateOtp(entry.second.secret, now));
        return std::string(buffer);
    }
    return std::nullopt;
}

int Authenticator::secondsRemaining(std::time_t now) {
    return 30 - static_cast<int>(now % 30);
}
