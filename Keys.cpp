// Keys.cpp - Implementation for Keys.hpp: Key Manager.

// The ONLY place where the KDF and AEAD are used together. Never saves a password or plaintext vault key.

// password --scrypt (slow, value salt) --> wrapping key
// wrapping key --AEAD--> vault master key (once per unlock)
// master key --HKDF (fast, + file salt) --> file key (new on every save)
// file key --AES-256-GCM (+ fresh nonce) --> encrypted file

// Two jobs:
// 1. Login: create/check vault.meta (createVault, unlock)
// 2. Files: lock/unlock data for features (encryptFile, decryptFile)


#include "Keys.hpp"
#include <algorithm>
#include <cstdint>
#include <sstream>
#include <stdexcept>

namespace security {
namespace {


// v1 metadata stored a password-derived master key check. v2 wraps a random vault key
// with the password-derived key so password changes only need one atomic metadata write.
constexpr const char* kMetaMagicV1 = "DigiWallet-vault-v1";
constexpr const char* kMetaMagicV2 = "DigiWallet-vault-v2";
constexpr const char* kKdfName = "scrypt";
constexpr const char* kKeyCheckLabel = "DigiWallet/keycheck/v1";
constexpr const char* kKeyCheckText = "DigiWallet-keycheck-v1";
constexpr const char* kFileLabel = "DigiWallet/file/v1/";

// Every data file starts with these 4 letters (DWF1 represents DigiWallet File, version 1), so we can tell what the file is
constexpr unsigned char kFileMagic[4] = {'D', 'W', 'F', '1'};
constexpr std::size_t kFileHeaderSize = sizeof(kFileMagic) + crypto::kSaltSize;

// Biggest scrypt memory we accept from a vault.meta (a changed file cannot make us
// allocate gigabytes). Real vaults use 128 MiB.
constexpr std::uint64_t kMaxScryptMemory = 256ull * 1024 * 1024; // Safety cap. vault.meta is just a text file anyone could edit, this stops an altered file asking scrypt for gigabytes of memory


// Bytes -> readable hex text (ex. 0xAB becomes "ab"), so vault.meta can be a plain text file.
std::string toHex(const Bytes& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char b : bytes) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}


// Hex text -> bytes. Strict: only lowercase 0-9a-f, even length. Anything odd returns false instead of guessing.
bool fromHex(const std::string& text, Bytes& out) {
    if (text.empty() || text.size() % 2 != 0) return false;
    out.clear();
    for (std::size_t i = 0; i < text.size(); i += 2) {
        int value = 0;
        for (int j = 0; j < 2; ++j) {
            const char c = text[i + j];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else return false;
            value = value * 16 + d;
        }
        out.push_back(static_cast<unsigned char>(value));
    }
    return true;
}

// Text to a byte list (the AAD and the stored text need bytes)
Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// The first four lines are authenticated as AAD, so edits to the KDF settings are rejected.
std::string metaHeader(const char* magic, const crypto::ScryptParams& p, const Bytes& salt) {
    return std::string(magic) + "\n" + kKdfName + "\n" + std::to_string(p.log2N) + " " +
           std::to_string(p.r) + " " + std::to_string(p.p) + "\n" + toHex(salt) + "\n";
}

// A key made only for the password check, cut from the master key with its own label
SecretBytes keyCheckKey(const SecretBytes& master, const Bytes& vaultSalt) {
    return crypto::hkdfSha256(master, vaultSalt, kKeyCheckLabel, crypto::kKeySize);
}

// What goes into the encryption as extra authenticated data for a data file: the file
// type, the salt, and the file's name. Copying passwords.enc over cards.enc fails.
// AAD for a data file = "DFW!" + file salt + file NAME. It isn't hidden but it's sealed in, so copying passwords.enc over cards.enc fails the check even with the right password.
Bytes fileAad(const Bytes& salt, const std::string& fileName) {
    Bytes aad(kFileMagic, kFileMagic + sizeof(kFileMagic));
    aad.insert(aad.end(), salt.begin(), salt.end());
    aad.insert(aad.end(), fileName.begin(), fileName.end());
    return aad;
}

// The per-file key: HKDF(master key, file salt, label + file name)
SecretBytes fileKey(const SecretBytes& master, const Bytes& fileSalt, const std::string& fileName) {
    return crypto::hkdfSha256(master, fileSalt, std::string(kFileLabel) + fileName,
                              crypto::kKeySize);
}



} // end of namespace

// Starts locked: master_ is empty until createVault() or unlock() succeeds.
KeyManager::KeyManager(storage::SecureFileStore& store, crypto::ScryptParams params)
    : store_(store), params_(params) {}

// Does vault.meta exist? The login screen uses this to choose "create" or "unlock"
bool KeyManager::vaultExists() const { return store_.exists(kMetaFileName); }



// First-run vault key is random and remains independent of the password. The password-derived
// wrapping key protects it in vault.meta, allowing a password change with one atomic file write.
void KeyManager::createVault(std::string_view password) {
    // Refuse empty passwords, and refuse to overwrite an existing vault
    if (password.empty()) throw std::runtime_error("Empty password");
    if (store_.exists(kMetaFileName)) throw std::runtime_error("Vault already exists");

    // Derive a wrapping key and generate a separate random key for vault data.
    const Bytes salt = crypto::randomBytes(crypto::kSaltSize);
    const SecretBytes wrappingKey = crypto::scrypt(password, salt, params_);
    SecretBytes master = crypto::randomSecretBytes(crypto::kKeySize);
    const std::string header = metaHeader(kMetaMagicV2, params_, salt);
    const Bytes sealed = crypto::seal(wrappingKey, master, toBytes(header));
    const std::string text = header + toHex(sealed) + "\n";

    // writeNew never replaces an existing file.
    if (!store_.writeNew(kMetaFileName, toBytes(text)))
        throw std::runtime_error("Vault already exists");

    // Only now keep the master key in memory, the vault is unlocked after creation so the user doesn't log in twice
    master_ = std::move(master);
}


// Login accepts both legacy v1 key checks and v2 wrapped vault keys.
bool KeyManager::unlock(std::string_view password) {
    lock();
    try {
        if (password.empty()) return false;
        const auto metadata = store_.read(kMetaFileName);
        return metadata && unlockWithMetadata(password, *metadata);
    } catch (const std::exception&) {
        lock();
        return false;
    }
}

bool KeyManager::unlockWithMetadata(std::string_view password, const storage::Bytes& metadata) {
    lock();
    try {
        if (password.empty() || metadata.size() > 4096) return false;
        std::istringstream in(std::string(metadata.begin(), metadata.end()));
        std::string magic, kdf, costs, saltHex, checkHex, extra;
        if (!std::getline(in, magic) || !std::getline(in, kdf) || !std::getline(in, costs) ||
            !std::getline(in, saltHex) || !std::getline(in, checkHex) ||
            std::getline(in, extra))
            return false;
        if ((magic != kMetaMagicV1 && magic != kMetaMagicV2) || kdf != kKdfName) return false;

        // Read the scrypt settings from the file (not from our defaults), so old vaults keep working if defaults change later. Then range-check them.
        crypto::ScryptParams p{};
        std::istringstream costStream(costs);
        std::string leftover;
        if (!(costStream >> p.log2N >> p.r >> p.p) || (costStream >> leftover)) return false;
        // Reject certain settings (too big, zero) and anything over the 256 MiB memory cap.
        if (p.log2N < 1 || p.log2N > 30 || p.r < 1 || p.r > 32 || p.p < 1 || p.p > 16) return false;
        if (128ull * p.r * (1ull << p.log2N) > kMaxScryptMemory) return false;

        // Turn the two hex lines back into bytes
        Bytes salt, sealed;
        if (!fromHex(saltHex, salt) || salt.size() != crypto::kSaltSize ||
            !fromHex(checkHex, sealed))
            return false;

        // The slow step, using what the user typed plus the saved salt.
        SecretBytes passwordKey = crypto::scrypt(password, salt, p);
        // Authenticate the lines exactly as they are stored, not a rebuilt copy, so even a
        // harmless-looking edit (an extra space) is caught.
        const std::string rawHeader = magic + "\n" + kdf + "\n" + costs + "\n" + saltHex + "\n";

        auto decrypted = magic == kMetaMagicV1
            ? crypto::open(keyCheckKey(passwordKey, salt), sealed, toBytes(rawHeader))
            : crypto::open(passwordKey, sealed, toBytes(rawHeader));
        if (!decrypted) return false;
        if (magic == kMetaMagicV1) {
            if (decrypted->view() != kKeyCheckText) return false;
            master_ = std::move(passwordKey);
        } else {
            if (decrypted->size() != crypto::kKeySize) return false;
            master_ = std::move(*decrypted);
        }
        params_ = p;
        return true;

    } catch (const std::exception&) {
        lock();
        return false;
    }
}

bool KeyManager::changeMasterPassword(std::string_view currentPassword,
                                      std::string_view newPassword) {
    if (!unlocked()) throw std::runtime_error("Vault is locked");
    if (newPassword.empty()) throw std::runtime_error("Empty password");

    const auto metadata = store_.read(kMetaFileName);
    if (!metadata) throw std::runtime_error("Vault metadata is missing");
    KeyManager verified(store_, params_);
    if (!verified.unlockWithMetadata(currentPassword, *metadata)) return false;
    if (!crypto::constantTimeEqual(master_, verified.master_))
        throw std::runtime_error("Vault key does not match the unlocked session");

    const Bytes salt = crypto::randomBytes(crypto::kSaltSize);
    const SecretBytes wrappingKey = crypto::scrypt(newPassword, salt, verified.params_);
    const std::string header = metaHeader(kMetaMagicV2, verified.params_, salt);
    const Bytes sealed = crypto::seal(wrappingKey, verified.master_, toBytes(header));
    const std::string text = header + toHex(sealed) + "\n";
    store_.write(kMetaFileName, toBytes(text));
    params_ = verified.params_;
    return true;
}

// Wipes the master key from memory, after this nothing can be encrypted or decrypted until the next unlock
void KeyManager::lock() { master_.wipe(); }



// SAVE SIDE. The wallet gives us plain bytes and a file name, we return the bytes to write to the disk.
// fresh salt -> HKDF -> file key -> AES-GCM seal (fresh nonce, AAD = "DFW1" + salt + name)
// Result: "DFW1" | salt (16) | nonce (12) | scrambled data | tag (16)
Bytes KeyManager::encryptFile(const std::string& fileName, const SecretBytes& plaintext) const {
    // Refuse if locked, no master key means no way to make a file key
    if (!unlocked()) throw std::runtime_error("Vault is locked");

    // a NEW salt on every save means a new file key on every save (never reused)
    const Bytes salt = crypto::randomBytes(crypto::kSaltSize);
    const SecretBytes key = fileKey(master_, salt, fileName);
    const Bytes sealed = crypto::seal(key, plaintext, fileAad(salt, fileName));

    // Glue the parts together in the exact order the file format promises
    Bytes out(kFileMagic, kFileMagic + sizeof(kFileMagic));
    out.insert(out.end(), salt.begin(), salt.end());
    out.insert(out.end(), sealed.begin(), sealed.end());
    return out;
}


// LOAD SIDE. The mirror image of encryptFile: read the salt from the file, rebuild the SAME file key, open the AEAD. Return the plain bytes or "nothing" if the key, the file, or its name is wrong.
// Nothing needs to be stored about the key: it's recreated from the master key + salt + name.
std::optional<SecretBytes> KeyManager::decryptFile(const std::string& fileName,
                                                   const Bytes& fileBytes) const {
    if (!unlocked()) throw std::runtime_error("Vault is locked");

    // Too short to even hold header + nonce + tag? Reject. Wrong first 4 letters? Reject.
    if (fileBytes.size() < kFileHeaderSize + crypto::kNonceSize + crypto::kTagSize)
        return std::nullopt;
    if (!std::equal(kFileMagic, kFileMagic + sizeof(kFileMagic), fileBytes.begin()))
        return std::nullopt;


    // Cut out the file salt (right after "DFW1") and treat everything after it as the sealed part
    const Bytes salt(fileBytes.begin() + sizeof(kFileMagic), fileBytes.begin() + kFileHeaderSize);
    const Bytes sealed(fileBytes.begin() + kFileHeaderSize, fileBytes.end());
    try {
        // Same recipe as when saving, so the same key comes out. Then open() checks the tag
        const SecretBytes key = fileKey(master_, salt, fileName);
        return crypto::open(key, sealed, fileAad(salt, fileName));
    } catch (const std::exception&) {
        return std::nullopt;
    }
}





} // end of namespace security
