// Keys.hpp - Key Manager. Uses the master password to unwrap the vault key, then derives a
// separate encryption key for each file. Wipes the vault key from memory on lock.

// Feature modules never see vault keys. They hand plaintext to encryptFile() and get a ready-to-save file back.

// How keys work:
// master password --scrypt (slow, salted) --> wrapping key
// wrapping key    --AEAD--> vault master key (stored wrapped in vault.meta)
// master key      --HKDF   (fast) --> a different key for every file save
// The master key lives only in memory and is wiped by lock()

#pragma once
#include "Crypto.hpp"
#include "Storage.hpp"
#include <optional>
#include <string>
#include <string_view>

namespace security {

class KeyManager {
public:
    // The settings used for real vaults: 128 MiB of memory, about half a second.
    static constexpr crypto::ScryptParams kDefaultParams{17, 8, 1};
    static constexpr const char* kMetaFileName = "vault.meta";

    // "params" is only changed by tests (to run fast). It is used when a vault is created;
    // an existing vault always uses the settings saved in its own vault.meta.
    explicit KeyManager(storage::SecureFileStore& store,
                        crypto::ScryptParams params = kDefaultParams);

    bool vaultExists() const;

    // First run: creates vault.meta from the password. The vault is unlocked afterwards.
    // Throws if a vault already exists (it is never overwritten) or on any failure.
    void createVault(std::string_view password);

    // Returns true only if the password is right. A wrong password, a missing vault.meta
    // and a changed or damaged vault.meta all look the same (false): no details leak.
    bool unlock(std::string_view password);

    // Verifies the current password and atomically re-wraps the vault key with the new one.
    // Returns false if the current password is wrong; throws if the vault is locked or saving fails.
    bool changeMasterPassword(std::string_view currentPassword, std::string_view newPassword);

    // Unlocks against authenticated metadata supplied by a verified backup bundle.
    bool unlockWithMetadata(std::string_view password, const storage::Bytes& metadata);

    // Wipes the master key from memory.
    void lock();
    bool unlocked() const { return !master_.empty(); }

    // Encrypts "plaintext" for the data file called "fileName" and returns the bytes to
    // save. A fresh salt and nonce are used every call, so saving the same data twice
    // gives different bytes. Throws if the vault is locked.
    storage::Bytes encryptFile(const std::string& fileName, const SecretBytes& plaintext) const;

    // Checks the file's authentication tag and returns the data, or nothing at all if the
    // password/key is wrong, the file was changed, copied from another file, or cut short.
    // Never returns partial data. Throws if the vault is locked.
    std::optional<SecretBytes> decryptFile(const std::string& fileName,
                                           const storage::Bytes& fileBytes) const;

private:
    storage::SecureFileStore& store_;
    crypto::ScryptParams params_;
    SecretBytes master_;  // empty while locked
};

}  // namespace security