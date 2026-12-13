// Vault.cpp - master password rules and the login gate.
#include "Vault.hpp"
#include "Ui.hpp"
#include <exception>
#include <string>

namespace security {
namespace {
// Clear sensitive string data when it leaves scope.
struct Secret {
    std::string value;
    ~Secret() { secureWipe(value.data(), value.size()); }
};
}
bool validMasterPassword(const std::string& password) {
    bool upper = false, lower = false, special = false;
    std::size_t characters = 0;
    for (unsigned char c : password) {
        // reject spaces and other ascii whitespace in new passwords
        if (c == ' ' || (c >= 9 && c <= 13)) return false;
        // Count UTF-8 characters rather than their individual bytes.
        if ((c & 0xC0) != 0x80) ++characters;
        upper |= c >= 'A' && c <= 'Z';
        lower |= c >= 'a' && c <= 'z';
        // require a symbol in addition to uppercase and lowercase letters
        special |= c < 128 && !((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));
    }
    // keep the size limit enforced even though it is not listed in the checklist
    return characters >= 16 && password.size() <= 1024 && upper && lower && special;
}

namespace {
// Shared explanation shown whenever the user must create a compliant password.
const char* const kRules =
    "Use at least 16 characters, including 1 uppercase letter, 1 lowercase letter, "
    "and 1 symbol. Spaces are not allowed.";

// combine welcome, password rules, and confirmation in one setup screen
bool createFlow(KeyManager& keys) {
    return ui::createPasswordScreen(kRules, [&](const std::string& password,
                                               const std::string& confirmation) -> std::string {
        if (!validMasterPassword(password)) return kRules;
        if (password != confirmation) return "The passwords do not match. Please try again.";
        keys.createVault(password);
        return "";
    });
}

// use the full login screen for returning users and after locking
bool unlockFlow(KeyManager& keys) {
    return ui::unlockScreen([&](const std::string& password) { return keys.unlock(password); });
}

}

bool changeMasterPassword(KeyManager& keys) {
    return ui::changeMasterPasswordScreen(kRules,
        [&](const std::string& current, const std::string& replacement,
            const std::string& confirmation) -> std::string {
            if (!validMasterPassword(replacement)) return kRules;
            if (replacement != confirmation) return "The new passwords do not match.";
            if (replacement == current)
                return "Choose a new master password different from the current one.";
            try {
                if (!keys.changeMasterPassword(current, replacement))
                    return "The current master password is incorrect.";
            } catch (const std::exception&) {
                return "Could not change the master password. Check storage availability and try again.";
            }
            return "";
        });
}

bool unlockVault(KeyManager& keys) {
    try {
        // An existing vault means this is an unlock; otherwise begin first-run setup.
        if (keys.vaultExists()) return unlockFlow(keys);
        return createFlow(keys);
    } catch (const std::exception&) {
        // Do not continue into the wallet if password verification cannot be completed.
        ui::showMessage("The master password could not be checked. Please restart DigiWallet.");
        return false;
    }
}
}
