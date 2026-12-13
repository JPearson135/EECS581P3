// RFC 6238 vectors and basic authenticator validation. Run with: make test-authenticator.
#include "../Totp.hpp"
#include "../Keys.hpp"
#include "../Storage.hpp"
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

int main() {
    char directory[] = "/tmp/digiwallet-authenticator-XXXXXX";
    char* rootName = ::mkdtemp(directory);
    if (!rootName) {
        std::cerr << "Could not create authenticator test directory\n";
        return 1;
    }

    int failures = 0;
    const auto check = [&failures](bool passed, const char* message) {
        if (!passed) {
            ++failures;
            std::cerr << "FAIL: " << message << "\n";
        }
    };

    try {
        {
            storage::SecureFileStore store(fs::path(rootName) / "vault");
            security::KeyManager keys(store, security::crypto::ScryptParams{10, 8, 1});
            keys.createVault("Authenticator-test-password-1!");
            Authenticator auth(keys, store);
            check(auth.load() == AuthLoadResult::Ok, "new authenticator loads");

            AuthAccount account;
            account.name = "RFC 6238";
            account.email = "test@example.com";
            account.secret = security::SecretBytes::fromString("12345678901234567890");
            check(auth.addAccount(account) == AuthAddResult::Added, "RFC test account is accepted");

            check(auth.currentCode("RFC 6238", 59) == std::optional<std::string>("287082"),
                  "RFC 6238 vector at time 59");
            check(auth.currentCode("RFC 6238", 1111111109) == std::optional<std::string>("081804"),
                  "RFC 6238 vector at time 1111111109");
            check(auth.currentCode("RFC 6238", 1234567890) == std::optional<std::string>("005924"),
                  "RFC 6238 vector at time 1234567890");

            check(!Authenticator::validName(" leading"), "leading account-name space is rejected");
            check(!Authenticator::validName("trailing "), "trailing account-name space is rejected");
        }
    } catch (const std::exception& error) {
        ++failures;
        std::cerr << "FAIL: unexpected exception: " << error.what() << "\n";
    }

    fs::remove_all(rootName);
    if (failures != 0) return 1;
    std::cout << "Authenticator tests passed\n";
    return 0;
}
