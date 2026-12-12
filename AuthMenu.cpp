// AuthMenu.cpp - UI menu for the Authenticator feature.
#include "AuthMenu.hpp"
#include <ctime>
#include <cstdint>
#include <exception>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace ui {
namespace {

const char* const kNotLoaded =
    "Your saved authenticator accounts could not be verified. The file may be damaged or may have been "
    "changed, so no accounts were loaded and nothing will be overwritten. Your other data is not affected.";

// Overwrites secret bytes so they do not linger in memory.
void wipe(std::vector<std::uint8_t>& bytes) {
    volatile std::uint8_t* p = bytes.empty() ? nullptr : bytes.data();
    for (std::size_t i = 0; i < bytes.size(); ++i) p[i] = 0;
    bytes.clear();
}

const char* const kSaveFailed =
    "That could not be saved, so nothing was changed. Please try again.";

// Runs an action; if saving fails, tell the user instead of crashing.
void guarded(const std::function<void()>& action) {
    try {
        action();
    } catch (const std::exception&) {
        showMessage(kSaveFailed);
    }
}

// Every action starts here: if the accounts file failed its check, say so and stop.
bool ready(const Authenticator& auth) {
    if (auth.loaded()) return true;
    showMessage(kNotLoaded);
    return false;
}

// Builds the form's submit callback: decode the secret, hand everything to Authenticator, and turn its
// result into a message beside the right field (0 = name, 1 = email, 2 = phone, 3 = secret).
AuthSubmit submitAccount(Authenticator& auth) {
    return [&auth](const std::string& name, const std::string& email, const std::string& phone,
                   const std::string& secretText) -> AuthFormError {
        AuthAccount account;
        account.name = name;
        account.email = email;
        account.phone = phone;
        // A secret that is not valid Base32 stays empty and is reported as BadSecret, after the
        // other fields have been checked.
        if (auto secret = Authenticator::decodeBase32(secretText)) account.secret = std::move(*secret);
        struct Wiper {
            std::vector<std::uint8_t>& bytes;
            ~Wiper() { wipe(bytes); }
        } wiper{account.secret};

        switch (auth.addAccount(account)) {
            case AuthAddResult::Added: return {};
            case AuthAddResult::BadName: return {0, "Enter an account name."};
            case AuthAddResult::DuplicateName: return {0, "An account with this name already exists. Choose a different name."};
            case AuthAddResult::NoContact: return {1, "Enter an email address or a phone number."};
            case AuthAddResult::BadEmail: return {1, "Enter a valid email address."};
            case AuthAddResult::BadPhone: return {2, "Enter a valid phone number."};
            case AuthAddResult::BadSecret: return {3, Authenticator::setupKeyProblem(secretText)};
            case AuthAddResult::Full: return {0, "The authenticator is full. Remove an account first."};
        }
        return {0, "Could not add this account."};
    };
}

void addAccountScreen(Authenticator& auth) {
    if (!ready(auth)) return;
    addAuthenticatorAccountForm(submitAccount(auth));
}

void showCodeScreen(Authenticator& auth, const std::string& name, bool starred) {
    if (!ready(auth)) return;
    guarded([&] {
        showTimedMessage([&](std::time_t now) -> std::string {
            if (!auth.loaded()) return {};
            const auto code = auth.currentCode(name, now);
            if (!code) return "That account could not be found.";

            const int remaining = Authenticator::secondsRemaining(now);
            return "Code for \"" + name + "\":\n\n" + code->substr(0, 3) + " " + code->substr(3) +
                   "\n\nExpires in " + std::to_string(remaining) +
                   (remaining == 1 ? " second." : " seconds.");
        }, starred, [&](bool star) { return auth.setStarred(name, star); });
    });
}

void removeAccountScreen(Authenticator& auth, const std::string& name) {
    if (!ready(auth) || !confirm("Delete \"" + name + "\"? This cannot be undone.")) return;
    guarded([&] {
        if (!auth.removeAccount(name)) showMessage("That account could not be found.");
    });
}

}  // namespace

Menu authMenu(Authenticator& auth) {
    Menu menu("Authenticator");
    Authenticator* a = &auth;
    auto add = [a] { addAccountScreen(*a); };
    menu.addPlus("Add account", add);
    menu.setHomeAccounts([a] {
        Menu::HomeCards home;
        home.available = a->loaded();
        if (!home.available) return home;
        home.hasCards = a->size() != 0;
        for (const auto& account : a->list()) {
            if (!account.starred) continue;
            const auto& contact = account.email.empty() ? account.phone : account.email;
            home.favorites.push_back({account.name + "    " + contact, "",
                [a, name = account.name] { showCodeScreen(*a, name, true); },
                account.name + " " + account.email + " " + account.phone});
        }
        return home;
    }, add, [a](std::size_t from, std::size_t to) {
        guarded([&] { a->moveFavorite(from, to); });
    });
    // Show account labels and contacts, but never the secret.
    menu.enableListSearch();
    menu.setList([a] {
        Menu::List list;
        list.heading = "Saved accounts";
        list.searchEmptyMessage = "No accounts match your search.";
        if (!a->loaded()) {
            list.emptyMessage = "Saved accounts are unavailable.";
            return list;
        }
        list.emptyMessage = "No accounts yet. Choose \"Add account\" to add one.";
        for (const AuthSummary& account : a->list()) {
            std::string detail = account.email;
            if (!account.phone.empty()) detail += (detail.empty() ? "" : "   ·   ") + account.phone;
            list.rows.push_back({account.name, detail,
                                 [a, name = account.name, star = account.starred] {
                                     showCodeScreen(*a, name, star);
                                 }, account.starred,
                                 account.name + " " + account.email + " " + account.phone, {},
                                 [a, name = account.name] { removeAccountScreen(*a, name); }});
        }
        return list;
    });
    return menu;
}

}  // namespace ui
