// Main.cpp - starts DigiWallet: opens the private data folder, unlocks the vault, shows the menus.
#include <FL/Fl.H>
#include <FL/Fl_File_Chooser.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Window.H>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include "AuthMenu.hpp"
#include "Backup.hpp"
#include "Keys.hpp"
#include "PasswordMenu.hpp"
#include "Storage.hpp"
#include "Ui.hpp"
#include "Vault.hpp"
#include "Wallet.hpp"
#include "WalletMenu.hpp"

namespace {

constexpr int kIdleSeconds = 300;

struct SensitiveText {
    std::string value;
    ~SensitiveText() {
        security::secureWipe(value.data(), value.size());
    }
};

void setChooserInputColors(Fl_Group& group) {
    for (int i = 0; i < group.children(); ++i) {
        Fl_Widget* child = group.child(i);
        if (auto* input = dynamic_cast<Fl_Input*>(child)) {
            input->color(FL_WHITE);
            input->textcolor(FL_BLACK);
            input->cursor_color(FL_BLACK);
        }
        if (auto* nested = dynamic_cast<Fl_Group*>(child)) setChooserInputColors(*nested);
    }
}

std::optional<std::string> chooseBackupPath(int type, const char* title,
                                            const std::string& suggested = "") {
    const auto home = storage::SecureFileStore::defaultDirectory().parent_path();
    const std::string homeDirectory = home.string();
    Fl_File_Chooser chooser(homeDirectory.c_str(), "DigiWallet backup (*.dwbak)\t*.dwbak",
                            type, title);
    chooser.color(FL_WHITE);
    chooser.textcolor(FL_BLACK);
    chooser.preview(0);
    if (!suggested.empty()) chooser.value(suggested.c_str());
    if (type == Fl_File_Chooser::CREATE) chooser.ok_label("Save");
    chooser.show();
    for (Fl_Window* window = Fl::first_window(); window; window = Fl::next_window(window)) {
        if (window->label() && std::string(window->label()) == title) {
            setChooserInputColors(*window);
            window->redraw();
            break;
        }
    }
    while (chooser.shown()) Fl::wait();
    const char* selected = chooser.value();
    if (!selected) return std::nullopt;
    return std::string(selected);
}

void requestLock(bool& lockRequested) {
    lockRequested = true;
    for (Fl_Window* w = Fl::first_window(); w; w = Fl::first_window()) w->hide();
}

// Security menu: "Lock now" closes the window; main() then asks for the master password again.
ui::Menu securityMenu(security::KeyManager& keys, bool& lockRequested) {
    ui::Menu menu("Security");
    menu.add("Change master password", [&keys] {
        if (security::changeMasterPassword(keys))
            ui::showMessage("Master password changed.");
    });
    menu.addBottomIconAction("Lock now", [&lockRequested] {
        requestLock(lockRequested);
    });
    return menu;
}

ui::Menu backupMenu(backup::BackupService& backups, wallet::CardWallet& cards,
                     passwords::PasswordManager& passwordEntries, Authenticator& auth) {
    ui::Menu menu("Backup");
    menu.add("Create backup", [&backups] {
        const auto suggested =
            (storage::SecureFileStore::defaultDirectory().parent_path() / "backup.dwbak").string();
        const auto destination = chooseBackupPath(Fl_File_Chooser::CREATE,
                                                 "Save DigiWallet backup", suggested);
        if (!destination) return;
        switch (backups.create(*destination)) {
            case backup::CreateResult::Ok:
                ui::showMessage("Backup created.");
                break;
            case backup::CreateResult::Locked:
                ui::showMessage("Unlock the vault before creating a backup.");
                break;
            case backup::CreateResult::WriteFailed:
                ui::showMessage("The backup could not be written. Check the destination and try again.");
                break;
        }
    });
    menu.add("Restore backup", [&backups, &cards, &passwordEntries, &auth] {
        const auto source = chooseBackupPath(Fl_File_Chooser::SINGLE,
                                             "Open DigiWallet backup");
        if (!source) return;
        if (!ui::confirm("Restore this backup and replace the current vault files?")) return;
        SensitiveText password;
        if (!ui::askHidden("Master password used when this backup was created:",
                           password.value, true))
            return;
        switch (backups.restore(*source, password.value)) {
            case backup::RestoreResult::Ok: {
                const auto cardsResult = cards.load();
                const auto passwordsResult = passwordEntries.load();
                const auto authResult = auth.load();
                if (cardsResult == wallet::LoadResult::Ok &&
                    passwordsResult == passwords::LoadResult::Ok &&
                    authResult == AuthLoadResult::Ok)
                    ui::showMessage("Backup restored.");
                else {
                    std::string message = "Backup restored, but some restored data could not be loaded:";
                    if (cardsResult != wallet::LoadResult::Ok) message += "\n- Cards";
                    if (passwordsResult != passwords::LoadResult::Ok) message += "\n- Passwords";
                    if (authResult != AuthLoadResult::Ok) message += "\n- Authenticator";
                    ui::showMessage(message);
                }
                break;
            }
            case backup::RestoreResult::Locked:
                ui::showMessage("Unlock the vault before restoring a backup.");
                break;
            case backup::RestoreResult::NotABackup:
                ui::showMessage("That file is not a DigiWallet backup.");
                break;
            case backup::RestoreResult::Damaged:
                ui::showMessage("The password was incorrect or the backup failed its integrity check. No vault files were changed.");
                break;
            case backup::RestoreResult::WriteFailed:
                ui::showMessage("The backup could not be read or restored. Check the vault files and try again.");
                break;
        }
    });
    return menu;
}

}  // namespace

int main() {
    ui::init();
    try {
        // The store is created first so the data folder is made private (0700) from the start.
        storage::SecureFileStore store(storage::SecureFileStore::defaultDirectory());
        if (!store.tryLock()) {
            ui::showMessage("DigiWallet is already open in another window. Close it first, "
                            "otherwise the two copies could overwrite each other's changes.");
            return 0;
        }
        security::KeyManager keys(store);
        wallet::CardWallet cards(keys, store);
        passwords::PasswordManager passwordEntries(keys, store);
        Authenticator auth(keys, store);
        backup::BackupService backups(keys, store);

        while (true) {
            if (!security::unlockVault(keys)) return 0;  // user cancelled or ran out of attempts
            cards.load();  // a damaged cards file is reported inside the Wallet screens
            passwordEntries.load();
            auth.load();

            bool lockRequested = false;
            ui::Menu root("DigiWallet", "Exit");
            // wire home to the unlocked wallet and its existing card actions
            ui::configureWalletHome(root, cards);
            ui::configurePasswordHome(root, passwordEntries);
            root.addSubmenu("Passwords", ui::passwordMenu(passwordEntries));
            root.addSubmenu("Authenticator", ui::authMenu(auth));
            root.addSubmenu("Wallet", ui::walletMenu(cards));
            root.addSubmenu("Backup", backupMenu(backups, cards, passwordEntries, auth));
            root.addSubmenu("Security", securityMenu(keys, lockRequested));
            ui::setIdleLock(kIdleSeconds, [&lockRequested] { requestLock(lockRequested); });
            root.run();
            ui::clearIdleLock();

            // Window closed: forget the key and every card number before anything else happens.
            cards.lock();
            passwordEntries.lock();
            auth.lock();
            keys.lock();
            if (!lockRequested) return 0;  // normal Exit
        }
    } catch (const std::exception& e) {
        std::cerr << "DigiWallet error: " << e.what() << "\n";
        ui::showMessage(std::string("DigiWallet could not continue because of an error.\n\n") +
                        e.what());
        return 1;
    }
}
