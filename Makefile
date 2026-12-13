CXX      ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2
DEBUGFLAGS = -std=c++17 -Wall -Wextra -g -O0 -fsanitize=address,undefined

FLTK_CONFIG ?= fltk-config
CURL_CONFIG ?= $(shell command -v curl-config 2>/dev/null || { p="$$(brew --prefix curl 2>/dev/null)"; test -x "$$p/bin/curl-config" && echo "$$p/bin/curl-config"; })
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
ifneq ($(OPENSSL_PREFIX),)
  CPPFLAGS += -I$(OPENSSL_PREFIX)/include
  LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif
# Homebrew can move image libraries when upgrading; use its stable opt paths.
ifeq ($(shell uname -s),Darwin)
  LDFLAGS += -L$(shell brew --prefix libpng 2>/dev/null)/lib -L$(shell brew --prefix jpeg-turbo 2>/dev/null)/lib
endif
LDLIBS += -lcrypto

APP_NAME  = DigiWallet
BUILD_DIR = obj

ifeq ($(OS),Windows_NT)
  PLATFORM = windows
  EXE = .exe
else
  PLATFORM = $(shell uname -s)
endif
TARGET       = $(APP_NAME)$(EXE)
DEBUG_TARGET = $(APP_NAME)_debug$(EXE)

NO_FLTK_GOALS = clean clean-build test-security test-wallet test-passwords test-authenticator test-backup
ifneq ($(filter-out $(NO_FLTK_GOALS),$(if $(MAKECMDGOALS),$(MAKECMDGOALS),all)),)
  ifeq ($(shell command -v $(FLTK_CONFIG) 2>/dev/null),)
    $(error FLTK was not found. Install it first: see "Build and run" in README.md)
  endif
  ifeq ($(strip $(CURL_CONFIG)),)
    $(error libcurl development files were not found. Install libcurl (for Ubuntu/WSL: sudo apt install libcurl4-openssl-dev); see "Dependencies" in README.md)
  endif
  FLTK_CXXFLAGS := $(shell $(FLTK_CONFIG) --cxxflags)
  CURL_CXXFLAGS := $(shell $(CURL_CONFIG) --cflags)
  CURL_LDFLAGS := $(shell $(CURL_CONFIG) --libs)
  CPPFLAGS += $(CURL_CXXFLAGS)
  LDLIBS += $(CURL_LDFLAGS)
  ifeq ($(PLATFORM),windows)
    ifeq ($(STATIC),0)
      FLTK_LDFLAGS := $(shell $(FLTK_CONFIG) --use-images --ldflags) -mwindows
    else
      FLTK_LDFLAGS := $(shell $(FLTK_CONFIG) --ldstaticflags) -static -static-libgcc -static-libstdc++ -mwindows
    endif
  else
    FLTK_LDFLAGS := $(shell $(FLTK_CONFIG) --use-images --ldflags)
  endif
endif

SRCS      = $(wildcard *.cpp)
OBJS      = $(SRCS:%.cpp=$(BUILD_DIR)/%.o)
DEPS      = $(OBJS:.o=.d)
LIB_OBJS  = $(filter-out $(BUILD_DIR)/Main.o,$(OBJS))
PREFIX   ?= $(HOME)/.local

.PHONY: all build run app debug test test-security test-wallet test-passwords test-authenticator test-backup test-all check-deps clean clean-build wipe install

all: build

build: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ $^ $(FLTK_LDFLAGS) $(LDFLAGS) $(LDLIBS)

$(BUILD_DIR)/%.o: %.cpp | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(FLTK_CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

-include $(DEPS)

run: build
	./$(TARGET)

ifeq ($(PLATFORM),Darwin)
app: build
	mkdir -p $(APP_NAME).app/Contents/MacOS
	mkdir -p $(APP_NAME).app/Contents/Resources/Assets
	cp Assets/visa.png Assets/mastercard.png Assets/americanexpress.png Assets/discover.png Assets/star_empty.png Assets/star_full.png Assets/search_gold.png Assets/search_grey.png Assets/add_gld.png Assets/add_grey.png Assets/cross_grey.png Assets/bin_dark.png Assets/bin.png Assets/edit_gold.png Assets/edit_grey.png Assets/lock_gold.png Assets/lock_grey.png $(APP_NAME).app/Contents/Resources/Assets/
	cp Assets/DigiWallet.icns $(APP_NAME).app/Contents/Resources/DigiWallet.icns
	# replace the executable instead of overwriting the running copy
	cp $(TARGET) $(APP_NAME).app/Contents/MacOS/$(APP_NAME).new
	mv -f $(APP_NAME).app/Contents/MacOS/$(APP_NAME).new $(APP_NAME).app/Contents/MacOS/$(APP_NAME)
	printf '%s\n' \
	  '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	  '<plist version="1.0"><dict>' \
	  '<key>CFBundleName</key><string>$(APP_NAME)</string>' \
	  '<key>CFBundleExecutable</key><string>$(APP_NAME)</string>' \
	  '<key>CFBundleIconFile</key><string>DigiWallet.icns</string>' \
	  '<key>CFBundleIdentifier</key><string>com.digiwallet.app</string>' \
	  '<key>CFBundlePackageType</key><string>APPL</string>' \
	  '<key>CFBundleVersion</key><string>1.0</string>' \
	  '<key>NSHighResolutionCapable</key><true/>' \
	  '</dict></plist>' > $(APP_NAME).app/Contents/Info.plist
	# refresh the local signature so macos accepts the rebuilt app
	codesign --force --sign - $(APP_NAME).app
	@echo "Built $(APP_NAME).app: double-click it in Finder."
else
app:
	@echo "'make app' is for macOS only. On this system, 'make' builds $(TARGET)."
endif

debug:
	$(CXX) $(CPPFLAGS) $(DEBUGFLAGS) $(FLTK_CXXFLAGS) -o $(DEBUG_TARGET) $(SRCS) $(FLTK_LDFLAGS) $(LDFLAGS) $(LDLIBS)

ifneq ($(wildcard Tests/test_main.cpp),)
test: $(BUILD_DIR)/test_runner$(EXE)
	./$(BUILD_DIR)/test_runner$(EXE)

$(BUILD_DIR)/test_runner$(EXE): Tests/test_main.cpp $(LIB_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(FLTK_CXXFLAGS) -o $@ Tests/test_main.cpp $(LIB_OBJS) $(FLTK_LDFLAGS) $(LDFLAGS) $(LDLIBS)
else
test:
	@echo "No tests yet: add Tests/test_main.cpp to enable 'make test'."
endif

# ---- Tests that do not need FLTK ----
# test-security: Crypto Service, Secure File Store, Key Manager.
# test-wallet:   Bank Card Wallet (also uses the three above).
# Add --slow to the runner by hand to also check the full-cost scrypt settings:
#   ./obj/test_security --slow
SECURITY_OBJS = $(BUILD_DIR)/Crypto.o $(BUILD_DIR)/Keys.o $(BUILD_DIR)/Storage.o
WALLET_OBJS   = $(SECURITY_OBJS) $(BUILD_DIR)/Wallet.o
PASSWORD_OBJS = $(SECURITY_OBJS) $(BUILD_DIR)/Passwords.o
AUTHENTICATOR_OBJS = $(SECURITY_OBJS) $(BUILD_DIR)/Totp.o
BACKUP_OBJS   = $(SECURITY_OBJS) $(BUILD_DIR)/Backup.o $(BUILD_DIR)/Wallet.o \
                $(BUILD_DIR)/Passwords.o $(BUILD_DIR)/Totp.o

test-security: $(BUILD_DIR)/test_security$(EXE)
	./$(BUILD_DIR)/test_security$(EXE)

$(BUILD_DIR)/test_security$(EXE): Tests/test_security.cpp $(SECURITY_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ Tests/test_security.cpp $(SECURITY_OBJS) $(LDFLAGS) $(LDLIBS)

test-wallet: $(BUILD_DIR)/test_wallet$(EXE)
	./$(BUILD_DIR)/test_wallet$(EXE)

$(BUILD_DIR)/test_wallet$(EXE): Tests/test_wallet.cpp $(WALLET_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ Tests/test_wallet.cpp $(WALLET_OBJS) $(LDFLAGS) $(LDLIBS)

test-passwords: $(BUILD_DIR)/test_passwords$(EXE)
	./$(BUILD_DIR)/test_passwords$(EXE)

$(BUILD_DIR)/test_passwords$(EXE): Tests/test_passwords.cpp $(PASSWORD_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ Tests/test_passwords.cpp $(PASSWORD_OBJS) $(LDFLAGS) $(LDLIBS)

test-authenticator: $(BUILD_DIR)/test_authenticator$(EXE)
	./$(BUILD_DIR)/test_authenticator$(EXE)

$(BUILD_DIR)/test_authenticator$(EXE): Tests/test_authenticator.cpp $(AUTHENTICATOR_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ Tests/test_authenticator.cpp $(AUTHENTICATOR_OBJS) $(LDFLAGS) $(LDLIBS)

test-backup: $(BUILD_DIR)/test_backup$(EXE)
	./$(BUILD_DIR)/test_backup$(EXE)

$(BUILD_DIR)/test_backup$(EXE): Tests/test_backup.cpp $(BACKUP_OBJS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ Tests/test_backup.cpp $(BACKUP_OBJS) $(LDFLAGS) $(LDLIBS)

test-all: test-security test-wallet test-passwords test-authenticator test-backup test

# Prints what this computer has and fails with a clear message if something is missing or too old.
check-deps:
	@echo "Compiler: $$($(CXX) --version | head -n 1)"
	@echo "FLTK:     $$($(FLTK_CONFIG) --version)"
	@echo "libcurl:  $$($(CURL_CONFIG) --version)"
	@printf '#include <curl/curl.h>\nint main(){return 0;}\n' | $(CXX) $(CPPFLAGS) $(CURL_CXXFLAGS) -x c++ -fsyntax-only - 2>/dev/null \
	  && echo "libcurl headers: OK" \
	  || { echo "libcurl headers: NOT FOUND. Install the libcurl development package; see 'Dependencies' in README.md"; exit 1; }
	@printf '#include <openssl/opensslv.h>\n#include <openssl/core_names.h>\nOPENSSL_VERSION_TEXT\n' | $(CXX) $(CPPFLAGS) -E -x c++ - 2>/dev/null | tail -n 1 | sed 's/^/OpenSSL:   /' ; \
	printf '#include <openssl/evp.h>\n#include <openssl/core_names.h>\nint main(){return 0;}\n' | $(CXX) $(CPPFLAGS) -x c++ -fsyntax-only - 2>/dev/null \
	  && echo "OpenSSL 3.x headers: OK" \
	  || { echo "OpenSSL 3.x headers: NOT FOUND (need OpenSSL 3.0 or newer). See 'Dependencies' in README.md"; exit 1; }
	@echo "All required dependencies found."

install: build
	mkdir -p $(PREFIX)/bin $(PREFIX)/share/digiwallet/Assets
	cp $(TARGET) $(PREFIX)/bin/$(TARGET)
	cp Assets/*.png $(PREFIX)/share/digiwallet/Assets/
	@echo "Installed to $(PREFIX)/bin/$(TARGET) with assets in $(PREFIX)/share/digiwallet/Assets"

# The program keeps everything it saves (vault.meta, the encrypted .enc files, .lock) in this
# folder, NOT in the project folder. This is the folder Storage.cpp uses (see defaultDirectory()).
override DATA_DIR := $(HOME)/.digiwallet

# clean-build is retained as an alias for the build-artifact cleanup.
clean-build:
	rm -rf $(BUILD_DIR) $(TARGET) $(DEBUG_TARGET) $(APP_NAME).app

# clean: removes only the compiled files. Your saved vault and data are kept.
clean: clean-build

# wipe: removes the compiled files and ALL SAVED DATA (master password setup, cards, everything).
# The next launch asks for a brand new master password. This cannot be undone.
wipe: clean-build
	@if [ -z "$(HOME)" ] || [ "$(HOME)" = "/" ]; then \
	  echo "HOME is not set safely, so the saved data folder was NOT deleted."; \
	elif [ -d "$(DATA_DIR)" ]; then \
	  rm -rf -- "$(DATA_DIR)" && echo "Deleted all saved data in $(DATA_DIR). Next launch asks for a new master password."; \
	else \
	  echo "No saved data found in $(DATA_DIR)."; \
	fi
