# DigiWallet project instructions

Apply Team_Guide_Layers.pdf to every change. Check the affected layers and secret handling before editing and again when reviewing the diff.

- Keep screens and menus in Layer 1. Limit shared UI changes to what the feature needs. Pull before editing shared Main.cpp and keep the integration small.
- Keep feature rules and data in Layer 2. Follow Wallet.cpp for load, save, and lock. Load after login and clear feature data on lock.
- Leave Keys, Crypto, Vault, and Storage unchanged. If a helper fails or needs changes, flag it for team discussion on Discord with the call, expected behavior, error, and relevant code. Never include secrets.
- Keep secrets in security::SecretBytes. Avoid plaintext std::string copies and never log secrets. Use the provided key manager and secure file store. Do not call OpenSSL directly or perform direct file operations in feature or UI code.
- Use one safe filename per feature. Stop on decryption failure and never overwrite damaged data. Save changes immediately and roll them back on failure.
- Run make test-all before pushing and report any failures.
