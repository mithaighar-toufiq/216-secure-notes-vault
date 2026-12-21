# 216 Secure Notes Vault

Project 216 - Cybersecurity (Boss 280 plan, cybersecurity item 16)

Built by MITHAIGHAR TOUFIQ

## What it does

- Create a vault with a master password, then add, edit, search and delete notes while unlocked.
- Real encryption, not obfuscation: PBKDF2 with SHA-256 (150,000 iterations, random 16-byte salt) derives a 256-bit AES key, and notes are encrypted with AES-GCM using a fresh random 12-byte IV on every save.
- localStorage holds only the salt, IV and ciphertext. The master password and the plaintext notes are never stored anywhere.
- A wrong password fails the AES-GCM authentication check and is rejected with a clear error; the stored vault is left untouched, so there is no data loss from a typo.
- Lock button wipes the in-memory key and plaintext and clears the screen.
- Change-password verifies the current password against the stored ciphertext, then re-encrypts everything under a new salt, key and IV.
- Delete-vault removes the encrypted record from the browser (two-step confirm, no undo).
- If WebCrypto is unavailable in the browser context, the page says so plainly instead of pretending to encrypt.

Known-answer check used in testing: encrypting a note and decrypting it with the same derived key returns the exact original text, decrypting with a key derived from a different password is rejected, and the stored record contains no plaintext note text and no password.

## Safety and scope

- For your own system and learning only. Never test other people's systems without written permission.
- Everything runs locally in the browser. Nothing is uploaded, and there are no network calls.
- Forgotten master password means unrecoverable notes. There is no reset, by design. This is a learning project, not a replacement for an audited password manager.

## How to run

Open `index.html` in a browser. It works offline from `file://` with no external assets.

## Files

- `index.html` - page structure
- `style.css` - styling
- `script.js` - PBKDF2 key derivation, AES-GCM encrypt/decrypt, notes CRUD, lock and password change
