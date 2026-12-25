# Bulletin

A static encrypted-message archive. Each message is independently encrypted with a passphrase chosen by its author.

## Add a message

1. Use the Encrypter project to create an encrypted JSON payload.
2. Add a file such as `messages/birthday.txt` and paste the complete JSON payload into it.
3. Add `"birthday.txt"` to `messages/index.json`.
4. Commit and push. GitHub Pages will publish the update.

`messages/index.json` is only a list of filenames. It contains no keys, passphrases, hashes of passphrases, or key-to-message mapping.

## Publish with GitHub Pages

For a private source repository with a public Pages website, the account needs a plan that supports Pages from private repositories (such as GitHub Pro). The published site is public.

In repository Settings → Pages, choose deployment from the `main` branch and `/ (root)`.

## Security notes

- The browser performs all decryption using the Web Crypto API.
- Passphrases are not sent to a server or stored in browser storage.
- AES-GCM authentication failure is shown as a decryption error; the app does not fabricate gibberish.
- Filenames are public metadata. Do not put sensitive information in filenames.
- Anyone can download ciphertext and attempt offline passphrase guesses. Use long, unique passphrases.
- GitHub Pages is public hosting, not a confidential storage service. Do not commit plaintext messages or secrets.
