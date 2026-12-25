const KDF_ITERATIONS = 600_000;
const listView = document.querySelector("#list-view");
const readerView = document.querySelector("#reader-view");
const listElement = document.querySelector("#message-list");
const listStatus = document.querySelector("#list-status");
const titleElement = document.querySelector("#message-title");
const form = document.querySelector("#decrypt-form");
const passphraseInput = document.querySelector("#passphrase");
const decryptStatus = document.querySelector("#decrypt-status");
const messageContent = document.querySelector("#message-content");
const plaintextElement = document.querySelector("#plaintext");

let selectedFilename = null;

function bytesFromBase64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function deriveAesKey(passphrase, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

function safeFilename(filename) {
  return typeof filename === "string"
    && /^[a-zA-Z0-9][a-zA-Z0-9._-]*\.txt$/.test(filename)
    && !filename.includes("..");
}

async function loadMessageList() {
  try {
    const response = await fetch("./messages/index.json", { cache: "no-store" });
    if (!response.ok) throw new Error("Could not load the message index.");
    const filenames = await response.json();
    if (!Array.isArray(filenames)) throw new Error("The message index has an invalid format.");

    listElement.replaceChildren();
    const validNames = filenames.filter(safeFilename).sort((a, b) => b.localeCompare(a));

    if (validNames.length === 0) {
      listStatus.textContent = "No messages yet. Add encrypted .txt files and list them in messages/index.json.";
      return;
    }

    listStatus.textContent = `${validNames.length} message${validNames.length === 1 ? "" : "s"} available`;

    for (const filename of validNames) {
      const item = document.createElement("li");
      item.className = "message-item";

      const button = document.createElement("button");
      button.type = "button";
      button.className = "message-link";
      button.addEventListener("click", () => openMessage(filename));

      const icon = document.createElement("span");
      icon.className = "file-icon";
      icon.textContent = "📄";

      const meta = document.createElement("span");
      meta.className = "message-meta";

      const name = document.createElement("span");
      name.className = "message-name";
      name.textContent = filename;

      const subtitle = document.createElement("span");
      subtitle.className = "message-subtitle";
      subtitle.textContent = "Encrypted message";

      const arrow = document.createElement("span");
      arrow.className = "chevron";
      arrow.textContent = "›";

      meta.append(name, subtitle);
      button.append(icon, meta, arrow);
      item.append(button);
      listElement.append(item);
    }
  } catch (error) {
    listStatus.textContent = `${error.message} Check that messages/index.json exists.`;
  }
}

function openMessage(filename) {
  selectedFilename = filename;
  titleElement.textContent = filename;
  listView.hidden = true;
  readerView.hidden = false;
  messageContent.hidden = true;
  plaintextElement.textContent = "";
  decryptStatus.textContent = "";
  passphraseInput.value = "";
  passphraseInput.type = "password";
  passphraseInput.focus();
}

document.querySelector("#back-button").addEventListener("click", () => {
  selectedFilename = null;
  passphraseInput.value = "";
  plaintextElement.textContent = "";
  messageContent.hidden = true;
  readerView.hidden = true;
  listView.hidden = false;
});

document.querySelector("#toggle-passphrase").addEventListener("click", event => {
  const showing = passphraseInput.type === "text";
  passphraseInput.type = showing ? "password" : "text";
  event.currentTarget.textContent = showing ? "Show" : "Hide";
  event.currentTarget.setAttribute("aria-label", showing ? "Show passphrase" : "Hide passphrase");
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (!selectedFilename) return;

  const passphrase = passphraseInput.value;
  if (!passphrase) return;

  const submitButton = form.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  submitButton.textContent = "Decrypting…";
  decryptStatus.textContent = "";
  messageContent.hidden = true;
  plaintextElement.textContent = "";

  try {
    const response = await fetch(`./messages/${encodeURIComponent(selectedFilename)}`, { cache: "no-store" });
    if (!response.ok) throw new Error("Could not load this message file.");

    const payload = await response.json();
    if (payload.version !== 1 || payload.cipher !== "AES-256-GCM" ||
        payload.kdf !== "PBKDF2-SHA256") {
      throw new Error("Unsupported or invalid encrypted message format.");
    }
    if (payload.iterations !== KDF_ITERATIONS) {
      throw new Error("This message uses an unsupported key-derivation setting.");
    }

    const salt = bytesFromBase64(payload.salt);
    const iv = bytesFromBase64(payload.iv);
    const ciphertext = bytesFromBase64(payload.ciphertext);

    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
      throw new Error("The encrypted message file appears to be malformed.");
    }

    const key = await deriveAesKey(passphrase, salt, payload.iterations);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const message = new TextDecoder("utf-8", { fatal: true }).decode(decrypted);

    plaintextElement.textContent = message;
    messageContent.hidden = false;
    decryptStatus.textContent = "Message decrypted successfully.";
  } catch (error) {
    // AES-GCM authentication fails for a wrong passphrase or modified ciphertext.
    decryptStatus.textContent = error.name === "OperationError" || error instanceof TypeError
      ? "Unable to decrypt. The passphrase may be incorrect, or the file may have been modified."
      : error.message;
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Unlock message";
  }
});

loadMessageList();
