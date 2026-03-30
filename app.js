const algorithmEl = document.getElementById("algorithm");
const keyEl = document.getElementById("key");
const shiftEl = document.getElementById("shift");
const inputEl = document.getElementById("input");
const outputEl = document.getElementById("output");
const statusEl = document.getElementById("status");
const hintEl = document.getElementById("hint");
const aesField = document.getElementById("aes-field");
const caesarField = document.getElementById("caesar-field");

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function setStatus(message, tone = "info") {
  statusEl.textContent = message;
  statusEl.style.borderColor =
    tone === "error" ? "rgba(255,107,107,0.6)" :
    tone === "ok" ? "rgba(93,211,158,0.6)" :
    "rgba(99,199,255,0.4)";
  statusEl.style.background =
    tone === "error" ? "rgba(255,107,107,0.12)" :
    tone === "ok" ? "rgba(93,211,158,0.12)" :
    "rgba(99,199,255,0.1)";
}

function base64FromBytes(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function bytesFromBase64(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

async function deriveAesKey(passphrase, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function base64EncodeText(text) {
  return base64FromBytes(encoder.encode(text));
}

function base64DecodeText(b64) {
  return decoder.decode(bytesFromBase64(b64));
}

async function encryptAes(plainText, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt);
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plainText)
  );

  const payload = {
    alg: "AES-GCM",
    salt: base64FromBytes(salt),
    iv: base64FromBytes(iv),
    data: base64FromBytes(new Uint8Array(cipherBuffer)),
  };

  return base64EncodeText(JSON.stringify(payload));
}

async function decryptAes(payloadBase64, passphrase) {
  const payloadText = base64DecodeText(payloadBase64);
  const payload = JSON.parse(payloadText);
  if (!payload || payload.alg !== "AES-GCM") {
    throw new Error("Payload AES invalide.");
  }

  const salt = bytesFromBase64(payload.salt);
  const iv = bytesFromBase64(payload.iv);
  const data = bytesFromBase64(payload.data);
  const key = await deriveAesKey(passphrase, salt);

  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    data
  );

  return decoder.decode(plainBuffer);
}

function shiftChar(char, shift) {
  const code = char.charCodeAt(0);
  const isUpper = code >= 65 && code <= 90;
  const isLower = code >= 97 && code <= 122;

  if (!isUpper && !isLower) return char;

  const base = isUpper ? 65 : 97;
  const offset = (code - base + shift + 26) % 26;
  return String.fromCharCode(base + offset);
}

function caesarTransform(text, shift) {
  return [...text].map((char) => shiftChar(char, shift)).join("");
}

function ensureInput() {
  if (!inputEl.value.trim()) {
    setStatus("Veuillez entrer un texte.", "error");
    throw new Error("missing-input");
  }
}

function ensureKey() {
  if (!keyEl.value.trim()) {
    setStatus("Veuillez fournir une clé.", "error");
    throw new Error("missing-key");
  }
}

algorithmEl.addEventListener("change", () => {
  const alg = algorithmEl.value;
  const isAes = alg === "aes";
  aesField.hidden = !isAes;
  caesarField.hidden = isAes;
  hintEl.textContent = isAes
    ? "AES retourne un message Base64 (JSON encodé) contenant le sel, l'IV et le texte chiffré."
    : "César applique un décalage sur l'alphabet (A‑Z).";
  setStatus("Prêt");
});

// Applique l'état initial au chargement
algorithmEl.dispatchEvent(new Event("change"));

document.getElementById("encrypt").addEventListener("click", async () => {
  try {
    ensureInput();
    const alg = algorithmEl.value;
    if (alg === "aes") {
      ensureKey();
      setStatus("Chiffrement AES...", "info");
      const result = await encryptAes(inputEl.value, keyEl.value);
      outputEl.value = result;
      setStatus("Chiffrement terminé.", "ok");
    } else {
      const shift = Number.parseInt(shiftEl.value, 10) || 0;
      outputEl.value = caesarTransform(inputEl.value, shift);
      setStatus("Chiffrement César terminé.", "ok");
    }
  } catch (error) {
    if (error.message !== "missing-input" && error.message !== "missing-key") {
      setStatus("Erreur de chiffrement.", "error");
    }
  }
});

document.getElementById("decrypt").addEventListener("click", async () => {
  try {
    ensureInput();
    const alg = algorithmEl.value;
    if (alg === "aes") {
      ensureKey();
      setStatus("Déchiffrement AES...", "info");
      const result = await decryptAes(inputEl.value, keyEl.value);
      outputEl.value = result;
      setStatus("Déchiffrement terminé.", "ok");
    } else {
      const shift = Number.parseInt(shiftEl.value, 10) || 0;
      outputEl.value = caesarTransform(inputEl.value, -shift);
      setStatus("Déchiffrement César terminé.", "ok");
    }
  } catch (error) {
    if (error.name === "SyntaxError") {
      setStatus("Payload AES invalide.", "error");
      return;
    }
    if (error.message !== "missing-input" && error.message !== "missing-key") {
      setStatus("Erreur de déchiffrement.", "error");
    }
  }
});

document.getElementById("swap").addEventListener("click", () => {
  const temp = inputEl.value;
  inputEl.value = outputEl.value;
  outputEl.value = temp;
  setStatus("Textes échangés.", "ok");
});

document.getElementById("clear").addEventListener("click", () => {
  inputEl.value = "";
  outputEl.value = "";
  setStatus("Champs effacés.", "ok");
});

document.getElementById("copy").addEventListener("click", async () => {
  if (!outputEl.value.trim()) {
    setStatus("Rien à copier.", "error");
    return;
  }
  try {
    await navigator.clipboard.writeText(outputEl.value);
    setStatus("Copié dans le presse-papiers.", "ok");
  } catch {
    outputEl.select();
    document.execCommand("copy");
    setStatus("Copié dans le presse-papiers.", "ok");
  }
});
