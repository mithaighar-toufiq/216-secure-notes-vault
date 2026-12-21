"use strict";
/* 216 Secure Notes Vault - real AES-GCM + PBKDF2 via WebCrypto.
   Only salt, IV and ciphertext are stored. Password and plaintext notes
   are never written to storage. */
var STORAGE_KEY = "snv216.vault.v1";
var ITERATIONS = 150000;
var MIN_PASSWORD = 8;

function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}
function subtle() {
  if (typeof crypto !== "undefined" && crypto && crypto.subtle) return crypto.subtle;
  return null;
}
function randomBytes(n) {
  var b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
function bytesToB64(bytes) {
  var bin = "";
  var view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (var i = 0; i < view.length; i++) bin += String.fromCharCode(view[i]);
  return btoa(bin);
}
function b64ToBytes(b64) {
  var bin = atob(String(b64));
  var out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function storageGet() {
  try { return localStorage.getItem(STORAGE_KEY); } catch (e) { return null; }
}
function storageSet(value) {
  try { localStorage.setItem(STORAGE_KEY, value); return true; } catch (e) { return false; }
}
function storageRemove() {
  try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* storage unavailable */ }
}
function readVaultRecord() {
  var raw = storageGet();
  if (!raw) return null;
  try {
    var rec = JSON.parse(raw);
    if (!rec || rec.v !== 1 || !rec.salt || !rec.iv || !rec.data) return null;
    return rec;
  } catch (e) { return null; }
}

function deriveKey(password, saltBytes, iterations) {
  var s = subtle();
  if (!s) return Promise.reject(new Error("WebCrypto is not available in this browser context."));
  var enc = new TextEncoder();
  return s.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]).then(function (base) {
    return s.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: iterations || ITERATIONS, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  });
}
function encryptNotes(key, notes) {
  var iv = randomBytes(12);
  var plain = new TextEncoder().encode(JSON.stringify({ notes: notes }));
  return subtle().encrypt({ name: "AES-GCM", iv: iv }, key, plain).then(function (cipher) {
    return { iv: iv, data: new Uint8Array(cipher) };
  });
}
function decryptNotes(key, ivBytes, dataBytes) {
  return subtle().decrypt({ name: "AES-GCM", iv: ivBytes }, key, dataBytes).then(function (plain) {
    var obj = JSON.parse(new TextDecoder().decode(plain));
    if (!obj || !Array.isArray(obj.notes)) throw new Error("Vault contents are not in the expected format.");
    return obj.notes;
  });
}
function validatePassword(pw, confirm) {
  if (!pw || pw.length < MIN_PASSWORD) return "Use a master password of at least " + MIN_PASSWORD + " characters.";
  if (confirm !== undefined && pw !== confirm) return "The two passwords do not match. Type them again.";
  return "";
}

/* ---- app state (memory only) ---- */
var state = { key: null, salt: null, notes: [], editingId: null, destroyArmed: false };

function persist() {
  return encryptNotes(state.key, state.notes).then(function (enc) {
    var rec = {
      v: 1, kdf: "PBKDF2-SHA256", iterations: ITERATIONS,
      salt: bytesToB64(state.salt), iv: bytesToB64(enc.iv), data: bytesToB64(enc.data)
    };
    if (!storageSet(JSON.stringify(rec))) {
      throw new Error("Could not save to localStorage (it may be blocked or full). Your change is in memory only.");
    }
    return rec;
  });
}

function setLockedUI() {
  var hasVault = !!readVaultRecord();
  $("authCard").classList.remove("hidden");
  $("vaultCard").classList.add("hidden");
  $("lockState").textContent = "Locked";
  $("lockState").classList.remove("open");
  $("authTitle").textContent = hasVault ? "Unlock vault" : "Create your vault";
  $("authHint").textContent = hasVault
    ? "A vault exists in this browser. Enter the master password to decrypt it."
    : "No vault yet in this browser. Choose a master password; it encrypts every note and is never stored.";
  $("confirmWrap").classList.toggle("hidden", hasVault);
  $("authBtn").textContent = hasVault ? "Unlock" : "Create vault";
  $("destroyBtn").classList.toggle("hidden", !hasVault);
}
function setUnlockedUI() {
  $("authCard").classList.add("hidden");
  $("vaultCard").classList.remove("hidden");
  $("lockState").textContent = "Unlocked";
  $("lockState").classList.add("open");
  renderNotes();
}
function lockVault() {
  state.key = null;
  state.salt = null;
  state.notes = [];
  state.editingId = null;
  $("pwInput").value = ""; $("pwConfirm").value = "";
  $("noteTitle").value = ""; $("noteBody").value = ""; $("searchInput").value = "";
  $("notesList").innerHTML = "";
  $("oldPw").value = ""; $("newPw").value = ""; $("newPwConfirm").value = "";
  $("authError").textContent = "";
  setLockedUI();
}

function renderNotes() {
  var q = $("searchInput").value.trim().toLowerCase();
  var shown = state.notes.filter(function (n) {
    return !q || n.title.toLowerCase().indexOf(q) !== -1 || n.body.toLowerCase().indexOf(q) !== -1;
  });
  $("noteCount").textContent = state.notes.length + (state.notes.length === 1 ? " note" : " notes") + " stored encrypted";
  $("emptyMsg").textContent = state.notes.length === 0
    ? "No notes yet. Add your first note above."
    : (shown.length === 0 ? "No notes match that search." : "");
  $("emptyMsg").classList.toggle("hidden", shown.length > 0);
  $("notesList").innerHTML = shown.map(function (n) {
    return '<article class="note"><h3>' + esc(n.title) + "</h3>" +
      '<p class="meta">Updated ' + esc(new Date(n.updated).toLocaleString()) + "</p>" +
      "<p>" + esc(n.body) + "</p>" +
      '<div class="row"><button type="button" class="ghost" data-edit="' + esc(n.id) + '">Edit</button>' +
      '<button type="button" class="ghost danger" data-del="' + esc(n.id) + '">Delete</button></div></article>';
  }).join("");
}

function handleAuth() {
  $("authError").textContent = "";
  if (!subtle()) {
    $("authError").textContent = "WebCrypto (crypto.subtle) is unavailable here, so encryption cannot run. Open this page in a current browser from file:// or https.";
    return;
  }
  var pw = $("pwInput").value;
  var rec = readVaultRecord();
  $("authBtn").disabled = true;
  var done = function () { $("authBtn").disabled = false; };
  if (!rec) {
    var problem = validatePassword(pw, $("pwConfirm").value);
    if (problem) { $("authError").textContent = problem; done(); return; }
    state.salt = randomBytes(16);
    state.notes = [];
    deriveKey(pw, state.salt).then(function (key) {
      state.key = key;
      return persist();
    }).then(function () {
      $("pwInput").value = ""; $("pwConfirm").value = "";
      setUnlockedUI();
    }).catch(function (e) {
      state.key = null; state.salt = null;
      $("authError").textContent = "Could not create the vault: " + e.message;
    }).then(done, done);
    return;
  }
  if (!pw) { $("authError").textContent = "Type the master password first."; done(); return; }
  var salt = b64ToBytes(rec.salt);
  deriveKey(pw, salt, rec.iterations).then(function (key) {
    return decryptNotes(key, b64ToBytes(rec.iv), b64ToBytes(rec.data)).then(function (notes) {
      state.key = key; state.salt = salt; state.notes = notes;
      $("pwInput").value = "";
      setUnlockedUI();
    });
  }).catch(function () {
    /* Wrong password or tampered data: AES-GCM tag check fails.
       Stored record is left exactly as it was. */
    state.key = null; state.notes = [];
    $("authError").textContent = "Wrong password, or the stored vault data was changed. Nothing was deleted; try again.";
  }).then(done, done);
}

function saveNote() {
  $("noteError").textContent = "";
  var title = $("noteTitle").value.trim();
  var body = $("noteBody").value.trim();
  if (!title) { $("noteError").textContent = "Give the note a title."; return; }
  if (!body) { $("noteError").textContent = "The note body is empty."; return; }
  var now = Date.now();
  if (state.editingId) {
    for (var i = 0; i < state.notes.length; i++) {
      if (state.notes[i].id === state.editingId) {
        state.notes[i].title = title; state.notes[i].body = body; state.notes[i].updated = now;
      }
    }
  } else {
    state.notes.unshift({
      id: "n" + now.toString(36) + Math.floor(Math.random() * 1e6).toString(36),
      title: title, body: body, created: now, updated: now
    });
  }
  state.editingId = null;
  $("saveNoteBtn").textContent = "Add note";
  $("cancelEditBtn").classList.add("hidden");
  $("noteTitle").value = ""; $("noteBody").value = "";
  persist().then(renderNotes).catch(function (e) {
    $("noteError").textContent = e.message;
    renderNotes();
  });
}

function changePassword() {
  var msg = $("changeMsg");
  msg.textContent = ""; msg.classList.remove("bad");
  var oldPw = $("oldPw").value, newPw = $("newPw").value;
  var problem = validatePassword(newPw, $("newPwConfirm").value);
  if (problem) { msg.textContent = problem; msg.classList.add("bad"); return; }
  if (newPw === oldPw) { msg.textContent = "The new password is the same as the current one."; msg.classList.add("bad"); return; }
  var rec = readVaultRecord();
  if (!rec) { msg.textContent = "No vault record found in storage."; msg.classList.add("bad"); return; }
  $("changePwBtn").disabled = true;
  /* Verify the current password against the stored ciphertext first. */
  deriveKey(oldPw, b64ToBytes(rec.salt), rec.iterations).then(function (oldKey) {
    return decryptNotes(oldKey, b64ToBytes(rec.iv), b64ToBytes(rec.data));
  }).then(function () {
    var newSalt = randomBytes(16);
    return deriveKey(newPw, newSalt).then(function (newKey) {
      state.key = newKey; state.salt = newSalt;
      return persist();
    });
  }).then(function () {
    $("oldPw").value = ""; $("newPw").value = ""; $("newPwConfirm").value = "";
    msg.textContent = "Password changed. Every note was re-encrypted with a new salt, key and IV.";
  }).catch(function () {
    msg.textContent = "Current password is wrong. Nothing was changed.";
    msg.classList.add("bad");
  }).then(function () { $("changePwBtn").disabled = false; });
}

document.addEventListener("DOMContentLoaded", function () {
  if (!subtle()) {
    $("cryptoWarn").textContent = "WebCrypto (crypto.subtle) is unavailable in this context, so this vault cannot encrypt. Use a current browser over file:// or https.";
  }
  setLockedUI();
  $("authBtn").addEventListener("click", handleAuth);
  $("pwInput").addEventListener("keydown", function (e) { if (e.key === "Enter") handleAuth(); });
  $("showPwBtn").addEventListener("click", function () {
    var show = $("pwInput").type === "password";
    $("pwInput").type = show ? "text" : "password";
    $("pwConfirm").type = show ? "text" : "password";
    $("showPwBtn").textContent = show ? "Hide password" : "Show password";
  });
  $("destroyBtn").addEventListener("click", function () {
    if (!state.destroyArmed) {
      state.destroyArmed = true;
      $("destroyBtn").textContent = "Click again to permanently delete the vault";
      setTimeout(function () {
        state.destroyArmed = false;
        $("destroyBtn").textContent = "Delete vault from this browser";
      }, 4000);
      return;
    }
    state.destroyArmed = false;
    storageRemove();
    lockVault();
    $("authError").textContent = "Vault deleted from this browser.";
  });
  $("lockBtn").addEventListener("click", lockVault);
  $("saveNoteBtn").addEventListener("click", saveNote);
  $("cancelEditBtn").addEventListener("click", function () {
    state.editingId = null;
    $("noteTitle").value = ""; $("noteBody").value = "";
    $("saveNoteBtn").textContent = "Add note";
    $("cancelEditBtn").classList.add("hidden");
  });
  $("searchInput").addEventListener("input", renderNotes);
  $("notesList").addEventListener("click", function (e) {
    var editId = e.target.getAttribute && e.target.getAttribute("data-edit");
    var delId = e.target.getAttribute && e.target.getAttribute("data-del");
    var i, note = null;
    for (i = 0; i < state.notes.length; i++) {
      if (state.notes[i].id === (editId || delId)) note = state.notes[i];
    }
    if (editId && note) {
      state.editingId = note.id;
      $("noteTitle").value = note.title;
      $("noteBody").value = note.body;
      $("saveNoteBtn").textContent = "Save changes";
      $("cancelEditBtn").classList.remove("hidden");
      $("noteTitle").focus();
    }
    if (delId && note) {
      if (e.target.getAttribute("data-armed") !== "1") {
        e.target.setAttribute("data-armed", "1");
        e.target.textContent = "Click again to delete";
        return;
      }
      state.notes = state.notes.filter(function (n) { return n.id !== delId; });
      persist().then(renderNotes).catch(function (err) {
        $("noteError").textContent = err.message; renderNotes();
      });
    }
  });
  $("changePwBtn").addEventListener("click", changePassword);
});

/* Exposed for the offline double-check harness. */
window.SecureNotesVault = {
  deriveKey: deriveKey, encryptNotes: encryptNotes, decryptNotes: decryptNotes,
  validatePassword: validatePassword, bytesToB64: bytesToB64, b64ToBytes: b64ToBytes,
  readVaultRecord: readVaultRecord, STORAGE_KEY: STORAGE_KEY, ITERATIONS: ITERATIONS
};
