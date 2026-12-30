"use strict";

// Akses aplikasi edisi offline, tanpa akun dan tanpa kode undangan. Setiap
// aplikasi membuat satu kunci acak 256-bit dan memakainya sebagai token. Server
// hanya menyimpan id turunannya (HMAC), jadi isi database tidak bisa dipakai
// untuk login. Kunci yang sama selalu menghasilkan id dan link webhook yang sama.
const crypto = require("crypto");

const TOKEN_PATTERN = /^sbz_[a-f0-9]{64}$/;

function createOfflineAccess({ secret }) {
  return {
    idFor(token) {
      const value = String(token || "");
      if (!TOKEN_PATTERN.test(value)) return "";
      return `offline-${crypto.createHmac("sha256", secret).update(`sociabuzz-offline-id:${value}`).digest("hex").slice(0, 40)}`;
    }
  };
}

module.exports = { createOfflineAccess };
