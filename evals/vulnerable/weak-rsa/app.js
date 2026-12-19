// Intentionally vulnerable sample for pqc-migration evals. Do not deploy.
const crypto = require("crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});

function legacyHash(data) {
  return crypto.createHash("sha1").update(data).digest("hex");
}

module.exports = { publicKey, privateKey, legacyHash };
