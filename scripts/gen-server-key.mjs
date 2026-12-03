// Generates the server response-signing key (ECDSA P-256).
// Prints the private JWK for `wrangler secret put SERVER_SIGNING_JWK` and the public fingerprint
// to compare on the first-run setup screen. Never commit the output.
const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const j = await crypto.subtle.exportKey('jwk', k.privateKey);
const jwk = { kty: j.kty, crv: j.crv, x: j.x, y: j.y, d: j.d };
const h = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${j.x}.${j.y}`))).toString('hex').slice(0, 32).toUpperCase();
console.error('Fingerprint (shown on the setup screen):', h.match(/.{4}/g).join(' '));
console.log(JSON.stringify(jwk));
