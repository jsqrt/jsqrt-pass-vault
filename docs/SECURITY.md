# Security design

## Workspaces

One deployment hosts many workspaces. Anyone can create one; the creator's first key becomes that workspace's trust root. Every user, key, invite, folder scope, access request and audit row carries a workspace id, and every query in the Worker is scoped to the workspace of the key that signed the request, so an id that belongs to another workspace behaves as if it did not exist. Isolation is also cryptographic: folder keys are only ever wrapped for keys certified by the workspace's own trust root. A person who belongs to several workspaces holds one key file per workspace.

## Keys

| Key | Algorithm | Lives | Purpose |
|---|---|---|---|
| Device key | P-256, one key pair used as ECDSA (sign) and ECDH (decrypt) | key file on the device, browser memory while unlocked | authenticates every API request; unwraps folder keys |
| Recovery key | same | offline, owner only | second owner key; opens everything if the main device is lost |
| Folder key ("scope") | AES-256-GCM, random 32 bytes | wrapped per device in D1 | encrypts entries and their revisions |
| Directory key | AES-256-GCM | wrapped for every device | encrypts the shape of the folder tree (which folder sits where, order), templates and access-request messages |
| Server signing key | ECDSA P-256 | Worker secret `SERVER_SIGNING_JWK` | signs every API response |

The server never sees a private key or a folder key. A device key file contains: the private key, the public key, the workspace id and name, the user id, role, the pinned **server public key**, and the pinned **trust root** (the owner's public key).

### Certificates
Each device key carries a certificate `ECDSA(owner key, "VAULT-CERT|user|keyId|role|isRecovery")`. The owner signs keys when generating them. Clients verify every key in the directory back to the trust root pinned in their own key file before wrapping a folder key for it. A key that does not chain (e.g. a public key injected by a compromised server) is shown as **Unverified** and is never given access.

### Key wrapping
`ECDH-ES`: ephemeral P-256 key ⨉ recipient public key → HKDF-SHA256 (info binds recipient key id, folder id, key version) → AES-256-GCM over the raw folder key.

### Data encryption
`AES-256-GCM`, random 96-bit IV per write, **AAD = `folderId|node:<id>`** (or `rev:<id>`), so the server cannot swap ciphertext between records or folders without decryption failing.

## Requests and responses

- **Request:** headers `X-Key-Id`, `X-Ts`, `X-Nonce` (128-bit random), `X-Sig = ECDSA(device key, method|path|ts|nonce|SHA-256(body))`. The Worker rejects clock skew > 120 s, unknown/blocked keys and replayed nonces (stored for 4 minutes in D1).
- **Response:** `X-Vault-Sig = ECDSA(server key, nonce|status|SHA-256(body))`. The browser verifies it with the key pinned in the key file. On unlock it additionally fetches `/api/hello` and checks that the advertised server key equals the pinned one. A key file records the address it was made at; one from another address is accepted only when this server signs with the key pinned in that file, which is what lets files made at pass.jsqrt.com open at vault.jsqrt.com.

### What the MITM warning does and does not cover
It detects a party that terminates TLS (corporate proxy with its own CA, rogue CA, compromised DNS) **and** tries to answer API calls, because it cannot produce valid signatures. It does **not** protect against an attacker who controls the Worker itself, because a web app's JavaScript is served by the same server (a modified bundle could skip the check). Closing that gap requires shipping the client separately (signed PWA / browser extension / desktop app) — deliberately postponed.

## What the server can see

| Visible to the server | Not visible |
|---|---|
| workspace names; user names, emails, roles (needed for invites and the key list) | folder names, tree structure, order |
| device public keys, first/last IP, last seen | entry titles, all field values, templates |
| opaque folder ids, which device can open which folder id | timestamps and authors inside entries, history snapshots |
| number of entries per folder id, ciphertext sizes | access-request messages |
| audit log of write operations (who, IP, when, opaque target id) | |

## Access control

- Server-side checks: role (Owner > Admin > Editor) and "this device holds a grant for that folder" for every read and write.
- Cryptographic: without the wrapped folder key the data is unreadable even if a server check is bypassed.
- Inheritance: granting a folder grants all its subfolders; a new subfolder is wrapped for everyone who holds its parent.
- Every new folder key is wrapped for all owner keys (enforced by the server), so the owner can never be locked out.
- Folder names are sealed with the folder's own key (AAD `fname:<id>`), not the directory key, so a member sees only the folders they can open; a shared subfolder whose parent they cannot open appears at the top level. What every member can still work out from the directory is how many folders exist and how they nest. Rotating a folder key re-seals its name in the same write. Folders created before this change had names readable by every member; they are re-sealed the next time an admin who can open them unlocks Vault, but the names were visible until then.

## Revocation

Blocking a key stops it from authenticating immediately and deletes its grants. Because that device may have kept decrypted data or folder keys, the folders it could open are queued for **rotation** with a **14-day grace period**. Rotation runs automatically the next time an admin or owner who can open the folder unlocks Vault (the grace period is only the deadline shown if nobody has signed in yet; the button on Members & keys does the same by hand). It generates a new folder key, re-encrypts every entry and revision in the browser and wraps the new key for the remaining holders and all owner keys. A rotated key is always wrapped for the active owner keys. Blocking an owner device key (lost laptop) queues the same rotation for every folder. Every write carries the folder key version it was encrypted with, and the server refuses a write made with a pre-rotation key. Passwords that the blocked person saw should still be changed at their source.

## Browser hardening

CSP `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'`, SRI hashes on all scripts and styles, HSTS preload, COOP/COEP/CORP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on everything, no cookies, no third-party requests (fonts are self-hosted). Same-origin check on all non-GET API calls.

Session: decrypted data lives only in the tab's memory. After 5 minutes without input the tab reloads, which drops everything. Copied values are cleared from the clipboard after 30 s (best effort). The browser remembers only *where* each key file is (File System Access handle, Chromium), never its contents.

When a workspace is created in a Chromium browser, the owner key file is written through the browser's save dialog, so the app knows where it is from the start (the recovery key is saved the same way but its location is not remembered). On a later visit Vault opens the last workspace by itself if the browser still allows reading that file without a prompt ("allow on every visit"); otherwise one click on Unlock is needed, because browsers only re-grant file access in response to a user action. After "Lock now" or the idle lock the tab never unlocks by itself: it waits for a click. If the browser will not let the page read the remembered file (Opera GX never shows a prompt for it), the same click opens the file dialog in the folder where the key file was; when a browser shows that asking costs the click, Vault stops asking and goes straight to the dialog.

Picking another workspace in the switcher is itself the user action browsers require, so its key file is read (or the file dialog opened) in that click and the workspace opens in place, without a reload. The previous workspace's decrypted data is dropped with the in-memory model that held it; "Lock now" and the idle lock still reload the page, which is the stronger guarantee. This convenience does not weaken the model, in which possession of the key file is what grants access, but it does mean an unattended, unlocked computer account is as good as the key file. Use "Forget on this device" on shared machines.

### What the browser stores

- **IndexedDB:** one file handle per key id.
- **localStorage** (`vault-prefs-v1`): the list of workspaces opened in this browser (workspace name, your name and role, key file name, key id), the sidebar state and, per workspace, the opaque ids of expanded folders and of the last place visited. No keys and no decrypted folder or entry names. "Forget on this device" on the unlock screen removes an entry.
- **sessionStorage:** a flag that this tab was locked, and the workspace to preselect when a switch has to fall back to the unlock screen.
- **localStorage** also records whether this browser re-grants file access (see above).

## Rate limits

Workers rate-limit bindings in `wrangler.jsonc`, keyed by client IP and counted per Cloudflare location:

- `RL_GENERAL` — 150 requests per 10 seconds per IP, static files and API together.
- `RL_SENSITIVE` — 10 requests per minute per IP and path on `/api/workspaces`, `/api/invite/check`, `/api/invite/redeem`.

Tokens are 256-bit, so the limits are there to save D1 reads and CPU under a flood, not to stop guessing. The counters are eventually consistent: measured on production, a 54 req/s flood from one IP had 40% of its requests refused, and a short burst can pass before the counters catch up. A limited request still counts as a Worker invocation, so protecting the account's request quota needs a rate limiting rule on the zone (WAF), which runs before the Worker. A limited API call gets a signed `429` with `Retry-After` (10 or 60 seconds); an unsigned one would trip the MITM warning. The client waits out and retries the short general limit, so a burst such as re-keying many folders completes. Request bodies are read with an 8 MB cap and dropped as soon as they exceed it. A member can hold at most 50 open access requests.

## Known limitations

- The web-delivered client must be trusted (see MITM section). [VERIFY.md](VERIFY.md) describes how the hosted build is tied to this repository and what that check cannot cover.
- Workspace creation is open and the owner's email is not verified; abuse is bounded by rate limits and a per-workspace size limit (20,000 nodes).
- An admin removing access relies on the 14-day rotation to cut off a device that cached folder keys.
- Rollback: the server could serve an older ciphertext version of a record; it cannot forge one.
- Revision authorship and the audit log are server-side metadata.
