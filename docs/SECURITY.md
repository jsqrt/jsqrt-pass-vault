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
| for a share by email: the recipient's address, when it ends, how often each secret was opened, the guest's IP | what is shared, unless the server is also given the link (see "Sharing by email") |

## Access control

- Server-side checks: role (Owner > Admin > Editor) and "this device holds a grant for that folder" for every read and write.
- Cryptographic: without the wrapped folder key the data is unreadable even if a server check is bypassed.
- Inheritance: granting a folder grants all its subfolders; a new subfolder is wrapped for everyone who holds its parent.
- Every new folder key is wrapped for all owner keys (enforced by the server), so the owner can never be locked out.
- Folder names are sealed with the folder's own key (AAD `fname:<id>`), not the directory key, so a member sees only the folders they can open; a shared subfolder whose parent they cannot open appears at the top level. What every member can still work out from the directory is how many folders exist and how they nest. Rotating a folder key re-seals its name in the same write. Folders created before this change had names readable by every member; they are re-sealed the next time an admin who can open them unlocks Vault, but the names were visible until then.

## Sharing by email

An admin can let someone outside the workspace read one entry, or a folder with its subfolders, for a fixed time (1 hour, 1 day, 7 days or 30 days; there is no share without an end). This is a deliberately weaker mode than a key file, and everything shared this way is marked in the interface.

**How it is built.** A share has its own AES-256 key. The sharer's browser copies the chosen entries under that key: a listing (title, field names, non-secret values) and one ciphertext per secret field. The share key is stored twice:

- sealed with the key of every covered folder, so any member who holds the folder can keep the copies current. The server refuses to save a shared entry unless the write carries its fresh copy;
- as an escrow for the guest: first encrypted with a key derived (HKDF-SHA256) from a random 256-bit **link secret**, then wrapped with ECDH-ES for the **server key** (the one pinned in every key file, so the browser is not trusting a key it was just handed).

The link is `…/#/s/<share id>.<link secret>`. The guest's browser keeps the secret in the fragment and shows the server only a hash-derived token. After a 6-digit code sent to the share's address (10 minutes, 5 tries, one use, a new one at most every 30 seconds), the server removes its own layer and returns the rest; the browser removes the layer of the link secret and decrypts. Secret values are not in that answer: each is fetched by its own request, which is what the view counter counts. A guest session lasts 5 minutes without a request, is kept only in the tab, and each visit needs a new code.

**What it protects against, and what it does not.**

| Who has | Can read what was shared? |
|---|---|
| a copy of the database | no: needs the server key and the link secret |
| the database and the server key | no: needs the link secret, which is not stored |
| the link alone (forwarded, leaked) | no: needs a code from the mailbox |
| the recipient's mailbox | **yes**: it holds the link and receives the codes |
| the mail provider (Cloudflare Email Service) or the running server | **yes**: the link passes through them when it is sent |

So this is one factor, control of the mailbox, plus a server-side gate; it is not zero-knowledge and not two-factor. When the server cannot send email the link is returned to the sharer instead, and passing it on through another channel makes the mailbox alone insufficient.

**Ending.** When the time is up (checked on every request and swept hourly), on revocation, or when a singly shared entry is deleted, the server deletes the escrow, the copies and the sessions. No folder key needs rotating, because the guest never held one. The counters of what was opened stay until an admin dismisses them, and the entry shows that its secrets were seen: those should be changed at their source. A member who once held the folder could have kept the share key, but without a guest session there is no ciphertext to use it on.

**Limits of this version.** A folder share covers the subfolders that existed when it was made; entries added to those folders later are shared, folders added or moved in later are not, and a folder moved out stays shared until the share ends. The view counter counts requests for a secret, not what the guest did with it. A guest cannot pin the server key, so the MITM warning does not apply to them.

## Secure tunnels

A tunnel is the opposite direction of a share by email: someone outside the workspace sends passwords, text and files in, and one email address reads them. Any member can open a tunnel; they choose the reading address and how long the tunnel lasts (1 hour, 1 day, 7 days or 30 days). The tunnel page shows the reading address in full, so the sender sees who will read before typing anything.

**How it is built.** The link is `…/#/t/<tunnel id>.<link secret>`; the same link with `/open` is the reading page. The server keeps a hash-derived token of the secret, and a copy of the secret sealed with the workspace's directory key so the member can copy the link again. For every delivery the sender's browser makes a new AES-256 key, encrypts the text and the list of file names with it, and encrypts each file in pieces of 1 MiB (each bound by AAD to its delivery, file and position). The key goes up as an escrow, exactly like a share's: encrypted with a key derived from the link secret, then wrapped with ECDH-ES for the server key. The sender's page has no key file, so it takes the server key from the server's own answer.

Reading asks for a 6-digit code sent to the tunnel's address (same limits as a share: 10 minutes, 5 tries, one use, one every 30 seconds). After it the server removes its layer from every delivery's key and returns the rest with the ciphertext; the reader's browser removes the link-secret layer and decrypts. Files are fetched piece by piece inside a session that lasts 5 minutes without a request.

**What it protects against, and what it does not.** The table of the previous section applies with "reader" in place of "recipient": a copy of the database, the server key, or the link alone do not read a delivery; the reading address's mailbox together with the link does, and so could the running server or the mail provider at the moment the link is emailed. A person who has only the link can send but cannot read anything back, their own delivery included. The server learns sizes, times, the sender's IP address and how often the tunnel was read. Members see those counters and never the content: it is read only through the code.

**Limits.** 10 files of up to 10 MB and 20,000 characters per delivery, 25 MB per delivery, 20 deliveries and 50 MB per tunnel, 100 open tunnels per workspace. A delivery whose upload was not finished is not shown and is removed within an hour.

**Saving what arrived.** A member who has the tunnel's link in Vault can read it there, with the same code, and save a delivery's text as an entry: they choose a folder they hold and a template, and the lines of the text are placed into the template's fields by their labels for the member to check. The entry is then an ordinary one, encrypted with the folder's key. Files are not part of entries and are only downloaded. Which deliveries were already saved is remembered in that browser only.

**Ending.** When the time is up (checked on every request and swept hourly) or when the member who opened it, or an admin, closes it, the deliveries, file pieces, codes, sessions and the sealed link are deleted. The row with its counters stays until dismissed.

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
- `RL_SENSITIVE` — 10 requests per minute per IP and path on `/api/workspaces`, `/api/invite/check`, `/api/invite/redeem` and the unauthenticated `/api/share/info`, `/api/share/code`, `/api/share/verify`, `/api/tunnel/info`, `/api/tunnel/code`, `/api/tunnel/verify`, `/api/tunnel/drop`.

Tokens are 256-bit, so the limits are there to save D1 reads and CPU under a flood, not to stop guessing. The counters are eventually consistent: measured on production, a 54 req/s flood from one IP had 40% of its requests refused, and a short burst can pass before the counters catch up. A limited request still counts as a Worker invocation, so protecting the account's request quota needs a rate limiting rule on the zone (WAF), which runs before the Worker. A limited API call gets a signed `429` with `Retry-After` (10 or 60 seconds); an unsigned one would trip the MITM warning. The client waits out and retries the short general limit, so a burst such as re-keying many folders completes. Request bodies are read with an 8 MB cap and dropped as soon as they exceed it. A member can hold at most 50 open access requests.

## Known limitations

- The web-delivered client must be trusted (see MITM section). [VERIFY.md](VERIFY.md) describes how the hosted build is tied to this repository and what that check cannot cover.
- Workspace creation is open and the owner's email is not verified; abuse is bounded by rate limits and a per-workspace size limit (20,000 nodes).
- An admin removing access relies on the 14-day rotation to cut off a device that cached folder keys.
- Rollback: the server could serve an older ciphertext version of a record; it cannot forge one.
- Revision authorship and the audit log are server-side metadata.
