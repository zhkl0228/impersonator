# Pending upstream sync for the QUIC/HTTP3 stack

Investigated 2026-12-01, **not yet applied**. This records the plan and the findings so the sync can
be done later without re-deriving them. The bctls (r1rv87) and okhttp (5.5.1) forks were synced in
the same session; this file is only about the kwik-family vendored forks and the flupke dependency.

## Target versions

Anchor on the **latest released versions** of kwik and flupke and take the dependency versions they
pin, so the whole stack stays the consistent set the upstream authors shipped:

| Upstream | Role here | Latest release | Commit | Current baseline |
|---|---|---|---|---|
| [flupke](https://github.com/ptrd/flupke) | HTTP/3 - **a Maven dependency, not vendored** | `v0.9.6` | `5c5b6fcfb135` | dep `0.9.4` in poms |
| [kwik](https://github.com/ptrd/kwik) `core` | QUIC - vendored `quic/kwik` | `v0.12.3` | `366bf1bfbeb3` | `edb3155f` (`v0.10.8-152`) |
| [agent15](https://github.com/ptrd/agent15) | QUIC TLS - vendored `quic/agent15` | `v4.0` | `44261f63fd0c` | `977b893` (`v3.1-69`) |
| [qpack](https://github.com/ptrd/qpack) | QPACK - vendored `quic/qpack` | `v2.1` | `c133671c5c14` | `fb39170` (`v2.1-11`) |

The dependency graph of the releases: **flupke 0.9.6 → kwik 0.12.3 + qpack 2.1**, and **kwik 0.12.3 →
agent15 4.0** (+ `at.favre.lib:hkdf 2.0.0`, `io.whitfin.siphash 2.0.1`, both already what the poms
declare). Verified from flupke's `core/build.gradle` and kwik 0.12.3's published POM.

### These three are coupled - do them together

kwik 0.12.3 source imports `tech.kwik.agent15.engine.KeyExchangeFactory` and uses `HelloRetryRequest`,
both **new in agent15 v4.0** (see `ServerConnectorImpl`, `QuicClientConnection`). So vendored kwik
0.12.3 will not compile against the current vendored agent15 - agent15 must go to v4.0 in the same
change. flupke 0.9.6 (the artifact) is compiled against kwik 0.12.3's API but at runtime uses the
vendored kwik/qpack (its own kwik/qpack are excluded in the poms), so the vendored kwik must be at
0.12.3 for flupke 0.9.6 to work. Net: **agent15 v4.0 + kwik v0.12.3 + flupke 0.9.6 land together**, or
none do.

## Per module

### qpack - nothing to do

Baseline `fb39170` is `v2.1-11`: eleven commits **after** the latest release tag `v2.1`. The vendored
copy is already newer than the release, and `git compare fb39170...master` is `identical`. Do not
touch it, and do not "downgrade" to the v2.1 tag.

### flupke - a pom version bump only

Not vendored. Bump the dependency `0.9.4 -> 0.9.6` in the three poms that declare it, keeping the
`<exclusions>` of `tech.kwik:kwik` and `tech.kwik:qpack` (those are the vendored modules):

- `quic/kwik/pom.xml`
- `http3-core/pom.xml`
- `http3/pom.xml`

### kwik core - `edb3155f` -> `v0.12.3`

Upstream changed **43** files in `core/src/main/java/tech/kwik/core`, **added 5**, removed none. The
fork deviates on **19** of the vendored files plus 2 it added. Classification (computed from the
trees):

- **14 three-way merges** (fork deviates AND upstream changed), base `edb3155f`:
  `QuicClientConnection`, `cid/ConnectionIdManager`, `crypto/ConnectionSecrets`, `crypto/CryptoStream`,
  `impl/QuicClientConnectionImpl`, `impl/QuicConnectionImpl`, `recovery/RecoveryManager`,
  `send/GlobalPacketAssembler`, `send/SenderImpl`, `stream/QuicStreamImpl`,
  `stream/StreamInputStreamImpl`, `stream/StreamManager`, `stream/StreamOutputStreamImpl`,
  `tls/QuicTransportParametersExtension`.
- **29 clean copies** (upstream changed, fork identical to baseline) - copy from v0.12.3.
- **5 new files** to add from v0.12.3: `ConnectionStalledEvent`, `send/SendOptions`,
  `server/impl/RetryTokenManager`, `server/impl/StatelessPacketSender`, `stream/ConnectionMemoryBudget`.
- **5 fork-deviating files upstream left unchanged** - keep as they are: `impl/KeepAliveActor`,
  `packet/InitialPacket`, `packet/PacketParser`, `stream/EarlyDataStream`, `stream/StreamInputStream`.
- **2 fork-only files** (no upstream counterpart) - keep: `crypto/InitialCryptoDivision`,
  `send/InitialPacketChaosProtector`.

The fork's deviations are the Initial-packet chaos protection, the keep-alive actor, the
connection-end reporting and the early-data handling - see `quic/kwik/UPSTREAM.md` and the commits it
points to. Nothing a deviation depends on was renamed or removed upstream.

### agent15 - `977b893` -> `v4.0` (**major version, the hard part**)

v4.0 **relocated the source into a `core/` submodule**: it now lives at
`core/src/main/java/tech/kwik/agent15/**` upstream (compare against that path, not the old
`src/main/java`). Within the `agent15` package, base->v4.0 is **37 changed, 10 added, 0 removed**. The
fork deviates on **12** files plus the files under `ech/` and three others it added.

- **10 three-way merges**, base `977b893`: `engine/TlsClientEngine`, `engine/TlsMessageParser`,
  `engine/impl/TlsClientEngineImpl`, `engine/impl/TlsState`, `engine/impl/TranscriptHash`,
  `extension/ClientHelloPreSharedKeyExtension`, `extension/KeyShareExtension`,
  `handshake/CertificateMessage`, `handshake/ClientHello`, `handshake/HandshakeMessage`.
  (`engine/TlsClientEngine` and `engine/TlsMessageParser` merged cleanly in a trial run; the other
  eight conflicted.)
- **27 clean copies** - copy from v4.0.
- **10 new files** to add from v4.0: `engine/KeyExchange`, `engine/KeyExchangeFactory`,
  `engine/impl/ECKeyExchange`, `engine/impl/XDHKeyExchange`, `engine/impl/KeyExchangeFactoryImpl`,
  `engine/impl/KeyExchangeFactoryScanner`, `extension/CookieExtension`, `extension/ExtensionBlockParser`,
  `handshake/HelloRetryRequest`, `util/ListUtils`.
- **2 fork-deviating files upstream left unchanged** - keep: `TlsConstants` (ECH extension/alert
  codepoints), `engine/ClientMessageSender` (the extra client EncryptedExtensions message).
- **Fork-only, keep**: everything under `ech/`, `engine/ClientHelloSpec`, `extension/RawExtension`,
  `handshake/ClientEncryptedExtensions`.
- `src/main/java/module-info.java` is **not** copied (keeps the module an automatic module).

#### What v4.0 changed that the fork's deviations collide with

This is why agent15 is the hard one: v4.0 is an architectural refactor, so the deviations have to be
re-ported, not just re-applied.

1. **Key exchange moved out of `TlsState` into a `KeyExchange` abstraction.** New interface
   `engine/KeyExchange` (`generateClientKeyPair` / `getClientKeyShare` /
   `clientComputeSharedSecret(serverKeyShare)` / server side), with `ECKeyExchange`, `XDHKeyExchange`,
   and a `KeyExchangeFactory` (+`Impl`, +`Scanner`). `TlsClientEngineImpl` now holds
   `Map<NamedGroup,KeyExchange> offeredKeyExchanges`, fills it via `keyExchangeFactory.forGroup(group)`,
   and derives the secret with `state.setSharedSecret(keyExchange.clientComputeSharedSecret(serverKeyShare))`.
   - **`TlsState`**: v4.0 **removed** `computeSharedSecret()` (now in the KeyExchange classes) and
     **added `setSharedSecret(byte[])` itself** - so the fork's own `setSharedSecret` deviation (added
     for hybrid groups like X25519MLKEM768 the library has no key exchange for) is now redundant;
     upstream provides exactly it. Resolution: take v4.0's `TlsState` for this, drop the fork's
     duplicate `computeSharedSecret`/`setSharedSecret`. **But** re-check the fork's other `TlsState`
     additions: `hkdfExtract(salt, ikm)` and a **public** `hkdfExpandLabel(byte[] context, ...)` for
     the ECH accept confirmation. v4.0 has `public hkdfExpandLabel(...String context...)` and a
     package-private `hkdfExpandLabel(...byte[] context...)`; re-add `hkdfExtract` and widen the
     `byte[]` overload to public as the fork needs.
   - The fork injecting a hybrid shared secret from a `ClientHelloSpec`-owned group now has to feed
     through `offeredKeyExchanges` / `setSharedSecret` instead of the old `computeSharedSecret` path.
2. **`TranscriptHash` enum renumbered.** v4.0's `ExtendedHandshakeType` is now
   `server_certificate(244) ... client_finished(249)` plus `message_hash(254)`. The fork had added
   `client_encrypted_extensions(248)` - that value now collides with v4.0's `client_certificate`.
   Re-add `client_encrypted_extensions` at a free value and keep it in the `hashedMessages` array
   between `server_finished` and `client_certificate` (the ALPS client EncryptedExtensions slot), and
   recheck `convert(HandshakeType)` which maps by ordinal.
3. **PSK binder signature changed.** v4.0's `computePskBinder(partialHello)` became
   `computePskBinder(transcriptPrefix, partialHello)`. The fork's `ClientHelloPreSharedKeyExtension`
   adds `binderComputed` tracking + `isBinderComputed()`; re-apply those on top of the new signature,
   and thread `transcriptPrefix` through the fork's `ClientHello` spec-constructor binder computation.
4. **The 6 `TlsClientEngineImpl` conflicts** are the ECH flow, the `ClientHelloSpec` ClientHello
   construction + key-share ownership, session resumption with a spec, the ALPS/early-data refusal,
   and the abbreviated-certificate-chain completion. Re-port each onto v4.0's `offeredKeyExchanges` /
   `KeyExchangeFactory` model. `KeyShareExtension` (4 conflicts) keeps a server entry's key exchange
   value raw and refuses an unknown group naming its codepoint - re-apply over v4.0.

Keep each changed file's upstream LGPL header with the "Modified by ..." line (LGPL section 2).

## Mechanics

The verbatim baselines are their own commits in this repo, so `git diff <that commit>..HEAD -- <path>`
gives the exact fork deviations:

- agent15: `3e32ec7` "Relicense to LGPL-3 and vendor agent15 977b893 verbatim"
- kwik: `c96191b` "Vendor kwik edb3155f verbatim"

Download the baseline and target trees (git clone over the session's HTTPS proxy fails; use codeload
tarballs by tag/sha, as the bctls/okhttp syncs did):

```sh
# agent15: baseline old layout, v4.0 new core/ layout
curl -sL https://codeload.github.com/ptrd/agent15/tar.gz/977b893        | tar -xz   # src/main/java
curl -sL https://codeload.github.com/ptrd/agent15/tar.gz/refs/tags/v4.0 | tar -xz   # core/src/main/java
# kwik: both at core/src/main/java
curl -sL https://codeload.github.com/ptrd/kwik/tar.gz/edb3155f           | tar -xz
curl -sL https://codeload.github.com/ptrd/kwik/tar.gz/refs/tags/v0.12.3  | tar -xz
```

Assemble each tag's `tech/kwik/{agent15,core}` tree, `diff -rq baseline target` for the upstream
delta, `diff -rq local baseline` for the fork deviations, then per file: unchanged -> nothing;
changed & identical here to baseline -> copy target; changed & deviating -> `git merge-file <here>
<baseline> <target>`; new -> copy; removed upstream -> check nothing here depends on it.

## Verify

Compile `impersonator-agent15` first (it has no impersonator deps), then `impersonator-kwik`, then the
whole reactor; run each module's tests. Network-dependent tests reach `gzmtx.cn:8444` (the h3 field
echo, whose cert/`h3fp.service` was fixed this session) and `*.badssl.com`; a failure there that is a
connection/cert problem is environmental, not the sync. Finally update `quic/agent15/UPSTREAM.md` and
`quic/kwik/UPSTREAM.md` baselines and their "what changed" sections, bump the flupke dep in the three
poms, and delete this file.
