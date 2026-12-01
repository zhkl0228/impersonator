# Vendored okhttp

`src/main/kotlin/okhttp3/**` is a copy of the `okhttp` module of
[okhttp](https://github.com/square/okhttp), Square's HTTP client, flattened from its Kotlin
Multiplatform source into a plain JVM module. It is under okhttp's Apache-2.0 licence.

| | |
|---|---|
| Upstream | https://github.com/square/okhttp |
| Subproject | `okhttp`, which is what the `com.squareup.okhttp3:okhttp` artifact is built from |
| Baseline tag | `parent-5.5.1`, commit `be5151ac3b63d3db405b9dbb62632c36cc6a657e` |
| Previous baseline | `parent-5.5.0`, commit `a94bdf152084d11acecd44dcd09ffef203f4f0aa` |
| Package names | unchanged (`okhttp3.*`) |
| Language | Kotlin, compiled to Java 8 bytecode by `kotlin-maven-plugin` |

okhttp pins no okhttp dependency version here - the source is vendored, not a dependency. The runtime
libraries it is built against (`okio`, the Kotlin stdlib, `animal-sniffer-annotations`) are declared in
`pom.xml`, and they track upstream's `gradle/libs.versions.toml`: `okio` is `3.18.1`, the same as
upstream. A re-sync checks that catalog for changes and follows them in `pom.xml`; `parent-5.5.1`
changed none of them.

## Why a copy and not a dependency

A browser's HTTP/2 and connection behaviour is a set of decisions okhttp makes for itself in
package-private code and offers no way to make differently:

- **The HTTP/2 fingerprint.** The SETTINGS frame, the HPACK dynamic table size, the order the
  (pseudo) header fields go out in, stream priority and window updates - all of it is decided inside
  `okhttp3.internal.http2`, and all of it is part of what distinguishes Chrome, Firefox and Safari on
  the wire. None is reachable from the public API.
- **The connection and its SSLContext.** Wiring the bctls-based `SSLContext` and profile in, and
  exposing what was actually sent, means reaching into `RealCall`, `RealConnection`, `ConnectPlan`,
  `EventListener` and the platform selection in `PlatformRegistry` - all internal.

So the client is built from a copy, with the hooks applied in place, rather than configured from
outside.

## What the copy is made of

okhttp 5.x is a Kotlin Multiplatform module. The JVM artifact's source is two source sets -
`okhttp/src/commonJvmAndroid/kotlin/okhttp3/**` and `okhttp/src/jvmMain/kotlin/okhttp3/**` (the
latter overlaid on the former, as the JVM-specific half) - plus the public-suffix resource. The copy
is those two source sets flattened into `src/main/kotlin/okhttp3/**`, plus
`src/main/resources/okhttp3/internal/publicsuffix/PublicSuffixDatabase.list`.

Not copied:

- `androidMain` (Android only), and the `jvmMain/java9` `module-info`;
- the GraalVM feature `internal/graal`, and the alternative security providers
  `internal/platform/ConscryptPlatform` and `OpenJSSEPlatform`, none of which this JVM fork uses;
- the `expect`/`actual` split: upstream's `OkHttp.kt` is an `expect object` and `OkHttp.jvm.kt` its
  JVM `actual`. The fork keeps one plain `OkHttp.kt`, so `OkHttp.jvm.kt` has no counterpart here.

Two upstream-generated files are materialised in the copy, because upstream produces them at build
time and this module does not run that generation:

- `internal/-InternalVersion.kt` - the `CONST_VERSION` string upstream fills in from the project
  version. It is bumped with the baseline (now `"5.5.1"`).
- `internal/idn/IdnaMappingTableInstance.kt` - the IDNA mapping table upstream generates from
  `IdnaMappingTable.txt`.

The impersonator's own Java API in `src/main/java` (`okhttp3.OkHttpClientFactory` and the interfaces
it exposes) is not part of the vendored copy and is not listed below.

## Deviations from the baseline

Each of these carries a fork hook in otherwise-upstream code; the rationale for each is in the commit
that introduced it (`git log -- okhttp/src/main/kotlin/okhttp3/<file>`).

| File | Change |
|---|---|
| `internal/http2/Hpack.kt`, `Http2Connection.kt`, `Http2ExchangeCodec.kt`, `Http2Reader.kt`, `Http2Stream.kt`, `Http2Writer.kt`, `Settings.kt`, `StreamResetException.kt` | the HTTP/2 fingerprint surface - the HPACK table size the profile advertises, the SETTINGS a profile sends, field order, and the frame bookkeeping around them |
| `internal/connection/ConnectPlan.kt` | passes `call.eventListener` into the connection, so a profile's connection reports what it sent |
| `internal/connection/RealCall.kt`, `RealConnection.kt` | the connection and call plumbing the profile and its `SSLContext` are wired through |
| `EventListener.kt` | the events the above report through |
| `internal/platform/PlatformRegistry.kt` | selects the fork's platform rather than probing for Conscrypt/OpenJSSE/Android |
| `internal/ws/RealWebSocket.kt` | the WebSocket path over the same connections |
| `internal/publicsuffix/PublicSuffixList.kt`, `PublicSuffixList.jvm.kt` | how the vendored `PublicSuffixDatabase.list` resource is located and read |
| `OkHttpClient.kt`, `OkHttp.kt` | client configuration surface, and the flattened `OkHttp` version object (see above) |

### New with no upstream counterpart

| File | What |
|---|---|
| `internal/-InternalVersion.kt`, `internal/idn/IdnaMappingTableInstance.kt` | the two materialised generated files described above |

## What changed from parent-5.5.0 to parent-5.5.1

A small security patch. The only upstream change inside the vendored tree is a certificate
blocklist for CVE-2026-111943:

- new `internal/tls/CertificateBlocklist.kt` - an `object` holding the SHA-256 hashes of the
  blocklisted certificates and an `isBlocklisted(Handshake)` check. Taken verbatim from `parent-5.5.1`;
- `ConnectPlan.kt` gained a branch in its TLS handshake that rejects a blocklisted server certificate
  with `SSLPeerUnverifiedException("... blocklisted by OkHttp")`. Three-way merged with the fork's
  `eventListener` deviation, which is elsewhere in the file; no conflict.

No dependency versions changed (upstream's `[versions]` catalog is identical between the two tags), so
`pom.xml`'s runtime dependencies are untouched. `CONST_VERSION` went `5.5.0` -> `5.5.1`.

## Re-syncing with upstream

As for the vendored bctls copy, the comparison is against the upstream tag itself (no verbatim-copy
commit exists to diff against):

```sh
for t in parent-5.5.1 <new tag>; do
  mkdir -p ../$t && curl -sL "https://codeload.github.com/square/okhttp/tar.gz/refs/tags/$t" \
    | tar -xz -C ../$t --strip-components=1 \
        "okhttp-$t/okhttp/src/jvmMain" "okhttp-$t/okhttp/src/commonJvmAndroid"
done
```

Assemble each tag's `okhttp3` tree - `commonJvmAndroid/kotlin/okhttp3` with `jvmMain/kotlin/okhttp3`
overlaid on it - and, for each file of `<new tag>` other than the not-copied set above:

- unchanged between the two tags: nothing to do;
- changed, and identical here to `parent-5.5.1`: copy the new one;
- changed, and deviating here: three-way merge, with `parent-5.5.1` as the base -
  `git merge-file <here> <parent-5.5.1> <new tag>`;
- new: copy it in.

Then bump `CONST_VERSION` in `internal/-InternalVersion.kt`, check `gradle/libs.versions.toml` for
`okio`/Kotlin/`animal-sniffer` changes and follow them in `pom.xml`, compile, run the module's tests,
and update this file's baseline and its section on what changed. A re-sync that jumps a minor or major
release will be far larger than this one; check that no file a deviation depends on was renamed, and
that the two source-set directories still hold the JVM source.
