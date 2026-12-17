package com.github.zhkl0228.impersonator;

import okhttp3.Http2Connection;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.tls.crypto.impl.jcajce.RealityJcaTlsCryptoProvider;
import org.bouncycastle.tls.ClientHello;
import org.bouncycastle.tls.EchConfig;
import org.bouncycastle.tls.EchConfigList;
import org.bouncycastle.tls.ExtensionType;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.util.encoders.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.DataOutput;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Vector;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;

public abstract class ImpersonatorFactory implements Impersonator, ImpersonatorApi {

    private static final Logger log = LoggerFactory.getLogger(ImpersonatorFactory.class);

    /** The BouncyCastle provider everything here resolves algorithms against; see the static block. */
    private static final Provider BC_PROVIDER;

    /** The JSSE provider every {@link #newSSLContext} is built on; see the static block. */
    private static final Provider JSSE_PROVIDER;

    static {
        /*
         * Both providers are instances of this class loader's own classes, held here and handed to
         * SSLContext.getInstance directly - never looked up by name. The Security provider list is
         * JVM-wide and outlives a web application: after a hot redeploy the name "BCJSSE" still
         * resolves to the instance the previous deployment registered, whose class loader is closed.
         * Classes it had already loaded keep working, the first one it had not (2026-10-11:
         * org.bouncycastle.jsse.provider.SSLSocketUtil, from ProvSSLSocketFactory.createSocket) fails
         * with NoClassDefFoundError on every connection until the JVM restarts.
         *
         * They are still registered when nothing is under those names yet, for code elsewhere that
         * does look them up by name; nothing in this library depends on that registration.
         */
        BC_PROVIDER = new BouncyCastleProvider();
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BC_PROVIDER);
        }
        JSSE_PROVIDER = new BouncyCastleJsseProvider(BC_PROVIDER);
        if(Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME) == null) {
            /*
             * Pinned to BouncyCastle rather than left to search the provider list. Providers are
             * appended, so the JDK's own come first, and from Java 24 one of them answers for
             * ML-KEM. BouncyCastle then hands its own MLKEMParameterSpec to a foreign
             * KeyPairGenerator, which rejects it, and concludes it cannot do X25519MLKEM768 - while
             * the profile writes the supported_groups extension itself and keeps advertising the
             * group. The ClientHello then offers a group it has no key share for, which is not what
             * the browser sends and makes any server that prefers it ask for one in a
             * HelloRetryRequest. Pinning keeps the handshake the same on every JDK, which is the
             * whole point of impersonating one browser.
             */
            Security.addProvider(JSSE_PROVIDER);
        }
    }

    /**
     * The platform's own root store, which is what {@link #newSSLContext(KeyManager[], TrustManager[])}
     * uses when the caller names no trust manager of its own. A browser validates the chain, so the
     * default here has to as well; a caller that really wants to accept anything, an intercepting
     * proxy being the usual reason, asks for {@link #TRUST_ANY_CERTIFICATE} or passes its own trust
     * manager.
     */
    public static final X509TrustManager DEFAULT_TRUST_MANAGER = loadDefaultTrustManager();

    /**
     * Checks nothing, so every certificate is accepted. Backs
     * {@link #newTrustAnyCertificateSSLContext()}, and is public so a caller assembling its own
     * {@link TrustManager} array can reuse it.
     */
    public static final X509TrustManager TRUST_ANY_CERTIFICATE = new X509TrustManager() {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }
        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }
        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };

    private static X509TrustManager loadDefaultTrustManager() {
        String algorithm = TrustManagerFactory.getDefaultAlgorithm();
        try {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(algorithm);
            // A null KeyStore means the platform's default trust store.
            factory.init((KeyStore) null);
            TrustManager[] trustManagers = factory.getTrustManagers();
            for (TrustManager trustManager : trustManagers) {
                if (trustManager instanceof X509TrustManager) {
                    return (X509TrustManager) trustManager;
                }
            }
            throw new IllegalStateException("TrustManagerFactory." + algorithm
                    + " produced no X509TrustManager: " + Arrays.toString(trustManagers));
        } catch (NoSuchAlgorithmException | KeyStoreException e) {
            throw new IllegalStateException("load the default trust store for " + algorithm, e);
        }
    }

    public static ImpersonatorApi macChrome() {
        return new MacChrome();
    }

    public static ImpersonatorApi macSafari() {
        return MacSafari.newMacSafari();
    }

    public static ImpersonatorApi macFirefox() {
        return new MacFirefox();
    }

    public static ImpersonatorApi ios() {
        return MacSafari.newIOS();
    }

    public static ImpersonatorApi android() {
        return new Android();
    }

    /**
     * Removes every entry whose name matches {@code name} ignoring case and returns the first value
     * found, or null. Header names are case-insensitive on the wire but the map the interceptor hands
     * over keeps whatever case the caller wrote, so a plain {@code remove("Sec-Fetch-Mode")} would
     * leave a caller's {@code sec-fetch-mode} behind to be sent as a second, contradictory header.
     */
    protected static String removeHeader(Map<String, String> headers, String name) {
        String value = null;
        java.util.Iterator<Map.Entry<String, String>> it = headers.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, String> entry = it.next();
            if (entry.getKey().equalsIgnoreCase(name)) {
                if (value == null) {
                    value = entry.getValue();
                }
                it.remove();
            }
        }
        return value;
    }

    /** The caller's value for {@code name}, matched ignoring case, or null if they set none. */
    protected static String headerValue(Map<String, String> headers, String name) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    /**
     * Puts {@code name} at the profile's position in the order, keeping the caller's value when they
     * set one. Request-context headers - Accept, the Sec-Fetch family, Accept-Encoding and friends -
     * describe this one request, and only the caller knows whether it is a navigation, an XHR or an
     * image; the profile's navigation values are defaults for when they said nothing, not a verdict
     * over what they said. Moving the entry rather than leaving it where the caller put it keeps the
     * browser's wire order, which is part of the fingerprint.
     */
    protected static void putDefault(Map<String, String> headers, String name, String defaultValue) {
        String callerValue = removeHeader(headers, name);
        headers.put(name, callerValue != null ? callerValue : defaultValue);
    }

    /**
     * Like {@link #putDefault} for the headers only a navigation carries - Sec-Fetch-User and
     * Upgrade-Insecure-Requests. A caller who set one is respected either way; a caller who set
     * neither gets the default only on a navigation, because adding Sec-Fetch-User to a fetch the
     * caller already described as cors is a combination no browser sends.
     */
    protected static void putNavigationDefault(Map<String, String> headers, String name,
                                               String defaultValue, boolean navigation) {
        String callerValue = removeHeader(headers, name);
        if (callerValue != null) {
            headers.put(name, callerValue);
        } else if (navigation) {
            headers.put(name, defaultValue);
        }
    }

    /**
     * Puts {@code name} at the profile's position with the profile's value, discarding the caller's.
     * For identity headers - User-Agent and the client hints - which have to agree with the TLS and
     * HTTP/2 fingerprint this profile sends; a caller who wants a different user agent asks for one
     * when the client is built, where it is seeded into the map before this runs.
     */
    protected static void putForced(Map<String, String> headers, String name, String value) {
        removeHeader(headers, name);
        headers.put(name, value);
    }

    /** Whether this request is a navigation: the caller said so, or said nothing at all. */
    protected static boolean isNavigation(Map<String, String> headers) {
        String mode = headerValue(headers, "Sec-Fetch-Mode");
        return mode == null || "navigate".equalsIgnoreCase(mode.trim());
    }

    @Override
    public SSLContext newSSLContext(KeyManager[] km, TrustManager[] tm) {
        try {
            if (tm == null || tm.length == 0) {
                tm = new TrustManager[]{
                        DEFAULT_TRUST_MANAGER
                };
            }
            SSLContext context = SSLContext.getInstance("TLSv1.3", JSSE_PROVIDER);
            context.init(km, tm, new SecureRandomWrap(this));
            return context;
        } catch (NoSuchAlgorithmException | KeyManagementException e) {
            throw new IllegalStateException("newContext", e);
        }
    }

    @Override
    public SSLContext newRealityContext(RealityConfig realityConfig) {
        if (realityConfig == null) {
            throw new IllegalArgumentException("a REALITY context needs the server's public key and shortId");
        }
        try {
            /*
             * Its own JSSE provider instance, carrying the crypto that reads a REALITY server's
             * temporary certificate - which is not a valid X.509 certificate, so no ordinary parser
             * will take it. Deliberately not registered with Security: it would then answer for every
             * TLS connection in the JVM, and it can read nothing but that one kind of certificate.
             *
             * The trust manager is the one that checks nothing, because on a REALITY connection
             * nothing asks it to: the certificate is judged by the authentication key the ClientHello
             * established, and a chain would be beside the point.
             */
            SSLContext context = SSLContext.getInstance("TLSv1.3", new BouncyCastleJsseProvider(false,
                    new RealityJcaTlsCryptoProvider().setProvider(BC_PROVIDER)));
            context.init(null, new TrustManager[]{TRUST_ANY_CERTIFICATE},
                    new SecureRandomWrap(this, realityConfig));
            return context;
        } catch (NoSuchAlgorithmException | KeyManagementException e) {
            throw new IllegalStateException("newRealityContext", e);
        }
    }

    @Override
    public SSLContext newTrustAnyCertificateSSLContext() {
        return newSSLContext(null, new TrustManager[]{TRUST_ANY_CERTIFICATE});
    }

    /**
     * Sets the HTTP/2 SETTINGS, the connection window increment and the pseudo header order this
     * profile sends. Doing nothing, as here, leaves okhttp's own values in place.
     * <p>
     * The order the settings are set in is the order they go out in the SETTINGS frame, and that
     * order is part of the fingerprint. Which is why this fork gives two of okhttp's
     * {@code Settings} constants the ids RFC 7540 assigns them, {@code MAX_CONCURRENT_STREAMS} 3
     * instead of 4 and {@code INITIAL_WINDOW_SIZE} 4 instead of 7: the constant is now written to
     * the wire as is, so insertion order is frame order.
     */
    public void onHttp2ConnectionInit(Http2Connection http2Connection) {
    }

    public abstract void fillRequestHeaders(Map<String, String> headers);

    protected final void addSignatureAlgorithmsExtension(Map<Integer, byte[]> clientExtensions, SignatureAndHashAlgorithm... signatureAndHashAlgorithms) throws IOException {
        Vector<SignatureAndHashAlgorithm> supportedSignatureAlgorithms = new Vector<>(signatureAndHashAlgorithms.length);
        supportedSignatureAlgorithms.addAll(Arrays.asList(signatureAndHashAlgorithms));
        TlsExtensionsUtils.addSignatureAlgorithmsExtension(clientExtensions, supportedSignatureAlgorithms);
    }

    protected final void addDelegatedCredentialsExtension(Map<Integer, byte[]> clientExtensions, SignatureAndHashAlgorithm... signatureAndHashAlgorithms) throws IOException {
        Vector<SignatureAndHashAlgorithm> supportedSignatureAlgorithms = new Vector<>(signatureAndHashAlgorithms.length);
        supportedSignatureAlgorithms.addAll(Arrays.asList(signatureAndHashAlgorithms));
        TlsExtensionsUtils.addDelegatedCredentialsExtension(clientExtensions, supportedSignatureAlgorithms);
    }

    private static final SecureRandom GREASE_ECH_RANDOM = new SecureRandom();

    /**
     * Field sizes of the GREASE ECH sent by the browsers we impersonate: outer type,
     * HKDF-SHA256 / AES-128-GCM, a one byte config id and a 32 byte X25519 encapsulated key.
     */
    private static final int GREASE_ECH_KDF_ID = 0x0001;
    private static final int GREASE_ECH_AEAD_ID = 0x0001;
    private static final int GREASE_ECH_ENC_LENGTH = 32;

    /**
     * BoringSSL sizes the GREASE payload as {@code 32 * random(4..7) + 16}: a plausible padded
     * EncodedClientHelloInner, which RFC 9849 section 6.1.3 rounds to a multiple of 32, plus the
     * AEAD tag. So the length is one of 144, 176, 208 or 240, picked afresh per connection.
     * See {@code setup_ech_grease} in BoringSSL's {@code ssl/encrypted_client_hello.cc}.
     */
    private static final int GREASE_ECH_MIN_INNER_BLOCKS = 4;
    private static final int GREASE_ECH_MAX_INNER_BLOCKS = 7;
    private static final int GREASE_ECH_INNER_BLOCK_SIZE = 32;
    private static final int GREASE_ECH_AEAD_TAG_LENGTH = 16;

    /**
     * Adds the GREASE ECH a browser sends when it has no ECHConfig for the server. The config id,
     * the encapsulated key and the payload must be regenerated per connection: a fixed value would
     * be a stable identifier carried by every connection this library makes, which is exactly the
     * kind of thing the impersonation is meant to avoid.
     * <p>
     * Protected because a profile's QUIC ClientHello needs the same extension, and it is the same
     * browser sending it.
     */
    protected static void addGreaseEncryptedClientHelloExtension(Map<Integer, byte[]> clientExtensions) throws IOException {
        int innerBlocks = GREASE_ECH_MIN_INNER_BLOCKS
                + GREASE_ECH_RANDOM.nextInt(GREASE_ECH_MAX_INNER_BLOCKS - GREASE_ECH_MIN_INNER_BLOCKS + 1);
        int payloadLength = innerBlocks * GREASE_ECH_INNER_BLOCK_SIZE + GREASE_ECH_AEAD_TAG_LENGTH;
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(9 + GREASE_ECH_ENC_LENGTH + payloadLength)) {
            DataOutput dataOutput = new DataOutputStream(baos);
            dataOutput.writeByte(0); // ECHClientHelloType.outer
            dataOutput.writeShort(GREASE_ECH_KDF_ID);
            dataOutput.writeShort(GREASE_ECH_AEAD_ID);
            byte[] configId = new byte[1];
            GREASE_ECH_RANDOM.nextBytes(configId);
            dataOutput.write(configId);
            byte[] enc = new byte[GREASE_ECH_ENC_LENGTH];
            GREASE_ECH_RANDOM.nextBytes(enc);
            dataOutput.writeShort(enc.length);
            dataOutput.write(enc);
            byte[] payload = new byte[payloadLength];
            GREASE_ECH_RANDOM.nextBytes(payload);
            dataOutput.writeShort(payload.length);
            dataOutput.write(payload);
            clientExtensions.put(ExtensionType.encrypted_client_hello, baos.toByteArray());
        }
    }

    protected final void addSupportedGroupsExtension(Map<Integer, byte[]> clientExtensions, Integer... groups) throws IOException {
        Vector<Integer> supportedGroups = new Vector<>();
        Collections.addAll(supportedGroups, groups);
        TlsExtensionsUtils.addSupportedGroupsExtension(clientExtensions, supportedGroups);
    }

    /**
     * The supported_versions every browser here offers: TLS 1.3 then TLS 1.2, behind a GREASE value
     * drawn per connection. A profile needing a different list should call
     * {@link TlsExtensionsUtils#addSupportedVersionsExtensionClient} itself.
     */
    protected final void randomSupportedVersionsExtension(Map<Integer, byte[]> clientExtensions) throws IOException {
        int grease = randomGrease();
        TlsExtensionsUtils.addSupportedVersionsExtensionClient(clientExtensions, new ProtocolVersion[]{
                ProtocolVersion.get(grease >> 8, grease & 0xff),
                ProtocolVersion.TLSv13,
                ProtocolVersion.TLSv12
        });
    }

    protected static void randomExtension(Map<Integer, byte[]> clientExtensions, String order, byte[] firstGreaseData, byte[] lastGreaseData) {
        Map<Integer, byte[]> copy = new HashMap<>(clientExtensions);
        clientExtensions.clear();
        int grease = randomGrease();
        if (firstGreaseData != null) {
            clientExtensions.put(grease, firstGreaseData);
        }
        if (order == null) {
            List<Integer> keys = new ArrayList<>(copy.keySet());
            Collections.shuffle(keys);
            for (Integer key : keys) {
                byte[] data = copy.remove(key);
                clientExtensions.put(key, data);
            }
        } else {
            sortExtensions(clientExtensions, copy, order);
        }
        if (lastGreaseData != null) {
            while (true) {
                int random = randomGrease();
                if (random != grease) {
                    clientExtensions.put(random, lastGreaseData);
                    break;
                }
            }
        }
    }

    /**
     * The token that stands for "every extension this order does not name, in a fresh random order".
     * Firefox permutes its ClientHello and pins only its last two extensions, which is neither a
     * fixed order nor Chrome's shuffle of everything; see {@link ExtensionOrder}.
     */
    public static final String SHUFFLE_THE_REST = "*";

    public static void sortExtensions(Map<Integer,byte[]> clientExtensions, Map<Integer,byte[]> copy, String order) {
        if (copy == null) {
            copy = new HashMap<>(clientExtensions);
            clientExtensions.clear();
        }
        String[] tokens = order.split("-");
        for(String token : tokens) {
            if (SHUFFLE_THE_REST.equals(token)) {
                List<Integer> rest = new ArrayList<>(copy.keySet());
                rest.removeAll(namedTypes(tokens));
                Collections.shuffle(rest);
                for (Integer type : rest) {
                    clientExtensions.put(type, copy.remove(type));
                }
                continue;
            }
            int type = Integer.parseInt(token);
            byte[] data = copy.remove(type);
            if (data != null) {
                clientExtensions.put(type, data);
            }
        }
    }

    /**
     * The extension types an order names outright, which is what {@link #SHUFFLE_THE_REST} means by
     * "the rest": a type named after the wildcard keeps the place it was named in and does not also
     * turn up inside the shuffled block.
     */
    private static List<Integer> namedTypes(String[] tokens) {
        List<Integer> named = new ArrayList<>(tokens.length);
        for (String token : tokens) {
            if (!SHUFFLE_THE_REST.equals(token)) {
                named.add(Integer.parseInt(token));
            }
        }
        return named;
    }

    @Override
    public void onEstablishSession(Map<Integer, byte[]> clientExtensions) throws IOException {
        clientExtensions.put(ExtensionType.renegotiation_info, TlsUtils.encodeOpaque8(TlsUtils.EMPTY_BYTES));
    }

    @Override
    public final ExtensionOrder onSendClientHelloMessage(ClientHello clientHello, Map<Integer, byte[]> clientExtensions) throws IOException {
        clientExtensions.remove(ExtensionType.status_request_v2);
        clientExtensions.remove(ExtensionType.encrypt_then_mac);
        ExtensionOrder extensionOrder = onSendClientHelloMessageInternal(clientExtensions);
        if (supportEch) {
            addGreaseEncryptedClientHelloExtension(clientExtensions);
        }
        if (extensionListener != null) {
            extensionListener.onClientExtensionsBuilt(clientHello, clientExtensions);
        }
        return extensionOrder;
    }

    private ExtensionListener extensionListener;

    private final boolean supportEch;

    private EchConfigProvider echConfigProvider;


    @Override
    public boolean isEchSupported() {
        return supportEch;
    }

    /**
     * Replaces the DNS-over-HTTPS lookup installed for browsers that support ECH. Passing null
     * leaves only the GREASE ECH, which is what a browser sends when it has no ECHConfig.
     */
    @Override
    public void setEchConfigProvider(EchConfigProvider echConfigProvider) {
        if (!supportEch && null != echConfigProvider) {
            throw new UnsupportedOperationException(
                    getClass().getSimpleName() + " impersonates a browser that does not support Encrypted Client Hello");
        }
        this.echConfigProvider = echConfigProvider;
    }

    /**
     * What the servers themselves told us to come back with, which outranks whatever the provider
     * looks up: DNS is only how a client finds an ECHConfigList to begin with, and a server that
     * rejected one has just said which one it wants instead.
     */
    private final Map<String, byte[]> echRetryConfigs = new ConcurrentHashMap<>();

    /**
     * Marks a host as one to stop offering ECH to. A real ECHConfigList is never empty, so this
     * cannot collide with one, and the map itself cannot hold a null.
     */
    private static final byte[] ECH_DISABLED = new byte[0];

    @Override
    public byte[] getEchConfigList(String host) {
        if (null == host) {
            return null;
        }
        byte[] retryConfigs = echRetryConfigs.get(host);
        if (null != retryConfigs) {
            return ECH_DISABLED == retryConfigs ? null : retryConfigs;
        }
        EchConfigProvider echConfigProvider = this.echConfigProvider;
        return null == echConfigProvider ? null : echConfigProvider.getEchConfigList(host);
    }

    /**
     * Remembers what a server published when it rejected Encrypted Client Hello, so the next
     * connection to it offers that instead of the config the lookup produced. RFC 9849 section
     * 6.1.7.
     * <p>
     * Clients built by {@code OkHttpClientFactory} call this and retry once by themselves. It is
     * deliberately not on {@link ImpersonatorApi}: a caller driving the handshake some other way
     * reaches it by casting the profile to {@code ImpersonatorFactory}, which is what
     * {@code OkHttpClientFactory} demands of it anyway.
     * <p>
     * Only pass configs from a {@link org.bouncycastle.tls.TlsEchRejectedException}: those were
     * read from a connection authenticated for the ECHConfig's public_name, which is what makes
     * them the server's own rather than an on-path attacker's choice.
     *
     * @param retryConfigs the {@code retry_configs} the server published, or null if it published
     *                     none, which means Encrypted Client Hello is to be dropped for this host.
     * @throws IOException if the retry_configs are malformed. Configs that merely name algorithms
     *                     this library does not implement are not an error: RFC 9849 section 6.1.7
     *                     has the client treat ECH as securely disabled by the server and go back
     *                     without it. That is logged at warning with every config the server sent,
     *                     because it is also how we would learn that a server has moved on to
     *                     something worth implementing.
     */
    public void onEchRejected(String host, byte[] retryConfigs) throws IOException {
        if (null == host) {
            throw new NullPointerException("'host' cannot be null");
        }
        if (null == retryConfigs) {
            echRetryConfigs.put(host, ECH_DISABLED);
            return;
        }

        // Malformed still throws; unusable does not. Parsing skips versions we do not know, so an
        // empty result is the "no supported version" case RFC 9849 6.1.7 names explicitly.
        Vector<EchConfig> configs = EchConfigList.parse(retryConfigs);
        for (int i = 0; i < configs.size(); i++) {
            if (configs.elementAt(i).isSupported()) {
                echRetryConfigs.put(host, retryConfigs);
                return;
            }
        }

        echRetryConfigs.put(host, ECH_DISABLED);
        log.warn("Encrypted Client Hello disabled for {}: none of the retry_configs it published is usable, {}",
                host, describeEchConfigs(configs, retryConfigs));
    }

    /** Everything needed to add whatever the server has moved to, or to see that it is nonsense. */
    private static String describeEchConfigs(Vector<EchConfig> configs, byte[] retryConfigList) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < configs.size(); i++) {
            sb.append('[').append(i).append("] ").append(configs.elementAt(i).describe()).append("; ");
        }
        if (configs.isEmpty()) {
            sb.append("it holds no ECHConfig of a supported version; ");
        }
        return sb.append("retry_configs=").append(Hex.toHexString(retryConfigList)).toString();
    }

    @Override
    public void setExtensionListener(ExtensionListener extensionListener) {
        this.extensionListener = extensionListener;
    }

    protected abstract ExtensionOrder onSendClientHelloMessageInternal(Map<Integer, byte[]> clientExtensions) throws IOException;

    private final int[] cipherSuites;
    private final String userAgent;

    public String getUserAgent() {
        return userAgent;
    }

    @Override
    public int[] getCipherSuites() {
        return cipherSuites;
    }

    @Override
    public int[] getKeyShareGroups() {
        return null;
    }

    /**
     * @param supportEch whether the impersonated browser does Encrypted Client Hello. When it does,
     *                   every ClientHello carries an ECH extension: a real one when the host's
     *                   ECHConfigList can be resolved, and a GREASE one otherwise, which is exactly
     *                   how a browser behaves.
     */
    protected ImpersonatorFactory(String cipherSuites, String userAgent, boolean supportEch) {
        this.userAgent = userAgent;
        this.supportEch = supportEch;
        if (supportEch) {
            this.echConfigProvider = DnsOverHttpsEchConfigProvider.getInstance();
        }
        String[] tokens = cipherSuites.split("-");
        this.cipherSuites = new int[tokens.length];
        for (int i = 0; i < tokens.length; i++) {
            String token = tokens[i];
            if ("GREASE".equalsIgnoreCase(token)) {
                this.cipherSuites[i] = randomGrease();
            } else {
                int cipherSuite = Integer.parseInt(token);
                this.cipherSuites[i] = cipherSuite;
            }
        }
    }

    /**
     * Values to account for GREASE (Generate Random Extensions And Sustain Extensibility) as described here:
     * <a href="https://tools.ietf.org/html/draft-davidben-tls-grease-01">draft-davidben-tls-grease-01</a>.
     */
    private static final int[] GREASE = new int[] { 0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
            0xcaca, 0xdada, 0xeaea, 0xfafa };

    public static int randomGrease() {
        return GREASE[ThreadLocalRandom.current().nextInt(GREASE.length)];
    }

    public static boolean isGrease(int value) {
        for (int grease : GREASE) {
            if (grease == value) {
                return true;
            }
        }
        return false;
    }

}
