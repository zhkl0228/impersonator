package com.github.zhkl0228.impersonator;

import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What {@code fillRequestHeaders} does with headers the caller already set.
 * <p>
 * The profiles used to put their navigation values unconditionally, so a fetch the caller had
 * described as {@code Sec-Fetch-Mode: cors} with a JSON Accept went out as a document navigation -
 * a combination no browser sends, and exactly the sort of thing a fingerprint check reads. The
 * request-context headers are the caller's to describe and the profile's only to default; the
 * identity headers stay forced, because they have to agree with the TLS fingerprint.
 * <p>
 * Asserted on the map, in insertion order, because that order is the wire order the interceptor
 * writes back. The map is seeded the way the interceptor seeds it: the caller's headers first,
 * then the user agent.
 */
public class RequestHeadersTest extends TestCase {

    private static ImpersonatorApi[] profiles() {
        return new ImpersonatorApi[]{
                ImpersonatorFactory.macChrome(),
                ImpersonatorFactory.android(),
                ImpersonatorFactory.macFirefox(),
                ImpersonatorFactory.macSafari(),
                ImpersonatorFactory.ios(),
        };
    }

    private static Map<String, String> fill(ImpersonatorApi api, Map<String, String> caller) {
        Map<String, String> headers = new LinkedHashMap<>(caller);
        headers.put("User-Agent", ((Impersonator) api).getUserAgent());
        ((Impersonator) api).fillRequestHeaders(headers);
        return headers;
    }

    private static List<String> names(Map<String, String> headers) {
        return new ArrayList<>(headers.keySet());
    }

    private static String value(Map<String, String> headers, String name) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private static int count(Map<String, String> headers, String name) {
        int found = 0;
        for (String key : headers.keySet()) {
            if (key.equalsIgnoreCase(name)) {
                found++;
            }
        }
        return found;
    }

    /**
     * A caller who set nothing gets exactly what they got before caller values were respected:
     * the navigation defaults, in the browser's order. This is the compatibility promise the
     * change is not allowed to break, so the whole order is named for each profile rather than
     * spot-checked.
     */
    public void testDefaultsAndOrderUnchangedWhenCallerSetsNothing() {
        Map<String, String> chrome = fill(ImpersonatorFactory.macChrome(), new LinkedHashMap<>());
        assertEquals(Arrays.asList("Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
                        "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site",
                        "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Accept-Encoding",
                        "Accept-Language", "Priority"),
                names(chrome));
        assertEquals("navigate", chrome.get("Sec-Fetch-Mode"));
        assertEquals("document", chrome.get("Sec-Fetch-Dest"));
        assertEquals("?1", chrome.get("Sec-Fetch-User"));
        assertTrue(chrome.get("Accept").startsWith("text/html"));

        Map<String, String> android = fill(ImpersonatorFactory.android(), new LinkedHashMap<>());
        assertEquals(names(chrome), names(android));
        assertEquals("?1", android.get("Sec-Ch-Ua-Mobile"));

        Map<String, String> firefox = fill(ImpersonatorFactory.macFirefox(), new LinkedHashMap<>());
        assertEquals(Arrays.asList("User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
                        "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
                        "Sec-Fetch-Site", "Sec-Fetch-User", "Priority", "TE"),
                names(firefox));
        assertEquals("navigate", firefox.get("Sec-Fetch-Mode"));

        Map<String, String> safari = fill(ImpersonatorFactory.macSafari(), new LinkedHashMap<>());
        assertEquals(Arrays.asList("Sec-Fetch-Dest", "User-Agent", "Accept", "Sec-Fetch-Site",
                        "Sec-Fetch-Mode", "Accept-Language", "Priority", "Accept-Encoding"),
                names(safari));

        Map<String, String> ios = fill(ImpersonatorFactory.ios(), new LinkedHashMap<>());
        assertEquals(names(safari), names(ios));
    }

    /**
     * The reported case: a JSON fetch. Every header the caller used to describe it survives, on
     * every profile, and the navigation-only pair is not added back - Sec-Fetch-User on a cors
     * fetch is as much of a tell as the navigate mode it replaced.
     */
    public void testCallerRequestContextHeadersWin() {
        for (ImpersonatorApi api : profiles()) {
            Map<String, String> caller = new LinkedHashMap<>();
            caller.put("Accept", "application/json");
            caller.put("Sec-Fetch-Mode", "cors");
            caller.put("Sec-Fetch-Dest", "empty");
            caller.put("Sec-Fetch-Site", "same-origin");
            Map<String, String> headers = fill(api, caller);

            assertEquals("application/json", value(headers, "Accept"));
            assertEquals("cors", value(headers, "Sec-Fetch-Mode"));
            assertEquals("empty", value(headers, "Sec-Fetch-Dest"));
            assertEquals("same-origin", value(headers, "Sec-Fetch-Site"));
            assertNull("no Sec-Fetch-User on a fetch: " + headers,
                    value(headers, "Sec-Fetch-User"));
            assertNull("no Upgrade-Insecure-Requests on a fetch: " + headers,
                    value(headers, "Upgrade-Insecure-Requests"));
        }
    }

    /**
     * Header names are case-insensitive and callers write them every way. A lowercase
     * {@code sec-fetch-mode} must be recognised as the caller's value, not left in the map next
     * to a profile-written {@code Sec-Fetch-Mode} for the interceptor to send both of.
     */
    public void testLowercaseCallerHeadersAreNotDuplicated() {
        for (ImpersonatorApi api : profiles()) {
            Map<String, String> caller = new LinkedHashMap<>();
            caller.put("accept", "application/json");
            caller.put("sec-fetch-mode", "cors");
            caller.put("sec-fetch-dest", "empty");
            caller.put("accept-encoding", "gzip");
            Map<String, String> headers = fill(api, caller);

            assertEquals(1, count(headers, "Accept"));
            assertEquals(1, count(headers, "Sec-Fetch-Mode"));
            assertEquals(1, count(headers, "Sec-Fetch-Dest"));
            assertEquals(1, count(headers, "Accept-Encoding"));
            assertEquals("application/json", value(headers, "Accept"));
            assertEquals("cors", value(headers, "Sec-Fetch-Mode"));
            assertEquals("gzip", value(headers, "Accept-Encoding"));
            assertNull(value(headers, "Sec-Fetch-User"));
        }
    }

    /**
     * Identity is not the caller's to redescribe per request: client hints that disagreed with
     * the TLS fingerprint would be a worse tell than the one this change removes. The user agent
     * seeded by the interceptor - the profile's own, or the one the client was built with -
     * stays where the profile puts it.
     */
    public void testIdentityHeadersStayForced() {
        for (ImpersonatorApi api : new ImpersonatorApi[]{
                ImpersonatorFactory.macChrome(), ImpersonatorFactory.android()}) {
            Map<String, String> caller = new LinkedHashMap<>();
            caller.put("sec-ch-ua", "\"Not?A_Brand\";v=\"99\"");
            caller.put("Sec-Ch-Ua-Platform", "\"Windows\"");
            Map<String, String> headers = fill(api, caller);

            assertEquals(1, count(headers, "Sec-Ch-Ua"));
            assertEquals(1, count(headers, "Sec-Ch-Ua-Platform"));
            assertFalse(headers.get("Sec-Ch-Ua").contains("99"));
            assertFalse("\"Windows\"".equals(headers.get("Sec-Ch-Ua-Platform")));
            assertEquals(((Impersonator) api).getUserAgent(), headers.get("User-Agent"));
        }
    }

    /**
     * A navigation the caller described themselves - mode set to navigate, the rest left alone -
     * still gets the navigation-only defaults. Only a request described as something else goes
     * without them.
     */
    public void testExplicitNavigationStillGetsNavigationDefaults() {
        for (ImpersonatorApi api : new ImpersonatorApi[]{
                ImpersonatorFactory.macChrome(), ImpersonatorFactory.macFirefox()}) {
            Map<String, String> caller = new LinkedHashMap<>();
            caller.put("Sec-Fetch-Mode", "navigate");
            Map<String, String> headers = fill(api, caller);

            assertEquals("?1", value(headers, "Sec-Fetch-User"));
            assertEquals("1", value(headers, "Upgrade-Insecure-Requests"));
        }
    }
}
