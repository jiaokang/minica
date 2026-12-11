package minica.api;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class ApiKeyAuthInterceptorTest {

    private final ApiKeyAuthInterceptor interceptor =
            new ApiKeyAuthInterceptor(Arrays.asList("key-one", "key-two"));

    private MockHttpServletRequest request(String method) {
        return new MockHttpServletRequest(method, "/api/v1/certs");
    }

    @Test
    public void rejectsMissingKey() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertFalse(interceptor.preHandle(request("POST"), response, new Object()));
        assertEquals(401, response.getStatus());
        assertEquals("Bearer realm=\"minica\"", response.getHeader("WWW-Authenticate"));
        assertTrue(response.getContentAsString().contains("unauthorized"));
    }

    @Test
    public void rejectsWrongKey() throws Exception {
        MockHttpServletRequest request = request("POST");
        request.addHeader("X-API-Key", "not-the-key");
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertFalse(interceptor.preHandle(request, response, new Object()));
        assertEquals(401, response.getStatus());
    }

    @Test
    public void acceptsXApiKeyHeader() throws Exception {
        MockHttpServletRequest request = request("POST");
        request.addHeader("X-API-Key", "key-one");
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertTrue(interceptor.preHandle(request, response, new Object()));
        assertEquals(200, response.getStatus());
    }

    @Test
    public void acceptsBearerToken() throws Exception {
        MockHttpServletRequest request = request("POST");
        request.addHeader("Authorization", "Bearer key-two");
        assertTrue(interceptor.preHandle(request, new MockHttpServletResponse(), new Object()));
    }

    @Test
    public void bearerSchemeIsCaseInsensitive() throws Exception {
        MockHttpServletRequest request = request("GET");
        request.addHeader("Authorization", "bearer key-one");
        assertTrue(interceptor.preHandle(request, new MockHttpServletResponse(), new Object()));
    }

    @Test
    public void acceptsAnyConfiguredKeyForRotation() throws Exception {
        MockHttpServletRequest oldKey = request("GET");
        oldKey.addHeader("X-API-Key", "key-one");
        assertTrue(interceptor.preHandle(oldKey, new MockHttpServletResponse(), new Object()));

        MockHttpServletRequest newKey = request("GET");
        newKey.addHeader("X-API-Key", "key-two");
        assertTrue(interceptor.preHandle(newKey, new MockHttpServletResponse(), new Object()));
    }

    @Test
    public void allowsCorsPreflightWithoutKey() throws Exception {
        assertTrue(interceptor.preHandle(request("OPTIONS"), new MockHttpServletResponse(), new Object()));
    }

    @Test
    public void blankConfiguredKeysNeverMatch() throws Exception {
        ApiKeyAuthInterceptor blankKeys = new ApiKeyAuthInterceptor(
                Collections.singletonList("   "));
        MockHttpServletRequest request = request("GET");
        request.addHeader("X-API-Key", "");
        assertFalse(blankKeys.preHandle(request, new MockHttpServletResponse(), new Object()));
    }
}
