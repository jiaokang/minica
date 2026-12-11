package minica.api;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.servlet.HandlerInterceptor;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 保护 /api/v1 的 API Key 鉴权。
 *
 * <p>接受两种头（任一命中即可）：
 * <ul>
 *   <li>{@code X-API-Key: &lt;key&gt;}</li>
 *   <li>{@code Authorization: Bearer &lt;key&gt;}</li>
 * </ul>
 *
 * <p>支持配置多个 key（逗号分隔）用于轮换。比较使用 {@link MessageDigest#isEqual}
 * 做定长比较，避免按字节提前返回造成的时序侧信道。
 */
public class ApiKeyAuthInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(ApiKeyAuthInterceptor.class);

    private final List<byte[]> keyBytes;

    public ApiKeyAuthInterceptor(List<String> keys) {
        List<byte[]> list = new ArrayList<>();
        for (String key : keys) {
            if (key != null && !key.trim().isEmpty()) {
                list.add(key.trim().getBytes(StandardCharsets.UTF_8));
            }
        }
        this.keyBytes = Collections.unmodifiableList(list);
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response,
                             Object handler) throws Exception {
        // CORS 预检不带凭据，直接放行
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) return true;

        String presented = extractKey(request);
        if (presented != null && matches(presented)) return true;

        log.warn("API 鉴权失败: {} {} from {}", request.getMethod(), request.getRequestURI(),
                request.getRemoteAddr());
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader("WWW-Authenticate", "Bearer realm=\"minica\"");
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"error\":\"unauthorized\","
                + "\"message\":\"missing or invalid API key\"}");
        return false;
    }

    private boolean matches(String presented) {
        byte[] candidate = presented.getBytes(StandardCharsets.UTF_8);
        boolean ok = false;
        // 不提前 break：无论是否命中都走完所有 key，保持耗时一致
        for (byte[] key : keyBytes) {
            ok |= MessageDigest.isEqual(candidate, key);
        }
        return ok;
    }

    private static String extractKey(HttpServletRequest request) {
        String apiKey = request.getHeader("X-API-Key");
        if (apiKey != null && !apiKey.trim().isEmpty()) return apiKey.trim();

        String auth = request.getHeader("Authorization");
        if (auth != null) {
            String value = auth.trim();
            if (value.regionMatches(true, 0, "Bearer ", 0, 7)) {
                String token = value.substring(7).trim();
                if (!token.isEmpty()) return token;
            }
        }
        return null;
    }
}
