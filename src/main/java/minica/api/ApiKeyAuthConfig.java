package minica.api;

import minica.config.MiniCaProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * 为 /api/v1 注册 API Key 鉴权。
 *
 * <p>未配置 {@code minica.api-key}（或 {@code MINICA_API_KEY}）时不注册拦截器，
 * 接口保持匿名可访问，并在启动日志中告警 —— 保持向后兼容，避免升级后
 * 既有集成悄无声息地变成 401。
 */
@Configuration
public class ApiKeyAuthConfig implements WebMvcConfigurer {

    private static final Logger log = LoggerFactory.getLogger(ApiKeyAuthConfig.class);

    private final MiniCaProperties props;

    public ApiKeyAuthConfig(MiniCaProperties props) {
        this.props = props;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        List<String> keys = props.getApiKeys();
        if (keys.isEmpty()) {
            log.warn("⚠ 未配置 minica.api-key，/api/v1 允许匿名访问；部署到测试环境请设置 MINICA_API_KEY");
            return;
        }
        registry.addInterceptor(new ApiKeyAuthInterceptor(keys))
                .addPathPatterns("/api/v1/**")
                // 健康检查留给探针，不要求凭据
                .excludePathPatterns("/api/v1/health");
        log.info("API Key 鉴权已启用（{} 个 key），保护 /api/v1/**", keys.size());
    }
}
