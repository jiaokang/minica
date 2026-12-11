package minica.config;

import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.web.servlet.LocaleResolver;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.i18n.CookieLocaleResolver;
import org.springframework.web.servlet.i18n.LocaleChangeInterceptor;

import java.util.Locale;

/**
 * 管理端语言切换。
 *
 * <p>语言保存在 cookie（minica_lang）里，默认简体中文。通过 {@code ?lang=en}
 * 或 {@code ?lang=zh-CN} 切换，先在管理端生效，再写入 cookie 供后续请求使用。
 * 只对 /admin/** 与 /login 生效，避免影响 /api/v1。
 */
@Configuration
public class LocaleConfig implements WebMvcConfigurer {

    /**
     * 英文是 messages.properties（默认 bundle），中文是 messages_zh_CN.properties。
     * 关闭 fallbackToSystemLocale 很关键：否则请求 en 时若没有 messages_en，
     * 会回退到服务器系统语言（通常是 zh_CN），出现"切到英文还是中文"的问题。
     */
    @Bean
    public MessageSource messageSource() {
        ResourceBundleMessageSource source = new ResourceBundleMessageSource();
        source.setBasenames("messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        source.setUseCodeAsDefaultMessage(false);
        return source;
    }

    @Bean
    public LocaleResolver localeResolver() {
        CookieLocaleResolver resolver = new CookieLocaleResolver();
        resolver.setDefaultLocale(Locale.SIMPLIFIED_CHINESE);
        resolver.setCookieName("minica_lang");
        resolver.setCookieMaxAge(60 * 60 * 24 * 365);
        resolver.setCookiePath("/");
        return resolver;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        LocaleChangeInterceptor interceptor = new LocaleChangeInterceptor();
        interceptor.setParamName("lang");
        registry.addInterceptor(interceptor)
                .addPathPatterns("/admin/**", "/login");
    }
}
