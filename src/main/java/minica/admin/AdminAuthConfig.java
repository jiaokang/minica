package minica.admin;

import minica.service.AdminUserService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@Configuration
public class AdminAuthConfig implements WebMvcConfigurer {

    private final AdminUserService adminUserService;
    private final MessageSource messages;

    @Value("${minica.admin-username:admin}")
    private String adminUsername;

    public AdminAuthConfig(AdminUserService adminUserService, MessageSource messages) {
        this.adminUserService = adminUserService;
        this.messages = messages;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new AdminAuthInterceptor())
                .addPathPatterns("/admin/**", "/admin")
                // 语言切换必须在未登录时也可用，否则登录页上点 English 会被弹回登录页
                .excludePathPatterns("/admin/logout", "/admin/lang");
    }

    class AdminAuthInterceptor implements HandlerInterceptor {
        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response,
                                  Object handler) throws Exception {
            Object user = request.getSession(false) == null ? null
                    : request.getSession(false).getAttribute("admin");
            if (user != null) return true;

            // 未登录：页面跳转登录页，API 返回 401
            if (isAjax(request)) {
                response.setStatus(401);
                response.setContentType("application/json;charset=UTF-8");
                String message = messages.getMessage("login.required", null,
                        LocaleContextHolder.getLocale());
                response.getWriter().write("{\"error\":\"unauthorized\",\"message\":\""
                        + message + "\"}");
                return false;
            }
            response.sendRedirect("/login");
            return false;
        }

        private boolean isAjax(HttpServletRequest request) {
            return "XMLHttpRequest".equals(request.getHeader("X-Requested-With"))
                    || request.getRequestURI().startsWith("/admin/api");
        }
    }
}
