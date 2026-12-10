package minica.admin;

import minica.service.AdminUserService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@Configuration
public class AdminAuthConfig implements WebMvcConfigurer {

    private final AdminUserService adminUserService;

    @Value("${minica.admin-username:admin}")
    private String adminUsername;

    public AdminAuthConfig(AdminUserService adminUserService) {
        this.adminUserService = adminUserService;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new AdminAuthInterceptor())
                .addPathPatterns("/admin/**", "/admin")
                .excludePathPatterns("/admin/logout");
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
                response.getWriter().write("{\"error\":\"unauthorized\",\"message\":\"请先登录\"}");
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
