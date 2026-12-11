package minica.admin;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import javax.servlet.http.Cookie;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 回归测试：登录页上的语言切换必须可用。
 *
 * <p>之前 /admin/lang 被 AdminAuthInterceptor 拦住，未登录时直接 302 回 /login，
 * cookie 从未写入，表现为"点 EN 没反应"。
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "minica.db=target/test-lang.db",
    "minica.keys=target/test-lang-keys.p12",
    "minica.key-password=testpass",
    "minica.crl-base-url=http://127.0.0.1:18081",
    "minica.admin-username=admin",
    "minica.admin-password=admin123",
    "spring.datasource.url=jdbc:sqlite:target/test-lang.db"
})
public class AdminLanguageIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    public void switchingLanguageWorksWithoutLoginAndReturnsToLoginPage() throws Exception {
        mockMvc.perform(get("/admin/lang").param("lang", "en")
                        .header("Referer", "http://localhost/login"))
                .andExpect(status().is3xxRedirection())
                .andExpect(cookie().value("minica_lang", "en"))
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    public void switchingBackToChineseWorksWithoutLogin() throws Exception {
        mockMvc.perform(get("/admin/lang").param("lang", "zh-CN")
                        .header("Referer", "http://localhost/admin/certs"))
                .andExpect(status().is3xxRedirection())
                .andExpect(cookie().exists("minica_lang"))
                .andExpect(redirectedUrl("/admin/certs"));
    }

    @Test
    public void loginPageDefaultsToChinese() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("管理员登录")));
    }

    @Test
    public void loginPageRendersEnglishWithLanguageCookie() throws Exception {
        mockMvc.perform(get("/login").cookie(new Cookie("minica_lang", "en")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Admin sign in")));
    }
}
