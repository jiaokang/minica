package minica.config;

import cn.hutool.core.util.StrUtil;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

import java.util.Collections;
import java.util.List;

@Configuration
public class MiniCaProperties {

    @Value("${minica.db:minica.db}")
    private String db;

    @Value("${minica.keys:minica-keys.p12}")
    private String keys;

    @Value("${minica.key-password:changeit}")
    private String keyPassword;

    @Value("${minica.crl-base-url:http://127.0.0.1:18081}")
    private String crlBaseUrl;

    @Value("${minica.admin-username:admin}")
    private String adminUsername;

    @Value("${minica.admin-password:admin123}")
    private String adminPassword;

    @Value("${minica.validity-max-months:36}")
    private int validityMaxMonths;

    @Value("${minica.default-subject:C=CN,O=MiniCA,OU=MiniCA,CN=MiniCA Root CA}")
    private String defaultSubject;

    /** 逗号分隔，支持多 key 轮换；为空表示不启用 API 鉴权 */
    @Value("${minica.api-key:}")
    private String apiKey;

    public String getDb() { return db; }
    public String getKeys() { return keys; }
    public String getKeyPassword() { return keyPassword; }
    public char[] getKeyPasswordChars() { return keyPassword.toCharArray(); }
    public String getCrlBaseUrl() { return crlBaseUrl; }
    public String getAdminUsername() { return adminUsername; }
    public String getAdminPassword() { return adminPassword; }
    public int getValidityMaxMonths() { return validityMaxMonths; }
    public String getDefaultSubject() { return defaultSubject; }

    /** 拆分配置里的多个 API Key（逗号分隔），空白返回空列表表示不启用鉴权 */
    public List<String> getApiKeys() {
        if (StrUtil.isBlank(apiKey)) return Collections.emptyList();
        return StrUtil.splitTrim(apiKey, ',');
    }
}
