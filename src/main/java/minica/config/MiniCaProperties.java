package minica.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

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

    public String getDb() { return db; }
    public String getKeys() { return keys; }
    public String getKeyPassword() { return keyPassword; }
    public char[] getKeyPasswordChars() { return keyPassword.toCharArray(); }
    public String getCrlBaseUrl() { return crlBaseUrl; }
    public String getAdminUsername() { return adminUsername; }
    public String getAdminPassword() { return adminPassword; }
    public int getValidityMaxMonths() { return validityMaxMonths; }
    public String getDefaultSubject() { return defaultSubject; }
}
