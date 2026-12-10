package minica.service;

import minica.config.MiniCaProperties;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;

/**
 * 密钥库管理：PKCS12，alias=ca_ref。
 */
@Service
public class KeyService {

    private static final Logger log = LoggerFactory.getLogger(KeyService.class);
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private final File storeFile;
    private final char[] password;
    private final SecureRandom random = new SecureRandom();

    static {
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public KeyService(MiniCaProperties props) {
        this.storeFile = new File(props.getKeys()).getAbsoluteFile();
        this.password = props.getKeyPasswordChars();
        storeFile.getParentFile().mkdirs();
    }

    public synchronized KeyStore load() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12", BC);
        if (storeFile.isFile()) {
            try (InputStream in = new FileInputStream(storeFile)) {
                keyStore.load(in, password);
            }
        } else {
            keyStore.load(null, null);
        }
        return keyStore;
    }

    public synchronized void save(KeyStore keyStore) throws Exception {
        try (OutputStream out = new FileOutputStream(storeFile)) {
            keyStore.store(out, password);
        }
        log.info("密钥库已更新: {}", storeFile.getAbsolutePath());
    }

    public synchronized void saveEntry(String alias, PrivateKey privateKey, Certificate[] chain) throws Exception {
        KeyStore keyStore = load();
        keyStore.setKeyEntry(alias, privateKey, password, chain);
        save(keyStore);
    }

    public synchronized PrivateKey getPrivateKey(String alias) throws Exception {
        KeyStore keyStore = load();
        if (!keyStore.containsAlias(alias)) return null;
        return (PrivateKey) keyStore.getKey(alias, password);
    }

    public synchronized Certificate getCertificate(String alias) throws Exception {
        KeyStore keyStore = load();
        return keyStore.getCertificate(alias);
    }

    public synchronized boolean hasEntry(String alias) throws Exception {
        return load().containsAlias(alias);
    }

    public synchronized void deleteEntry(String alias) throws Exception {
        KeyStore keyStore = load();
        keyStore.deleteEntry(alias);
        save(keyStore);
    }

    public synchronized void removePrivateKey(String alias, Certificate cert) throws Exception {
        // 移除私钥但保留证书（信任锚）：PKCS12 做不到只删私钥，用 trusted cert entry 替换
        KeyStore keyStore = load();
        keyStore.deleteEntry(alias);
        keyStore.setCertificateEntry(alias, cert);
        save(keyStore);
    }

    /** 生成 SM2 或 RSA 密钥对 */
    public KeyPair generateKeyPair(String algo) throws Exception {
        if ("SM2".equalsIgnoreCase(algo)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BC);
            generator.initialize(new ECGenParameterSpec("sm2p256v1"), random);
            return generator.generateKeyPair();
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", BC);
        generator.initialize(2048, random);
        return generator.generateKeyPair();
    }

    /** 校验私钥与证书公钥匹配 */
    public static boolean keyMatches(PrivateKey privateKey, PublicKey publicKey) {
        return java.util.Arrays.equals(privateKey.getEncoded(), publicKey.getEncoded());
    }
}
