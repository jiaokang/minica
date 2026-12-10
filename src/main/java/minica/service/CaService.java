package minica.service;

import minica.config.MiniCaProperties;
import minica.domain.CaRoot;
import minica.repo.CaRootRepo;
import minica.repo.CaStateRepo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.Optional;

@Service
public class CaService {

    private static final Logger log = LoggerFactory.getLogger(CaService.class);
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private final CaRootRepo caRootRepo;
    private final CaStateRepo caStateRepo;
    private final KeyService keyService;
    private final MiniCaProperties props;
    private final SecureRandom random = new SecureRandom();

    static {
        if (Security.getProvider(BC) == null) Security.addProvider(new BouncyCastleProvider());
    }

    public CaService(CaRootRepo caRootRepo, CaStateRepo caStateRepo,
                     KeyService keyService, MiniCaProperties props) {
        this.caRootRepo = caRootRepo;
        this.caStateRepo = caStateRepo;
        this.keyService = keyService;
        this.props = props;
    }

    /** 首启：若无可签发 CA，自动生成默认 SM2 / RSA 双根 */
    @PostConstruct
    public void init() throws Exception {
        if (props.getAdminPassword().equals("admin123")) {
            log.warn("⚠ 管理端使用默认密码 admin123，请及时修改 minica.admin-password");
        }
        List<CaRoot> issuable = caRootRepo.findIssuable();
        if (issuable.isEmpty()) {
            log.info("首次启动，自动生成默认 SM2 / RSA 双根 CA ...");
            generateRoot("MiniCA SM2 默认根", "SM2", props.getDefaultSubject(), 10, true);
            generateRoot("MiniCA RSA 默认根", "RSA",
                    props.getDefaultSubject().replace("CN=MiniCA Root CA", "CN=MiniCA RSA Root CA"), 10, true);
            log.info("默认双根 CA 已生成");
        } else {
            // 检查到期
            for (CaRoot ca : issuable) {
                try {
                    X509Certificate cert = parseCert(ca.getCertDer());
                    long daysLeft = (cert.getNotAfter().getTime() - System.currentTimeMillis()) / 86400000L;
                    if (daysLeft < 90) {
                        log.warn("⚠ CA [{}] 证书将在 {} 天后到期，请及时更新", ca.getAlias(), daysLeft);
                    }
                } catch (Exception e) {
                    log.warn("CA [{}] 到期检查失败: {}", ca.getCaRef(), e.getMessage());
                }
            }
        }
    }

    /** 生成自签根 CA */
    public CaRoot generateRoot(String alias, String algo, String subjectDn, int years, boolean isDefault)
            throws Exception {
        KeyPair keyPair = keyService.generateKeyPair(algo);
        String signAlg = "SM2".equalsIgnoreCase(algo) ? "SM3withSM2" : "SHA256withRSA";

        Date notBefore = new Date();
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.YEAR, years);
        Date notAfter = cal.getTime();

        X500Name name = new X500Name(subjectDn);
        BigInteger serial = new BigInteger(64, random).abs().max(BigInteger.ONE);

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, serial, notBefore, notAfter, name, keyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder(signAlg).setProvider(BC).build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().setProvider(BC)
                .getCertificate(builder.build(signer));

        // 生成 ca_ref
        int seq = caRootRepo.countByAlgoSource(algo, "generated") + 1;
        String caRef = "root-" + algo.toLowerCase() + (isDefault ? "-default" : "-" + seq);
        // 若 default 已存在则用序号
        if (caRootRepo.existsByRef(caRef)) {
            caRef = "root-" + algo.toLowerCase() + "-" + seq;
        }

        keyService.saveEntry(caRef, keyPair.getPrivate(), new java.security.cert.Certificate[]{cert});

        CaRoot root = new CaRoot();
        root.setCaRef(caRef);
        root.setAlias(alias);
        root.setAlgo(algo.toUpperCase());
        root.setSubjectDn(subjectDn);
        root.setSource("generated");
        root.setHasKey(true);
        root.setDefault(isDefault);
        root.setCertDer(cert.getEncoded());
        root.setNotBefore(toIso(notBefore));
        root.setNotAfter(toIso(notAfter));
        root.setCreatedAt(LocalDateTime.now().toString());
        caRootRepo.save(root);

        if (isDefault) {
            caRootRepo.setDefault(caRef, algo.toUpperCase());
        }
        caStateRepo.ensureExists(caRef);
        log.info("根 CA 已生成: caRef={}, algo={}, subject={}", caRef, algo, subjectDn);
        return root;
    }

    /** 导入根（带私钥：PKCS12） */
    public CaRoot importRootWithP12(String alias, byte[] p12Bytes, char[] p12Password) throws Exception {
        java.security.KeyStore p12 = java.security.KeyStore.getInstance("PKCS12", BC);
        p12.load(new ByteArrayInputStream(p12Bytes), p12Password);
        String entryAlias = p12.aliases().nextElement();
        PrivateKey privateKey = (PrivateKey) p12.getKey(entryAlias, p12Password);
        X509Certificate cert = (X509Certificate) p12.getCertificate(entryAlias);
        if (privateKey == null || cert == null) throw new IllegalArgumentException("PKCS12 中未找到私钥或证书");
        validateCaCert(cert);
        validateKeyMatch(privateKey, cert);
        return saveImported(alias, cert, privateKey, true);
    }

    /** 导入根（仅证书，PEM/DER） */
    public CaRoot importRootCertOnly(String alias, byte[] certBytes) throws Exception {
        X509Certificate cert = parseCertBytes(certBytes);
        validateCaCert(cert);
        return saveImported(alias, cert, null, false);
    }

    private CaRoot saveImported(String alias, X509Certificate cert, PrivateKey privateKey, boolean hasKey)
            throws Exception {
        String algo = detectAlgo(cert);
        int seq = caRootRepo.countByAlgoSource(algo, "imported") + 1;
        String caRef = "root-imported-" + algo.toLowerCase() + "-" + seq;

        if (hasKey) {
            keyService.saveEntry(caRef, privateKey, new java.security.cert.Certificate[]{cert});
        }

        CaRoot root = new CaRoot();
        root.setCaRef(caRef);
        root.setAlias(alias);
        root.setAlgo(algo);
        root.setSubjectDn(cert.getSubjectX500Principal().getName());
        root.setSource("imported");
        root.setHasKey(hasKey);
        root.setDefault(false);
        root.setCertDer(cert.getEncoded());
        root.setNotBefore(toIso(cert.getNotBefore()));
        root.setNotAfter(toIso(cert.getNotAfter()));
        root.setCreatedAt(LocalDateTime.now().toString());
        caRootRepo.save(root);
        caStateRepo.ensureExists(caRef);
        return root;
    }

    public List<CaRoot> listAll() { return caRootRepo.findAll(); }

    public List<CaRoot> listIssuable() { return caRootRepo.findIssuable(); }

    public Optional<CaRoot> findByRef(String caRef) { return caRootRepo.findByRef(caRef); }

    public Optional<CaRoot> findDefault(String algo) { return caRootRepo.findDefault(algo); }

    public void setDefault(String caRef) {
        CaRoot root = caRootRepo.findByRef(caRef)
                .orElseThrow(() -> new IllegalArgumentException("CA 不存在: " + caRef));
        if (!root.isHasKey()) throw new IllegalArgumentException("该 CA 无私钥，不能设为签发默认");
        caRootRepo.setDefault(caRef, root.getAlgo());
    }

    public void delete(String caRef) {
        try { keyService.deleteEntry(caRef); } catch (Exception e) { /* 无私钥时忽略 */ }
        caRootRepo.delete(caRef);
    }

    /** 获取 CA 私钥（用于签发） */
    public PrivateKey getCaPrivateKey(String caRef) throws Exception {
        return keyService.getPrivateKey(caRef);
    }

    /** 获取 CA X509Certificate */
    public X509Certificate getCaCertificate(String caRef) throws Exception {
        CaRoot root = caRootRepo.findByRef(caRef)
                .orElseThrow(() -> new IllegalArgumentException("CA 不存在: " + caRef));
        return parseCert(root.getCertDer());
    }

    public static X509Certificate parseCert(byte[] der) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509", BC);
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }

    private static X509Certificate parseCertBytes(byte[] data) throws Exception {
        // 兼容 PEM 和 DER
        String s = new String(data).trim();
        if (s.startsWith("-----")) {
            String b64 = s.replaceAll("-----[^-]+-----", "").replaceAll("\\s+", "");
            data = java.util.Base64.getDecoder().decode(b64);
        }
        return parseCert(data);
    }

    private static void validateCaCert(X509Certificate cert) {
        try {
            cert.checkValidity();
        } catch (Exception e) {
            throw new IllegalArgumentException("证书已过期或未生效");
        }
        boolean isCA = false;
        try {
            byte[] bc = cert.getExtensionValue("2.5.29.19");
            if (bc != null) isCA = cert.getBasicConstraints() >= 0;
        } catch (Exception e) { /* ignore */ }
        if (!isCA) throw new IllegalArgumentException("该证书 BasicConstraints 未标记为 CA");
    }

    private static void validateKeyMatch(PrivateKey privateKey, X509Certificate cert) {
        // 用公钥编码对比：私钥公钥部分与证书公钥一致
        // 轻量校验：用 BC 重建公私钥并对比公钥编码
        try {
            byte[] certPubEnc = cert.getPublicKey().getEncoded();
            // 通过对任意数据签名再验签来检验匹配
            String algo = cert.getPublicKey().getAlgorithm();
            String signAlg = "EC".equals(algo) ? "SM3withSM2" : "SHA256withRSA";
            byte[] data = "minica-key-match-check".getBytes();
            java.security.Signature sig = java.security.Signature.getInstance(signAlg, BC);
            sig.initSign(privateKey);
            sig.update(data);
            byte[] signature = sig.sign();
            sig.initVerify(cert.getPublicKey());
            sig.update(data);
            if (!sig.verify(signature)) throw new IllegalArgumentException("私钥与证书公钥不匹配");
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("私钥与证书公钥校验失败: " + e.getMessage());
        }
    }

    private static String detectAlgo(X509Certificate cert) {
        String alg = cert.getPublicKey().getAlgorithm();
        if ("EC".equalsIgnoreCase(alg)) return "SM2";
        return "RSA";
    }

    private static String toIso(Date date) {
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault()).toString();
    }
}
