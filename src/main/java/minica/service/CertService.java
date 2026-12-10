package minica.service;

import minica.config.MiniCaProperties;
import minica.domain.CaRoot;
import minica.domain.Certificate;
import minica.repo.CaRootRepo;
import minica.repo.CertificateRepo;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.gm.GMObjectIdentifiers;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.Optional;
import java.util.regex.Pattern;

@Service
public class CertService {

    private static final Logger log = LoggerFactory.getLogger(CertService.class);
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    /** RFC 5280: countryName 必须是两位字母的 PrintableString */
    private static final Pattern COUNTRY_CODE = Pattern.compile("[A-Za-z]{2}");

    private final CaService caService;
    private final KeyService keyService;
    private final CertificateRepo certRepo;
    private final CaRootRepo caRootRepo;
    private final CrlService crlService;
    private final MiniCaProperties props;
    private final SecureRandom random = new SecureRandom();

    static {
        if (Security.getProvider(BC) == null) Security.addProvider(new BouncyCastleProvider());
    }

    public CertService(CaService caService, KeyService keyService, CertificateRepo certRepo,
                       CaRootRepo caRootRepo, CrlService crlService, MiniCaProperties props) {
        this.caService = caService;
        this.keyService = keyService;
        this.certRepo = certRepo;
        this.caRootRepo = caRootRepo;
        this.crlService = crlService;
        this.props = props;
    }

    // ─── 申请 ───────────────────────────────────────────────────────────────

    /**
     * 申请证书（单/双）。主题一律取 PKCS#10 里的 subject，不接受外部覆盖或改写。
     *
     * @param csrB64        Base64 DER PKCS#10
     * @param validityMonths 有效期月数
     * @param dual           true=双证书
     * @param caRef          可为 null（按算法选默认根）
     * @param keyId          外部关联标识
     */
    public IssueResult apply(String csrB64, int validityMonths, boolean dual,
                             String caRef, String keyId) throws Exception {
        validateValidity(validityMonths);
        JcaPKCS10CertificationRequest csr = parseCsr(csrB64);
        PublicKey signPubKey = csr.getPublicKey();
        String algo = detectAlgo(signPubKey);
        X500Name subject = csr.getSubject();
        CaRoot ca = resolveCa(caRef, algo);

        X509Certificate signCert = signCert(subject, signPubKey, validityMonths, ca, true);
        certRepo.save(toDomain(signCert, "sign", algo, ca.getCaRef(), null, null, keyId, "apply", null));

        if (dual) {
            KeyPair encKp = keyService.generateKeyPair(algo);
            X509Certificate encCert = signCert(subject, encKp.getPublic(), validityMonths, ca, false);
            byte[] encKeyDer = encKp.getPrivate().getEncoded();
            String signSn = normSn(signCert);
            String encSn = normSn(encCert);
            certRepo.save(toDomain(encCert, "enc", algo, ca.getCaRef(), signSn, encKeyDer, keyId, "apply", null));
            certRepo.updatePairSn(signSn, encSn);
            log.info("双证书签发 sign={} enc={} caRef={}", signSn, encSn, ca.getCaRef());
            return new IssueResult(signCert, encCert, encKp.getPrivate().getEncoded(), null);
        }
        log.info("单证书签发 sign={} caRef={}", normSn(signCert), ca.getCaRef());
        return new IssueResult(signCert, null, null, null);
    }

    // ─── 延期 ───────────────────────────────────────────────────────────────

    public IssueResult extend(String sn, int validityMonths, String newCsrB64) throws Exception {
        validateValidity(validityMonths);
        Certificate old = requireValid(sn);
        CaRoot ca = caService.findByRef(old.getCaRef())
                .orElseThrow(() -> new IllegalArgumentException("原证书所属 CA 不存在: " + old.getCaRef()));

        X500Name subject;
        PublicKey signPubKey;
        if (newCsrB64 != null && !newCsrB64.trim().isEmpty()) {
            JcaPKCS10CertificationRequest csr = parseCsr(newCsrB64);
            subject = csr.getSubject();
            signPubKey = csr.getPublicKey();
        } else {
            X509Certificate oldX509 = CaService.parseCert(old.getCertDer());
            subject = X500Name.getInstance(oldX509.getSubjectX500Principal().getEncoded());
            signPubKey = oldX509.getPublicKey();
        }

        X509Certificate newSignCert = signCert(subject, signPubKey, validityMonths, ca, true);
        certRepo.save(toDomain(newSignCert, "sign", old.getKeyAlgo(), ca.getCaRef(),
                null, null, old.getKeyId(), "extend", old.getCertSn()));

        // 若原证书是双证书，同时续加密证
        if (old.getPairCertSn() != null) {
            Optional<Certificate> encOpt = certRepo.findBySn(old.getPairCertSn());
            if (encOpt.isPresent()) {
                Certificate oldEnc = encOpt.get();
                X509Certificate oldEncX509 = CaService.parseCert(oldEnc.getCertDer());
                X509Certificate newEncCert = signCert(subject, oldEncX509.getPublicKey(), validityMonths, ca, false);
                byte[] encKeyDer = oldEnc.getEncKeyDer(); // 私钥不变
                String newSignSn = normSn(newSignCert);
                String newEncSn = normSn(newEncCert);
                certRepo.save(toDomain(newEncCert, "enc", old.getKeyAlgo(), ca.getCaRef(),
                        newSignSn, encKeyDer, old.getKeyId(), "extend", oldEnc.getCertSn()));
                certRepo.updatePairSn(newSignSn, newEncSn);
                log.info("双证延期 sign={} enc={}", newSignSn, newEncSn);
                return new IssueResult(newSignCert, newEncCert, encKeyDer, old.getCertSn());
            }
        }
        log.info("证书延期 sign={} old={}", normSn(newSignCert), sn);
        return new IssueResult(newSignCert, null, null, old.getCertSn());
    }

    // ─── 变更 ───────────────────────────────────────────────────────────────

    public IssueResult change(String sn, String newCsrB64, int validityMonths) throws Exception {
        return changeOrReissue(sn, newCsrB64, validityMonths, "superseded", "change");
    }

    public IssueResult reissue(String sn, String newCsrB64, int validityMonths) throws Exception {
        return changeOrReissue(sn, newCsrB64, validityMonths, "keyCompromise", "reissue");
    }

    private IssueResult changeOrReissue(String sn, String csrB64, int validityMonths,
                                         String reason, String origin) throws Exception {
        validateValidity(validityMonths);
        if (csrB64 == null || csrB64.trim().isEmpty())
            throw new IllegalArgumentException("变更/补办必须提供新的 CSR");
        Certificate old = requireValid(sn);
        CaRoot ca = caService.findByRef(old.getCaRef())
                .orElseThrow(() -> new IllegalArgumentException("原证书所属 CA 不存在"));
        JcaPKCS10CertificationRequest csr = parseCsr(csrB64);
        X509Certificate newSignCert = signCert(csr.getSubject(), csr.getPublicKey(), validityMonths, ca, true);
        certRepo.save(toDomain(newSignCert, "sign", detectAlgo(csr.getPublicKey()), ca.getCaRef(),
                null, null, old.getKeyId(), origin, old.getCertSn()));

        // 吊销旧签名证及配对加密证
        revokeInternal(sn, reason);
        if (old.getPairCertSn() != null) revokeInternal(old.getPairCertSn(), reason);

        // 双证书：为新签名证生成新加密证
        if (old.getPairCertSn() != null) {
            String newAlgo = detectAlgo(csr.getPublicKey());
            KeyPair encKp = keyService.generateKeyPair(newAlgo);
            X509Certificate newEncCert = signCert(csr.getSubject(), encKp.getPublic(), validityMonths, ca, false);
            String newSignSn = normSn(newSignCert);
            String newEncSn = normSn(newEncCert);
            certRepo.save(toDomain(newEncCert, "enc", newAlgo, ca.getCaRef(),
                    newSignSn, encKp.getPrivate().getEncoded(), old.getKeyId(), origin, null));
            certRepo.updatePairSn(newSignSn, newEncSn);
            crlService.rebuild(ca.getCaRef());
            log.info("{} sign={} enc={} 旧证={}", origin, newSignSn, newEncSn, sn);
            return new IssueResult(newSignCert, newEncCert, encKp.getPrivate().getEncoded(), sn);
        }
        crlService.rebuild(ca.getCaRef());
        log.info("{} sign={} 旧证={}", origin, normSn(newSignCert), sn);
        return new IssueResult(newSignCert, null, null, sn);
    }

    // ─── 吊销 ───────────────────────────────────────────────────────────────

    public RevokeResult revoke(String sn, String reason, boolean revokePair) throws Exception {
        Certificate cert = certRepo.findBySn(CertificateRepo.normalizeSn(sn))
                .orElseThrow(() -> new IllegalArgumentException("证书不存在: " + sn));
        boolean alreadyRevoked = cert.getRevokedAt() != null;
        String pairSn = cert.getPairCertSn();
        boolean pairRevoked = false;

        if (!alreadyRevoked) {
            revokeInternal(sn, reason);
            if (revokePair && pairSn != null) {
                revokeInternal(pairSn, reason);
                pairRevoked = true;
            }
            crlService.rebuild(cert.getCaRef());
        }
        String revokedAt = certRepo.findBySn(CertificateRepo.normalizeSn(sn))
                .map(Certificate::getRevokedAt).orElse(cert.getRevokedAt());
        return new RevokeResult(CertificateRepo.normalizeSn(sn), revokedAt, pairSn, pairRevoked, alreadyRevoked);
    }

    private void revokeInternal(String sn, String reason) {
        certRepo.revoke(CertificateRepo.normalizeSn(sn), reason, LocalDateTime.now().toString());
    }

    // ─── 查询 ───────────────────────────────────────────────────────────────

    public Certificate findBySn(String sn) {
        return certRepo.findBySn(CertificateRepo.normalizeSn(sn))
                .orElseThrow(() -> new IllegalArgumentException("证书不存在: " + sn));
    }

    public java.util.Map<String, Object> search(String keyword, String type, String algo,
                                                  String status, int page, int size) {
        int offset = page * size;
        java.util.List<Certificate> list = certRepo.search(keyword, type, algo, status, offset, size);
        int total = certRepo.count(keyword, type, algo, status);
        java.util.Map<String, Object> result = new java.util.LinkedHashMap<>();
        result.put("content", list);
        result.put("page", page);
        result.put("size", size);
        result.put("total", total);
        result.put("totalPages", (int) Math.ceil((double) total / size));
        return result;
    }

    // ─── 内部工具 ────────────────────────────────────────────────────────────

    private Certificate requireValid(String sn) {
        Certificate cert = findBySn(sn);
        if (cert.getRevokedAt() != null)
            throw new IllegalStateException("证书已吊销，不可对已吊销证书执行此操作: " + sn);
        return cert;
    }

    private X509Certificate signCert(X500Name subject, PublicKey pubKey, int validityMonths,
                                      CaRoot ca, boolean isSign) throws Exception {
        // 主题只做编码规范化（C 必须是 PrintableString），不改变字段和值
        subject = normalizeSubject(subject);
        boolean rsa = "RSA".equalsIgnoreCase(ca.getAlgo());
        String signAlg = rsa ? "SHA256withRSA" : "SM3withSM2";

        X509Certificate caCert = caService.getCaCertificate(ca.getCaRef());
        PrivateKey caKey = caService.getCaPrivateKey(ca.getCaRef());
        if (caKey == null) throw new IllegalArgumentException("CA [" + ca.getCaRef() + "] 无可用私钥");

        Date notBefore = new Date();
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.MONTH, validityMonths);
        Date notAfter = cal.getTime();

        BigInteger serial = new BigInteger(64, random).abs().max(BigInteger.ONE);
        X500Name issuerDn = X500Name.getInstance(caCert.getSubjectX500Principal().getEncoded());

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuerDn, serial, notBefore, notAfter, subject, pubKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));

        int keyUsageBits = isSign
                ? KeyUsage.digitalSignature | KeyUsage.nonRepudiation
                : KeyUsage.keyEncipherment | KeyUsage.dataEncipherment;
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageBits));

        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                extUtils.createSubjectKeyIdentifier(pubKey));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                extUtils.createAuthorityKeyIdentifier(caCert));

        // CRL Distribution Point
        String crlUrl = props.getCrlBaseUrl() + "/api/v1/cas/" + ca.getCaRef() + "/crl";
        GeneralName gn = new GeneralName(GeneralName.uniformResourceIdentifier, new DERIA5String(crlUrl));
        DistributionPointName dpName = new DistributionPointName(new GeneralNames(gn));
        DistributionPoint dp = new DistributionPoint(dpName, null, null);
        builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{dp}));

        ContentSigner signer = new JcaContentSignerBuilder(signAlg).setProvider(BC).build(caKey);
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(signer));
    }

    private CaRoot resolveCa(String caRef, String algo) {
        if (caRef != null && !caRef.trim().isEmpty()) {
            return caService.findByRef(caRef)
                    .orElseThrow(() -> new IllegalArgumentException("CA 不存在: " + caRef));
        }
        return caService.findDefault(algo)
                .orElseThrow(() -> new IllegalArgumentException("没有可用的 " + algo + " 默认 CA，请先在管理端生成或导入"));
    }

    private Certificate toDomain(X509Certificate x509, String certType, String algo, String caRef,
                                   String pairCertSn, byte[] encKeyDer, String keyId,
                                   String origin, String oldCertSn) throws Exception {
        Certificate c = new Certificate();
        c.setCertSn(normSn(x509));
        c.setCertType(certType);
        c.setKeyAlgo(algo);
        c.setSubjectDn(parseSubjectDn(x509));
        c.setCaRef(caRef);
        c.setPairCertSn(pairCertSn);
        c.setEncKeyDer(encKeyDer);
        c.setKeyId(keyId);
        c.setOrigin(origin);
        c.setOldCertSn(oldCertSn);
        c.setNotBefore(toIso(x509.getNotBefore()));
        c.setNotAfter(toIso(x509.getNotAfter()));
        c.setCertDer(x509.getEncoded());
        c.setCreatedAt(LocalDateTime.now().toString());
        return c;
    }

    public static String normSn(X509Certificate cert) {
        return cert.getSerialNumber().toString(16);
    }

    private static String detectAlgo(PublicKey pubKey) {
        if ("EC".equalsIgnoreCase(pubKey.getAlgorithm())) return "SM2";
        return "RSA";
    }

    private static String toIso(Date d) {
        return LocalDateTime.ofInstant(d.toInstant(), ZoneId.systemDefault()).toString();
    }

    /**
     * 主题规范化：字段与顺序完全保留 CSR 中的声明，只把 C 按 RFC 5280 的要求
     * （countryName ::= PrintableString SIZE(2)）重新编码，并校验必须是两位字母。
     * 其余属性一律不动，避免 CA 自由改写申请者主体。
     */
    public static X500Name normalizeSubject(X500Name subject) {
        X500NameBuilder builder = new X500NameBuilder(BCStyle.INSTANCE);
        for (RDN rdn : subject.getRDNs()) {
            AttributeTypeAndValue[] atvs = rdn.getTypesAndValues();
            AttributeTypeAndValue[] kept = new AttributeTypeAndValue[atvs.length];
            for (int i = 0; i < atvs.length; i++) {
                AttributeTypeAndValue atv = atvs[i];
                if (BCStyle.C.equals(atv.getType())) {
                    String val = IETFUtils.valueToString(atv.getValue());
                    if (!COUNTRY_CODE.matcher(val).matches()) {
                        throw new IllegalArgumentException(
                                "CSR 中 C 必须是两位字母国家代码，当前: " + val);
                    }
                    kept[i] = new AttributeTypeAndValue(atv.getType(), new DERPrintableString(val));
                } else {
                    kept[i] = atv;
                }
            }
            builder.addMultiValuedRDN(kept);
        }
        return builder.build();
    }

    /**
     * 兼容 PrintableString / UTF8String / BMPString 等编码的 Subject DN 读取。
     * JDK 自带的 getSubjectX500Principal().getName() 对 PrintableString 中的中文或
     * 特殊字符会乱码；用 BC X500Name + IETFUtils 能正确解码所有 ASN.1 字符串类型。
     */
    public static String parseSubjectDn(X509Certificate cert) {
        try {
            X500Name name = X500Name.getInstance(
                    cert.getSubjectX500Principal().getEncoded());
            org.bouncycastle.asn1.x500.RDN[] rdns = name.getRDNs();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < rdns.length; i++) {
                org.bouncycastle.asn1.x500.AttributeTypeAndValue atv =
                        rdns[i].getFirst();
                String oid = atv.getType().getId();
                // 兼容 PrintableString/UTF8String/BMPString/T61String 等所有类型
                // ASN1String 接口的 getString() 直接返回 Java String，无需 hex 转义
                String val;
                org.bouncycastle.asn1.ASN1Primitive prim = atv.getValue().toASN1Primitive();
                if (prim instanceof org.bouncycastle.asn1.ASN1String) {
                    val = ((org.bouncycastle.asn1.ASN1String) prim).getString();
                } else {
                    val = org.bouncycastle.asn1.x500.style.IETFUtils.valueToString(atv.getValue());
                }
                String abbr = oidToAbbr(oid);
                if (sb.length() > 0) sb.append(',');
                sb.append(abbr).append('=').append(val);
            }
            return sb.toString();
        } catch (Exception e) {
            return cert.getSubjectX500Principal().getName();
        }
    }

    private static String oidToAbbr(String oid) {
        switch (oid) {
            case "2.5.4.3":  return "CN";
            case "2.5.4.6":  return "C";
            case "2.5.4.7":  return "L";
            case "2.5.4.8":  return "ST";
            case "2.5.4.10": return "O";
            case "2.5.4.11": return "OU";
            case "1.2.840.113549.1.9.1": return "EMAILADDRESS";
            default: return oid;
        }
    }

    private void validateValidity(int months) {
        if (months < 1 || months > props.getValidityMaxMonths()) {
            throw new IllegalArgumentException(
                    "validityMonths 必须在 1-" + props.getValidityMaxMonths() + " 之间，当前: " + months);
        }
    }

    private JcaPKCS10CertificationRequest parseCsr(String csrB64) throws Exception {
        if (csrB64 == null || csrB64.trim().isEmpty()) throw new IllegalArgumentException("CSR 不能为空");
        String clean = csrB64
                .replaceAll("-----[^-]+-----", "")
                .replaceAll("\\s+", "")
                .replace(" ", "+");
        JcaPKCS10CertificationRequest csr = new JcaPKCS10CertificationRequest(
                Base64.getDecoder().decode(clean));
        csr = csr.setProvider(BC);
        boolean valid = csr.isSignatureValid(
                new org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder()
                        .setProvider(BC).build(csr.getSubjectPublicKeyInfo()));
        if (!valid) throw new IllegalArgumentException("CSR 签名校验失败");
        // 只接受 SM2 或 RSA
        PublicKey pk = csr.getPublicKey();
        if ("EC".equalsIgnoreCase(pk.getAlgorithm())) {
            SubjectPublicKeyInfo spki = csr.getSubjectPublicKeyInfo();
            ASN1Encodable params = spki.getAlgorithm().getParameters();
            if (!(params instanceof ASN1ObjectIdentifier) ||
                    !GMObjectIdentifiers.sm2p256v1.equals(params)) {
                throw new IllegalArgumentException("EC 公钥必须使用 sm2p256v1 曲线");
            }
        } else if (!"RSA".equalsIgnoreCase(pk.getAlgorithm())) {
            throw new IllegalArgumentException("仅支持 SM2/RSA 算法，当前: " + pk.getAlgorithm());
        }
        return csr;
    }

    // ─── 结果对象 ────────────────────────────────────────────────────────────

    public static class IssueResult {
        public final X509Certificate signCert;
        public final X509Certificate encCert;
        public final byte[] encKeyDer;
        public final String oldCertSn;

        public IssueResult(X509Certificate signCert, X509Certificate encCert,
                           byte[] encKeyDer, String oldCertSn) {
            this.signCert = signCert;
            this.encCert = encCert;
            this.encKeyDer = encKeyDer;
            this.oldCertSn = oldCertSn;
        }
    }

    public static class RevokeResult {
        public final String certSn;
        public final String revokedAt;
        public final String pairCertSn;
        public final boolean pairRevoked;
        public final boolean alreadyRevoked;

        public RevokeResult(String certSn, String revokedAt, String pairCertSn,
                            boolean pairRevoked, boolean alreadyRevoked) {
            this.certSn = certSn;
            this.revokedAt = revokedAt;
            this.pairCertSn = pairCertSn;
            this.pairRevoked = pairRevoked;
            this.alreadyRevoked = alreadyRevoked;
        }
    }
}
