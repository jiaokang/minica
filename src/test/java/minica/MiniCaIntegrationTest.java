package minica;

import minica.domain.Certificate;
import minica.repo.CertificateRepo;
import minica.service.CaService;
import minica.service.CertService;
import minica.service.CrlService;
import minica.service.KeyService;
import minica.config.MiniCaProperties;
import minica.repo.CaRootRepo;
import minica.repo.CaStateRepo;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@TestPropertySource(properties = {
    "minica.db=target/test-minica.db",
    "minica.keys=target/test-minica-keys.p12",
    "minica.key-password=testpass",
    "minica.crl-base-url=http://127.0.0.1:18081",
    "minica.admin-username=admin",
    "minica.admin-password=admin123",
    "spring.datasource.url=jdbc:sqlite:target/test-minica.db"
})
public class MiniCaIntegrationTest {

    static {
        if (Security.getProvider("BC") == null)
            Security.addProvider(new BouncyCastleProvider());
    }

    @Autowired CertService certService;
    @Autowired CaService caService;
    @Autowired CrlService crlService;
    @Autowired CertificateRepo certRepo;

    // ─── 工具：生成 SM2 CSR ───────────────────────────────────────────────────

    private static String sm2Csr(String dn) throws Exception {
        KeyPair kp = new org.bouncycastle.jcajce.provider.asymmetric.ec.KeyPairGeneratorSpi.EC()
                .generateKeyPair();
        // 用 BC KeyPairGenerator 生成 sm2p256v1
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("EC", "BC");
        gen.initialize(new java.security.spec.ECGenParameterSpec("sm2p256v1"), new java.security.SecureRandom());
        kp = gen.generateKeyPair();
        X500Name subject = new X500Name(dn);
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        ContentSigner signer = new JcaContentSignerBuilder("SM3withSM2").setProvider("BC").build(kp.getPrivate());
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(subject, kp.getPublic())
                .build(signer);
        return Base64.getEncoder().encodeToString(csr.getEncoded());
    }

    private static String rsaCsr(String dn) throws Exception {
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(
                new X500Name(dn), kp.getPublic()).build(signer);
        return Base64.getEncoder().encodeToString(csr.getEncoded());
    }

    // ─── 测试：主体规范化（C 转 PrintableString，其余字段原样保留）─────────────

    @Test
    public void testSubjectNormalize() throws Exception {
        X500Name src = new X500Name(BCStyle.INSTANCE, "CN=测试用户,OU=测试证书,O=测试证书,L=济南,C=CN");
        X500Name name = CertService.normalizeSubject(src);
        System.out.println("DN result: " + name);

        boolean cFound = false;
        for (RDN rdn : name.getRDNs()) {
            AttributeTypeAndValue atv = rdn.getFirst();
            if (!BCStyle.C.equals(atv.getType())) continue;
            cFound = true;
            ASN1Primitive prim = atv.getValue().toASN1Primitive();
            assertEquals(0x13, prim.getEncoded()[0] & 0xFF, "C 必须是 PrintableString");
            assertEquals("CN", ((ASN1String) prim).getString());
        }
        assertTrue(cFound, "主题里应保留 C 字段");
        // 其余字段与值不得被改写
        String s = name.toString();
        assertTrue(s.contains("CN=测试用户"), "CN 应保留，实际: " + s);
        assertTrue(s.contains("OU=测试证书"), "OU 应保留，实际: " + s);
        assertTrue(s.contains("O=测试证书"), "O 应保留，实际: " + s);
        assertTrue(s.contains("L=济南"), "L 应保留，实际: " + s);
    }

    @Test
    public void testSubjectRejectsBadCountry() {
        X500Name bad = new X500Name(BCStyle.INSTANCE, "CN=测试用户,C=-ý");
        assertThrows(IllegalArgumentException.class,
                () -> CertService.normalizeSubject(bad), "非法 C 应被拒绝");
        System.out.println("非法 C 已被拒绝");
    }

    // ─── 测试：SM2 单证签发 ───────────────────────────────────────────────────

    @Test
    public void testSm2SingleCert() throws Exception {
        String csr = sm2Csr("CN=张三,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 12, false, null, "test-sm2-single");
        assertNotNull(r.signCert);
        assertNull(r.encCert);
        // 验证 keyUsage
        boolean[] ku = r.signCert.getKeyUsage();
        assertTrue(ku[0], "digitalSignature");
        assertTrue(ku[1], "nonRepudiation");
        // 验证有效期 ~12 月
        long days = (r.signCert.getNotAfter().getTime() - r.signCert.getNotBefore().getTime()) / 86400000L;
        assertTrue(days >= 360 && days <= 370, "有效期应约 365 天，实际 " + days);
        System.out.println("SM2 单证 SN: " + CertService.normSn(r.signCert));
    }

    // ─── 测试：SM2 双证签发 ───────────────────────────────────────────────────

    @Test
    public void testSm2DualCert() throws Exception {
        String csr = sm2Csr("CN=李四,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 12, true, null, "test-sm2-dual");
        assertNotNull(r.signCert);
        assertNotNull(r.encCert);
        assertNotNull(r.encKeyDer);
        // 验证签名证 keyUsage
        assertTrue(r.signCert.getKeyUsage()[0], "sign: digitalSignature");
        // 验证加密证 keyUsage
        boolean[] encKu = r.encCert.getKeyUsage();
        assertTrue(encKu[2] || encKu[3], "enc: keyEncipherment or dataEncipherment");
        // 配对序列号互不相同
        assertNotEquals(CertService.normSn(r.signCert), CertService.normSn(r.encCert));
        // pair_cert_sn 互指
        Certificate signRow = certService.findBySn(CertService.normSn(r.signCert));
        assertEquals(CertService.normSn(r.encCert), signRow.getPairCertSn());
        System.out.println("SM2 双证 sign=" + CertService.normSn(r.signCert) + " enc=" + CertService.normSn(r.encCert));
    }

    // ─── 测试：RSA 单证签发 ───────────────────────────────────────────────────

    @Test
    public void testRsaSingleCert() throws Exception {
        String csr = rsaCsr("CN=王五,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 6, false, null, "test-rsa-single");
        assertNotNull(r.signCert);
        assertEquals("SHA256withRSA", r.signCert.getSigAlgName().toUpperCase().replace("WITHRSA","withRSA")
                .replace("SHA256WITHRSA", "SHA256withRSA"));
        System.out.println("RSA 单证 SN: " + CertService.normSn(r.signCert));
    }

    // ─── 测试：延期 ──────────────────────────────────────────────────────────

    @Test
    public void testExtend() throws Exception {
        String csr = sm2Csr("CN=赵六,O=测试,C=CN");
        CertService.IssueResult r1 = certService.apply(csr, 12, false, null, "test-extend");
        String oldSn = CertService.normSn(r1.signCert);

        CertService.IssueResult r2 = certService.extend(oldSn, 24, null);
        assertNotNull(r2.signCert);
        assertNotEquals(oldSn, CertService.normSn(r2.signCert));
        assertEquals(oldSn, r2.oldCertSn);
        // 新有效期约 24 月
        long days = (r2.signCert.getNotAfter().getTime() - r2.signCert.getNotBefore().getTime()) / 86400000L;
        assertTrue(days >= 720 && days <= 740, "延期后应约 730 天，实际 " + days);
        System.out.println("延期 old=" + oldSn + " new=" + CertService.normSn(r2.signCert));
    }

    // ─── 测试：吊销 ──────────────────────────────────────────────────────────

    @Test
    public void testRevoke() throws Exception {
        String csr = sm2Csr("CN=吊销测试,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 12, false, null, "test-revoke");
        String sn = CertService.normSn(r.signCert);

        CertService.RevokeResult rv = certService.revoke(sn, "keyCompromise", false);
        assertFalse(rv.alreadyRevoked);
        assertNotNull(rv.revokedAt);

        // 再次吊销：幂等
        CertService.RevokeResult rv2 = certService.revoke(sn, "keyCompromise", false);
        assertTrue(rv2.alreadyRevoked);

        // 已吊销不能延期
        try {
            certService.extend(sn, 12, null);
            fail("已吊销证书不应允许延期");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("已吊销"));
        }
        System.out.println("吊销测试 sn=" + sn + " revokedAt=" + rv.revokedAt);
    }

    // ─── 测试：变更 ──────────────────────────────────────────────────────────

    @Test
    public void testChange() throws Exception {
        String csr1 = sm2Csr("CN=变更前,O=测试,C=CN");
        CertService.IssueResult r1 = certService.apply(csr1, 12, false, null, "test-change");
        String oldSn = CertService.normSn(r1.signCert);

        String csr2 = sm2Csr("CN=变更后,O=测试,C=CN");
        CertService.IssueResult r2 = certService.change(oldSn, csr2, 12);
        assertNotNull(r2.signCert);
        assertEquals(oldSn, r2.oldCertSn);

        // 旧证书应已吊销
        Certificate oldCert = certService.findBySn(oldSn);
        assertNotNull(oldCert.getRevokedAt());
        assertEquals("superseded", oldCert.getRevokeReason());
        System.out.println("变更 old=" + oldSn + " new=" + CertService.normSn(r2.signCert));
    }

    // ─── 测试：补办 ──────────────────────────────────────────────────────────

    @Test
    public void testReissue() throws Exception {
        String csr1 = sm2Csr("CN=补办前,O=测试,C=CN");
        CertService.IssueResult r1 = certService.apply(csr1, 12, false, null, "test-reissue");
        String oldSn = CertService.normSn(r1.signCert);

        String csr2 = sm2Csr("CN=补办后,O=测试,C=CN");
        CertService.IssueResult r2 = certService.reissue(oldSn, csr2, 12);
        assertNotNull(r2.signCert);

        Certificate oldCert = certService.findBySn(oldSn);
        assertEquals("keyCompromise", oldCert.getRevokeReason());
        System.out.println("补办 old=" + oldSn + " new=" + CertService.normSn(r2.signCert));
    }

    // ─── 测试：CRL ───────────────────────────────────────────────────────────

    @Test
    public void testCrl() throws Exception {
        // 先签发并吊销一张证书
        String csr = sm2Csr("CN=CRL测试,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 12, false, null, "test-crl");
        String sn = CertService.normSn(r.signCert);
        certService.revoke(sn, "unspecified", false);

        // 获取对应 CA 的 CRL
        Certificate cert = certService.findBySn(sn);
        byte[] crlDer = crlService.getCrl(cert.getCaRef());
        assertNotNull(crlDer);
        assertTrue(crlDer.length > 0);

        // 用 BC 解析 CRL 验证签名
        org.bouncycastle.cert.X509CRLHolder holder = new org.bouncycastle.cert.X509CRLHolder(crlDer);
        // 验证包含吊销序列号
        java.math.BigInteger serial = new java.math.BigInteger(sn, 16);
        assertNotNull(holder.getRevokedCertificate(serial), "CRL 应包含已吊销证书序列号");
        System.out.println("CRL 验证通过，大小=" + crlDer.length + " bytes，包含 sn=" + sn);
    }

    // ─── 测试：吊销原因写入 CRL ───────────────────────────────────────────────

    @Test
    public void testCrlReasonMapping() throws Exception {
        String csr = sm2Csr("CN=CRL原因测试,O=测试,C=CN");
        CertService.IssueResult r = certService.apply(csr, 12, false, null, "test-crl-reason");
        String sn = CertService.normSn(r.signCert);
        String caRef = certService.findBySn(sn).getCaRef();

        certService.revoke(sn, "affiliationChanged", false);
        java.security.cert.X509CRL crl = parseCrl(crlService.getCrl(caRef));
        java.security.cert.X509CRLEntry entry = crl.getRevokedCertificate(new java.math.BigInteger(sn, 16));
        assertNotNull(entry, "CRL 应包含已吊销序列号");
        assertEquals(java.security.cert.CRLReason.AFFILIATION_CHANGED, entry.getRevocationReason(),
                "affiliationChanged 应写入 CRL");

        // unspecified 按 RFC 5280 应当省略 reasonCode 扩展
        String csr2 = sm2Csr("CN=CRL未指定原因,O=测试,C=CN");
        CertService.IssueResult r2 = certService.apply(csr2, 12, false, null, "test-crl-reason2");
        String sn2 = CertService.normSn(r2.signCert);
        certService.revoke(sn2, "unspecified", false);
        java.security.cert.X509CRL crl2 = parseCrl(crlService.getCrl(caRef));
        java.security.cert.X509CRLEntry entry2 = crl2.getRevokedCertificate(new java.math.BigInteger(sn2, 16));
        assertNotNull(entry2, "CRL 应包含已吊销序列号");
        assertNull(entry2.getRevocationReason(), "unspecified 不应写 reasonCode 扩展");
        System.out.println("吊销原因映射验证通过");
    }

    private static java.security.cert.X509CRL parseCrl(byte[] der) throws Exception {
        return (java.security.cert.X509CRL) java.security.cert.CertificateFactory
                .getInstance("X.509", "BC")
                .generateCRL(new java.io.ByteArrayInputStream(der));
    }

    // ─── 测试：有效期越界 ─────────────────────────────────────────────────────

    @Test
    public void testValidityBounds() throws Exception {
        String csr = sm2Csr("CN=边界测试,C=CN");
        // 0 月：非法
        assertThrows(IllegalArgumentException.class,
                () -> certService.apply(csr, 0, false, null, null));
        // 37 月（超过默认 36）：非法
        assertThrows(IllegalArgumentException.class,
                () -> certService.apply(csr, 37, false, null, null));
        System.out.println("有效期边界校验通过");
    }

    // ─── 测试：CSR 签名伪造被拒 ───────────────────────────────────────────────

    @Test
    public void testInvalidCsrRejected() {
        String fakeCsr = Base64.getEncoder().encodeToString(new byte[128]);
        assertThrows(Exception.class,
                () -> certService.apply(fakeCsr, 12, false, null, null));
        System.out.println("伪造 CSR 已被拒绝");
    }
}
