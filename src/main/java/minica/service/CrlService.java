package minica.service;

import minica.domain.Certificate;
import minica.repo.CaStateRepo;
import minica.repo.CertificateRepo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.ZoneId;
import java.util.Date;
import java.util.Calendar;
import java.util.List;

@Service
public class CrlService {

    private static final Logger log = LoggerFactory.getLogger(CrlService.class);
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private final CaService caService;
    private final CertificateRepo certRepo;
    private final CaStateRepo caStateRepo;

    static {
        if (Security.getProvider(BC) == null) Security.addProvider(new BouncyCastleProvider());
    }

    public CrlService(CaService caService, CertificateRepo certRepo, CaStateRepo caStateRepo) {
        this.caService = caService;
        this.certRepo = certRepo;
        this.caStateRepo = caStateRepo;
    }

    /** 重新生成并缓存 CRL */
    public synchronized byte[] rebuild(String caRef) {
        try {
            X509Certificate caCert = caService.getCaCertificate(caRef);
            PrivateKey caKey = caService.getCaPrivateKey(caRef);
            if (caKey == null) {
                log.warn("CA [{}] 无私钥，跳过 CRL 生成", caRef);
                return null;
            }
            String algo = caCert.getPublicKey().getAlgorithm();
            String signAlg = "EC".equalsIgnoreCase(algo) ? "SM3withSM2" : "SHA256withRSA";

            Date now = new Date();
            Calendar cal = Calendar.getInstance();
            cal.setTime(now);
            cal.add(Calendar.DAY_OF_MONTH, 7);
            Date nextUpdate = cal.getTime();

            X500Name issuer = new JcaX509CertificateHolder(caCert).getSubject();
            X509v2CRLBuilder builder = new X509v2CRLBuilder(issuer, now);
            builder.setNextUpdate(nextUpdate);

            long crlNumber = caStateRepo.nextCrlNumber(caRef);
            builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(crlNumber)));

            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();
            builder.addExtension(Extension.authorityKeyIdentifier, false,
                    extUtils.createAuthorityKeyIdentifier(caCert));

            // 添加所有吊销条目
            List<Certificate> revoked = certRepo.findByCaref(caRef);
            for (Certificate c : revoked) {
                try {
                    BigInteger serial = new BigInteger(c.getCertSn(), 16);
                    Date revokedAt = Date.from(
                            java.time.LocalDateTime.parse(c.getRevokedAt())
                                    .atZone(ZoneId.systemDefault()).toInstant());
                    int reasonCode = toReasonCode(c.getRevokeReason());
                    builder.addCRLEntry(serial, revokedAt, reasonCode);
                } catch (Exception e) {
                    log.warn("CRL 条目添加失败 sn={}: {}", c.getCertSn(), e.getMessage());
                }
            }

            ContentSigner signer = new JcaContentSignerBuilder(signAlg).setProvider(BC).build(caKey);
            byte[] crlDer = builder.build(signer).getEncoded();
            caStateRepo.saveCrl(caRef, crlDer);
            log.info("CRL 已重新生成 caRef={} crlNumber={} 吊销条目={}", caRef, crlNumber, revoked.size());
            return crlDer;
        } catch (Exception e) {
            log.error("CRL 生成失败 caRef={}: {}", caRef, e.getMessage(), e);
            return null;
        }
    }

    public byte[] getCrl(String caRef) {
        byte[] cached = caStateRepo.getCrl(caRef);
        if (cached != null) return cached;
        return rebuild(caRef);
    }

    private static int toReasonCode(String reason) {
        if (reason == null) return CRLReason.unspecified;
        switch (reason) {
            case "keyCompromise": return CRLReason.keyCompromise;
            case "superseded": return CRLReason.superseded;
            case "cessationOfOperation": return CRLReason.cessationOfOperation;
            default: return CRLReason.unspecified;
        }
    }
}
