package minica.domain;

public class Certificate {
    private String certSn;
    private String certType;      // sign | enc
    private String keyAlgo;       // SM2 | RSA
    private String subjectDn;
    private String caRef;
    private String pairCertSn;
    private byte[] encKeyDer;     // 仅 sign 行，加密私钥 PKCS8
    private String keyId;
    private String origin;        // apply | extend | change | reissue
    private String oldCertSn;
    private String notBefore;
    private String notAfter;
    private String revokedAt;
    private String revokeReason;
    private byte[] certDer;
    private String createdAt;

    // 派生状态
    public String getStatus() {
        if (revokedAt != null) return "revoked";
        if (notAfter != null && java.time.LocalDateTime.now()
                .isAfter(java.time.LocalDateTime.parse(notAfter))) return "expired";
        return "valid";
    }

    // ── 页面友好的时间格式（yyyy-MM-dd HH:mm）──
    private static String fmt(String iso) {
        if (iso == null || iso.length() < 19) return iso;
        try {
            // 2026-12-10T16:14:30.112 → 2026-12-10 16:14:30
            return iso.substring(0, 10) + " " + iso.substring(11, 19);
        } catch (Exception e) {
            return iso;
        }
    }
    public String getNotBeforeFmt() { return fmt(notBefore); }
    public String getNotAfterFmt()  { return fmt(notAfter); }
    public String getRevokedAtFmt(){ return fmt(revokedAt); }
    public String getCreatedAtFmt() { return fmt(createdAt); }

    public String getCertSn() { return certSn; }
    public void setCertSn(String certSn) { this.certSn = certSn; }
    public String getCertType() { return certType; }
    public void setCertType(String certType) { this.certType = certType; }
    public String getKeyAlgo() { return keyAlgo; }
    public void setKeyAlgo(String keyAlgo) { this.keyAlgo = keyAlgo; }
    public String getSubjectDn() { return subjectDn; }
    public void setSubjectDn(String subjectDn) { this.subjectDn = subjectDn; }
    public String getCaRef() { return caRef; }
    public void setCaRef(String caRef) { this.caRef = caRef; }
    public String getPairCertSn() { return pairCertSn; }
    public void setPairCertSn(String pairCertSn) { this.pairCertSn = pairCertSn; }
    public byte[] getEncKeyDer() { return encKeyDer; }
    public void setEncKeyDer(byte[] encKeyDer) { this.encKeyDer = encKeyDer; }
    public String getKeyId() { return keyId; }
    public void setKeyId(String keyId) { this.keyId = keyId; }
    public String getOrigin() { return origin; }
    public void setOrigin(String origin) { this.origin = origin; }
    public String getOldCertSn() { return oldCertSn; }
    public void setOldCertSn(String oldCertSn) { this.oldCertSn = oldCertSn; }
    public String getNotBefore() { return notBefore; }
    public void setNotBefore(String notBefore) { this.notBefore = notBefore; }
    public String getNotAfter() { return notAfter; }
    public void setNotAfter(String notAfter) { this.notAfter = notAfter; }
    public String getRevokedAt() { return revokedAt; }
    public void setRevokedAt(String revokedAt) { this.revokedAt = revokedAt; }
    public String getRevokeReason() { return revokeReason; }
    public void setRevokeReason(String revokeReason) { this.revokeReason = revokeReason; }
    public byte[] getCertDer() { return certDer; }
    public void setCertDer(byte[] certDer) { this.certDer = certDer; }
    public String getCreatedAt() { return createdAt; }
    public void setCreatedAt(String createdAt) { this.createdAt = createdAt; }
}
