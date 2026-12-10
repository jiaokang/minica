package minica.domain;

public class CaRoot {
    private String caRef;
    private String alias;
    private String algo;
    private String subjectDn;
    private String source;      // generated | imported
    private boolean hasKey;
    private boolean isDefault;
    private byte[] certDer;
    private String notBefore;
    private String notAfter;
    private String createdAt;

    public String getCaRef() { return caRef; }
    public void setCaRef(String caRef) { this.caRef = caRef; }
    public String getAlias() { return alias; }
    public void setAlias(String alias) { this.alias = alias; }
    public String getAlgo() { return algo; }
    public void setAlgo(String algo) { this.algo = algo; }
    public String getSubjectDn() { return subjectDn; }
    public void setSubjectDn(String subjectDn) { this.subjectDn = subjectDn; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public boolean isHasKey() { return hasKey; }
    public void setHasKey(boolean hasKey) { this.hasKey = hasKey; }
    public boolean isDefault() { return isDefault; }
    public void setDefault(boolean aDefault) { isDefault = aDefault; }
    public byte[] getCertDer() { return certDer; }
    public void setCertDer(byte[] certDer) { this.certDer = certDer; }
    public String getNotBefore() { return notBefore; }
    public void setNotBefore(String notBefore) { this.notBefore = notBefore; }
    public String getNotAfter() { return notAfter; }
    public void setNotAfter(String notAfter) { this.notAfter = notAfter; }
    public String getCreatedAt() { return createdAt; }
    public void setCreatedAt(String createdAt) { this.createdAt = createdAt; }
}
