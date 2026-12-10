package minica.api;

import minica.domain.CaRoot;
import minica.domain.Certificate;
import minica.service.CaService;
import minica.service.CertService;
import minica.service.CertService.IssueResult;
import minica.service.CertService.RevokeResult;
import minica.service.CrlService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1")
public class ApiController {

    private final CertService certService;
    private final CaService caService;
    private final CrlService crlService;

    public ApiController(CertService certService, CaService caService, CrlService crlService) {
        this.certService = certService;
        this.caService = caService;
        this.crlService = crlService;
    }

    // ─── 健康检查 ─────────────────────────────────────────────────────────────

    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", "UP");
        m.put("timestamp", java.time.LocalDateTime.now().toString());
        return m;
    }

    // ─── 申请证书 ─────────────────────────────────────────────────────────────

    @PostMapping("/certs")
    public ResponseEntity<?> apply(@RequestBody Map<String, Object> body) {
        try {
            String csr = str(body, "csr");
            int months = intVal(body, "validityMonths", 12);
            boolean dual = "dual".equalsIgnoreCase(str(body, "certType"));
            String caRef = str(body, "caRef");
            String keyId = str(body, "keyId");
            // 主题只取 PKCS#10 中的 subject；旧客户端若仍传 subject 一律忽略
            IssueResult r = certService.apply(csr, months, dual, caRef, keyId);
            return ResponseEntity.status(HttpStatus.CREATED).body(toIssueMap(r));
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 延期 ─────────────────────────────────────────────────────────────────

    @PostMapping("/certs/{sn}/extend")
    public ResponseEntity<?> extend(@PathVariable String sn, @RequestBody Map<String, Object> body) {
        try {
            int months = intVal(body, "validityMonths", 12);
            String csr = str(body, "csr");
            IssueResult r = certService.extend(sn, months, csr);
            return ResponseEntity.ok(toIssueMap(r));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 变更 ─────────────────────────────────────────────────────────────────

    @PostMapping("/certs/{sn}/change")
    public ResponseEntity<?> change(@PathVariable String sn, @RequestBody Map<String, Object> body) {
        try {
            String csr = str(body, "csr");
            int months = intVal(body, "validityMonths", 12);
            IssueResult r = certService.change(sn, csr, months);
            return ResponseEntity.status(HttpStatus.CREATED).body(toIssueMap(r));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 补办 ─────────────────────────────────────────────────────────────────

    @PostMapping("/certs/{sn}/reissue")
    public ResponseEntity<?> reissue(@PathVariable String sn, @RequestBody Map<String, Object> body) {
        try {
            String csr = str(body, "csr");
            int months = intVal(body, "validityMonths", 12);
            IssueResult r = certService.reissue(sn, csr, months);
            return ResponseEntity.status(HttpStatus.CREATED).body(toIssueMap(r));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 吊销 ─────────────────────────────────────────────────────────────────

    @PostMapping("/certs/{sn}/revoke")
    public ResponseEntity<?> revoke(@PathVariable String sn, @RequestBody Map<String, Object> body) {
        try {
            String reason = str(body, "reason");
            if (reason == null) reason = "unspecified";
            boolean revokePair = body.get("revokePair") == null || Boolean.parseBoolean(str(body, "revokePair"));
            RevokeResult r = certService.revoke(sn, reason, revokePair);
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("certSn", r.certSn);
            resp.put("revokedAt", r.revokedAt);
            resp.put("pairCertSn", r.pairCertSn);
            resp.put("pairRevoked", r.pairRevoked);
            resp.put("alreadyRevoked", r.alreadyRevoked);
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 查询单张 ─────────────────────────────────────────────────────────────

    @GetMapping("/certs/{sn}")
    public ResponseEntity<?> getCert(@PathVariable String sn) {
        try {
            Certificate c = certService.findBySn(sn);
            return ResponseEntity.ok(toCertMap(c, true));
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.NOT_FOUND, "not_found", e.getMessage());
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── 分页列表 ─────────────────────────────────────────────────────────────

    @GetMapping("/certs")
    public ResponseEntity<?> listCerts(
            @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String type,
            @RequestParam(defaultValue = "") String algo,
            @RequestParam(defaultValue = "") String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        try {
            if (size > 100) size = 100;
            Map<String, Object> result = certService.search(
                    q.isEmpty() ? null : q,
                    type.isEmpty() ? null : type,
                    algo.isEmpty() ? null : algo,
                    status.isEmpty() ? null : status,
                    page, size);
            // 转换 content 列表（不带 certDer/encKeyDer 二进制）
            @SuppressWarnings("unchecked")
            List<Certificate> content = (List<Certificate>) result.get("content");
            result.put("content", content.stream().map(c -> toCertMap(c, false)).collect(Collectors.toList()));
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", e.getMessage());
        }
    }

    // ─── CA 列表 ──────────────────────────────────────────────────────────────

    @GetMapping("/cas")
    public ResponseEntity<?> listCas() {
        List<Map<String, Object>> list = caService.listIssuable().stream().map(ca -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("caRef", ca.getCaRef());
            m.put("alias", ca.getAlias());
            m.put("algo", ca.getAlgo());
            m.put("subjectDn", ca.getSubjectDn());
            m.put("isDefault", ca.isDefault());
            m.put("notBefore", ca.getNotBefore());
            m.put("notAfter", ca.getNotAfter());
            return m;
        }).collect(Collectors.toList());
        return ResponseEntity.ok(list);
    }

    // ─── CA 证书 PEM ──────────────────────────────────────────────────────────

    @GetMapping("/cas/{caRef}/cert")
    public ResponseEntity<String> getCaCert(@PathVariable String caRef) {
        try {
            X509Certificate cert = caService.getCaCertificate(caRef);
            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(toPem(cert.getEncoded()));
        } catch (Exception e) {
            return ResponseEntity.notFound().build();
        }
    }

    // ─── CRL ─────────────────────────────────────────────────────────────────

    @GetMapping("/cas/{caRef}/crl")
    public ResponseEntity<byte[]> getCrl(@PathVariable String caRef) {
        byte[] crl = crlService.getCrl(caRef);
        if (crl == null) return ResponseEntity.notFound().build();
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.parseMediaType("application/pkix-crl"));
        // 禁止浏览器/代理缓存，否则吊销后可能下载到旧 CRL
        headers.setCacheControl("no-store, no-cache, must-revalidate");
        headers.setPragma("no-cache");
        return ResponseEntity.ok().headers(headers).body(crl);
    }

    // ─── 证书链 ───────────────────────────────────────────────────────────────

    @GetMapping("/cas/{caRef}/chain")
    public ResponseEntity<String> getChain(@PathVariable String caRef) {
        try {
            X509Certificate cert = caService.getCaCertificate(caRef);
            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(toPem(cert.getEncoded()));
        } catch (Exception e) {
            return ResponseEntity.notFound().build();
        }
    }

    // ─── 工具 ─────────────────────────────────────────────────────────────────

    private Map<String, Object> toIssueMap(IssueResult r) throws Exception {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("signCert", Base64.getEncoder().encodeToString(r.signCert.getEncoded()));
        m.put("signCertSn", CertService.normSn(r.signCert));
        m.put("encCert", r.encCert != null ? Base64.getEncoder().encodeToString(r.encCert.getEncoded()) : null);
        m.put("encCertSn", r.encCert != null ? CertService.normSn(r.encCert) : null);
        m.put("encKey", r.encKeyDer != null ? Base64.getEncoder().encodeToString(r.encKeyDer) : null);
        m.put("oldCertSn", r.oldCertSn);
        m.put("notBefore", fmtDate(r.signCert.getNotBefore()));
        m.put("notAfter", fmtDate(r.signCert.getNotAfter()));
        return m;
    }

    private Map<String, Object> toCertMap(Certificate c, boolean includePem) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("certSn", c.getCertSn());
        m.put("certType", c.getCertType());
        m.put("keyAlgo", c.getKeyAlgo());
        m.put("subject", c.getSubjectDn());
        m.put("notBefore", fmtIso(c.getNotBefore()));
        m.put("notAfter", fmtIso(c.getNotAfter()));
        m.put("status", c.getStatus());
        m.put("revokedAt", fmtIso(c.getRevokedAt()));
        m.put("revokeReason", c.getRevokeReason());
        m.put("pairCertSn", c.getPairCertSn());
        m.put("origin", c.getOrigin());
        m.put("oldCertSn", c.getOldCertSn());
        m.put("keyId", c.getKeyId());
        m.put("caRef", c.getCaRef());
        if (includePem && c.getCertDer() != null) {
            m.put("certPem", toPem(c.getCertDer()));
        }
        return m;
    }

    private static final java.time.format.DateTimeFormatter DT_FMT =
            java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** java.util.Date → yyyy-MM-dd HH:mm:ss */
    private static String fmtDate(java.util.Date d) {
        if (d == null) return null;
        return java.time.LocalDateTime
                .ofInstant(d.toInstant(), java.time.ZoneId.systemDefault())
                .format(DT_FMT);
    }

    /** LocalDateTime ISO 字符串 → yyyy-MM-dd HH:mm:ss（兼容带 T 和带空格两种） */
    private static String fmtIso(String iso) {
        if (iso == null || iso.trim().isEmpty()) return null;
        try {
            return iso.substring(0, 10) + " " + iso.substring(11, 19);
        } catch (Exception e) {
            return iso;
        }
    }

    private static String toPem(byte[] der) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code, String msg) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("message", msg);
        body.put("timestamp", java.time.LocalDateTime.now().format(DT_FMT));
        return ResponseEntity.status(status).body(body);
    }

    private static String str(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v == null) return null;
        String s = v.toString().trim();
        return s.isEmpty() ? null : s;
    }

    private static int intVal(Map<String, Object> m, String key, int def) {
        Object v = m.get(key);
        if (v == null) return def;
        try { return Integer.parseInt(v.toString().trim()); } catch (Exception e) { return def; }
    }
}
