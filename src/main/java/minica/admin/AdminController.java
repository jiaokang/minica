package minica.admin;

import minica.domain.CaRoot;
import minica.domain.Certificate;
import minica.repo.CertificateRepo;
import minica.service.AdminUserService;
import minica.service.CaService;
import minica.service.CertService;
import minica.service.CrlService;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.stream.Collectors;

@Controller
public class AdminController {

    private final AdminUserService adminUserService;
    private final CaService caService;
    private final CertService certService;
    private final CrlService crlService;
    private final CertificateRepo certRepo;
    private final MessageSource messages;

    public AdminController(AdminUserService adminUserService, CaService caService,
                           CertService certService, CrlService crlService,
                           CertificateRepo certRepo, MessageSource messages) {
        this.adminUserService = adminUserService;
        this.caService = caService;
        this.certService = certService;
        this.crlService = crlService;
        this.certRepo = certRepo;
        this.messages = messages;
    }

    private String msg(String key) {
        return messages.getMessage(key, null, LocaleContextHolder.getLocale());
    }

    // ─── 登录 ─────────────────────────────────────────────────────────────────

    @GetMapping("/login")
    public String loginPage(@RequestParam(required = false) String error, Model model) {
        if (error != null) model.addAttribute("error", msg("login.error"));
        return "login";
    }

    @PostMapping("/login")
    public String doLogin(@RequestParam String username, @RequestParam String password,
                           HttpSession session, Model model) {
        if (adminUserService.authenticate(username, password)) {
            session.setAttribute("admin", username);
            session.setMaxInactiveInterval(3600);
            return "redirect:/admin/certs";
        }
        model.addAttribute("error", msg("login.error"));
        return "login";
    }

    /**
     * 切换管理端语言。LocaleChangeInterceptor 已根据 ?lang= 设置好 cookie，
     * 这里只负责跳回当前页面（只接受 /admin 或 /login 开头的站内路径，避免开放重定向）。
     */
    @GetMapping("/admin/lang")
    public String changeLanguage(HttpServletRequest request) {
        String target = "/admin/certs";
        String referer = request.getHeader("Referer");
        if (referer != null) {
            try {
                java.net.URI uri = new java.net.URI(referer);
                String path = uri.getRawPath();
                String query = uri.getRawQuery();
                if (path != null && (path.startsWith("/admin") || path.equals("/login"))) {
                    target = path + (query == null ? "" : "?" + query);
                }
            } catch (Exception ignored) {
                // 非法 Referer 时退回证书页
            }
        }
        return "redirect:" + target;
    }

    @GetMapping("/admin/logout")
    public String logout(HttpSession session) {
        session.invalidate();
        return "redirect:/login";
    }

    // ─── 证书列表页 ───────────────────────────────────────────────────────────

    @GetMapping({"/admin", "/admin/certs"})
    public String certsPage(
            @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String type,
            @RequestParam(defaultValue = "") String algo,
            @RequestParam(defaultValue = "") String status,
            @RequestParam(defaultValue = "0") int page,
            Model model, HttpSession session) {
        int size = 20;
        Map<String, Object> result = certService.search(
                q.isEmpty() ? null : q,
                type.isEmpty() ? null : type,
                algo.isEmpty() ? null : algo,
                status.isEmpty() ? null : status,
                page, size);
        model.addAttribute("certs", result.get("content"));
        model.addAttribute("total", result.get("total"));
        model.addAttribute("totalPages", result.get("totalPages"));
        model.addAttribute("page", page);
        model.addAttribute("q", q);
        model.addAttribute("type", type);
        model.addAttribute("algo", algo);
        model.addAttribute("status", status);
        // 统计卡
        model.addAttribute("countValid", certRepo.countByStatus("valid"));
        model.addAttribute("countRevoked", certRepo.countByStatus("revoked"));
        model.addAttribute("countExpiring", certRepo.countByStatus("expiring"));
        model.addAttribute("countTotal", certRepo.countByStatus("total"));
        model.addAttribute("activeTab", "certs");
        model.addAttribute("adminUser", session.getAttribute("admin"));
        return "admin/certs";
    }

    // ─── 证书详情页 ───────────────────────────────────────────────────────────

    @GetMapping("/admin/certs/{sn}")
    public String certDetail(@PathVariable String sn, Model model, HttpSession session) {
        Certificate cert = certService.findBySn(sn);
        model.addAttribute("cert", cert);
        // 配对证书
        if (cert.getPairCertSn() != null) {
            try { model.addAttribute("pairCert", certService.findBySn(cert.getPairCertSn())); }
            catch (Exception ignored) {}
        }
        // 旧证书
        if (cert.getOldCertSn() != null) {
            try { model.addAttribute("oldCert", certService.findBySn(cert.getOldCertSn())); }
            catch (Exception ignored) {}
        }
        // PEM
        try {
            String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getCertDer());
            model.addAttribute("certPem", "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n");
        } catch (Exception ignored) {}
        model.addAttribute("activeTab", "certs");
        model.addAttribute("adminUser", session.getAttribute("admin"));
        return "admin/cert-detail";
    }

    // ─── CA 管理页 ────────────────────────────────────────────────────────────

    @GetMapping("/admin/cas")
    public String casPage(Model model, HttpSession session) {
        List<CaRoot> roots = caService.listAll();
        // 给每个根附加 CRL 条目数
        List<Map<String, Object>> caList = new ArrayList<>();
        for (CaRoot root : roots) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("root", root);
            int revokedCount = 0;
            try { revokedCount = certRepo.findByCaref(root.getCaRef()).size(); } catch (Exception ignored) {}
            m.put("revokedCount", revokedCount);
            // 解析 CA 证书信息
            try {
                X509Certificate x509 = CaService.parseCert(root.getCertDer());
                long daysLeft = (x509.getNotAfter().getTime() - System.currentTimeMillis()) / 86400000L;
                m.put("daysLeft", daysLeft);
                long totalDays = (x509.getNotAfter().getTime() - x509.getNotBefore().getTime()) / 86400000L;
                m.put("totalDays", totalDays);
                long usedDays = totalDays - daysLeft;
                m.put("percentUsed", totalDays > 0 ? (int)(usedDays * 100 / totalDays) : 0);
            } catch (Exception ignored) {}
            caList.add(m);
        }
        model.addAttribute("caList", caList);
        model.addAttribute("activeTab", "cas");
        model.addAttribute("adminUser", session.getAttribute("admin"));
        return "admin/cas";
    }

    // ─── 根证书页 ─────────────────────────────────────────────────────────────

    @GetMapping("/admin/roots")
    public String rootsPage(Model model, HttpSession session) {
        model.addAttribute("roots", caService.listAll());
        model.addAttribute("activeTab", "roots");
        model.addAttribute("adminUser", session.getAttribute("admin"));
        return "admin/roots";
    }

    // ─── 管理 API（AJAX 操作）────────────────────────────────────────────────

    /** 吊销 */
    @PostMapping("/admin/api/revoke")
    @ResponseBody
    public ResponseEntity<?> revoke(@RequestBody Map<String, Object> body) {
        try {
            String sn = str(body, "certSN");
            String reason = str(body, "reason");
            if (reason == null) reason = "unspecified";
            boolean pair = body.get("revokePair") == null || Boolean.parseBoolean(str(body, "revokePair"));
            CertService.RevokeResult r = certService.revoke(sn, reason, pair);
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("certSn", r.certSn);
            resp.put("revokedAt", r.revokedAt);
            resp.put("pairRevoked", r.pairRevoked);
            resp.put("alreadyRevoked", r.alreadyRevoked);
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(err(e.getMessage()));
        }
    }

    /** 生成根 CA */
    @PostMapping("/admin/api/roots/generate")
    @ResponseBody
    public ResponseEntity<?> generateRoot(@RequestBody Map<String, Object> body) {
        try {
            String alias = str(body, "alias");
            String algo = str(body, "algo");
            String subject = str(body, "subject");
            int years = intVal(body, "years", 10);
            boolean isDefault = Boolean.parseBoolean(str(body, "isDefault") == null ? "false" : str(body, "isDefault"));
            if (alias == null || algo == null || subject == null)
                return ResponseEntity.badRequest().body(err("alias/algo/subject 必填"));
            CaRoot root = caService.generateRoot(alias, algo, subject, years, isDefault);
            return ResponseEntity.ok(caRootToMap(root));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(err(e.getMessage()));
        }
    }

    /** 导入根（带私钥 PKCS12） */
    @PostMapping("/admin/api/roots/import-p12")
    @ResponseBody
    public ResponseEntity<?> importP12(@RequestParam String alias,
                                        @RequestParam String password,
                                        @RequestParam MultipartFile file) {
        try {
            byte[] bytes = file.getBytes();
            CaRoot root = caService.importRootWithP12(alias, bytes, password.toCharArray());
            return ResponseEntity.ok(caRootToMap(root));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(err(e.getMessage()));
        }
    }

    /** 导入根（仅证书） */
    @PostMapping("/admin/api/roots/import-cert")
    @ResponseBody
    public ResponseEntity<?> importCert(@RequestParam String alias,
                                         @RequestParam MultipartFile file) {
        try {
            byte[] bytes = file.getBytes();
            CaRoot root = caService.importRootCertOnly(alias, bytes);
            return ResponseEntity.ok(caRootToMap(root));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(err(e.getMessage()));
        }
    }

    /** 设为默认 */
    @PostMapping("/admin/api/roots/{caRef}/set-default")
    @ResponseBody
    public ResponseEntity<?> setDefault(@PathVariable String caRef) {
        try {
            caService.setDefault(caRef);
            Map<String, Object> ok = new LinkedHashMap<>(); ok.put("ok", true);
            return ResponseEntity.ok(ok);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        }
    }

    /** 删除根 */
    @DeleteMapping("/admin/api/roots/{caRef}")
    @ResponseBody
    public ResponseEntity<?> deleteRoot(@PathVariable String caRef) {
        try {
            caService.delete(caRef);
            Map<String, Object> ok = new LinkedHashMap<>(); ok.put("ok", true);
            return ResponseEntity.ok(ok);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(err(e.getMessage()));
        }
    }

    /** 重新生成 CRL */
    @PostMapping("/admin/api/cas/{caRef}/rebuild-crl")
    @ResponseBody
    public ResponseEntity<?> rebuildCrl(@PathVariable String caRef) {
        try {
            byte[] crl = crlService.rebuild(caRef);
            if (crl == null) return ResponseEntity.badRequest().body(err("CRL 生成失败（CA 无私钥）"));
            Map<String, Object> ok = new LinkedHashMap<>(); ok.put("ok", true); ok.put("size", crl.length);
            return ResponseEntity.ok(ok);
        } catch (Exception e) {
            return ResponseEntity.status(500).body(err(e.getMessage()));
        }
    }

    // ─── 工具 ─────────────────────────────────────────────────────────────────

    private static Map<String, Object> caRootToMap(CaRoot r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("caRef", r.getCaRef());
        m.put("alias", r.getAlias());
        m.put("algo", r.getAlgo());
        m.put("subjectDn", r.getSubjectDn());
        m.put("source", r.getSource());
        m.put("hasKey", r.isHasKey());
        m.put("isDefault", r.isDefault());
        m.put("notBefore", r.getNotBefore());
        m.put("notAfter", r.getNotAfter());
        return m;
    }

    private static Map<String, Object> err(String msg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("error", msg);
        return m;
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
