package minica.publish;

import minica.service.CaService;
import minica.service.CrlService;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.ResponseBody;

import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * 匿名发布接口：CA 证书、CRL，供验签方下载。
 */
@Controller
public class PublishController {

    private final CaService caService;
    private final CrlService crlService;

    public PublishController(CaService caService, CrlService crlService) {
        this.caService = caService;
        this.crlService = crlService;
    }

    @GetMapping(value = "/ca/{caRef}.crt", produces = "application/x-pem-file;charset=UTF-8")
    @ResponseBody
    public ResponseEntity<String> caCert(@PathVariable String caRef) {
        try {
            X509Certificate cert = caService.getCaCertificate(caRef);
            String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded());
            return ResponseEntity.ok("-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n");
        } catch (Exception e) {
            return ResponseEntity.notFound().build();
        }
    }

    @GetMapping(value = "/ca/{caRef}.crl")
    @ResponseBody
    public ResponseEntity<byte[]> caCrl(@PathVariable String caRef) {
        byte[] crl = crlService.getCrl(caRef);
        if (crl == null) return ResponseEntity.notFound().build();
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/pkix-crl"))
                // 禁止客户端缓存，避免拿到不带最新吊销记录的旧 CRL
                .cacheControl(CacheControl.noStore())
                .header("Pragma", "no-cache")
                .body(crl);
    }

    @GetMapping(value = "/health", produces = "application/json;charset=UTF-8")
    @ResponseBody
    public String health() {
        return "{\"status\":\"UP\"}";
    }
}
