package minica.service;

import minica.config.MiniCaProperties;
import minica.repo.AdminUserRepo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;

@Service
public class AdminUserService {

    private static final Logger log = LoggerFactory.getLogger(AdminUserService.class);
    private final AdminUserRepo repo;
    private final MiniCaProperties props;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    public AdminUserService(AdminUserRepo repo, MiniCaProperties props) {
        this.repo = repo;
        this.props = props;
    }

    @PostConstruct
    public void init() {
        if (repo.isEmpty()) {
            String hash = encoder.encode(props.getAdminPassword());
            repo.create(props.getAdminUsername(), hash);
            log.info("管理员账号已初始化: {}", props.getAdminUsername());
        }
    }

    public boolean authenticate(String username, String password) {
        String hash = repo.getPasswordHash(username);
        if (hash == null) return false;
        return encoder.matches(password, hash);
    }
}
