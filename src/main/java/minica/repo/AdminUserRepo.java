package minica.repo;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public class AdminUserRepo {

    private final JdbcTemplate jdbc;

    public AdminUserRepo(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public boolean exists(String username) {
        Integer c = jdbc.queryForObject("SELECT COUNT(*) FROM admin_user WHERE username=?",
                Integer.class, username);
        return c != null && c > 0;
    }

    public String getPasswordHash(String username) {
        List<String> list = jdbc.query("SELECT password_hash FROM admin_user WHERE username=?",
                (rs, i) -> rs.getString(1), username);
        return list.isEmpty() ? null : list.get(0);
    }

    public void create(String username, String passwordHash) {
        jdbc.update("INSERT INTO admin_user(username,password_hash,created_at) VALUES(?,?,?)",
                username, passwordHash, LocalDateTime.now().toString());
    }

    public boolean isEmpty() {
        Integer c = jdbc.queryForObject("SELECT COUNT(*) FROM admin_user", Integer.class);
        return c == null || c == 0;
    }
}
