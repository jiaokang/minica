package minica.repo;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;

@Repository
public class CaStateRepo {

    private final JdbcTemplate jdbc;

    public CaStateRepo(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public long nextCrlNumber(String caRef) {
        jdbc.update("INSERT INTO ca_state(ca_ref,crl_number,updated_at) VALUES(?,0,?) " +
                "ON CONFLICT(ca_ref) DO NOTHING", caRef, LocalDateTime.now().toString());
        jdbc.update("UPDATE ca_state SET crl_number=crl_number+1, updated_at=? WHERE ca_ref=?",
                LocalDateTime.now().toString(), caRef);
        Long n = jdbc.queryForObject("SELECT crl_number FROM ca_state WHERE ca_ref=?", Long.class, caRef);
        return n == null ? 1L : n;
    }

    public void saveCrl(String caRef, byte[] crlDer) {
        jdbc.update("UPDATE ca_state SET crl_der=?, updated_at=? WHERE ca_ref=?",
                crlDer, LocalDateTime.now().toString(), caRef);
    }

    public byte[] getCrl(String caRef) {
        try {
            return jdbc.queryForObject("SELECT crl_der FROM ca_state WHERE ca_ref=?",
                    (rs, i) -> rs.getBytes(1), caRef);
        } catch (Exception e) {
            return null;
        }
    }

    public void ensureExists(String caRef) {
        jdbc.update("INSERT INTO ca_state(ca_ref,crl_number,updated_at) VALUES(?,0,?) " +
                "ON CONFLICT(ca_ref) DO NOTHING", caRef, LocalDateTime.now().toString());
    }
}
