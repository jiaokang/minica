package minica.repo;

import minica.domain.CaRoot;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public class CaRootRepo {

    private final JdbcTemplate jdbc;

    public CaRootRepo(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<CaRoot> ROW = (rs, i) -> {
        CaRoot r = new CaRoot();
        r.setCaRef(rs.getString("ca_ref"));
        r.setAlias(rs.getString("alias"));
        r.setAlgo(rs.getString("algo"));
        r.setSubjectDn(rs.getString("subject_dn"));
        r.setSource(rs.getString("source"));
        r.setHasKey(rs.getInt("has_key") == 1);
        r.setDefault(rs.getInt("is_default") == 1);
        r.setCertDer(rs.getBytes("cert_der"));
        r.setNotBefore(rs.getString("not_before"));
        r.setNotAfter(rs.getString("not_after"));
        r.setCreatedAt(rs.getString("created_at"));
        return r;
    };

    public List<CaRoot> findAll() {
        return jdbc.query("SELECT * FROM ca_root ORDER BY created_at", ROW);
    }

    public Optional<CaRoot> findByRef(String caRef) {
        List<CaRoot> list = jdbc.query("SELECT * FROM ca_root WHERE ca_ref=?", ROW, caRef);
        return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
    }

    public Optional<CaRoot> findDefault(String algo) {
        List<CaRoot> list = jdbc.query(
                "SELECT * FROM ca_root WHERE algo=? AND is_default=1 AND has_key=1 LIMIT 1",
                ROW, algo);
        return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
    }

    public List<CaRoot> findIssuable() {
        return jdbc.query("SELECT * FROM ca_root WHERE has_key=1 ORDER BY is_default DESC, created_at", ROW);
    }

    public boolean existsByRef(String caRef) {
        Integer c = jdbc.queryForObject("SELECT COUNT(*) FROM ca_root WHERE ca_ref=?", Integer.class, caRef);
        return c != null && c > 0;
    }

    public void save(CaRoot r) {
        jdbc.update("INSERT INTO ca_root(ca_ref,alias,algo,subject_dn,source,has_key,is_default,cert_der,not_before,not_after,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                r.getCaRef(), r.getAlias(), r.getAlgo(), r.getSubjectDn(), r.getSource(),
                r.isHasKey() ? 1 : 0, r.isDefault() ? 1 : 0,
                r.getCertDer(), r.getNotBefore(), r.getNotAfter(), r.getCreatedAt());
    }

    public void setDefault(String caRef, String algo) {
        jdbc.update("UPDATE ca_root SET is_default=0 WHERE algo=?", algo);
        jdbc.update("UPDATE ca_root SET is_default=1 WHERE ca_ref=?", caRef);
    }

    public void delete(String caRef) {
        jdbc.update("DELETE FROM ca_root WHERE ca_ref=?", caRef);
    }

    public int countByAlgoSource(String algo, String source) {
        Integer c = jdbc.queryForObject(
                "SELECT COUNT(*) FROM ca_root WHERE algo=? AND source=?", Integer.class, algo, source);
        return c == null ? 0 : c;
    }
}
