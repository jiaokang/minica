package minica.repo;

import minica.domain.Certificate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class CertificateRepo {

    private final JdbcTemplate jdbc;

    public CertificateRepo(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<Certificate> ROW = (rs, i) -> {
        Certificate c = new Certificate();
        c.setCertSn(rs.getString("cert_sn"));
        c.setCertType(rs.getString("cert_type"));
        c.setKeyAlgo(rs.getString("key_algo"));
        c.setSubjectDn(rs.getString("subject_dn"));
        c.setCaRef(rs.getString("ca_ref"));
        c.setPairCertSn(rs.getString("pair_cert_sn"));
        c.setEncKeyDer(rs.getBytes("enc_key_der"));
        c.setKeyId(rs.getString("key_id"));
        c.setOrigin(rs.getString("origin"));
        c.setOldCertSn(rs.getString("old_cert_sn"));
        c.setNotBefore(rs.getString("not_before"));
        c.setNotAfter(rs.getString("not_after"));
        c.setRevokedAt(rs.getString("revoked_at"));
        c.setRevokeReason(rs.getString("revoke_reason"));
        c.setCertDer(rs.getBytes("cert_der"));
        c.setCreatedAt(rs.getString("created_at"));
        return c;
    };

    public void save(Certificate c) {
        jdbc.update("INSERT OR REPLACE INTO certificate" +
                        "(cert_sn,cert_type,key_algo,subject_dn,ca_ref,pair_cert_sn,enc_key_der,key_id," +
                        "origin,old_cert_sn,not_before,not_after,revoked_at,revoke_reason,cert_der,created_at)" +
                        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                c.getCertSn(), c.getCertType(), c.getKeyAlgo(), c.getSubjectDn(),
                c.getCaRef(), c.getPairCertSn(), c.getEncKeyDer(), c.getKeyId(),
                c.getOrigin(), c.getOldCertSn(), c.getNotBefore(), c.getNotAfter(),
                c.getRevokedAt(), c.getRevokeReason(), c.getCertDer(), c.getCreatedAt());
    }

    public Optional<Certificate> findBySn(String sn) {
        List<Certificate> list = jdbc.query("SELECT * FROM certificate WHERE cert_sn=?", ROW, normalizeSn(sn));
        return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
    }

    public void revoke(String sn, String reason, String revokedAt) {
        jdbc.update("UPDATE certificate SET revoked_at=?,revoke_reason=? WHERE cert_sn=? AND revoked_at IS NULL",
                revokedAt, reason, normalizeSn(sn));
    }

    public void updatePairSn(String certSn, String pairCertSn) {
        jdbc.update("UPDATE certificate SET pair_cert_sn=? WHERE cert_sn=?", pairCertSn, certSn);
    }

    /** 分页查询，支持模糊搜索 subject_dn / cert_sn，可按状态/类型/算法筛选 */
    public List<Certificate> search(String keyword, String type, String algo, String status,
                                     int offset, int limit) {
        StringBuilder sql = new StringBuilder("SELECT * FROM certificate WHERE 1=1");
        List<Object> params = new java.util.ArrayList<>();

        if (keyword != null && !keyword.trim().isEmpty()) {
            sql.append(" AND (cert_sn LIKE ? OR subject_dn LIKE ?)");
            String kw = "%" + keyword.trim() + "%";
            params.add(kw); params.add(kw);
        }
        if (type != null && !type.trim().isEmpty()) {
            sql.append(" AND cert_type=?"); params.add(type);
        }
        if (algo != null && !algo.trim().isEmpty()) {
            sql.append(" AND key_algo=?"); params.add(algo);
        }
        if ("valid".equals(status)) {
            sql.append(" AND revoked_at IS NULL AND not_after > datetime('now')");
        } else if ("revoked".equals(status)) {
            sql.append(" AND revoked_at IS NOT NULL");
        } else if ("expired".equals(status)) {
            sql.append(" AND revoked_at IS NULL AND not_after <= datetime('now')");
        }
        sql.append(" ORDER BY created_at DESC LIMIT ? OFFSET ?");
        params.add(limit); params.add(offset);
        return jdbc.query(sql.toString(), ROW, params.toArray());
    }

    public int count(String keyword, String type, String algo, String status) {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM certificate WHERE 1=1");
        List<Object> params = new java.util.ArrayList<>();
        if (keyword != null && !keyword.trim().isEmpty()) {
            sql.append(" AND (cert_sn LIKE ? OR subject_dn LIKE ?)");
            String kw = "%" + keyword.trim() + "%";
            params.add(kw); params.add(kw);
        }
        if (type != null && !type.trim().isEmpty()) {
            sql.append(" AND cert_type=?"); params.add(type);
        }
        if (algo != null && !algo.trim().isEmpty()) {
            sql.append(" AND key_algo=?"); params.add(algo);
        }
        if ("valid".equals(status)) {
            sql.append(" AND revoked_at IS NULL AND not_after > datetime('now')");
        } else if ("revoked".equals(status)) {
            sql.append(" AND revoked_at IS NOT NULL");
        } else if ("expired".equals(status)) {
            sql.append(" AND revoked_at IS NULL AND not_after <= datetime('now')");
        }
        Integer c = jdbc.queryForObject(sql.toString(), Integer.class, params.toArray());
        return c == null ? 0 : c;
    }

    public int countByStatus(String status) {
        if ("valid".equals(status)) {
            Integer c = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM certificate WHERE revoked_at IS NULL AND not_after > datetime('now')",
                    Integer.class);
            return c == null ? 0 : c;
        } else if ("revoked".equals(status)) {
            Integer c = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM certificate WHERE revoked_at IS NOT NULL", Integer.class);
            return c == null ? 0 : c;
        } else if ("expiring".equals(status)) {
            Integer c = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM certificate WHERE revoked_at IS NULL " +
                    "AND not_after > datetime('now') AND not_after <= datetime('now','+30 days')",
                    Integer.class);
            return c == null ? 0 : c;
        }
        Integer c = jdbc.queryForObject("SELECT COUNT(*) FROM certificate", Integer.class);
        return c == null ? 0 : c;
    }

    public List<Certificate> findByCaref(String caRef) {
        return jdbc.query("SELECT * FROM certificate WHERE ca_ref=? AND revoked_at IS NOT NULL", ROW, caRef);
    }

    /** 归一化序列号：去冒号、转小写、去前导0 */
    public static String normalizeSn(String sn) {
        if (sn == null) return null;
        String hex = sn.replaceAll("[^0-9a-fA-F]", "").toLowerCase();
        if (hex.isEmpty()) return null;
        int i = 0;
        while (i < hex.length() - 1 && hex.charAt(i) == '0') i++;
        return hex.substring(i);
    }
}
