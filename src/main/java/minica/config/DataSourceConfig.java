package minica.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.jdbc.DataSourceProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;

import javax.sql.DataSource;
import java.io.File;

@Configuration
public class DataSourceConfig {

    private static final Logger log = LoggerFactory.getLogger(DataSourceConfig.class);

    @Value("${minica.db:minica.db}")
    private String dbPath;

    @Bean
    public DataSource dataSource() {
        SQLiteConfig config = new SQLiteConfig();
        config.setJournalMode(SQLiteConfig.JournalMode.WAL);
        config.setBusyTimeout(5000);
        config.enforceForeignKeys(true);

        File dbFile = new File(dbPath).getAbsoluteFile();
        dbFile.getParentFile().mkdirs();
        log.info("SQLite WAL db: {}", dbFile.getAbsolutePath());

        SQLiteDataSource ds = new SQLiteDataSource(config);
        ds.setUrl("jdbc:sqlite:" + dbFile.getAbsolutePath());

        // 执行 schema.sql
        ResourceDatabasePopulator populator = new ResourceDatabasePopulator();
        populator.addScript(new ClassPathResource("schema.sql"));
        populator.setSeparator(";");
        populator.setIgnoreFailedDrops(true);
        try (java.sql.Connection conn = ds.getConnection()) {
            populator.populate(conn);
        } catch (Exception e) {
            throw new IllegalStateException("schema 初始化失败: " + e.getMessage(), e);
        }

        return ds;
    }
}
