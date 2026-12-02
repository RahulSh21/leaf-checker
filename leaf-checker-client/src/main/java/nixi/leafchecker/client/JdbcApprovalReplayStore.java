package nixi.leafchecker.client;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Shared single-use store for approval ids ({@code jti}) across all nodes of a clustered CA. {@link #consume} inserts
 * one row keyed by the jti; the database's primary-key constraint makes "first use wins" atomic across nodes and
 * processes. A duplicate key means the approval was already used: refuse to sign. Any other database error is thrown
 * as {@link ReplayStoreUnavailableException}: the caller must refuse to sign (fail closed).
 *
 * <p>Rows are kept until the approval expires plus a retention margin, then purged opportunistically. Tested with
 * PostgreSQL, MariaDB/MySQL and H2; DDL for Oracle and SQL Server is provided by {@link #ddl(String, String)}.</p>
 */
public final class JdbcApprovalReplayStore implements ApprovalReplayStore {
    /** The store could not decide (database unavailable, timeout, permissions): never sign in that case. */
    public static final class ReplayStoreUnavailableException extends IllegalStateException {
        public ReplayStoreUnavailableException(String m, Throwable cause) {
            super(m, cause);
        }
    }

    public static final String DEFAULT_TABLE = "leaf_checker_used_approval";
    private static final Pattern TABLE = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,62}(\\.[A-Za-z_][A-Za-z0-9_]{0,62})?");
    private static final Pattern JTI = Pattern.compile("[A-Za-z0-9._:-]{1,128}");

    private final DataSource ds;
    private final String table;
    private final String node;
    private final Duration retention;
    private final AtomicLong calls = new AtomicLong();

    /**
     * @param ds        connection source (a pooled DataSource in production)
     * @param table     table name, optionally schema-qualified
     * @param node      identifier of this CA node, recorded for audit (no secrets)
     * @param retention extra time rows are kept after the approval's expiry before purging
     */
    public JdbcApprovalReplayStore(DataSource ds, String table, String node, Duration retention) {
        if (!TABLE.matcher(table).matches()) {
            throw new IllegalArgumentException("invalid table name");
        }
        this.ds = ds;
        this.table = table;
        this.node = node == null ? "" : node.substring(0, Math.min(128, node.length()));
        this.retention = retention;
    }

    public JdbcApprovalReplayStore(DataSource ds, String node) {
        this(ds, DEFAULT_TABLE, node, Duration.ofHours(1));
    }

    /** A minimal DataSource over DriverManager, for tools and tests (use your pool in production). */
    public static DataSource driverManager(String url, String user, String password) {
        return new DriverManagerDataSource(url, user, password);
    }

    @Override
    public boolean consume(String jti, Instant expires, Instant now) {
        if (jti == null || !JTI.matcher(jti).matches()) {
            throw new IllegalArgumentException("invalid approval id");
        }
        String sql = "INSERT INTO " + table + " (jti, expires_at, used_at, used_by) VALUES (?, ?, ?, ?)";
        try (Connection c = ds.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            if (!c.getAutoCommit()) {
                c.setAutoCommit(true);
            }
            ps.setQueryTimeout(10);
            ps.setString(1, jti);
            ps.setLong(2, expires.getEpochSecond());
            ps.setLong(3, now.getEpochSecond());
            ps.setString(4, node);
            ps.executeUpdate();
        } catch (SQLException e) {
            if (isDuplicateKey(e)) {
                return false;
            }
            throw new ReplayStoreUnavailableException("approval replay store unavailable (" + e.getSQLState() + ")", e);
        }
        if (calls.incrementAndGet() % 100 == 0) {
            purge(now);
        }
        return true;
    }

    /** Deletes rows whose approval expired more than the retention ago. Returns the number of rows deleted. */
    public int purge(Instant now) {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement("DELETE FROM " + table + " WHERE expires_at < ?")) {
            ps.setQueryTimeout(30);
            ps.setLong(1, now.minus(retention).getEpochSecond());
            return ps.executeUpdate();
        } catch (SQLException e) {
            return 0; // purging is housekeeping; a failure must not block signing decisions
        }
    }

    /** Whether {@code jti} has been recorded (for audits and tests). */
    public boolean isUsed(String jti) {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM " + table + " WHERE jti = ?")) {
            ps.setString(1, jti);
            try (var rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new ReplayStoreUnavailableException("approval replay store unavailable (" + e.getSQLState() + ")", e);
        }
    }

    static boolean isDuplicateKey(SQLException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof java.sql.SQLIntegrityConstraintViolationException) {
                return true;
            }
            if (t instanceof SQLException s) {
                String st = s.getSQLState();
                // 23505 unique violation (PostgreSQL, H2, DB2); 23000 integrity constraint (MySQL/MariaDB, SQL Server, Oracle)
                if ("23505".equals(st) || ("23000".equals(st) && duplicateVendorCode(s))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean duplicateVendorCode(SQLException s) {
        int code = s.getErrorCode();
        // MySQL/MariaDB 1062, SQL Server 2627/2601, Oracle ORA-00001
        return code == 1062 || code == 2627 || code == 2601 || code == 1;
    }

    /** Creates the table if it does not exist, with the DDL for the connected database product. */
    public void createTableIfMissing() {
        try (Connection c = ds.getConnection()) {
            if (tableExists(c)) {
                return;
            }
            String product = c.getMetaData().getDatabaseProductName();
            try (Statement st = c.createStatement()) {
                for (String sql : ddl(product, table).split(";\\s*")) {
                    if (!sql.isBlank()) {
                        st.execute(sql);
                    }
                }
            }
        } catch (SQLException e) {
            throw new ReplayStoreUnavailableException("cannot create the approval replay table (" + e.getSQLState() + ")", e);
        }
    }

    /**
     * Whether the configured table exists in the configured schema: the qualifier of a qualified name, else the
     * connection's current schema. MySQL/MariaDB report databases as catalogs, so the qualifier is compared with the
     * schema or, where the driver reports none, the catalog. Names compare case-insensitively (unquoted identifiers).
     */
    boolean tableExists(Connection c) throws SQLException {
        int dot = table.indexOf('.');
        String name = dot < 0 ? table : table.substring(dot + 1);
        String scope = dot < 0 ? (c.getSchema() != null ? c.getSchema() : c.getCatalog()) : table.substring(0, dot);
        try (var rs = c.getMetaData().getTables(null, null, null, new String[]{"TABLE"})) {
            while (rs.next()) {
                if (!rs.getString("TABLE_NAME").equalsIgnoreCase(name)) {
                    continue;
                }
                String where = rs.getString("TABLE_SCHEM") != null ? rs.getString("TABLE_SCHEM") : rs.getString("TABLE_CAT");
                if (scope == null || where == null || where.equalsIgnoreCase(scope)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** DDL for a database product name (as reported by JDBC metadata) or one of: postgresql, mysql, mariadb, oracle, sqlserver, h2. */
    public static String ddl(String product, String table) {
        if (!TABLE.matcher(table).matches()) {
            throw new IllegalArgumentException("invalid table name");
        }
        String p = product.toLowerCase(Locale.ROOT);
        String idx = "CREATE INDEX " + table.replace('.', '_') + "_exp ON " + table + " (expires_at)";
        if (p.contains("oracle")) {
            return "CREATE TABLE " + table + " (jti VARCHAR2(128) NOT NULL PRIMARY KEY, expires_at NUMBER(19) NOT NULL, "
                    + "used_at NUMBER(19) NOT NULL, used_by VARCHAR2(128));\n" + idx;
        }
        if (p.contains("sql server") || p.contains("sqlserver")) {
            return "CREATE TABLE " + table + " (jti VARCHAR(128) NOT NULL PRIMARY KEY, expires_at BIGINT NOT NULL, "
                    + "used_at BIGINT NOT NULL, used_by NVARCHAR(128));\n" + idx;
        }
        // PostgreSQL, MySQL, MariaDB, H2 and most others
        return "CREATE TABLE " + table + " (jti VARCHAR(128) NOT NULL PRIMARY KEY, expires_at BIGINT NOT NULL, "
                + "used_at BIGINT NOT NULL, used_by VARCHAR(128));\n" + idx;
    }

    private record DriverManagerDataSource(String url, String user, String password) implements DataSource {
        @Override public Connection getConnection() throws SQLException {
            return DriverManager.getConnection(url, user, password);
        }

        @Override public Connection getConnection(String u, String p) throws SQLException {
            return DriverManager.getConnection(url, u, p);
        }

        @Override public java.io.PrintWriter getLogWriter() { return null; }
        @Override public void setLogWriter(java.io.PrintWriter out) { }
        @Override public void setLoginTimeout(int seconds) { DriverManager.setLoginTimeout(seconds); }
        @Override public int getLoginTimeout() { return DriverManager.getLoginTimeout(); }
        @Override public java.util.logging.Logger getParentLogger() { return java.util.logging.Logger.getGlobal(); }
        @Override public <T> T unwrap(Class<T> iface) throws SQLException { throw new SQLException("not a wrapper"); }
        @Override public boolean isWrapperFor(Class<?> iface) { return false; }
    }
}
