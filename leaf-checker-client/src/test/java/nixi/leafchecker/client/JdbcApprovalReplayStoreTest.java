package nixi.leafchecker.client;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.model.Hashes;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.sql.DataSource;
import java.security.KeyPair;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Shared approval replay store. Always runs on H2; also runs against real databases when their JDBC URLs are given:
 * REPLAY_STORE_PG_URL (+ _USER/_PASSWORD) and REPLAY_STORE_MARIADB_URL (+ _USER/_PASSWORD).
 */
class JdbcApprovalReplayStoreTest {
    static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    static Stream<Arguments> databases() {
        List<Arguments> l = new ArrayList<>();
        l.add(Arguments.of("H2", JdbcApprovalReplayStore.driverManager("jdbc:h2:mem:replay;DB_CLOSE_DELAY=-1", "sa", "")));
        for (String db : new String[]{"PG", "MARIADB"}) {
            String url = System.getenv("REPLAY_STORE_" + db + "_URL");
            if (url != null && !url.isBlank()) {
                l.add(Arguments.of(db, JdbcApprovalReplayStore.driverManager(url, System.getenv("REPLAY_STORE_" + db + "_USER"),
                        System.getenv("REPLAY_STORE_" + db + "_PASSWORD"))));
            }
        }
        return l.stream();
    }

    /** A fresh table per test so databases can be reused. */
    static String freshTable(DataSource ds) throws Exception {
        String t = "lc_used_approval_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        new JdbcApprovalReplayStore(ds, t, "setup", Duration.ofHours(1)).createTableIfMissing();
        return t;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void firstUseWinsAcrossNodes(String db, DataSource ds) throws Exception {
        String t = freshTable(ds);
        var nodeA = new JdbcApprovalReplayStore(ds, t, "ca-node-a", Duration.ofHours(1));
        var nodeB = new JdbcApprovalReplayStore(ds, t, "ca-node-b", Duration.ofHours(1));
        assertThat(nodeA.consume("jti-1", NOW.plusSeconds(300), NOW)).isTrue();
        assertThat(nodeA.consume("jti-1", NOW.plusSeconds(300), NOW)).isFalse();
        assertThat(nodeB.consume("jti-1", NOW.plusSeconds(300), NOW)).as("another node sees the use").isFalse();
        assertThat(nodeB.consume("jti-2", NOW.plusSeconds(300), NOW)).isTrue();
        assertThat(nodeA.isUsed("jti-2")).isTrue();
        // creating the table again is a no-op
        nodeA.createTableIfMissing();
        assertThat(nodeA.isUsed("jti-1")).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void concurrentReuseAcrossFourNodesHasExactlyOneWinner(String db, DataSource ds) throws Exception {
        String t = freshTable(ds);
        List<JdbcApprovalReplayStore> nodes = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            nodes.add(new JdbcApprovalReplayStore(ds, t, "node-" + i, Duration.ofHours(1)));
        }
        for (int round = 0; round < 5; round++) {
            String jti = "race-" + round;
            AtomicInteger winners = new AtomicInteger();
            CountDownLatch go = new CountDownLatch(1);
            try (var ex = Executors.newFixedThreadPool(16)) {
                List<Future<?>> f = new ArrayList<>();
                for (int i = 0; i < 64; i++) {
                    var node = nodes.get(i % 4);
                    f.add(ex.submit(() -> {
                        go.await();
                        if (node.consume(jti, NOW.plusSeconds(300), NOW)) {
                            winners.incrementAndGet();
                        }
                        return null;
                    }));
                }
                go.countDown();
                for (var x : f) {
                    x.get();
                }
            }
            assertThat(winners.get()).as(db + " round " + round).isEqualTo(1);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void purgeRemovesOnlyExpiredRows(String db, DataSource ds) throws Exception {
        String t = freshTable(ds);
        var s = new JdbcApprovalReplayStore(ds, t, "n", Duration.ofMinutes(10));
        s.consume("old", NOW.minus(Duration.ofHours(2)), NOW.minus(Duration.ofHours(2)));
        s.consume("recent", NOW.minus(Duration.ofMinutes(5)), NOW.minus(Duration.ofMinutes(9)));
        s.consume("live", NOW.plusSeconds(300), NOW);
        assertThat(s.purge(NOW)).isEqualTo(1);
        assertThat(s.isUsed("old")).isFalse();
        assertThat(s.isUsed("recent")).as("kept for the retention margin").isTrue();
        assertThat(s.isUsed("live")).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void invalidInputIsRejected(String db, DataSource ds) throws Exception {
        var s = new JdbcApprovalReplayStore(ds, freshTable(ds), "n", Duration.ofHours(1));
        assertThatThrownBy(() -> s.consume("x'; DROP TABLE t; --", NOW, NOW)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> s.consume("", NOW, NOW)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> s.consume("a".repeat(129), NOW, NOW)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new JdbcApprovalReplayStore(ds, "t; DROP TABLE x", "n", Duration.ZERO)).isInstanceOf(IllegalArgumentException.class);
    }

    // ------------------------------------------------------------------------------------------- with SigningGuard

    static final KeyPair K = ApprovalKeys.generate();
    static final byte[] TBS = {0x30, 0x03, 0x02, 0x01, 0x07};
    static final String SIGNER = "ef".repeat(32);

    static String token() {
        Map<String, Object> c = new TreeMap<>(Map.of("iat", NOW.getEpochSecond(), "nbf", NOW.getEpochSecond(), "exp", NOW.getEpochSecond() + 300,
                "tbsSha256", Hashes.sha256Hex(TBS), "artifactType", "CERTIFICATE", "signerCertSha256", SIGNER, "phase", "PRE_SIGN",
                "profileId", "p1", "activation", "PRODUCTION", "jti", UUID.randomUUID().toString()));
        return new ApprovalSigner(K.getPrivate(), K.getPublic()).sign(new ApprovalClaims(c));
    }

    static SigningGuard guard(ApprovalReplayStore store) {
        return new SigningGuard(ApprovalVerifier.of(K.getPublic()), Clock.fixed(NOW, ZoneOffset.UTC), List.of("PRODUCTION"), store);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void twoCaNodesSignAnApprovalExactlyOnce(String db, DataSource ds) throws Exception {
        String t = freshTable(ds);
        SigningGuard nodeA = guard(new JdbcApprovalReplayStore(ds, t, "ca-a", Duration.ofHours(1)));
        SigningGuard nodeB = guard(new JdbcApprovalReplayStore(ds, t, "ca-b", Duration.ofHours(1)));
        String tok = token();
        AtomicInteger signed = new AtomicInteger();
        CountDownLatch go = new CountDownLatch(1);
        try (var ex = Executors.newFixedThreadPool(8)) {
            List<Future<?>> f = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                SigningGuard g = i % 2 == 0 ? nodeA : nodeB;
                f.add(ex.submit(() -> {
                    go.await();
                    try {
                        g.sign(tok, TBS, "CERTIFICATE", SIGNER, "p1", null, (k, tbs) -> { signed.incrementAndGet(); return new byte[]{1}; });
                    } catch (SigningGuard.Refused e) {
                        assertThat(e.getMessage()).contains("already used");
                    }
                    return null;
                }));
            }
            go.countDown();
            for (var x : f) {
                x.get();
            }
        }
        assertThat(signed.get()).isEqualTo(1);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void databaseOutageRefusesToSign(String db, DataSource ds) throws Exception {
        String t = freshTable(ds);
        try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
            st.execute("DROP TABLE " + t); // simulate the store being unusable
        }
        var store = new JdbcApprovalReplayStore(ds, t, "n", Duration.ofHours(1));
        assertThatThrownBy(() -> store.consume("j", NOW.plusSeconds(60), NOW)).isInstanceOf(JdbcApprovalReplayStore.ReplayStoreUnavailableException.class);
        AtomicInteger signed = new AtomicInteger();
        assertThatThrownBy(() -> guard(store).sign(token(), TBS, "CERTIFICATE", SIGNER, "p1", null, (k, tbs) -> { signed.incrementAndGet(); return new byte[0]; }))
                .isInstanceOf(SigningGuard.Refused.class).hasMessageContaining("replay store unavailable");
        assertThat(signed.get()).isZero();
        // and an unreachable database
        var down = new JdbcApprovalReplayStore(JdbcApprovalReplayStore.driverManager("jdbc:postgresql://127.0.0.1:1/none?connectTimeout=2", "x", "y"),
                "n");
        assertThatThrownBy(() -> guard(down).sign(token(), TBS, "CERTIFICATE", SIGNER, "p1", null, (k, tbs) -> new byte[0]))
                .isInstanceOf(SigningGuard.Refused.class);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void sameTableNameInAnotherSchemaDoesNotCount(String db, DataSource ds) throws Exception {
        String sfx = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        String a = "lc_a_" + sfx, b = "lc_b_" + sfx;
        try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
            st.execute("CREATE SCHEMA " + a);
            st.execute("CREATE SCHEMA " + b);
        }
        try {
            new JdbcApprovalReplayStore(ds, a + ".used_approval", "n", Duration.ofHours(1)).createTableIfMissing();
            var inB = new JdbcApprovalReplayStore(ds, b + ".used_approval", "n", Duration.ofHours(1));
            inB.createTableIfMissing();   // must create b.used_approval although a.used_approval exists
            assertThat(inB.consume("jti-b", NOW.plusSeconds(60), NOW)).isTrue();
            assertThat(new JdbcApprovalReplayStore(ds, a + ".used_approval", "n", Duration.ofHours(1)).isUsed("jti-b")).isFalse();
        } finally {
            try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
                for (String s : new String[]{a, b}) {
                    st.execute("DROP TABLE IF EXISTS " + s + ".used_approval");
                    st.execute(db.equals("MARIADB") ? "DROP SCHEMA " + s : "DROP SCHEMA " + s + (db.equals("H2") ? "" : " CASCADE"));
                }
            }
        }
    }

    @org.junit.jupiter.api.Test
    void ddlForEachDatabase() {
        assertThat(JdbcApprovalReplayStore.ddl("PostgreSQL", "t")).contains("BIGINT").contains("PRIMARY KEY");
        assertThat(JdbcApprovalReplayStore.ddl("Oracle", "t")).contains("VARCHAR2(128)").contains("NUMBER(19)");
        assertThat(JdbcApprovalReplayStore.ddl("Microsoft SQL Server", "s.t")).contains("NVARCHAR").contains("s_t_exp");
        assertThatThrownBy(() -> JdbcApprovalReplayStore.ddl("x", "t;--")).isInstanceOf(IllegalArgumentException.class);
    }
}
