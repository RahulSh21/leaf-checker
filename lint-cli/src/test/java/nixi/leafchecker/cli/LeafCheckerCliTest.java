package nixi.leafchecker.cli;

import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Keys;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/** Exit-code contract. PASS (0) with a real engine is exercised by scripts/smoke-test.sh. */
class LeafCheckerCliTest {
    static String policy() {
        return DemoFixtures.locatePolicy().toString();
    }

    static int run(String... args) {
        PrintStream out = System.out;
        System.setOut(new PrintStream(new ByteArrayOutputStream()));
        try {
            return LeafCheckerCli.run(args);
        } finally {
            System.setOut(out);
        }
    }

    @Test
    void exitCodes(@TempDir Path tmp) throws Exception {
        DemoFixtures fx = new DemoFixtures(DemoFixtures.locateKeys());
        Path good = tmp.resolve("good.der");
        Files.write(good, fx.tlsServer(Keys.p256().getPublic(), DemoFixtures.nowSeconds(), true, 0).buildTbs());
        Path junk = tmp.resolve("junk.bin");
        Files.writeString(junk, "junk");
        String[] common = {"--local", "--policy", policy(), "--allow-synthetic", "--type", "PRECERTIFICATE", "--phase", "PRE_SIGN", "--profile", "synthetic-demo-tls-server-dv"};
        // malformed artifact -> FAIL (10) even without an engine
        assertThat(run(concat(new String[]{"lint", "--in", junk.toString(), "--engine", "http://127.0.0.1:1"}, common))).isEqualTo(LeafCheckerCli.FAIL);
        // engine unreachable -> INDETERMINATE (11), never PASS
        assertThat(run(concat(new String[]{"lint", "--in", good.toString(), "--engine", "http://127.0.0.1:1"}, common))).isEqualTo(LeafCheckerCli.INDETERMINATE);
        // usage error
        assertThat(run("lint", "--in", good.toString())).isEqualTo(LeafCheckerCli.USAGE);
        // remote service unavailable
        Path token = tmp.resolve("t");
        Files.writeString(token, "x");
        assertThat(run("lint", "--server", "http://127.0.0.1:1", "--token-file", token.toString(), "--in", good.toString(), "--type", "PRECERTIFICATE",
                "--phase", "PRE_SIGN", "--profile", "p")).isEqualTo(LeafCheckerCli.UNAVAILABLE);
        // unknown profile -> request rejected
        assertThat(run("lint", "--local", "--policy", policy(), "--in", good.toString(), "--type", "PRECERTIFICATE", "--phase", "PRE_SIGN", "--profile", "nope"))
                .isEqualTo(LeafCheckerCli.REJECTED);
        assertThat(run("profiles", "--local", "--policy", policy())).isEqualTo(LeafCheckerCli.PASS);
        assertThat(run("rules", "--local", "--policy", policy())).isEqualTo(LeafCheckerCli.PASS);
    }

    static String[] concat(String[] a, String[] b) {
        String[] r = new String[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
