package nixi.leafchecker.service;

import nixi.leafchecker.engine.DecisionEngine;
import nixi.leafchecker.engine.EngineSettings;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.audit.AuditRecords;
import nixi.leafchecker.engine.audit.AuditSink;
import nixi.leafchecker.engine.audit.JsonLinesAuditSink;
import nixi.leafchecker.engine.policy.PolicyException;
import nixi.leafchecker.engine.policy.PolicyLoader;
import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.linking.LinkingRules;
import nixi.leafchecker.rules.NativeRules;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleRegistry;
import nixi.leafchecker.upstream.LintEngine;
import nixi.leafchecker.upstream.ExternalEngineClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.net.URI;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Configuration
public class EngineConfig {
    private static final Logger LOG = LoggerFactory.getLogger(EngineConfig.class);
    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    RuleRegistry ruleRegistry() {
        List<Rule> all = new ArrayList<>(NativeRules.all());
        all.addAll(LinkingRules.all());
        return new RuleRegistry(all);
    }

    @Bean
    PolicyStore policyStore(RuleRegistry rules, Clock clock, LintProperties p) throws PolicyException {
        PolicyStore s = new PolicyStore(new PolicyLoader(rules, clock), Path.of(p.policyDir()));
        LOG.info("policy {} sha256={} loaded: {} profiles", s.current().version(), s.current().sha256(), s.current().profiles().size());
        return s;
    }

    @Bean
    LintEngine externalEngine(LintProperties p) {
        return new ExternalEngineClient(URI.create(p.engineUrl()), p.engineConnectTimeout(), 4 * 1024 * 1024);
    }

    /** The approval key: in an HSM (provider set) or a software key (provider null). {@code source} is safe to log. */
    record ApprovalKeyPair(PrivateKey priv, PublicKey pub, java.security.Provider provider, String source) {
        ApprovalKeyPair(PrivateKey priv, PublicKey pub) {
            this(priv, pub, null, "software");
        }

        String algorithm() {
            return ApprovalKeys.algorithm(pub);
        }
    }

    @Bean
    ApprovalKeyPair approvalKeyPair(LintProperties p) throws Exception {
        if (p.approvalKeyInHsm()) {
            if (p.approvalKeyFile() != null && !p.approvalKeyFile().isBlank()) {
                throw new IllegalStateException("configure either an approval key file or a PKCS#11 (HSM) approval key, not both");
            }
            if (p.approvalPkcs11PinFile() == null || p.approvalPkcs11PinFile().isBlank()) {
                throw new IllegalStateException("nixi.lint.approval-pkcs11-pin-file is required for the HSM approval key");
            }
            char[] pin = nixi.leafchecker.engine.approval.Pkcs11ApprovalKey.readPin(Path.of(p.approvalPkcs11PinFile()));
            try {
                var k = nixi.leafchecker.engine.approval.Pkcs11ApprovalKey.load(Path.of(p.approvalPkcs11Config()), pin,
                        p.approvalPkcs11KeyAlias(), p.approvalPkcs11AllowUnprotectedKey());
                if (p.approvalPkcs11AllowUnprotectedKey() && !nixi.leafchecker.engine.approval.Pkcs11ApprovalKey.protectionProblems(k.privateKey()).isEmpty()) {
                    LOG.warn("HSM approval key is NOT protected (allow-unprotected-key=true): testing only");
                }
                LOG.info("approval key loaded from HSM: {}", k.description());
                return new ApprovalKeyPair(k.privateKey(), k.publicKey(), k.provider(), k.description());
            } finally {
                java.util.Arrays.fill(pin, '\0');
            }
        }
        if (p.approvalKeyFile() != null && !p.approvalKeyFile().isBlank()) {
            PrivateKey k = ApprovalKeys.readPrivatePem(Path.of(p.approvalKeyFile()));
            PublicKey pub = ApprovalKeys.publicFromPrivate(k);
            nixi.leafchecker.engine.approval.Pkcs11ApprovalKey.selfTest(k, pub, null, ApprovalKeys.algorithm(pub));
            return new ApprovalKeyPair(k, pub, null, "file alg=" + ApprovalKeys.algorithm(pub) + " kid=" + ApprovalKeys.keyId(pub));
        }
        if (!p.allowEphemeralApprovalKey()) {
            throw new IllegalStateException("nixi.lint.approval-key-file is required (ephemeral approval keys are disabled)");
        }
        LOG.warn("Using an EPHEMERAL approval key: approvals will not verify after restart. Never use in production.");
        KeyPair kp = ApprovalKeys.generate();
        return new ApprovalKeyPair(kp.getPrivate(), kp.getPublic());
    }

    @Bean
    ApprovalVerifier approvalVerifier(ApprovalKeyPair k) {
        return ApprovalVerifier.of(k.pub());
    }

    @Bean
    AuditSink auditSink(LintProperties p, tools.jackson.databind.json.JsonMapper mapper) {
        AuditSink log = (c, d) -> AUDIT.info(mapper.writeValueAsString(AuditRecords.of(c, d)));
        if (p.auditFile() == null || p.auditFile().isBlank()) {
            return log;
        }
        JsonLinesAuditSink file = new JsonLinesAuditSink(Path.of(p.auditFile()));
        return (c, d) -> {
            file.record(c, d);
            log.record(c, d);
        };
    }

    @Bean
    tools.jackson.databind.json.JsonMapper lintJsonMapper() {
        return tools.jackson.databind.json.JsonMapper.builder()
                .enable(tools.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
    }

    @Bean
    EngineSettings engineSettings(LintProperties p) {
        return new EngineSettings(p.allowedActivations().stream().map(Profile.Activation::valueOf).collect(Collectors.toSet()),
                p.maxClockSkew(), p.approvalTtl(), p.requestDeadline(), p.engineTimeout(), p.maxArtifactBytes(), p.postSignGrace(), p.serviceId(), p.effectiveMaxCrlBytes());
    }

    @Bean
    DecisionEngine decisionEngine(PolicyStore store, LintEngine lintEngine, EngineSettings s, Clock clock, ApprovalKeyPair k,
                                  ApprovalVerifier verifier, AuditSink audit) {
        if (s.allowedActivations().contains(Profile.Activation.SYNTHETIC_DEMO)) {
            LOG.warn("SYNTHETIC_DEMO activation is enabled: approvals may be issued for synthetic demo profiles. Production must allow only PRODUCTION.");
        }
        return new DecisionEngine(store, Map.of(lintEngine.name(), lintEngine), s, clock, new ApprovalSigner(k.priv(), k.pub(), k.provider()), verifier, audit);
    }
}
