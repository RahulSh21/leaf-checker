package nixi.pkilint.service;

import nixi.pkilint.engine.DecisionEngine;
import nixi.pkilint.engine.EngineSettings;
import nixi.pkilint.engine.approval.ApprovalKeys;
import nixi.pkilint.engine.approval.ApprovalSigner;
import nixi.pkilint.engine.approval.ApprovalVerifier;
import nixi.pkilint.engine.audit.AuditRecords;
import nixi.pkilint.engine.audit.AuditSink;
import nixi.pkilint.engine.audit.JsonLinesAuditSink;
import nixi.pkilint.engine.policy.PolicyException;
import nixi.pkilint.engine.policy.PolicyLoader;
import nixi.pkilint.engine.policy.PolicyStore;
import nixi.pkilint.engine.policy.Profile;
import nixi.pkilint.linking.LinkingRules;
import nixi.pkilint.rules.NativeRules;
import nixi.pkilint.rules.Rule;
import nixi.pkilint.rules.RuleRegistry;
import nixi.pkilint.upstream.LintEngine;
import nixi.pkilint.upstream.PkimetalClient;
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
    LintEngine pkimetalEngine(LintProperties p) {
        return new PkimetalClient(URI.create(p.pkimetalUrl()), p.pkimetalConnectTimeout(), 4 * 1024 * 1024);
    }

    record ApprovalKeyPair(PrivateKey priv, PublicKey pub) {}

    @Bean
    ApprovalKeyPair approvalKeyPair(LintProperties p) throws Exception {
        if (p.approvalKeyFile() != null && !p.approvalKeyFile().isBlank()) {
            PrivateKey k = ApprovalKeys.readPrivatePem(Path.of(p.approvalKeyFile()));
            return new ApprovalKeyPair(k, ApprovalKeys.publicFromPrivate(k));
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
                p.maxClockSkew(), p.approvalTtl(), p.requestDeadline(), p.engineTimeout(), p.maxArtifactBytes(), p.postSignGrace(), p.serviceId());
    }

    @Bean
    DecisionEngine decisionEngine(PolicyStore store, LintEngine pkimetal, EngineSettings s, Clock clock, ApprovalKeyPair k,
                                  ApprovalVerifier verifier, AuditSink audit) {
        if (s.allowedActivations().contains(Profile.Activation.SYNTHETIC_DEMO)) {
            LOG.warn("SYNTHETIC_DEMO activation is enabled: approvals may be issued for synthetic demo profiles. Production must allow only PRODUCTION.");
        }
        return new DecisionEngine(store, Map.of(pkimetal.name(), pkimetal), s, clock, new ApprovalSigner(k.priv(), k.pub()), verifier, audit);
    }
}
