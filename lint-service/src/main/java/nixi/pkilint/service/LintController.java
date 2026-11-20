package nixi.pkilint.service;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import nixi.pkilint.engine.Caller;
import nixi.pkilint.engine.DecisionEngine;
import nixi.pkilint.engine.LintDecision;
import nixi.pkilint.engine.LintRequest;
import nixi.pkilint.engine.RequestException;
import nixi.pkilint.engine.api.LintJson;
import nixi.pkilint.engine.approval.ApprovalKeys;
import nixi.pkilint.engine.policy.PolicyException;
import nixi.pkilint.engine.policy.PolicySnapshot;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
public class LintController {
    private static final Logger LOG = LoggerFactory.getLogger(LintController.class);
    private final DecisionEngine engine;
    private final Bulkhead bulkhead;
    private final MeterRegistry meters;
    private final EngineConfig.ApprovalKeyPair approvalKey;
    private final PkimetalHealth pkimetalHealth;

    public LintController(DecisionEngine engine, Bulkhead bulkhead, MeterRegistry meters, EngineConfig.ApprovalKeyPair approvalKey,
                          PkimetalHealth pkimetalHealth) {
        this.engine = engine;
        this.bulkhead = bulkhead;
        this.meters = meters;
        this.approvalKey = approvalKey;
        this.pkimetalHealth = pkimetalHealth;
    }

    static Caller caller(Authentication a) {
        return new Caller(a.getName(), a.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .map(s -> s.substring("ROLE_".length())).collect(Collectors.toSet()));
    }

    @PostMapping(path = "/v1/lint", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public LintDecision lint(@RequestBody byte[] body, Authentication auth) {
        LintRequest req = LintJson.parse(body);
        Caller c = caller(auth);
        Timer.Sample t = Timer.start(meters);
        LintDecision d = bulkhead.run(() -> engine.evaluate(req, c));
        t.stop(meters.timer("nixi_lint_duration", "profile", d.profile().id(), "verdict", d.verdict().name()));
        meters.counter("nixi_lint_decisions_total", "profile", d.profile().id(), "verdict", d.verdict().name(),
                "signing_permitted", Boolean.toString(d.signingPermitted())).increment();
        return d;
    }

    @GetMapping(path = "/v1/profiles", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> profiles() {
        PolicySnapshot s = engine.policies().current();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("policyVersion", s.version());
        m.put("policySha256", s.sha256());
        m.put("allowedActivations", engine.settings().allowedActivations());
        m.put("engineVerification", pkimetalHealth.current());
        m.put("profiles", s.profiles().values().stream().map(p -> LintJson.profileView(p, s)).toList());
        return m;
    }

    @GetMapping(path = "/v1/profiles/{id}", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> profile(@PathVariable String id) {
        PolicySnapshot s = engine.policies().current();
        return LintJson.profileView(s.profile(id).orElseThrow(() -> new RequestException("UNKNOWN_PROFILE", 404, "unknown profile " + id)), s);
    }

    @GetMapping(path = "/v1/rules", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> rules() {
        PolicySnapshot s = engine.policies().current();
        return Map.of("policyVersion", s.version(), "rules", s.rules().all().stream().map(r -> LintJson.ruleView(r, s)).toList());
    }

    @GetMapping(path = "/v1/approval-keys", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> approvalKeys() {
        return Map.of("keys", List.of(Map.of("kid", ApprovalKeys.keyId(approvalKey.pub()), "alg", "Ed25519",
                "publicKeyPem", ApprovalKeys.toPem(approvalKey.pub().getEncoded(), "PUBLIC KEY"))));
    }

    @PostMapping(path = "/v1/admin/policy/reload", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> reload() {
        PolicySnapshot before = engine.policies().current();
        try {
            PolicySnapshot s = engine.policies().reload();
            LOG.info("policy reloaded {} -> {} ({})", before.version(), s.version(), s.sha256());
            pkimetalHealth.refresh();
            return ResponseEntity.ok(Map.of("status", "RELOADED", "previousVersion", before.version(), "policyVersion", s.version(), "policySha256", s.sha256()));
        } catch (PolicyException e) {
            LOG.warn("policy reload rejected; keeping {}: {}", before.version(), e.getMessage());
            return ResponseEntity.unprocessableContent().body(Map.of("status", "REJECTED", "code", "POLICY_INVALID", "message", e.getMessage(),
                    "activePolicyVersion", before.version(), "activePolicySha256", before.sha256()));
        }
    }

    @GetMapping(path = "/v1/openapi.yaml", produces = "application/yaml")
    public ResponseEntity<byte[]> openapi() throws IOException {
        return ResponseEntity.ok().contentType(MediaType.parseMediaType("application/yaml"))
                .body(new ClassPathResource("openapi.yaml").getInputStream().readAllBytes());
    }

}
