# Monitoring Leaf Checker

| File | Use |
|---|---|
| `prometheus-rules.yaml` | 8 alerting rules (instance down, no instance, INDETERMINATE share, FAIL spike per profile, p99 latency, saturation, request errors, internal errors). Checked with `promtool check rules` |
| `grafana-dashboard.json` | Dashboard: instances, decision rate, INDETERMINATE share, latency, FAILs per profile, concurrency, errors. Import it in Grafana and choose the Prometheus data source |

Scrape job (the rules expect `job="leaf-checker"`):

```yaml
scrape_configs:
  - job_name: leaf-checker
    metrics_path: /actuator/prometheus
    static_configs:
      - targets: ["leaf-checker-0.internal:8081", "leaf-checker-1.internal:8081"]   # management port (Kubernetes)
```

In Kubernetes the management port (8081) is cluster-internal and needs no token. When metrics are served on the API
port (Docker Compose), Prometheus must send an ADMIN client token:
`authorization: { credentials_file: /etc/prometheus/leaf-checker-admin.token }`.

What each alert means for issuance is in [docs/RUNBOOK.md](../../docs/RUNBOOK.md) ("Operational events"). Every alert
here means "the CA is holding issuance" or "it soon will be"; none of them means a certificate was issued wrongly,
because Leaf Checker fails closed.

Also monitor, outside Leaf Checker:

- free space on the audit volume;
- shipping of the audit file to your log store;
- the age of the CT log list (it should be updated weekly);
- the CA-side replay store database.
