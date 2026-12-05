# Shared approval replay store (clustered CAs)

## Why

Every Leaf Checker approval carries a unique id (`jti`) and may be used for **exactly one** signature. The CA-side
`SigningGuard` records each `jti` before it signs. With one CA node, an in-memory set is enough
(`ApprovalReplayStore.inMemory()`). With **two or more signing nodes**, each node would have its own set, and the
same approval could be replayed once on every node. A clustered CA therefore needs **one store shared by all
nodes**: `JdbcApprovalReplayStore`.

| | |
|---|---|
| **How it works** | One `INSERT` per signature, keyed by `jti`. The database's primary key makes "first use wins" atomic across nodes and processes. A duplicate key means "already used", so signing is refused |
| **Fails closed** | Any other database problem (unreachable, timeout, missing table, no permission) raises `ReplayStoreUnavailableException`, and `SigningGuard` refuses to sign: `approval replay store unavailable; refusing to sign` |
| **Databases** | Tested: **PostgreSQL 16**, **MariaDB 11.4** (so MySQL), **H2**. DDL is provided for **Oracle** and **SQL Server** |
| **Housekeeping** | Rows are kept until the approval expires plus a retention margin (default 1 h), then purged automatically (every 100 signatures) or by calling `purge(now)` |
| **Audit** | Each row records `used_at` and `used_by` (the node id you pass in) |

Test evidence (`JdbcApprovalReplayStoreTest`, 19 tests across H2, PostgreSQL 16.6 and MariaDB 11.4):

- 64 concurrent attempts across 4 nodes produced exactly one winner in each of 5 rounds.
- Two CA nodes with 16 concurrent signing attempts on one approval signed exactly once.
- A dropped table or an unreachable database produced zero signatures.
- Purging removed only expired rows.

The reference CA demo with `--replay-jdbc-url` against PostgreSQL completed all 15 steps.

## Step 1: create the table

Use a dedicated schema or database user with only `SELECT, INSERT, DELETE` on this table. The service can create
the table itself (`createTableIfMissing()`), but in production create it once as the DBA:

```sql
-- PostgreSQL, MySQL, MariaDB, H2
CREATE TABLE leaf_checker_used_approval (
  jti        VARCHAR(128) NOT NULL PRIMARY KEY,
  expires_at BIGINT       NOT NULL,   -- approval expiry, epoch seconds
  used_at    BIGINT       NOT NULL,   -- when this CA node consumed it
  used_by    VARCHAR(128)             -- CA node id
);
CREATE INDEX leaf_checker_used_approval_exp ON leaf_checker_used_approval (expires_at);

-- Oracle
CREATE TABLE leaf_checker_used_approval (jti VARCHAR2(128) NOT NULL PRIMARY KEY, expires_at NUMBER(19) NOT NULL,
  used_at NUMBER(19) NOT NULL, used_by VARCHAR2(128));
CREATE INDEX leaf_checker_used_approval_exp ON leaf_checker_used_approval (expires_at);

-- SQL Server
CREATE TABLE leaf_checker_used_approval (jti VARCHAR(128) NOT NULL PRIMARY KEY, expires_at BIGINT NOT NULL,
  used_at BIGINT NOT NULL, used_by NVARCHAR(128));
CREATE INDEX leaf_checker_used_approval_exp ON leaf_checker_used_approval (expires_at);

-- PostgreSQL grants
CREATE ROLE ca_signer LOGIN PASSWORD '...';
GRANT SELECT, INSERT, DELETE ON leaf_checker_used_approval TO ca_signer;
```

Use a highly available database: if it is down, **the CA stops signing** (by design).

## Step 2: wire it into your CA (Java)

```java
DataSource ds = ...;                      // your connection pool (HikariCP etc.), autocommit on
ApprovalReplayStore replay = new JdbcApprovalReplayStore(ds, "leaf_checker_used_approval",
        "ca-node-" + hostname, Duration.ofHours(1));
SigningGuard guard = new SigningGuard(ApprovalVerifier.of(approvalPublicKeys), Clock.systemUTC(),
        List.of("PRODUCTION"), replay);

byte[] signature = guard.sign(approvalToken, tbsDer, "CERTIFICATE", signerCertSha256, profileId, null,
        (key, tbs) -> hsmSign(tbs));     // called only if every check, including the replay check, passed
```

The class is in the `leaf-checker-client` SDK ([INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md#3-java-sdk-leaf-checker-client)). Add the JDBC driver for your database (`postgresql`, `mariadb-java-client`, `ojdbc11` or `mssql-jdbc`); the reference CA bundles the PostgreSQL and MariaDB drivers.

Non-Java CAs implement the same rule: within the **same transaction or statement that commits the signing
decision**, insert the `jti` into a table with a primary key on `jti`. On a duplicate-key error, refuse. On any other
error, refuse.

## Step 3: try it with the reference CA

```bash
java -jar reference-ca/target/reference-ca.jar demo --service https://leaf-checker:8443 ... \
  --replay-jdbc-url jdbc:postgresql://db:5432/leafchecker --replay-jdbc-user ca_signer \
  --replay-jdbc-password-file /run/secrets/replay_db_password
```

Then check:

```sql
SELECT jti, used_by FROM leaf_checker_used_approval;
```

There should be one row per approval used.

## Operations

- **Monitoring**: alert on the CA log message `approval replay store unavailable` and on database availability.
- **Size**: about 200 bytes per signature. Rows live for approval lifetime + retention (≈ 1 h 5 min by default), so the
  table stays small even at high volume.
- **Retention**: keep `retention` at least the verifier's clock-skew grace. The default of 1 hour is far above it.
- **Backups / failover**: losing the table after a failover only matters for approvals that have not expired yet
  (5 minutes by default). For strict guarantees use synchronous replication.
