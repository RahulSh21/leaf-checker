# Installing and maintaining the real Certificate Transparency log list

## Why you need to do this

**Certificate Transparency (CT)** is a public, append-only record of every publicly trusted TLS certificate. Before a CA
issues a TLS certificate, it submits a *precertificate* to several independent **CT logs**. Each log returns a
signed promise to publish it, called a **Signed Certificate Timestamp (SCT)**. The CA embeds those SCTs in the final
certificate.

Browsers enforce this. Chrome and Safari reject a publicly trusted TLS certificate that does not carry enough valid
SCTs from logs *they* trust. Chrome shows `NET::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED`. A certificate with bad or
missing SCTs is therefore a **broken certificate**, even if every other field is perfect. It would have to be revoked
and re-issued, and that is an incident a CA must report.

Leaf Checker catches this **before** the final certificate is signed. The `CT-SCT-VERIFIED` rule:

1. checks the **cryptographic signature of every SCT** with the public key of the log that issued it;
2. checks that each log is one browsers currently accept: its state (qualified, usable, readonly, or retired before
   the SCT's time) and its *temporal shard* (many logs accept only certificates expiring in a given year);
3. applies the browser policy: at least 2 SCTs for certificates valid up to 180 days and 3 above that, from at least
   2 different log operators.

To do step 1 and step 2, Leaf Checker needs to know **which logs exist, their public keys and their current states**.
That is the **log list**, pinned in the policy (`manifest.json` → `ctLogList`).

### What is installed today, and what goes wrong if you skip this

The repository ships `deploy/policy/ct/synthetic-log-list.json`. It contains only **three made-up test logs**
(*NIXI-SYNTHETIC CT Log A1, A2, B1*), whose private keys are in `deploy/demo/keys`. That is enough to prove the
mechanism in tests and in the demo.

With that list, every **real** TLS certificate fails `CT-SCT-VERIFIED`. Its SCTs come from real logs (operated by
Google, Cloudflare, DigiCert, Sectigo, Let's Encrypt and others) that the synthetic list does not contain. This fails
safe: signing is held, nothing bad is issued. But you cannot issue TLS certificates until the real list is installed.

### Why it must be updated regularly, and verified

- **The list changes.** New logs are added (often every year, for the next year's shard), and logs move from *usable*
  to *readonly* to *retired*. With a stale list, SCTs from newly added logs are not counted, so good certificates are
  wrongly held. Leaf Checker can only produce false FAILs from a stale list, never false PASSes, but false FAILs
  stop issuance. Update it **at least weekly**.
- **The list is a trust anchor.** If an attacker could slip a log they control into your list, they could hand your
  CA fake SCTs that Leaf Checker would accept. The certificate would then be unlogged and rejected by browsers, or
  worse, logged nowhere anyone audits. Google therefore **signs** the list. `scripts/update-ct-log-list.sh` installs
  a list **only** if that signature verifies against a public key **you pinned once, after checking it out of band**.

## One-time setup: pin Google's log-list signing key

Do this on an Internet-connected administration machine.

1. Download the key that signs the Chrome log list:

   ```bash
   mkdir -p config && curl -fsS --proto '=https' -o config/chrome-ct-log-list-pubkey.pem \
     https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem
   ```

2. Compute its fingerprint:

   ```bash
   openssl pkey -pubin -in config/chrome-ct-log-list-pubkey.pem -outform der | sha256sum
   ```

3. **Confirm the fingerprint through a second, independent channel.** For example, download the key again from a
   different network or machine; compare it with the copy published in the Chromium source tree
   (`components/certificate_transparency`); or have a second person repeat steps 1–2. Record who checked it, when, and
   against what, in your change record.
4. Commit `config/chrome-ct-log-list-pubkey.pem` to your policy repository. It changes very rarely. If Google
   rotates it, repeat this procedure. Never change it just because a download stopped verifying.

**Shipped copy.** This release ships `config/chrome-ct-log-list-pubkey.pem` (RSA 4096), downloaded from
`www.gstatic.com` on 2026-12-02. SHA-256 of the DER SubjectPublicKeyInfo:
`f1d8b68e50210d8e73d9a3e97f571773c52d7f28c0b1a71beee81d8562e6fd85`. It verified the signature of the live list
(version 98.14). It was fetched over a single channel, so still do step 3 before relying on it.

## Tested with the real list and real certificates

`scripts/real-ct-test.sh <domain>` repeats this test at any time:

1. It installs the live, signature-verified list into a copy of the policy.
2. It fetches a current CT-logged certificate for `<domain>` and its chain from crt.sh, and onboards the chain as a
   TEST bundle.
3. It lints the certificate through the services in production mode.
4. It flips one byte of one SCT signature, and lints again.

It needs `www.gstatic.com` and `crt.sh`. Results on 2026-12-02 with list version 98.14 (89 logs, 86 usable, qualified
or read-only; 26 RFC 6962 logs and 63 Static CT API "tiled" logs):

| Certificate | `CT-SCT-VERIFIED` | Tampered SCT |
|---|---|---|
| `www.example.com`, Sectigo Public Server Authentication CA OV R36, 366 days, 3 SCTs | PASS | FAIL: *SCT signature from Let's Encrypt Oak2026h2 does not verify …; only 2 verified SCTs from distinct countable logs; 3 required for a 366-day certificate* |
| `www.digicert.com`, DigiCert EV RSA CA G2, 199 days | PASS | FAIL: *SCT signature from Sectigo Tiger2027h1 does not verify …; 3 required for a 199-day certificate* |

The only other blocking finding on the real `www.example.com` certificate was
`VALIDITY-NOTBEFORE-SIGNING-TIME`. That is expected: Leaf Checker checks a certificate at signing time, and this one
was issued a year earlier. Let's Encrypt logs only precertificates, so crt.sh has no final certificate with SCTs for
its domains; use a domain whose CA also logs final certificates.

## Install the list (first time, and every update)

5. Run the updater against your **production** policy directory, not the demo one:

   ```bash
   scripts/update-ct-log-list.sh /srv/leaf-checker/policy config/chrome-ct-log-list-pubkey.pem
   ```

   Expected output:

   ```text
   log list version <n> (<timestamp>): <N> logs, <M> currently usable/qualified/readonly
   manifest updated: ctLogList=ct/chrome-log-list.json policyVersion=<new version>
   Installed. Next: commit the policy change, then reload (POST /v1/admin/policy/reload) or redeploy.
   ```

   The script does the following:
   1. downloads `log_list.json` and `log_list.sig` over HTTPS;
   2. verifies the signature with the pinned key (it **refuses with exit code 3** if verification fails, and changes
      nothing);
   3. checks that every `log_id` equals the SHA-256 of its key, and that at least two logs are currently usable;
   4. writes `ct/chrome-log-list.json` (plus the `.sig`), points `manifest.json` at it, and bumps `policyVersion`.
6. Review the change (`git diff`). Expect many logs; a sudden drop in the number of usable logs deserves a closer look.
7. Check that the policy loads:

   ```bash
   java -jar lint-cli-0.1.0-all.jar profiles --local --policy /srv/leaf-checker/policy > /dev/null && echo "policy loads"
   ```

   The policy loader re-checks every log key and ID. If anything is malformed, the policy is rejected and the old one
   stays in force.
8. Deploy it, either with a running service:

   ```bash
   curl -s -X POST -H "Authorization: Bearer $ADMIN_TOKEN" https://<leaf-checker>/v1/admin/policy/reload
   ```

   or, on Kubernetes, by rebuilding and rolling out the policy image (`docs/KUBERNETES_DEPLOYMENT_AND_TESTING.md`,
   step 3). Every decision records the policy SHA-256, which covers the log list, so you can always tell which list a
   decision used.
9. Confirm with your next TLS issuance. In the PRE_SIGN decision for the **final** certificate (the one with
   embedded SCTs), `CT-SCT-VERIFIED` must be `PASS`. A FAIL lists each SCT and why it did not count, for example
   `not in the pinned log list`, `does not verify`, `retired`, `temporal interval` or `operators`.

## Keep it current (weekly)

Run step 5 from a scheduler, for example a weekly CI job, a systemd timer or cron. Steps 6–8 go through your normal
change process. If the download or the signature fails, the script exits non-zero and the **previous list stays
installed**; alert on that. It is safe to run more often.

```cron
# Mondays 03:17 UTC: fetch, verify and stage the CT log list; a reviewer merges and reloads
17 3 * * 1  cd /srv/leaf-checker && scripts/update-ct-log-list.sh policy config/chrome-ct-log-list-pubkey.pem && git -C policy commit -qam "CT log list $(date -u +%F)"
```

## Notes

- **Demo versus production.** Keep the demo policy (`deploy/policy`, synthetic list) and your production policy in
  separate directories. The synthetic demo certificates only verify against the synthetic list.
- **Apple.** Apple publishes its own CT policy and log list. The browser-accepted logs overlap heavily, and the
  Chrome list plus the Chrome policy is the stricter, common baseline. If your customers require Apple's list
  specifically, install it the same way. It uses the same v3 schema; point `CT_LOG_LIST_BASE` and
  `CT_LOG_LIST_NAME` at it, with Apple's signing key if it is signed.
- **Offline issuing CAs.** Run the updater on a connected machine and carry the updated policy across on approved
  media. The updater keeps Google's signature next to the list (`ct/chrome-log-list.json.sig`). Re-verify it on the
  offline side before loading. The policy loader itself checks every log key and ID, but not Google's signature:

  ```bash
  openssl dgst -sha256 -verify config/chrome-ct-log-list-pubkey.pem \
    -signature policy/ct/chrome-log-list.json.sig policy/ct/chrome-log-list.json
  ```

  This must print `Verified OK`.
- **Status of this script.** It was tested end to end against a local HTTPS server with a test signing key: a
  genuine list was installed, and a tampered list was refused with exit 3. `www.gstatic.com` was not reachable from
  the environment where this release was built, so run it once against the real endpoint (steps 1–7) before relying
  on it.
