# Decision: signed audit checkpoints outside the database

Date: 26 December 2026. Applies to `src/services/audit_service.py` and `src/services/audit_checkpoint.py`.

## The problem

The audit log is a chain: every entry holds the hash of the one before it, and an HMAC made with a key that the database doesn't have. That shows edited entries and entries deleted from the middle. It can't show that the newest entries were deleted, that the table was emptied, or that an old copy of the database was put back, because what is left is still a valid chain.

## Threat model

| Who or what | Prevent | Detect | Not covered |
|---|---|---|---|
| A worker crashes or is killed while writing | Half-saved entries, or a change without its entry | | |
| Many workers write at once | Two entries linked to the same one | | |
| A stolen admin account | Changing or deleting entries: the API has no way to do it | Everything it does is recorded, also downloading the log | Reading the log |
| Write access to the database | Accidents and injected SQL (trigger). With the restricted role, all changes from the app's login | Edits, deletions anywhere, an emptied table, an old copy, also when the audit key leaked | Entries deleted in the few seconds before a checkpoint covers them |
| Control of the app server and its keys | | Changes to anything covered by a checkpoint that already left the server | Everything after the takeover: the attacker can write false entries and sign them, or stop logging |
| An old backup is restored | | The log no longer fits the checkpoints | Restoring the whole server, checkpoint file included. Only a copy elsewhere shows that |

No design can protect entries written after the attacker controls the machine that writes them [1]. What can be protected is the past, as long as a commitment to it is somewhere the attacker can't reach.

## Options compared

Rounds 1 to 3 each improved the design. Rounds 4 and 5 found nothing better, so we stopped there.

**Round 1: how to notice missing newest entries**

| Option | Result |
|---|---|
| Keep only the chain | Fails for the newest entries |
| Keys that change over time (Schneier and Kelsey [2], systemd journal sealing) | Protects older entries after a break-in without a second place. But deleting the newest entries stayed possible in published schemes and in systemd [1][3], and it needs careful key erasure |
| Signed summaries kept elsewhere (AWS CloudTrail digest files [4], SQL Server ledger digests [5]) | **Best.** Simple, and proven in large systems. Microsoft says plainly that the digests have to be outside the database |

**Round 2: attacks on round 1**

- systemd's sealing doesn't mark quiet periods, so sealed data can be removed unnoticed (CVE-2023-31438 [3]). CloudTrail and Certificate Transparency [6] therefore also sign when nothing happened. **Added: a daily checkpoint without new entries.**
- A server that signs whatever it finds would approve a changed log. **Added: compare with the last checkpoint first, and don't sign while something is wrong.**
- A file on the same server doesn't help against someone who controls it. **Added: a line in the container log, an optional webhook and a download.**

**Round 3: attacks on round 2**

- Checking the chain needs the secret HMAC key, so nobody else could check it. **Changed: a checkpoint is the SHA-256 of the exported lines, signed with Ed25519 [7]. Checking needs only the public key.**
- This also covers existing entries as they are, without a new column and without rewriting anything.
- Changing the HMAC key made all older entries invalid. **Added: old keys can be listed. Once a newer key was used, an older one no longer counts.**
- PostgreSQL can refuse changes itself. A trigger stops mistakes, but an owner or superuser can switch it off [8]. **Added: the trigger, and an optional role that can only add entries.**

**Round 4: other designs against round 3**

| Option | Why not |
|---|---|
| Merkle tree with inclusion and consistency proofs (Crosby and Wallach [9], RFC 9162 [6], Tessera, Rekor) | Proofs help someone who can't read the whole log. Here every checker has the whole file. Crosby and Wallach call hash chains practical for low volumes or when every auditor already receives every event, which is this case. It costs more code for no attack that a checkpoint misses |
| A public log (Sigstore Rekor) | Every installation would depend on a public service |
| A separate database (immudb) | A new required service. Its client also has to keep the last trusted state itself, which is the same idea as a checkpoint file |
| Signing each entry with Ed25519 | Measured: 37 µs to sign and 118 µs to check, against 3 µs for the HMAC. It needs a new column and still doesn't show deleted newest entries |
| Sending every entry to another system | Good if you already collect logs, but small teams mostly don't. The checkpoint lines are in the container log for those who do |

**Round 5: more attacks on round 3**

Tested: replacing deleted entries with new ones, restoring an old copy and continuing, signing again with the leaked real key, editing old entries while the server runs, damaging or deleting the checkpoint file, a crash in the middle of a checkpoint, two servers at once, and `kill -9` on a worker that holds the lock. All are detected or harmless. A trusted timestamp service would prove the time to outsiders but catches nothing new here.

## What we chose

1. Within about 5 seconds of a new entry, one worker reads the new entries, checks them against the last checkpoint and appends a signed line to `data/audit-checkpoints.jsonl`. That folder has its own Docker volume.
2. The line holds the number of entries, the SHA-256 of all exported lines, the time, the public key and the signature.
3. The key is derived from `AUDIT_LOG_HMAC_KEY` with HKDF [10]. Both keys would sit on the same server anyway, so a second secret would add work and no protection.
4. At most once an hour the newest checkpoint goes to the container log and to the webhook, if one is set. It holds no log content.
5. If the log doesn't fit, signing stops, a critical message is logged and the webhook gets it at once.
6. `tools/verify_audit_log.py` checks a downloaded log on any computer.

Cost with 100,000 entries: 4 ms for a checkpoint, 6 seconds in the background to read everything after a restart and once a day.

## What it still can't catch

- Entries deleted in the few seconds before a checkpoint covers them.
- A server takeover, for everything since the last copy that left the server: up to an hour with the webhook, or since your last download without it.
- An `AUDIT_LOG_HMAC_KEY` that is easy to guess. Use `openssl rand -hex 32`.
- It detects and doesn't restore. Keep database backups.

## Sources

1. Yavuz, Ning, Reiter: *BAF and FI-BAF: Efficient and Publicly Verifiable Cryptographic Schemes for Secure Logging*, 2012. <https://cse.usf.edu/~attilaayavuz/article/0613/TISSEC2012.pdf>
2. Schneier, Kelsey: *Secure Audit Logs to Support Computer Forensics*, 1999. <https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html>
3. Dörre, Ottenhues: *Secure Logging in between Theory and Practice: Security Analysis of the Implementation of Forward Secure Log Sealing in Journald*, 2023. <https://eprint.iacr.org/2023/867.pdf>
4. AWS: *CloudTrail digest file structure*. <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html>
5. Microsoft: *Ledger overview*. <https://learn.microsoft.com/en-us/azure/azure-sql/database/ledger-overview>
6. RFC 9162: *Certificate Transparency Version 2.0*. <https://www.rfc-editor.org/rfc/rfc9162.html>
7. RFC 8032: *Edwards-Curve Digital Signature Algorithm*. <https://www.rfc-editor.org/rfc/rfc8032.html>
8. PostgreSQL: *Privileges* and *session_replication_role*. <https://www.postgresql.org/docs/16/ddl-priv.html>, <https://www.postgresql.org/docs/current/runtime-config-client.html>
9. Crosby, Wallach: *Efficient Data Structures for Tamper-Evident Logging*, USENIX Security 2009. <https://www.usenix.org/conference/usenixsecurity09/technical-sessions/presentation/efficient-data-structures-tamper-evident>
10. RFC 5869: *HKDF*. <https://www.rfc-editor.org/rfc/rfc5869.html>
