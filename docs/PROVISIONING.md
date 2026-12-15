# Provisioning file (P0-01/P0-05)

Release builds register through a provisioning file; without one
they refuse to run (fail closed, unchanged). `--test-keys` remains
development-only and is refused in release builds.

## Format (`qfcore.provisioning.v1`)

Canonical text, one `key=value` per line, keys in order, unknown /
duplicate / out-of-order keys refused:

```text
schema=qfcore.provisioning.v1
issuer_pubkey=<64 hex>
server_cert_sha256=<64 hex>
account_id=<id>            # optional, controller account
account_token=<hex>        # optional, account-authority token
```

- `issuer_pubkey`: Ed25519 verifying key matching the server's
  `--issuer-seed-file` seed. The public test issuer key is refused.
- `server_cert_sha256`: SHA-256 pin of the server certificate DER
  (same pin shape as `CertificatePin` / qfcore-ca leaf pin).
  Agent/controller require `--server-cert-der` alongside
  `--provision-file` and refuse on pin mismatch before connecting.
- `account_token`: hex token in the account-authority format
  (`docs/ACCOUNT-AUTHORITY.md`); carried in the bundle for the
  account wiring, shape-validated at load.

## Operator flow

1. Server: `--cert-der/--key-der/--issuer-seed-file` (seed = 32 raw
   bytes, not the test seed), `--allow acct-1=dev-1:view,input,file`.
2. Derive `issuer_pubkey` from the seed and `server_cert_sha256`
   from the cert DER; write the provisioning file.
3. Agent: `--provision-file provision.txt --server-cert-der
   server-cert.der --server <ip:port> --device-name <name> --mock`
   (device key from the platform key store, DPAPI on Windows).
4. Controller: `list-devices --provision-file provision.txt
   --server-cert-der server-cert.der --server <ip:port>`.

Honest boundary: this wires provisioning into the binaries; real
CA issuance (qfcore-ca ceremony) and account-service token
issuance remain operator/product steps, P0-01 formal qualification
does not auto-close.
