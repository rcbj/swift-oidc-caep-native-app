# iya-sts outbound vectors (data only)

`jwe/` holds JWEs made by iya-sts's own encryption code, one file per alg and enc, each with a `--wrong-key` twin that must fail with the one uniform error. Each file carries the recipient's public and private JWK, the expected plaintext and, for ML-KEM, the KDF intermediates. `JWETests` reads them.

They are data, not code. They are copied unchanged from the `sig-interop-vectors` workspace (`outbound/vectors/jwe`) and regenerated there with `outbound/run.sh`; do not edit them here.
