# Dataset Governance

Dataset manifests record the content digest, source, license, split, record count, and secret-scan
status of every input. Unknown schema versions, missing provenance, invalid hashes, secret-bearing
entries, and identical content crossing train/test boundaries are rejected.

The built-in conservative scanner recognizes common private keys, cloud keys, provider tokens,
bearer credentials, and assigned secrets while returning only redacted matches. Production
ingestion should combine this check with provider-specific scanning and manual review.
