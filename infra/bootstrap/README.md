# bootstrap

One-time, **local-state** Terraform that creates the remote backend (S3 state bucket +
state KMS key; locking uses S3 lock files) used by every other config. Run it first. See `docs/phase-0-foundation.md` §2.

```powershell
terraform init && terraform apply
terraform output backend_hcl   # paste into ../envs/dev/backend.hcl
```

Leave this stack applied between sessions — it costs effectively nothing and holds your state.

`backend_hcl` includes `kms_key_id`. Keep it: with `encrypt = true` alone the S3 backend asks for
SSE AES256 explicitly, which overrides the bucket's CMK default, and the bucket policy
(`DenyStateWritesWithoutCmk`) now refuses those writes. Older AES256 state versions stay readable.
An existing working copy needs `kms_key_id` added to `backend.hcl` and `terraform init -reconfigure`.
