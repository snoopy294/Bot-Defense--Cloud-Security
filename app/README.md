# app/ — the "drop" target (Phase 1)

The thing we defend: a tiny limited-stock store (Lambda + API Gateway + DynamoDB) with a
`/products` listing and a `/checkout` race. Deployed by Terraform in `infra/`. Built in Phase 1.

## API behavior

- Start with `GET /products` and retain the returned `session_id` cookie. It is Secure,
  HttpOnly, SameSite=Lax, with a one-hour lifetime. Unknown or expired session IDs rotate
  to a server-generated ID; these are anonymous shopping sessions, not user accounts.
- `POST /cart` accepts `{ "product_id": "..." }`. Inventory decrement and reservation
  creation commit together. To retry safely, send an `Idempotency-Key` header (1-64 chars,
  `[A-Za-z0-9_-]`): while the hold is live (now < `ttl`), a retry in the same session
  with the same key and product returns the same
  `reservation_id` (201) without taking more stock, even if the product has since sold out;
  the same key for a different product returns 409 `idempotency_conflict`, and a replay of an
  expired reservation returns 410 starting at `ttl`. Once DynamoDB TTL deletes the item,
  the same key can create a new hold if stock and limits allow. Without the header every
  call is a new reservation.
- `POST /checkout` accepts `{ "reservation_id": "..." }`. Consumption and order creation
  commit together. Repeating checkout for the same reservation and session returns the
  same order ID, including after reservation cleanup. A transaction conflict returns 409
  and can be retried. Expired unconsumed reservations return 410.
- Invalid JSON, missing identifiers and invalid reset products return 400. Admin reset
  validates the complete supplied product list before clearing orders/reservations.
- Stock is **consumed at reservation**. An expired, unpurchased reservation does not return
  its unit; an admin reset is the only reclamation, so reset inventory between experiments.
  Reclamation for a persistent store (not built): a DynamoDB Stream on the reservations
  table's TTL deletes feeding a Lambda that increments stock with a condition on a
  `drop_generation` match, so each expired hold is returned exactly once and never into a
  later drop.
- The catalog returns every item in one response (it drains all DynamoDB query pages) and is
  sized for seeds under 100 items. Pagination (`limit` plus an opaque cursor) is a prerequisite
  for larger inventory.
- The authorizer's `ORIGIN_MODE` is explicit. `cloudfront` rejects, before session access, any
  request without an `X-Origin-Verify` header matching `ORIGIN_SECRET` (and rejects everything
  if the secret is empty). `direct_lab` skips the check (the temporary lab only). Any other value,
  or none, rejects every request. Terraform sets both from `direct_lab_access`.
- Application logs contain SHA-256 session digests under `session_id`, never raw cookie
  tokens. Apply the same digest when correlating independently generated labels.

## Runtime dependencies

The Lambda package contains only this directory's code. `boto3` comes from the Lambda
python3.12 runtime, so its version is AWS's choice and is not recorded here; pin and bundle an
SDK if a feature ever depends on a specific version.

## Local verification

From `app/`, run `python -m pytest -q`. The Moto suite covers transaction rollback,
overlapping checkout requests, session cookies/expiry, origin checks and invalid inputs.
Deployed CloudFront/API Gateway behavior still needs an explicit cloud smoke test.
