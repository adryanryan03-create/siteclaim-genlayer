# SiteClaim — Challenge-Response Website Ownership Proof

A GenLayer Intelligent Contract that binds a wallet to a website:
the contract issues a deterministic challenge token, the claimant
publishes it on the site, and validator consensus verifies the proof
— the web equivalent of a DNS TXT check, executed on-chain.

## Mechanism

1. **Issue** — `register_claim(site_url, org_name)` derives a token
   deterministically from claimant + site + claim id (FNV-1a, pure
   integer arithmetic; anyone can recompute it).
2. **Prove** — the claimant publishes the token on the site and calls
   `verify_claim(claim_id, proof_url)`. The contract enforces
   deterministically that the proof URL is on the **same host** as
   the claimed site.
3. **Consensus check, two independent facts** — (a) deterministic:
   the exact token string appears in the normalized rendered proof
   page, computed in contract code; (b) consensus reading: the site
   credibly presents itself as the claimed organisation. Both must
   hold.
4. **Expiry and re-verification** — VERIFIED claims are valid 30
   days. Anyone may `reverify_claim`: token gone → REVOKED on the
   spot; still present → validity extended. Ownership is a
   maintained state, not a one-time screenshot.

First live proof (claim 0): control of
https://adryanryan03-create.github.io/priceguard-studio/ proven via
the token published at that site's `/proof.txt`.

## Live deployment (StudioNet)

- Contract: `0x3f9FA1D32809C8e8B7203A3b05A0D7350B00f028`
- Explorer: https://explorer-studio.genlayer.com/address/0x3f9FA1D32809C8e8B7203A3b05A0D7350B00f028
- Deploy tx: `0xb647f5e8a5137f61b5dd23562299707fcdb56fb2e0438de9597e4f45de1d2c0e`

## Methods

Write: `register_claim(site_url, org_name)`,
`verify_claim(claim_id, proof_url)`, `reverify_claim(claim_id)`.
View: `get_claim`, `get_claim_count`, `list_claims(offset, limit)`,
`get_check_count`, `get_claim_checks(claim_id)`,
`get_validity_seconds`.
