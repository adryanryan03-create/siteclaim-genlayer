# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from genlayer import *


@allow_storage
@dataclass
class SiteClaimRecord:
    claimant: str
    site_url: str
    org_name: str
    token: str               # challenge token to publish on the site
    status: str              # ISSUED / VERIFIED / FAILED / REVOKED / EXPIRED
    proof_url: str           # where the token was found; "" until verified
    issued_at: u256
    verified_at: u256        # 0 until VERIFIED
    expires_at: u256         # verification validity deadline; 0 until VERIFIED
    check_count: u256        # verification + re-verification attempts


@allow_storage
@dataclass
class SiteCheck:
    claim_id: str
    checker: str
    proof_url: str
    kind: str                # VERIFY / REVERIFY
    token_found: str         # YES / NO (deterministic containment)
    identity_match: str      # YES / NO / UNKNOWN (consensus reading)
    result: str              # VERIFIED / FAILED / STILL_VALID / REVOKED
    finding: str
    checked_at: u256


class SiteClaim(gl.Contract):
    """
    SiteClaim — challenge-response proof that a wallet controls a
    website, verified by validator consensus and kept honest by
    re-verification.

    WHY THIS EXISTS. "This is our official site" is asserted in
    bios and pinned posts, but nothing on-chain binds a wallet to
    a domain. SiteClaim is the web equivalent of a DNS TXT record
    check, except the check itself is executed by GenLayer
    validators and the result is a public on-chain record anyone
    can read: this claimant proved control of this site, on this
    date, and the proof is still live.

    THE MECHANISM — challenge-response with a deterministic core:

      1. ISSUE. register_claim(site_url, org_name) derives a
         challenge token deterministically from the claimant
         address, the site URL and the claim id (FNV-1a over a
         canonical string, pure integer arithmetic — anyone can
         recompute it, nobody can forge a token for a claim they
         did not register). The claim starts ISSUED.
      2. PROVE. The claimant publishes the token anywhere on the
         site (a /proof.txt, a well-known file, a footer) and
         calls verify_claim with the proof URL. The contract
         enforces DETERMINISTICALLY that the proof URL is on the
         same host as the claimed site — a token hosted on someone
         else's domain proves nothing and is refused before any
         rendering.
      3. CONSENSUS CHECK, TWO INDEPENDENT FACTS. Validators render
         the proof page. Fact one is DETERMINISTIC: the exact token
         string must appear in the normalized page text — computed
         in contract code, not by the LLM. Fact two is a consensus
         reading: does the site content actually present itself as
         the claimed organisation? Both must hold. Token present
         but identity mismatch (a squatter page, a parked domain)
         fails; identity plausible but no token fails.
      4. EXPIRY AND RE-VERIFICATION. A VERIFIED claim is valid for
         a configured window (default 30 days). Anyone may call
         reverify_claim: if the token is gone, the claim flips to
         REVOKED on the spot; if it is still there, validity is
         extended. After expiry without re-verification the claim
         reads EXPIRED. Ownership is therefore a maintained state,
         not a one-time screenshot.

    HOW THIS DIFFERS FROM OUR EARLIER CONTRACTS. FactAnchor
    snapshots page facts; CrossCheck corroborates a claim across
    two pages; QuoteAttest proves a quotation exists; DropCheck
    reads airdrop terms; EventVerify resolves event outcomes;
    PriceGuard computes a price deviation; GrantGate scores a
    milestone rubric. SiteClaim's subject is CONTROL of a site:
    its proof is a contract-issued challenge token published by
    the claimant, its guard is a same-host rule enforced in code,
    and its lifecycle is issue -> verify -> expire/revoke. No
    earlier contract issues a challenge or binds an identity to a
    host.
    """

    claims: TreeMap[str, SiteClaimRecord]
    claim_ids: DynArray[str]
    claim_count: u256
    checks: TreeMap[str, SiteCheck]
    check_count_total: u256
    check_index_lists: TreeMap[str, str]
    validity_seconds: u256

    DEFAULT_VALIDITY_SECONDS = 2592000  # 30 days

    def __init__(self, validity_seconds: int = 0):
        window = int(validity_seconds)
        if window <= 0:
            window = self.DEFAULT_VALIDITY_SECONDS
        if window < 3600:
            window = 3600
        if window > 365 * 24 * 3600:
            window = 365 * 24 * 3600
        self.validity_seconds = u256(window)
        self.claim_count = u256(0)
        self.check_count_total = u256(0)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _now(self) -> int:
        try:
            raw = gl.message_raw.get("datetime")
            if raw:
                dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp())
        except Exception:
            pass
        return int(time.time())

    def _validate_url(self, url: str) -> str:
        cleaned = url.strip()
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise Exception("URL must start with http:// or https://")
        if len(cleaned) > 512:
            raise Exception("URL must be at most 512 characters")
        return cleaned

    def _host_of(self, url: str) -> str:
        # Deterministic host extraction: scheme://host[:port]/...
        rest = url.split("://", 1)[1] if "://" in url else url
        host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.split("@")[-1].split(":")[0].strip().lower()
        if host.startswith("www."):
            host = host[4:]
        return host

    def _derive_token(self, claimant: str, site_url: str, claim_id: str) -> str:
        # FNV-1a 64-bit over a canonical string, pure integer math.
        # Deterministic for leader, validators and any reader.
        canonical = "siteclaim|v1|" + claimant.lower() + "|" + site_url + "|" + claim_id
        h = 14695981039346656037
        for ch in canonical:
            h = h ^ ord(ch)
            h = (h * 1099511628211) % 18446744073709551616
        return "siteclaim-" + format(h, "016x")

    def _normalize(self, text: str) -> str:
        out = []
        last_space = True
        for ch in str(text).lower():
            if ch.isalnum() or ch == "-":
                out.append(ch)
                last_space = False
            elif not last_space:
                out.append(" ")
                last_space = True
        return "".join(out).strip()

    def _run_check(self, claim: SiteClaimRecord, proof_url: str) -> dict:
        # One consensus check round over the proof page. The token
        # test is deterministic containment on each validator's own
        # render; the identity reading is the LLM's, and validators
        # must agree on both facts exactly.
        token = claim.token
        org_name = claim.org_name
        site_url = claim.site_url

        def run_check() -> str:
            page = str(gl.nondet.web.render(proof_url, mode="text"))[:8000]
            token_found = token in self._normalize(page).replace(" ", "")
            task = f"""
You are checking whether a web page presents itself as a claimed
organisation. Use ONLY the page content below; never guess and
never rely on prior knowledge.

Claimed site: {site_url}
Claimed organisation: {org_name}

Page content:
{page}

Answer "yes" only if the page content credibly presents this site
as belonging to or operated by the claimed organisation (its name,
its project, or its product appears as the site's own identity).
Answer "no" if the page is parked, unrelated, an error page, or
presents a different organisation. Answer "unknown" only if the
page has too little content to judge identity at all (for example
a bare token file with no other text) — a bare proof file is NOT a
mismatch.

Respond in JSON:
{{
    "identity_match": str, // exactly one of: "yes", "no", "unknown"
    "finding": str         // ONE short sentence (max 200 chars)
}}
It is mandatory that you respond only using the JSON format above,
nothing else. Your output must be only JSON without any formatting
prefix or suffix, perfectly parsable by a JSON parser.
            """
            result = gl.nondet.exec_prompt(task).replace("```json", "").replace("```", "")
            parsed = json.loads(result)
            identity = str(parsed.get("identity_match", "unknown")).strip().lower()
            if identity not in ("yes", "no", "unknown"):
                identity = "unknown"
            return json.dumps(
                {
                    "token_found": "YES" if token_found else "NO",
                    "identity_match": identity.upper(),
                    "finding": str(parsed.get("finding", ""))[:240],
                },
                sort_keys=True,
            )

        checked = json.loads(
            gl.eq_principle.prompt_comparative(
                run_check,
                principle=(
                    "Both outputs are JSON checks of the same proof "
                    "page. They are equivalent if token_found is "
                    "exactly identical and identity_match is exactly "
                    "identical. The finding may differ in wording. "
                    "Any difference in token_found or identity_match "
                    "means the outputs are NOT equivalent."
                ),
            )
        )
        return {
            "token_found": str(checked.get("token_found", "NO")).strip().upper() == "YES",
            "identity_match": str(checked.get("identity_match", "UNKNOWN")).strip().upper(),
            "finding": str(checked.get("finding", "")).strip()
            or "Proof page checked by consensus.",
        }

    def _record_check(self, claim_id, proof_url, kind, check, result):
        index = str(int(self.check_count_total))
        self.checks[index] = SiteCheck(
            claim_id=claim_id,
            checker=str(gl.message.sender_address),
            proof_url=proof_url,
            kind=kind,
            token_found="YES" if check["token_found"] else "NO",
            identity_match=check["identity_match"],
            result=result,
            finding=check["finding"][:240],
            checked_at=u256(self._now()),
        )
        self.check_count_total = u256(int(self.check_count_total) + 1)
        if claim_id in self.check_index_lists and self.check_index_lists[claim_id]:
            self.check_index_lists[claim_id] = (
                self.check_index_lists[claim_id] + "," + index
            )
        else:
            self.check_index_lists[claim_id] = index

    # ------------------------------------------------------------------
    # Public write methods — the state machine
    # ------------------------------------------------------------------

    @gl.public.write
    def register_claim(self, site_url: str, org_name: str) -> None:
        clean_site = self._validate_url(site_url)
        clean_org = org_name.strip()
        if len(clean_org) < 2 or len(clean_org) > 120:
            raise Exception("Organisation name must be 2..120 characters")
        claimant = str(gl.message.sender_address)
        claim_id = str(int(self.claim_count))
        token = self._derive_token(claimant, clean_site, claim_id)
        self.claim_count = u256(int(self.claim_count) + 1)
        self.claims[claim_id] = SiteClaimRecord(
            claimant=claimant,
            site_url=clean_site,
            org_name=clean_org,
            token=token,
            status="ISSUED",
            proof_url="",
            issued_at=u256(self._now()),
            verified_at=u256(0),
            expires_at=u256(0),
            check_count=u256(0),
        )
        self.claim_ids.append(claim_id)

    @gl.public.write
    def verify_claim(self, claim_id: str, proof_url: str) -> None:
        clean_id = claim_id.strip()
        if clean_id not in self.claims:
            raise Exception("Claim not found")
        claim = self.claims[clean_id]
        if claim.status not in ("ISSUED", "FAILED"):
            raise Exception("Only an ISSUED or FAILED claim can be verified")
        clean_proof = self._validate_url(proof_url)
        if self._host_of(clean_proof) != self._host_of(claim.site_url):
            raise Exception("Proof URL must be on the same host as the claimed site")
        check = self._run_check(claim, clean_proof)
        now = self._now()
        claim.check_count = u256(int(claim.check_count) + 1)
        if check["token_found"] and check["identity_match"] != "NO":
            claim.status = "VERIFIED"
            claim.proof_url = clean_proof
            claim.verified_at = u256(now)
            claim.expires_at = u256(now + int(self.validity_seconds))
            result = "VERIFIED"
        else:
            claim.status = "FAILED"
            result = "FAILED"
        self.claims[clean_id] = claim
        self._record_check(clean_id, clean_proof, "VERIFY", check, result)

    @gl.public.write
    def reverify_claim(self, claim_id: str) -> None:
        clean_id = claim_id.strip()
        if clean_id not in self.claims:
            raise Exception("Claim not found")
        claim = self.claims[clean_id]
        if claim.status != "VERIFIED":
            raise Exception("Only a VERIFIED claim can be re-verified")
        check = self._run_check(claim, claim.proof_url)
        now = self._now()
        claim.check_count = u256(int(claim.check_count) + 1)
        if check["token_found"] and check["identity_match"] != "NO":
            claim.expires_at = u256(now + int(self.validity_seconds))
            result = "STILL_VALID"
        else:
            claim.status = "REVOKED"
            result = "REVOKED"
        self.claims[clean_id] = claim
        self._record_check(clean_id, claim.proof_url, "REVERIFY", check, result)

    # ------------------------------------------------------------------
    # Public view methods
    # ------------------------------------------------------------------

    def _effective_status(self, c: SiteClaimRecord) -> str:
        if c.status == "VERIFIED" and self._now() > int(c.expires_at):
            return "EXPIRED"
        return c.status

    def _claim_dict(self, claim_id: str, c: SiteClaimRecord) -> dict:
        return {
            "claim_id": claim_id,
            "claimant": c.claimant,
            "site_url": c.site_url,
            "org_name": c.org_name,
            "token": c.token,
            "status": self._effective_status(c),
            "proof_url": c.proof_url,
            "issued_at": int(c.issued_at),
            "verified_at": int(c.verified_at),
            "expires_at": int(c.expires_at),
            "check_count": int(c.check_count),
        }

    @gl.public.view
    def get_claim(self, claim_id: str) -> dict:
        if claim_id not in self.claims:
            raise Exception("Claim not found")
        return self._claim_dict(claim_id, self.claims[claim_id])

    @gl.public.view
    def get_claim_count(self) -> int:
        return int(self.claim_count)

    @gl.public.view
    def list_claims(self, offset: str, limit: str) -> dict:
        try:
            off = int(offset)
            lim = int(limit)
        except Exception:
            raise Exception("offset and limit must be integers")
        if off < 0:
            raise Exception("offset must be >= 0")
        if lim < 1:
            lim = 1
        if lim > 100:
            lim = 100
        total = int(self.claim_count)
        entries = []
        for i in range(off, min(off + lim, total)):
            cid = self.claim_ids[i]
            c = self.claims[cid]
            entries.append(
                {
                    "claim_id": cid,
                    "site_url": c.site_url,
                    "org_name": c.org_name,
                    "status": self._effective_status(c),
                    "expires_at": int(c.expires_at),
                }
            )
        return {
            "total": total,
            "offset": off,
            "limit": lim,
            "returned": len(entries),
            "entries": entries,
        }

    @gl.public.view
    def get_check_count(self) -> int:
        return int(self.check_count_total)

    @gl.public.view
    def get_claim_checks(self, claim_id: str) -> dict:
        if claim_id in self.check_index_lists and self.check_index_lists[claim_id]:
            indices = self.check_index_lists[claim_id].split(",")
        else:
            indices = []
        entries = []
        for idx in indices:
            c = self.checks[idx]
            entries.append(
                {
                    "index": int(idx),
                    "checker": c.checker,
                    "proof_url": c.proof_url,
                    "kind": c.kind,
                    "token_found": c.token_found,
                    "identity_match": c.identity_match,
                    "result": c.result,
                    "finding": c.finding,
                    "checked_at": int(c.checked_at),
                }
            )
        return {"claim_id": claim_id, "total": len(entries), "entries": entries}

    @gl.public.view
    def get_validity_seconds(self) -> int:
        return int(self.validity_seconds)
