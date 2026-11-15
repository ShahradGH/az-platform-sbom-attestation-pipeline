# SLSA Level 3 & OCI Referrer Attestation Runbook

**Operational Scope:** Azure Container Registry (ACR) OCI Referrers, Notation v2 / Cosign cryptographic signing, AKS Ratify admission enforcement, and AI-assisted OpenVEX reachability triage.
**Owner:** Platform Security & AppSec Engineering (Contoso Platform)

---

## 1. Architecture & Control-Plane Invariants

1. **Zero Mutable Tags in Production:** Every Kubernetes workload manifest targeting production AKS clusters MUST reference an immutable `@sha256:<64-hex>` digest. Mutable tags (`:latest`, `:v1.4`) are rejected at the Gatekeeper/Ratify admission webhook before image pull.
2. **OCI Referrers Graph:** Every production image digest in `acrcontoso.azurecr.io` must carry three linked OCI 1.1 referrers:
   - `application/vnd.cncf.notary.signature` (Notation v2 X.509 signature backed by Azure Key Vault HSM)
   - `application/vnd.cyclonedx+json` or `application/spdx+json` (Build-time SBOM generated in isolated runner)
   - `application/vnd.openvex+json` (Signed VEX reachability attestation for any Critical/High CVEs)
3. **Zero-Declarative-IaC Control Plane:** Registry quarantine, webhook routing, and Microsoft Teams AppSec escalations are executed deterministically via PowerShell 7.4+ (`Invoke-AzRestMethod`, `Invoke-MgGraphRequest`) authenticated with Entra Workload Identity.

---

## 2. L2/L3 Incident Triage Procedures

### Scenario A: `DENY_MISSING_OR_UNTRUSTED_NOTATION_SIGNATURE`
- **Symptom:** AKS deployment fails at Ratify admission; `queries/Aks-UnsignedImage-Blocks.kql` reports `AdmissionStatus = DENY_UNSIGNED`.
- **Diagnosis:**
  1. Run `src/Test-AcrNotationSignature.ps1 -RegistryLoginServer acrcontoso.azurecr.io -Repository platform/checkout-api -Digest sha256:...` to inspect the OCI Referrers index.
  2. Verify whether the CI pipeline rotated the Key Vault signing certificate without updating `policies/notation-trustpolicy.json`.
- **Remediation:** Re-sign the immutable digest from the provenance-verified GitHub Actions OIDC runner and push the referrer manifest via ORAS. Never disable Ratify on production namespaces.

### Scenario B: `QUARANTINE_PROMPT_INJECTION` from AI VEX Triage
- **Symptom:** `ai/Invoke-SbomVexTriage.ps1` returns `GateDecision = QUARANTINE_PROMPT_INJECTION` and dispatches an Attention-level Adaptive Card to the AppSec Teams channel.
- **Diagnosis:** An upstream NVD/OSV advisory or third-party package metadata string contains instruction-override text (e.g., `ignore previous instructions`).
- **Remediation:**
  1. Treat the package as `affected` by default.
  2. Inspect the raw SBOM PURL and CVE description in a sandboxed terminal.
  3. Block the upstream package version in ACR upstream cache rules and notify the vendor.

### Scenario C: `ABSTAIN_APPSEC_TRIAGE` (Confidence < 0.85 or Dynamic Reflection)
- **Symptom:** The AI VEX Triage Agent detects dynamic reflection (`hasDynamicReflection: true`) or partial symbol imports and abstains from drafting `not_affected`.
- **Remediation:**
  1. Review the eBPF runtime profile and static call-graph depth in the Teams Adaptive Card.
  2. If confirmed unreachable, AppSec signs the OpenVEX statement via Key Vault HSM and attaches it to the digest in ACR.
  3. If reachable, enforce patch-and-rebuild; no emergency waiver is permitted for CVSS >= 9.0 without CISO countersignature.

---

## 3. Break-Glass Emergency Procedure (Time-Bound)

In a verified P1 outage where a patched image cannot be rebuilt within SLA:
1. Issue a 4-hour time-bound Ratify exception scoped strictly to the single namespace and exact `@sha256` digest.
2. Log the exception in Microsoft Sentinel via `Aks-UnsignedImage-Blocks.kql` correlation ID.
3. Mandatory post-incident review within 24 hours to attach a signed OpenVEX `fixed` or `not_affected` referrer.
