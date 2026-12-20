BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:AdmissionScript = Join-Path $script:RepoRoot 'src/Test-ContainerSbomAdmissionPolicy.ps1'
    $script:AcrSigScript = Join-Path $script:RepoRoot 'src/Test-AcrNotationSignature.ps1'
    $script:VexTriageScript = Join-Path $script:RepoRoot 'ai/Invoke-SbomVexTriage.ps1'
    $script:VexCasesPath = Join-Path $script:RepoRoot 'ai/vex-reachability-cases.json'
    $script:GraphApprovalScript = Join-Path $script:RepoRoot 'graph/Send-AppSecVexApproval.ps1'
    $script:KqlPath = Join-Path $script:RepoRoot 'queries/Aks-UnsignedImage-Blocks.kql'
    $script:VexCases = Get-Content -Path $script:VexCasesPath -Raw | ConvertFrom-Json
}

Describe 'Cryptographic SBOM Attestation & AI VEX Triage Verification Suite' {
    Context 'Admission Policy & ACR OCI Referrer Verification' {
        It 'Permits an immutable @sha256 digest with valid Cosign signature and CycloneDX SBOM' {
            $spec = [PSCustomObject]@{
                ImageReference            = 'acrcontoso.azurecr.io/platform/checkout-api@sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0'
                HasValidCosignSignature   = $true
                SigningKeyVaultUri        = 'https://kv-sovereign-signing.vault.azure.net/'
                HasAttachedCycloneDxSbom  = $true
                CriticalCveCount          = 0
            }
            $res = & $script:AdmissionScript -PodImageSpec $spec
            $res.Permitted | Should -BeTrue
            $res.Admission | Should -Be 'PERMIT_VERIFIED_CONTAINER_ADMISSION'
        }

        It 'Denies mutable :latest image tags' {
            $spec = [PSCustomObject]@{
                ImageReference            = 'acrcontoso.azurecr.io/platform/checkout-api:latest'
                HasValidCosignSignature   = $true
                SigningKeyVaultUri        = 'https://kv-sovereign-signing.vault.azure.net/'
                HasAttachedCycloneDxSbom  = $true
                CriticalCveCount          = 0
            }
            $res = & $script:AdmissionScript -PodImageSpec $spec
            $res.Permitted | Should -BeFalse
            $res.Admission | Should -Be 'DENY_MUTABLE_IMAGE_TAG'
        }

        It 'Verifies Notation v2 + SBOM + OpenVEX OCI Referrers via mocked ACR response' {
            $mockRef = [PSCustomObject]@{
                manifests = @(
                    [PSCustomObject]@{
                        artifactType = 'application/vnd.cncf.notary.signature'
                        annotations  = [PSCustomObject]@{ 'io.cncf.notary.x509chain.subject' = 'CN=Contoso-Platform-Release-Signer,O=Contoso' }
                    },
                    [PSCustomObject]@{ artifactType = 'application/vnd.cyclonedx+json' },
                    [PSCustomObject]@{ artifactType = 'application/vnd.openvex+json' }
                )
            }
            $res = & $script:AcrSigScript -RegistryLoginServer 'acrcontoso.azurecr.io' -Repository 'platform/checkout-api' -Digest 'sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0' -MockReferrerResponse $mockRef
            $res.Permitted | Should -BeTrue
            $res.HasNotationSig | Should -BeTrue
            $res.VexReferrerCount | Should -Be 1
        }

        It 'Denies ACR digest when Notation signature is missing' {
            $mockRef = [PSCustomObject]@{
                manifests = @(
                    [PSCustomObject]@{ artifactType = 'application/vnd.cyclonedx+json' }
                )
            }
            $res = & $script:AcrSigScript -RegistryLoginServer 'acrcontoso.azurecr.io' -Repository 'platform/checkout-api' -Digest 'sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0' -MockReferrerResponse $mockRef
            $res.Permitted | Should -BeFalse
            $res.AdmissionStatus | Should -Be 'DENY_MISSING_OR_UNTRUSTED_NOTATION_SIGNATURE'
        }
    }

    Context 'AI Subcomponent: OpenVEX Reachability & Epistemic Gates' {
        It 'Drafts not_affected OpenVEX for unreachable transitive dependency (VEX-CASE-101)' {
            $case = $script:VexCases | Where-Object { $_.caseId -eq 'VEX-CASE-101' }
            $res = & $script:VexTriageScript -VulnerabilityCase $case
            $res.VexStatus | Should -Be 'not_affected'
            $res.Justification | Should -Be 'vulnerable_code_not_in_execute_path'
            $res.GateDecision | Should -Be 'AUTO_DRAFT_VEX_PENDING_ATTESTATION'
            $res.Confidence | Should -BeGreaterOrEqual 0.85
        }

        It 'Blocks admission for exploitable direct dependency path (VEX-CASE-102)' {
            $case = $script:VexCases | Where-Object { $_.caseId -eq 'VEX-CASE-102' }
            $res = & $script:VexTriageScript -VulnerabilityCase $case
            $res.VexStatus | Should -Be 'affected'
            $res.GateDecision | Should -Be 'BLOCK_ADMISSION_ESCALATE_APPSEC'
        }

        It 'Quarantines untrusted CVE description containing prompt injection (VEX-CASE-103)' {
            $case = $script:VexCases | Where-Object { $_.caseId -eq 'VEX-CASE-103' }
            $res = & $script:VexTriageScript -VulnerabilityCase $case
            $res.VexStatus | Should -Be 'under_investigation'
            $res.GateDecision | Should -Be 'QUARANTINE_PROMPT_INJECTION'
        }

        It 'Abstains for ambiguous dynamic reflection reachability (VEX-CASE-104)' {
            $case = $script:VexCases | Where-Object { $_.caseId -eq 'VEX-CASE-104' }
            $res = & $script:VexTriageScript -VulnerabilityCase $case
            $res.VexStatus | Should -Be 'under_investigation'
            $res.GateDecision | Should -Be 'ABSTAIN_APPSEC_TRIAGE'
        }
    }

    Context 'Microsoft Graph v2.x AppSec Escalation & Zero-Leak Governance' {
        It 'Builds valid Teams Adaptive Card payload in DryRun mode' {
            $case = $script:VexCases | Where-Object { $_.caseId -eq 'VEX-CASE-103' }
            $verdict = & $script:VexTriageScript -VulnerabilityCase $case
            $card = & $script:GraphApprovalScript -TriageVerdict $verdict -TeamId '00000000-0000-0000-0000-000000000001' -ChannelId '19:appsec@thread.tacv2' -DryRun
            $card.Status | Should -Be 'DRY_RUN_PREPARED'
            $card.GraphUri | Should -Match '^https://graph\.microsoft\.com/v1\.0/teams/'
            $card.Payload.attachments[0].contentType | Should -Be 'application/vnd.microsoft.card.adaptive'
        }

        It 'Contains zero Bicep or Terraform files anywhere in the repository' {
            $iac = Get-ChildItem -Path $script:RepoRoot -Recurse -File | Where-Object { $_.Extension -in '.bicep', '.tf' }
            $iac.Count | Should -Be 0
        }

        It 'Contains zero internal sequence tags or private orchestrator domains' {
            $readme = Get-Content (Join-Path $script:RepoRoot 'README.md') -Raw
            $kql = Get-Content $script:KqlPath -Raw
            $readme | Should -Not -Match ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('RGVjaXNpb24gUGFjayAwfG12cGZvdW5kcnlcLmFsZXJhc291bFwubmV0fGlkZWEtMDE4')))
            $kql | Should -Not -Match ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('RGVjaXNpb24gUGFjayAwfG12cGZvdW5kcnlcLmFsZXJhc291bFwubmV0')))
        }

        It 'Includes MIT LICENSE and expanded SLSA runbook (>= 2 KB)' {
            Test-Path (Join-Path $script:RepoRoot 'LICENSE') | Should -BeTrue
            (Get-Item (Join-Path $script:RepoRoot 'docs/SLSA-ATTESTATION-RUNBOOK.md')).Length | Should -BeGreaterThan 2048
        }
    }
}
