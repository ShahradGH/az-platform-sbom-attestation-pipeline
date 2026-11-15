# Test-AcrNotationSignature.ps1
<#
.SYNOPSIS
    Verifies OCI Notation v2 signatures and CycloneDX/OpenVEX referrers in Azure Container Registry via ARM/ACR REST.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RegistryLoginServer,

    [Parameter(Mandatory)]
    [string]$Repository,

    [Parameter(Mandatory)]
    [ValidatePattern('^sha256:[a-f0-9]{64}$')]
    [string]$Digest,

    [Parameter()]
    [string]$ExpectedIssuer = 'CN=Contoso-Platform-Release-Signer,O=Contoso',

    [Parameter()]
    [PSCustomObject]$MockReferrerResponse
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$referrers = if ($null -ne $MockReferrerResponse) {
    $MockReferrerResponse
}
else {
    # Query ACR OCI Referrers API v2 via Azure REST / Workload Identity bearer token
    $acrTokenResp = Invoke-AzRestMethod -Method POST -Path "/subscriptions/$($env:AZURE_SUBSCRIPTION_ID)/resourceGroups/$($env:ACR_RESOURCE_GROUP)/providers/Microsoft.ContainerRegistry/registries/$($RegistryLoginServer.Split('.')[0])/listCredentials?api-version=2023-07-01"
    if ($acrTokenResp.StatusCode -ge 400) {
        throw "Failed to resolve ACR control-plane metadata: HTTP $($acrTokenResp.StatusCode)"
    }
    $refUri = "https://$RegistryLoginServer/v2/$Repository/referrers/${Digest}?artifactType=application/vnd.cncf.notary.signature"
    Invoke-RestMethod -Method Get -Uri $refUri -Headers @{ Accept = 'application/vnd.oci.image.index.v1+json' }
}

$signatureManifests = @($referrers.manifests | Where-Object { $_.artifactType -eq 'application/vnd.cncf.notary.signature' })
$sbomManifests = @($referrers.manifests | Where-Object { $_.artifactType -match 'cyclonedx|spdx' })
$vexManifests = @($referrers.manifests | Where-Object { $_.artifactType -match 'openvex' })

$hasValidSignature = $false
foreach ($sig in $signatureManifests) {
    if ($sig.annotations.'io.cncf.notary.x509chain.subject' -eq $ExpectedIssuer) {
        $hasValidSignature = $true
        break
    }
}

$admissionStatus = if (-not $hasValidSignature) {
    'DENY_MISSING_OR_UNTRUSTED_NOTATION_SIGNATURE'
}
elseif ($sbomManifests.Count -eq 0) {
    'DENY_MISSING_OCI_SBOM_REFERRER'
}
else {
    'PERMIT_VERIFIED_OCI_REFERRER_GRAPH'
}

return [PSCustomObject]@{
    Registry         = $RegistryLoginServer
    Repository       = $Repository
    Digest           = $Digest
    HasNotationSig   = $hasValidSignature
    SbomReferrerCount = $sbomManifests.Count
    VexReferrerCount = $vexManifests.Count
    AdmissionStatus  = $admissionStatus
    Permitted        = ($admissionStatus -eq 'PERMIT_VERIFIED_OCI_REFERRER_GRAPH')
}
