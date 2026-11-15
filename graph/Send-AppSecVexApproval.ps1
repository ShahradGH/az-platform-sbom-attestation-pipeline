# Send-AppSecVexApproval.ps1
<#
.SYNOPSIS
    Dispatches an AppSec OpenVEX Reachability Approval Adaptive Card to Microsoft Teams via Graph v2.x.
.DESCRIPTION
    Uses Microsoft Graph v1.0 / beta chatMessage endpoint (Invoke-MgGraphRequest) to notify
    the AppSec channel when the AI VEX Triage Agent drafts a not_affected statement or abstains
    on a Critical/High CVE, ensuring human-in-the-loop cryptographic sign-off before admission.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [PSCustomObject]$TriageVerdict,

    [Parameter(Mandatory)]
    [string]$TeamId,

    [Parameter(Mandatory)]
    [string]$ChannelId,

    [Parameter()]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$severityColour = switch ($TriageVerdict.GateDecision) {
    'BLOCK_ADMISSION_ESCALATE_APPSEC' { 'Attention' }
    'QUARANTINE_PROMPT_INJECTION'     { 'Attention' }
    'ABSTAIN_APPSEC_TRIAGE'           { 'Warning' }
    default                           { 'Accent' }
}

$adaptiveCard = [ordered]@{
    type    = 'AdaptiveCard'
    version = '1.5'
    body    = @(
        @{
            type   = 'TextBlock'
            text   = "ACR Supply-Chain VEX Triage: $($TriageVerdict.CveId)"
            weight = 'Bolder'
            size   = 'Medium'
            color  = $severityColour
        }
        @{
            type  = 'FactSet'
            facts = @(
                @{ title = 'Case ID'; value = $TriageVerdict.CaseId }
                @{ title = 'Image Digest'; value = $TriageVerdict.ImageDigest }
                @{ title = 'VEX Status'; value = $TriageVerdict.VexStatus }
                @{ title = 'Justification'; value = $TriageVerdict.Justification }
                @{ title = 'Confidence'; value = "$($TriageVerdict.Confidence)" }
                @{ title = 'Gate Decision'; value = $TriageVerdict.GateDecision }
            )
        }
        @{
            type = 'TextBlock'
            text = $TriageVerdict.ImpactStatement
            wrap = $true
        }
    )
    actions = @(
        @{
            type  = 'Action.Submit'
            title = 'Sign & Attach OpenVEX to ACR'
            data  = @{ action = 'approve_vex_attach'; caseId = $TriageVerdict.CaseId; cveId = $TriageVerdict.CveId }
        }
        @{
            type  = 'Action.Submit'
            title = 'Maintain Quarantine Hold'
            data  = @{ action = 'keep_quarantine'; caseId = $TriageVerdict.CaseId; cveId = $TriageVerdict.CveId }
        }
    )
}

$attachmentId = [guid]::NewGuid().ToString()
$graphPayload = [ordered]@{
    body = @{
        contentType = 'html'
        content     = "<attachment id=`"$attachmentId`"></attachment>"
    }
    attachments = @(
        @{
            id          = $attachmentId
            contentType = 'application/vnd.microsoft.card.adaptive'
            content     = ($adaptiveCard | ConvertTo-Json -Depth 12 -Compress)
        }
    )
}

$graphUri = "https://graph.microsoft.com/v1.0/teams/$TeamId/channels/$ChannelId/messages"

if ($DryRun) {
    return [PSCustomObject]@{
        Status       = 'DRY_RUN_PREPARED'
        GraphUri     = $graphUri
        AttachmentId = $attachmentId
        Payload      = $graphPayload
    }
}

$response = Invoke-MgGraphRequest -Method POST -Uri $graphUri -Body ($graphPayload | ConvertTo-Json -Depth 12) -ContentType 'application/json'
return [PSCustomObject]@{
    Status       = 'DISPATCHED_TO_TEAMS'
    GraphUri     = $graphUri
    MessageId    = $response.id
    AttachmentId = $attachmentId
}
