#Requires -Version 7.2
[CmdletBinding()]
param([SecureString] $Token)

$credential = if ($null -ne $Token) {
    $Token.Copy()
} else {
    Read-Host 'OPS_TOKEN ativo no Cloudflare' -AsSecureString
}

try {
    if ($credential.Length -lt 43 -or $credential.Length -gt 86) {
        throw 'OPS_TOKEN deve conter de 43 a 86 caracteres.'
    }

    $secretBuffer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($credential)
    try {
        for ($position = 0; $position -lt $credential.Length; $position++) {
            $codeUnit = [Runtime.InteropServices.Marshal]::ReadInt16($secretBuffer, 2 * $position) -band 0xffff
            if ([char] $codeUnit -cnotmatch '\A[A-Za-z0-9_-]\z') {
                throw 'OPS_TOKEN deve usar caracteres base64url, sem espaços, aspas ou padding.'
            }
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretBuffer)
    }

    try {
        $requestOptions = @{
            Uri = 'https://bolinha-louca-api.ianvitor007814.workers.dev/v1/internal/diagnostics/supabase'
            Method = 'Get'
            Authentication = 'Bearer'
            Token = $credential
            MaximumRedirection = 0
            TimeoutSec = 20
            SkipHttpErrorCheck = $true
            ErrorAction = 'Stop'
        }
        $response = Invoke-WebRequest @requestOptions
    } catch {
        throw 'Falha ao consultar o diagnóstico HTTPS. Confira a conexão e o endereço do Worker.'
    }

    $result = @{}
    try {
        $parsed = $response.Content | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        if ($parsed -is [System.Collections.IDictionary]) { $result = $parsed }
    } catch {
        # O corpo remoto não é exibido quando não tem o formato esperado.
    }
    $requestHeader = $response.Headers['X-Request-Id'] | Select-Object -First 1
    $requestId = [guid]::Empty
    if (-not [guid]::TryParseExact([string] $requestHeader, 'D', [ref] $requestId)) { $requestId = $null }

    [pscustomobject] @{
        http = [int] $response.StatusCode
        request_id = $requestId
        status = if ($result['status'] -cin @('ok', 'degraded')) { $result['status'] }
        auth = if ($result['auth'] -cin @('ok', 'unavailable')) { $result['auth'] }
        data_api = if ($result['data_api'] -cin @('ok', 'unavailable')) { $result['data_api'] }
        error = if ($result['error'] -cin @('not_authorized', 'operations_unavailable', 'rate_limited')) { $result['error'] }
    } | ConvertTo-Json -Compress
} finally {
    $credential.Dispose()
}
