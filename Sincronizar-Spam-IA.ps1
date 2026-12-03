# ==============================================================================
# Script: Sincronizar-Spam-IA.ps1
# Funcao: Extrai spam do Outlook Classic, aplica triagem local e consulta
#         OpenRouter em lotes com validacao VBScript.RegExp e guardrails.
# ==============================================================================

[CmdletBinding()]
param (
    [string]$PastaFiltro = 'C:\FiltroSpam',
    [string]$ModeloIA = 'google/gemini-3.8-flash',
    [string[]]$ModelosFallback = @('google/gemini-3.1-flash-lite', 'google/gemini-3.5-flash', 'google/gemini-2.5-flash-lite'),
    [ValidateRange(1, 100)]
    [int]$TamanhoLote = 30,
    [ValidateRange(128, 8192)]
    [int]$MaxTokensSaida = 2048,
    [ValidateRange(5, 300)]
    [int]$TimeoutSegundos = 45,
    [ValidateRange(0, 5)]
    [int]$MaxTentativasIA = 2,
    [switch]$DryRun,
    [switch]$SemIA
)

Set-StrictMode -Version Latest

try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch { }

$script:RegexTimeout = [TimeSpan]::FromMilliseconds(200)

$script:DominiosProtegidos = @(
    'gmail.com', 'googlemail.com',
    'outlook.com', 'outlook.com.br', 'hotmail.com', 'hotmail.com.br', 'live.com', 'msn.com',
    'yahoo.com', 'yahoo.com.br',
    'icloud.com', 'me.com', 'mac.com',
    'aol.com', 'proton.me', 'protonmail.com', 'zoho.com', 'gmx.com', 'mail.com',
    'uol.com.br', 'bol.com.br', 'terra.com.br', 'ig.com.br', 'globo.com', 'globomail.com', 'r7.com', 'zipmail.com.br',
    'locaweb.com.br', 'kinghost.net',
    'correios.com.br', 'serasa.com.br',
    'azurecomm.net', 'sendgrid.net', 'amazonses.com', 'mailchimp.com', 'mandrillapp.com', 'hs-send.com',
    'docusign.net', 'docusign.com',
    'openai.com', 'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'amazon.com.br',
    'mercadolivre.com.br', 'mercadopago.com.br'
)

$script:SufixosProtegidos = @(
    '.gov.br', '.jus.br', '.leg.br', '.mil.br', '.mp.br', '.def.br', '.edu.br',
    '.gov', '.edu', '.mil'
)

$script:SufixosDoisNiveis = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
@(
    'com.br', 'org.br', 'net.br', 'gov.br', 'edu.br', 'jus.br', 'leg.br', 'mil.br', 'mp.br', 'def.br',
    'ind.br', 'adv.br', 'eng.br', 'cnt.br', 'adm.br', 'arq.br', 'bio.br', 'eti.br', 'far.br', 'fnd.br',
    'fot.br', 'fst.br', 'ggf.br', 'imb.br', 'inf.br', 'jor.br', 'lel.br', 'mat.br', 'med.br', 'mus.br',
    'not.br', 'ntr.br', 'odo.br', 'ppg.br', 'pro.br', 'psc.br', 'qsl.br', 'rec.br', 'slg.br', 'srv.br',
    'tmp.br', 'trd.br', 'tur.br', 'tv.br', 'vet.br', 'zlg.br', 'foz.br', 'gru.br', 'vix.br',
    'co.uk', 'org.uk', 'ac.uk', 'com.au', 'com.ar', 'com.mx', 'com.co', 'edu.co', 'ne.jp', 'co.jp',
    'com.pt', 'com.es'
) | ForEach-Object { [void]$script:SufixosDoisNiveis.Add($_) }

function Get-WhitelistConfig {
    param (
        [string]$CaminhoWhitelist
    )

    $emails = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $dominios = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if (-not [string]::IsNullOrWhiteSpace($CaminhoWhitelist) -and (Test-Path -Path $CaminhoWhitelist)) {
        Get-Content -Path $CaminhoWhitelist -Encoding UTF8 | ForEach-Object {
            $linha = ($_ -replace '#.*$', '').Trim().ToLowerInvariant()
            if ([string]::IsNullOrWhiteSpace($linha)) { return }

            if ($linha.StartsWith('@')) {
                $dom = $linha.Substring(1).Trim()
                if (-not [string]::IsNullOrWhiteSpace($dom)) {
                    [void]$dominios.Add($dom)
                }
            } elseif ($linha.Contains('@')) {
                [void]$emails.Add($linha)
            } else {
                [void]$dominios.Add($linha)
            }
        }
    }

    return [pscustomobject]@{
        Emails   = $emails
        Dominios = $dominios
    }
}

function Test-EmailNaWhitelist {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Email,
        [Parameter(Mandatory = $true)]
        $Whitelist
    )

    $emailNorm = $Email.Trim().ToLowerInvariant()
    if ($Whitelist.Emails.Contains($emailNorm)) {
        return $true
    }

    $idxAt = $emailNorm.LastIndexOf('@')
    if ($idxAt -lt 0 -or $idxAt -ge ($emailNorm.Length - 1)) {
        return $false
    }

    $dominio = $emailNorm.Substring($idxAt + 1)
    foreach ($domPermitido in $Whitelist.Dominios) {
        if ($dominio -eq $domPermitido -or $dominio.EndsWith(".$domPermitido")) {
            return $true
        }
    }

    return $false
}

function Test-DominioProtegido {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Dominio
    )

    $dom = $Dominio.Trim().ToLowerInvariant()
    foreach ($prot in $script:DominiosProtegidos) {
        if ($dom -eq $prot -or $dom.EndsWith(".$prot")) {
            return $true
        }
    }

    foreach ($sufixo in $script:SufixosProtegidos) {
        if ($dom.EndsWith($sufixo)) {
            return $true
        }
    }

    return $false
}

function Get-QuantidadeSubdominios {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Dominio
    )

    $rotulos = @($Dominio.Trim().ToLowerInvariant().Split('.') | Where-Object { $_ -ne '' })
    if ($rotulos.Count -le 2) { return 0 }

    $doisUltimos = "$($rotulos[$rotulos.Count - 2]).$($rotulos[$rotulos.Count - 1])"
    if ($script:SufixosDoisNiveis.Contains($doisUltimos)) {
        return [Math]::Max(0, $rotulos.Count - 3)
    }

    return [Math]::Max(0, $rotulos.Count - 2)
}

function Test-EmailComplexo {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Email
    )

    $emailNorm = $Email.Trim().ToLowerInvariant()
    $idxAt = $emailNorm.LastIndexOf('@')
    if ($idxAt -le 0 -or $idxAt -ge ($emailNorm.Length - 1)) {
        return $true
    }

    $userPart = $emailNorm.Substring(0, $idxAt)
    $dominio = $emailNorm.Substring($idxAt + 1)

    # 1. Qualquer subdominio (ex: vps12.suhangss.com, mail.mabus.com.br, us3.azurecomm.net)
    if ((Get-QuantidadeSubdominios -Dominio $dominio) -ge 1) {
        return $true
    }

    # 2. Digitos no dominio (ex: aviso12dadosnetempresa.com, smtplw-42.com)
    if ($dominio -match '\d') {
        return $true
    }

    # 3. UUID no usuario
    if ($userPart -match '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}') {
        return $true
    }

    # 4. VERP, aliases com +, aspas ou = na parte local
    if ($userPart -match '[="+]') {
        return $true
    }

    # 5. Alternancia de letras/digitos ou multiplos blocos numericos (hashes/tokens)
    if ($userPart -match '[a-z]+\d+[a-z]+' -or $userPart -match '\d+[a-z]+\d+') {
        return $true
    }

    # 6. Segmentos separados por ., -, _ com cara de hash/token opaco
    $segmentos = $userPart -split '[._-]'
    foreach ($seg in $segmentos) {
        if ($seg.Length -ge 8 -and ($seg -match '[a-z]') -and ($seg -match '\d') -and ($seg -notmatch '^[a-z]+\d+$')) {
            return $true
        }
        if ($seg.Length -ge 24) {
            return $true
        }
    }

    # 7. Prefixo muito curto ou puramente numerico com digitos (ex: 12345@..., a12@...)
    if ($userPart -match '^\d+$') {
        return $true
    }

    return $false
}

function New-PadraoLocal {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Email
    )

    $emailNorm = $Email.Trim().ToLowerInvariant()
    $idxAt = $emailNorm.LastIndexOf('@')
    $userPart = $emailNorm.Substring(0, $idxAt)
    $dominio = $emailNorm.Substring($idxAt + 1)

    $domRegex = [regex]::Escape($dominio)
    $ehProtegido = Test-DominioProtegido -Dominio $dominio

    $userRegex = $null
    if ($userPart -match '^([a-z][a-z._-]*?)(\d+)$') {
        $prefixo = $Matches[1]
        $qtdLetras = ([regex]::Matches($prefixo, '[a-z]')).Count
        $minLetras = if ($ehProtegido) { 8 } else { 3 }

        if ($qtdLetras -ge $minLetras) {
            $userRegex = "$([regex]::Escape($prefixo))\d+"
        }
    }

    if ([string]::IsNullOrEmpty($userRegex)) {
        $userRegex = [regex]::Escape($userPart)
    }

    return "$userRegex@$domRegex"
}

function Test-EmailJaCoberto {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Email,
        [Parameter(Mandatory = $true)]
        [System.Collections.Generic.List[regex]]$RegexCompiladas
    )

    foreach ($rx in $RegexCompiladas) {
        try {
            if ($rx.IsMatch($Email)) {
                return $true
            }
        } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            continue
        }
    }

    return $false
}

function Test-PadraoRegexSeguro {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Padrao,
        [string[]]$EmailsLote = @(),
        $Whitelist = $null,
        $VbRegex = $null
    )

    $p = $Padrao.Trim()
    # Remove possiveis marcadores de lista/markdown que a IA tenha incluido por engano
    $p = $p -replace '^[-*]\s+', ''
    $p = $p -replace '^`+|`+$', ''
    $p = $p.Trim()

    if ([string]::IsNullOrWhiteSpace($p)) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'padrao vazio'; PadraoLimpo = '' }
    }

    if ($p.Length -lt 6 -or $p.Length -gt 250) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'comprimento fora dos limites (6-250)'; PadraoLimpo = $p }
    }

    if ($p -match '\s') {
        return [pscustomobject]@{ Valido = $false; Motivo = 'contem espacos em branco'; PadraoLimpo = $p }
    }

    # Proibe ancoras ^ (fora de classe negada) e $ nao escapado
    if ($p.StartsWith('^') -or ($p -match '(?<!\[)\^') -or ($p -match '(?<!\\)\$')) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'contem ancoras (^ ou $)'; PadraoLimpo = $p }
    }

    # Proibe curingas amplos .* ou .+
    if ($p -match '(?<!\\)\.\*' -or $p -match '(?<!\\)\.\+') {
        return [pscustomobject]@{ Valido = $false; Motivo = 'contem curinga amplo (.* ou .+)'; PadraoLimpo = $p }
    }

    # Proibe escape duplo em ponto (\\.)
    if ($p -match '\\\\\.') {
        return [pscustomobject]@{ Valido = $false; Motivo = 'contem escape duplo (\\.)'; PadraoLimpo = $p }
    }

    # Exige @ (politica: parte local + @ + dominio, ou @ + subdominio descartavel)
    $idxAt = $p.LastIndexOf('@')
    if ($idxAt -lt 0) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'nao contem @ (bloqueio de dominio puro proibido)'; PadraoLimpo = $p }
    }

    $localPart = $p.Substring(0, $idxAt)
    $domainPart = $p.Substring($idxAt + 1)

    if ([string]::IsNullOrWhiteSpace($domainPart)) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'parte de dominio vazia'; PadraoLimpo = $p }
    }

    # Dominio precisa ter pelo menos um ponto escapado (\.)
    $pontosEscapados = ([regex]::Matches($domainPart, '\\\.')).Count
    if ($pontosEscapados -lt 1) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'dominio sem ponto literal escapado (\.)'; PadraoLimpo = $p }
    }

    # Dominio nao pode ter ponto nao escapado fora de classes [...]
    $domainSemClasses = [regex]::Replace($domainPart, '\[[^\]]*\]', '')
    if ($domainSemClasses -match '(?<!\\)\.') {
        return [pscustomobject]@{ Valido = $false; Motivo = 'ponto nao escapado no dominio'; PadraoLimpo = $p }
    }

    # Dominio precisa terminar com um TLD valido (impede padroes truncados como ...\. ou sem TLD)
    if ($domainPart -notmatch '\\\.[a-z]{2,}$') {
        return [pscustomobject]@{ Valido = $false; Motivo = 'dominio truncado ou sem TLD valido'; PadraoLimpo = $p }
    }

    # Se parte local for vazia (@subdominio...), exige subdominio descartavel (nunca dominio raiz nem dominio/sufixo protegido)
    if ([string]::IsNullOrEmpty($localPart)) {
        foreach ($prot in $script:DominiosProtegidos) {
            $protNoPadrao = $prot.Replace('.', '\.')
            if ($domainPart.Equals($protNoPadrao, [System.StringComparison]::OrdinalIgnoreCase) -or
                $domainPart.EndsWith("\.$protNoPadrao", [System.StringComparison]::OrdinalIgnoreCase)) {
                return [pscustomobject]@{ Valido = $false; Motivo = "padrao sem parte local proibido em dominio protegido ($prot)"; PadraoLimpo = $p }
            }
        }

        foreach ($suf in $script:SufixosProtegidos) {
            $sufNoPadrao = $suf.Replace('.', '\.')
            if ($domainPart.EndsWith($sufNoPadrao, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [pscustomobject]@{ Valido = $false; Motivo = "padrao sem parte local proibido em sufixo protegido ($suf)"; PadraoLimpo = $p }
            }
        }

        $ehSufixoDoisNiveis = $false
        foreach ($suf in $script:SufixosDoisNiveis) {
            $sufNoPadrao = $suf.Replace('.', '\.')
            if ($domainPart.EndsWith("\.$sufNoPadrao", [System.StringComparison]::OrdinalIgnoreCase)) {
                $ehSufixoDoisNiveis = $true
                break
            }
        }
        $minPontos = if ($ehSufixoDoisNiveis) { 3 } else { 2 }
        if ($pontosEscapados -lt $minPontos) {
            return [pscustomobject]@{ Valido = $false; Motivo = 'bloqueio @dominio raiz sem parte local proibido'; PadraoLimpo = $p }
        }
    }

    # Valida sintaxe .NET com timeout
    $rxDotNet = $null
    try {
        $rxDotNet = [regex]::new($p, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $script:RegexTimeout)
        [void]$rxDotNet.IsMatch('teste.neutro@dominio-inexistente-xyz987.invalid')
    } catch {
        return [pscustomobject]@{ Valido = $false; Motivo = "regex invalida (.NET): $($_.Exception.Message)"; PadraoLimpo = $p }
    }

    # Valida sintaxe no motor real VBScript.RegExp usado pela macro VBA do Outlook
    $criouVbLocal = $false
    try {
        if (-not $VbRegex) {
            $VbRegex = New-Object -ComObject VBScript.RegExp
            $VbRegex.IgnoreCase = $true
            $criouVbLocal = $true
        }
        $VbRegex.Pattern = $p
        [void]$VbRegex.Test('teste.neutro@dominio-inexistente-xyz987.invalid')
    } catch {
        return [pscustomobject]@{ Valido = $false; Motivo = "regex incompativel com VBScript.RegExp: $($_.Exception.Message)"; PadraoLimpo = $p }
    } finally {
        if ($criouVbLocal -and $VbRegex) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($VbRegex)
        }
    }

    # Rejeita padrao excessivamente generico
    if ($rxDotNet.IsMatch('teste.neutro@dominio-inexistente-xyz987.invalid')) {
        return [pscustomobject]@{ Valido = $false; Motivo = 'casa com dominio arbitrario inexistente'; PadraoLimpo = $p }
    }

    # Guardrail contra bloqueio amplo de dominios protegidos / publicos
    foreach ($prot in $script:DominiosProtegidos) {
        $probes = @(
            "usuariolegitimo@$prot",
            "mariasilvacorp@$prot",
            "cliente9876@$prot",
            "usuariolegitimo@mail.$prot",
            "usuariolegitimo@sub123.$prot"
        )
        foreach ($probe in $probes) {
            if ($rxDotNet.IsMatch($probe)) {
                return [pscustomobject]@{ Valido = $false; Motivo = "bloqueio amplo sobre dominio protegido ($prot)"; PadraoLimpo = $p }
            }
        }
    }

    foreach ($suf in $script:SufixosProtegidos) {
        $probesSuf = @(
            "usuariolegitimo@orgao$suf",
            "mariasilvacorp@instituicao$suf",
            "usuariolegitimo@mail.orgao$suf"
        )
        foreach ($probe in $probesSuf) {
            if ($rxDotNet.IsMatch($probe)) {
                return [pscustomobject]@{ Valido = $false; Motivo = "bloqueio amplo sobre sufixo protegido ($suf)"; PadraoLimpo = $p }
            }
        }
    }

    # Guardrail contra colisao com whitelist.txt
    if ($Whitelist) {
        foreach ($wEmail in $Whitelist.Emails) {
            if ($rxDotNet.IsMatch($wEmail)) {
                return [pscustomobject]@{ Valido = $false; Motivo = "colide com email na whitelist ($wEmail)"; PadraoLimpo = $p }
            }
        }
        foreach ($wDom in $Whitelist.Dominios) {
            $probesWl = @(
                "usuariolegitimo@$wDom",
                "contato@$wDom",
                "noreply@mail.$wDom"
            )
            foreach ($probe in $probesWl) {
                if ($rxDotNet.IsMatch($probe)) {
                    return [pscustomobject]@{ Valido = $false; Motivo = "colide com dominio na whitelist ($wDom)"; PadraoLimpo = $p }
                }
            }
        }
    }

    # Grounding: se veio de um lote de emails, precisa casar com ao menos um email do lote
    if ($EmailsLote -and $EmailsLote.Count -gt 0) {
        $casouAlgum = $false
        foreach ($e in $EmailsLote) {
            if ($rxDotNet.IsMatch($e)) {
                $casouAlgum = $true
                break
            }
        }
        if (-not $casouAlgum) {
            return [pscustomobject]@{ Valido = $false; Motivo = 'nao corresponde a nenhum email do lote enviado'; PadraoLimpo = $p }
        }
    }

    return [pscustomobject]@{ Valido = $true; Motivo = 'OK'; PadraoLimpo = $p; Regex = $rxDotNet }
}

function Get-DetalheErroHttp {
    param (
        $Exception
    )

    try {
        if ($Exception -and $Exception.PSObject.Properties['Response'] -and $Exception.Response) {
            $stream = $Exception.Response.GetResponseStream()
            if ($stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                try {
                    $texto = $reader.ReadToEnd()
                    if (-not [string]::IsNullOrWhiteSpace($texto)) {
                        try {
                            $json = $texto | ConvertFrom-Json
                            if ($json -and $json.PSObject.Properties['error'] -and $json.error -and $json.error.PSObject.Properties['message']) {
                                return [string]$json.error.message
                            }
                        } catch { }
                        return $texto.Trim()
                    }
                } finally {
                    $reader.Dispose()
                }
            }
        }
    } catch { }

    if ($Exception) {
        return [string]$Exception.Message
    }
    return 'Erro desconhecido'
}

function Consultar-OpenRouterRegex {
    param (
        [Parameter(Mandatory = $true)]
        [string[]]$EmailsDuvidosos,
        [Parameter(Mandatory = $true)]
        [string]$ChaveApi,
        [Parameter(Mandatory = $true)]
        [string]$Modelo,
        [string[]]$ModelosFallback = @(),
        [int]$MaxTokens = 2048,
        [int]$TimeoutSec = 45,
        [int]$MaxTentativas = 2
    )

    if ($EmailsDuvidosos.Count -eq 0) { return @() }

    $systemPrompt = @(
        'Voce e um especialista em regex para VBScript.RegExp no Outlook Classic.',
        'Converta a lista de emails fornecida em padroes regex limpos, um por linha.',
        'Regras OBRIGATORIAS:',
        '1. SEMPRE inclua o caractere @ no padrao. NUNCA retorne apenas um dominio sem @.',
        '2. Prefira sempre parte_local@dominio. So omita a parte local (usando @subdominio...) quando o subdominio inteiro for descartavel/malicioso e NAO pertencer a provedor publico ou servico legitimo.',
        '3. NUNCA bloqueie dominios gerais, publicos ou governamentais (ex: gmail.com, outlook.com, hotmail.com, correios.com.br, azurecomm.net, locaweb.com.br, .gov.br, .jus.br). Para esses, bloqueie cirurgicamente apenas o prefixo ou subdominio especifico malicioso.',
        '4. Substitua sequencias de numeros variaveis por \d+ e hashes/tokens aleatorios por [a-z0-9]+.',
        '5. Escape TODOS os pontos literais com UMA unica barra invertida (\.). NUNCA use barra dupla (\\.).',
        '6. NUNCA use ancoras (^ ou $), curingas amplos (.* ou .+) nem sintaxe exclusiva de .NET/PCRE (como lookbehind).',
        '7. Se varios emails do lote forem da mesma campanha de spam, consolide em um unico padrao regex cirurgico.',
        '8. Responda APENAS com os padroes regex, um por linha, sem markdown, sem numeracao e sem explicacoes.'
    ) -join [System.Environment]::NewLine

    $listaTexto = $EmailsDuvidosos -join [System.Environment]::NewLine

    $headers = @{
        'Authorization' = "Bearer $ChaveApi"
        'Content-Type'  = 'application/json; charset=utf-8'
        'HTTP-Referer'  = 'https://github.com/WZDondoni'
        'X-Title'       = 'Outlook Spam Filter Automator'
    }

    $modelosCandidatos = [System.Collections.Generic.List[string]]::new()
    $modelosVistos = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($m in (@($Modelo) + @($ModelosFallback))) {
        if (-not [string]::IsNullOrWhiteSpace($m) -and $modelosVistos.Add($m.Trim())) {
            $modelosCandidatos.Add($m.Trim())
        }
    }

    foreach ($modeloAtual in $modelosCandidatos) {
        $bodyObj = @{
            model       = $modeloAtual
            messages    = @(
                @{ role = 'system'; content = $systemPrompt },
                @{ role = 'user'; content = $listaTexto }
            )
            temperature = 0.1
            max_tokens  = $MaxTokens
            reasoning   = @{ effort = 'minimal' }
        }

        $jsonBody = $bodyObj | ConvertTo-Json -Depth 5 -Compress
        $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)

        $tentativa = 0
        $totalTentativas = $MaxTentativas + 1

        while ($tentativa -lt $totalTentativas) {
            $tentativa++
            try {
                $response = Invoke-RestMethod `
                    -Uri 'https://openrouter.ai/api/v1/chat/completions' `
                    -Method Post `
                    -Headers $headers `
                    -Body $bodyBytes `
                    -TimeoutSec $TimeoutSec

                $temChoices = ($null -ne $response) -and ($null -ne $response.PSObject.Properties['choices']) -and (@($response.choices).Count -gt 0)
                if (-not $temChoices -or [string]::IsNullOrWhiteSpace($response.choices[0].message.content)) {
                    Write-Warning "Resposta vazia recebida do OpenRouter ($modeloAtual)."
                    return @()
                }

                if (-not $modeloAtual.Equals($Modelo, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Write-Host "Fallback aplicado com sucesso usando modelo: $modeloAtual" -ForegroundColor Yellow
                }

                $finishReason = $null
                if ($response.choices[0].PSObject.Properties['finish_reason']) {
                    $finishReason = [string]$response.choices[0].finish_reason
                }

                $respostaTexto = $response.choices[0].message.content.Trim()
                $respostaTexto = $respostaTexto -replace '(?m)^```[a-zA-Z0-9_-]*\s*$', ''
                $respostaTexto = $respostaTexto -replace '```', ''

                $linhas = @($respostaTexto -split '[\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
                if ($finishReason -eq 'length') {
                    Write-Warning "Resposta do OpenRouter ($modeloAtual) truncada por limite de tokens (finish_reason=length). Descartando ultima linha."
                    if ($linhas.Count -gt 1) {
                        $linhas = @($linhas[0..($linhas.Count - 2)])
                    } else {
                        $linhas = @()
                    }
                }
                return $linhas
            } catch {
                $statusCode = $null
                try {
                    if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                        $statusCode = [int]$_.Exception.Response.StatusCode
                    }
                } catch { }

                $detalhe = Get-DetalheErroHttp -Exception $_.Exception

                # 404 = modelo aposentado/indisponivel; 402 = limite de credito excedido para este modelo -> tenta proximo fallback sem repetir
                if ($statusCode -in @(402, 404)) {
                    Write-Warning "Modelo indisponivel/sem saldo suficiente no OpenRouter ($modeloAtual - HTTP $statusCode): $detalhe"
                    break
                }

                # Erros de autenticacao/permissao/payload nao devem ser repetidos
                if ($statusCode -in @(400, 401, 403)) {
                    Write-Warning "Falha permanente na chamada ao OpenRouter (HTTP $statusCode): $detalhe"
                    return @()
                }

                if ($tentativa -lt $totalTentativas) {
                    $espera = [int][Math]::Pow(2, $tentativa)
                    Write-Warning "Tentativa $tentativa/$totalTentativas falhou no OpenRouter ($modeloAtual - $detalhe). Aguardando ${espera}s..."
                    Start-Sleep -Seconds $espera
                } else {
                    Write-Warning "Falha na chamada ao OpenRouter ($modeloAtual) apos $totalTentativas tentativa(s): $detalhe"
                    return @()
                }
            }
        }
    }

    Write-Warning 'Nenhum modelo configurado no OpenRouter respondeu com sucesso.'
    return @()
}

function Add-PadroesSeguroArquivo {
    param (
        [Parameter(Mandatory = $true)]
        [string]$ArquivoBase,
        [Parameter(Mandatory = $true)]
        [string[]]$Linhas
    )

    if ($Linhas.Count -eq 0) { return }

    $utf8SemBom = [System.Text.UTF8Encoding]::new($false)
    $precisaQuebraInicial = $false

    if (Test-Path -Path $ArquivoBase) {
        $info = Get-Item -Path $ArquivoBase
        if ($info.Length -gt 0) {
            $fs = [System.IO.File]::OpenRead($ArquivoBase)
            try {
                [void]$fs.Seek(-1, [System.IO.SeekOrigin]::End)
                $ultimoByte = $fs.ReadByte()
                if ($ultimoByte -ne 10) {
                    $precisaQuebraInicial = $true
                }
            } finally {
                $fs.Dispose()
            }
        }
    }

    if ($precisaQuebraInicial) {
        [System.IO.File]::AppendAllText($ArquivoBase, [System.Environment]::NewLine, $utf8SemBom)
    }

    [System.IO.File]::AppendAllLines($ArquivoBase, $Linhas, $utf8SemBom)
}

function Invoke-SincronizacaoSpam {
    [CmdletBinding()]
    param (
        [string]$PastaFiltro = 'C:\FiltroSpam',
        [string]$ModeloIA = 'google/gemini-3.8-flash',
        [string[]]$ModelosFallback = @('google/gemini-3.1-flash-lite', 'google/gemini-3.5-flash', 'google/gemini-2.5-flash-lite'),
        [int]$TamanhoLote = 30,
        [int]$MaxTokensSaida = 2048,
        [int]$TimeoutSegundos = 45,
        [int]$MaxTentativasIA = 2,
        [switch]$DryRun,
        [switch]$SemIA
    )

    $arquivoBase = Join-Path -Path $PastaFiltro -ChildPath 'padroes.txt'
    $arquivoWhitelist = Join-Path -Path $PastaFiltro -ChildPath 'whitelist.txt'

    $apiKey = [System.Environment]::GetEnvironmentVariable('OPENROUTER_API_KEY', [System.EnvironmentVariableTarget]::User)
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        $apiKey = $env:OPENROUTER_API_KEY
    }

    if ($SemIA) {
        Write-Host 'Modo -SemIA ativo: executando apenas regras locais.' -ForegroundColor Cyan
    } elseif ([string]::IsNullOrWhiteSpace($apiKey)) {
        Write-Warning 'Chave OPENROUTER_API_KEY nao configurada no sistema. O script rodara apenas com as regras locais.'
    }

    if ($DryRun) {
        Write-Host '[DRY-RUN] Simulacao ativa: nenhuma alteracao sera gravada em padroes.txt.' -ForegroundColor Magenta
    }

    if (-not (Test-Path -Path $arquivoBase)) {
        if (-not $DryRun) {
            if (-not (Test-Path -Path $PastaFiltro)) {
                New-Item -ItemType Directory -Path $PastaFiltro -Force | Out-Null
            }
            New-Item -ItemType File -Path $arquivoBase -Force | Out-Null
        }
    }

    $whitelist = Get-WhitelistConfig -CaminhoWhitelist $arquivoWhitelist
    $padroesExistentes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $regexExistentes = [System.Collections.Generic.List[regex]]::new()

    if (Test-Path -Path $arquivoBase) {
        Get-Content -Path $arquivoBase -Encoding UTF8 | ForEach-Object {
            $linha = $_.Trim()
            if (-not [string]::IsNullOrWhiteSpace($linha)) {
                [void]$padroesExistentes.Add($linha)
                try {
                    $rx = [regex]::new($linha, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $script:RegexTimeout)
                    $regexExistentes.Add($rx)
                } catch {
                    Write-Warning "Padrao existente invalido ignorado na compilacao: $linha"
                }
            }
        }
    }

    $linhasParaAnexar = [System.Collections.Generic.List[string]]::new()
    $filaParaIA = [System.Collections.Generic.List[string]]::new()
    $filaParaIASet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $stats = [pscustomobject]@{
        Analisados        = 0
        IgnoradosWhitelist = 0
        JaCobertos        = 0
        LocaisAceitos     = 0
        LocaisRejeitados  = 0
        EnviadosIA        = 0
        IAAceitos         = 0
        IARejeitados      = 0
    }

    $outlook = $null
    $namespace = $null
    $junkFolder = $null
    $items = $null
    $vbRegex = $null
    $foiIniciadoPeloScript = $false

    try {
        $vbRegex = New-Object -ComObject VBScript.RegExp
        $vbRegex.IgnoreCase = $true

        # Tenta conectar a instancia ja aberta pelo usuario para nao travar com dialogo modal
        try {
            $outlook = [System.Runtime.InteropServices.Marshal]::GetActiveObject('Outlook.Application')
        } catch {
            $outlook = New-Object -ComObject Outlook.Application
            $foiIniciadoPeloScript = $true
        }

        $namespace = $outlook.GetNamespace('MAPI')
        $junkFolder = $namespace.GetDefaultFolder(23) # 23 = olFolderJunk
        $items = $junkFolder.Items

        foreach ($item in $items) {
            if ($item.MessageClass -ne 'IPM.Note') { continue }

            $senderEmail = $item.SenderEmailAddress

            if ($senderEmail -like '/*' -or $item.SenderEmailType -eq 'EX') {
                try {
                    $exchangeUser = $item.Sender.GetExchangeUser()
                    if ($exchangeUser -and $exchangeUser.PrimarySmtpAddress) {
                        $senderEmail = $exchangeUser.PrimarySmtpAddress
                    }
                } catch { }
            }

            if ([string]::IsNullOrWhiteSpace($senderEmail) -or $senderEmail -notlike '*@*.*') {
                continue
            }

            $email = $senderEmail.Trim().ToLowerInvariant()
            $stats.Analisados++

            if (Test-EmailNaWhitelist -Email $email -Whitelist $whitelist) {
                $stats.IgnoradosWhitelist++
                Write-Verbose "Ignorado (whitelist): $email"
                continue
            }

            if (Test-EmailJaCoberto -Email $email -RegexCompiladas $regexExistentes) {
                $stats.JaCobertos++
                Write-Verbose "Ignorado (ja coberto): $email"
                continue
            }

            if (Test-EmailComplexo -Email $email) {
                if ($filaParaIASet.Add($email)) {
                    $filaParaIA.Add($email)
                    Write-Verbose "Fila IA: $email"
                }
            } else {
                $padraoSimples = New-PadraoLocal -Email $email
                if ($padroesExistentes.Contains($padraoSimples)) {
                    $stats.JaCobertos++
                    continue
                }

                $validacao = Test-PadraoRegexSeguro -Padrao $padraoSimples -EmailsLote @($email) -Whitelist $whitelist -VbRegex $vbRegex
                if ($validacao.Valido) {
                    [void]$padroesExistentes.Add($validacao.PadraoLimpo)
                    $regexExistentes.Add($validacao.Regex)
                    $linhasParaAnexar.Add($validacao.PadraoLimpo)
                    $stats.LocaisAceitos++
                    Write-Verbose "Local aceito: $($validacao.PadraoLimpo)"
                } else {
                    $stats.LocaisRejeitados++
                    Write-Warning "Padrao local rejeitado ($($validacao.Motivo)): $padraoSimples"
                }
            }
        }

        if ($filaParaIA.Count -gt 0 -and (-not $SemIA) -and (-not [string]::IsNullOrWhiteSpace($apiKey))) {
            $totalLotes = [int][Math]::Ceiling($filaParaIA.Count / [double]$TamanhoLote)
            Write-Host "Processando $($filaParaIA.Count) email(s) complexo(s) em $totalLotes lote(s) via OpenRouter ($ModeloIA)..." -ForegroundColor Yellow

            for ($offset = 0; $offset -lt $filaParaIA.Count; $offset += $TamanhoLote) {
                $fim = [Math]::Min($offset + $TamanhoLote, $filaParaIA.Count) - 1
                $loteBruto = @($filaParaIA[$offset..$fim])

                # Re-filtra contra regex recem-aprendidas em lotes anteriores
                $lotePendente = @($loteBruto | Where-Object { -not (Test-EmailJaCoberto -Email $_ -RegexCompiladas $regexExistentes) })
                if ($lotePendente.Count -eq 0) {
                    $stats.JaCobertos += $loteBruto.Count
                    continue
                }

                $stats.EnviadosIA += $lotePendente.Count
                $padroesIA = Consultar-OpenRouterRegex `
                    -EmailsDuvidosos $lotePendente `
                    -ChaveApi $apiKey `
                    -Modelo $ModeloIA `
                    -ModelosFallback $ModelosFallback `
                    -MaxTokens $MaxTokensSaida `
                    -TimeoutSec $TimeoutSegundos `
                    -MaxTentativas $MaxTentativasIA

                foreach ($p in $padroesIA) {
                    if ([string]::IsNullOrWhiteSpace($p)) { continue }

                    $validacao = Test-PadraoRegexSeguro -Padrao $p -EmailsLote $lotePendente -Whitelist $whitelist -VbRegex $vbRegex
                    if (-not $validacao.Valido) {
                        $stats.IARejeitados++
                        Write-Warning "Padrao IA rejeitado ($($validacao.Motivo)): $p"
                        continue
                    }

                    if (-not $padroesExistentes.Contains($validacao.PadraoLimpo)) {
                        [void]$padroesExistentes.Add($validacao.PadraoLimpo)
                        $regexExistentes.Add($validacao.Regex)
                        $linhasParaAnexar.Add($validacao.PadraoLimpo)
                        $stats.IAAceitos++
                        Write-Verbose "IA aceito: $($validacao.PadraoLimpo)"
                    }
                }
            }
        } elseif ($filaParaIA.Count -gt 0) {
            Write-Host "$($filaParaIA.Count) email(s) complexo(s) pendente(s) nao enviado(s) a IA (sem chave ou -SemIA)." -ForegroundColor Yellow
        }

        $totalNovos = $linhasParaAnexar.Count
        if ($totalNovos -gt 0) {
            if ($DryRun) {
                Write-Host "[DRY-RUN] $totalNovos novo(s) padrao(oes) seriam adicionados em padroes.txt:" -ForegroundColor Magenta
                $linhasParaAnexar | ForEach-Object { Write-Host "  + $_" -ForegroundColor Gray }
            } else {
                Add-PadroesSeguroArquivo -ArquivoBase $arquivoBase -Linhas $linhasParaAnexar.ToArray()
                Write-Host "Concluido: $totalNovos novo(s) padrao(oes) adicionado(s) em padroes.txt." -ForegroundColor Green
            }
        } else {
            Write-Host 'Nenhum novo padrao detectado. padroes.txt ja esta atualizado.' -ForegroundColor Cyan
        }

        Write-Host (
            "Resumo: analisados=$($stats.Analisados), ja_cobertos=$($stats.JaCobertos), whitelist=$($stats.IgnoradosWhitelist), " +
            "locais=$($stats.LocaisAceitos) (rejeitados=$($stats.LocaisRejeitados)), " +
            "ia_enviados=$($stats.EnviadosIA), ia_aceitos=$($stats.IAAceitos) (rejeitados=$($stats.IARejeitados))."
        ) -ForegroundColor DarkGray
    } catch {
        $msgErroProc = $_.Exception.Message
        Write-Error "Falha durante o processamento: $msgErroProc"
    } finally {
        if ($vbRegex) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($vbRegex) }
        if ($items) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($items) }
        if ($junkFolder) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($junkFolder) }
        if ($namespace) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($namespace) }

        if ($outlook) {
            if ($foiIniciadoPeloScript) {
                $outlook.Quit()
            }
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($outlook)
        }

        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-SincronizacaoSpam `
        -PastaFiltro $PastaFiltro `
        -ModeloIA $ModeloIA `
        -ModelosFallback $ModelosFallback `
        -TamanhoLote $TamanhoLote `
        -MaxTokensSaida $MaxTokensSaida `
        -TimeoutSegundos $TimeoutSegundos `
        -MaxTentativasIA $MaxTentativasIA `
        -DryRun:$DryRun `
        -SemIA:$SemIA
}
