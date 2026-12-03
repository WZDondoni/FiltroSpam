================================================================================
           SISTEMA AUTÔNOMO DE FILTRO DE SPAM - OUTLOOK CLASSIC & IA
================================================================================
ATENÇÃO: PASTA DO SISTEMA DE FILTRAGEM. NÃO MOVER OU APAGAR ARQUIVOS DESTA PASTA.
Última revisão e homologação: Dezembro de 2026.

--------------------------------------------------------------------------------
1. OBJETIVO DO SISTEMA
--------------------------------------------------------------------------------
Automatizar a eliminação e bloqueio dinâmico de spam no Microsoft Outlook Classic.
O sistema combina uma macro interna em VBA (com motor VBScript.RegExp) com um
script em PowerShell integrado a modelos de Inteligência Artificial via
OpenRouter API.

A solução atua em ciclo fechado:
1. Novos e-mails suspeitos caem na pasta "Lixo Eletrônico".
2. Semanalmente, o script varre os remetentes dessa pasta.
3. Remetentes na whitelist (whitelist.txt) ou já cobertos por regex existentes em
   padroes.txt são ignorados automaticamente.
4. Casos simples (domínio fixo / números sequenciais) são tratados localmente.
5. Casos complexos (subdomínios, dígitos no domínio, UUIDs, VERP e hashes) são
   enviados em lotes para a IA via OpenRouter.
6. Todo padrão gerado passa por validação real no motor VBScript.RegExp e por
   guardrails anti-falso-positivo antes de ser anexado em "padroes.txt".
7. A macro VBA do Outlook lê "padroes.txt" para interceptar e mover mensagens
   indesejadas da Caixa de Entrada para o Lixo Eletrônico.

--------------------------------------------------------------------------------
2. MAPA DE ARQUIVOS E DIRETÓRIOS
--------------------------------------------------------------------------------
Diretório Base: C:\FiltroSpam\

* C:\FiltroSpam\Sincronizar-Spam-IA.ps1
  - Script principal de automação em PowerShell (compatível com Windows PowerShell 5.1).
  - Conecta à sessão ativa do Outlook Classic via COM (Marshal.GetActiveObject).
  - Realiza checagem de cobertura, triagem heurística, chamadas REST em lotes ao
    OpenRouter (com timeout, retry e fallback de modelos) e validação VBScript.RegExp.
  - Atualiza "padroes.txt" de forma incremental em UTF-8 sem BOM.

* C:\FiltroSpam\padroes.txt  (arquivo local, ignorado pelo Git)
  - Base de conhecimento com todos os padrões Regex compilados.
  - Formato: 1 padrão por linha, sem âncoras (^ ou $), com pontos literais
    escapados (\.) e tokens dinâmicos (\d+, [a-z0-9]+).
  - Modelo de referência no repositório: padroes.example.txt.

* C:\FiltroSpam\whitelist.txt  (arquivo local, ignorado pelo Git)
  - Lista de exceções com domínios e e-mails confiáveis (1 por linha; # comenta).
  - Impede coleta na entrada e bloqueia qualquer regex gerada que colida com
    remetentes ou domínios listados.
  - Modelo de referência no repositório: whitelist.example.txt.

* C:\FiltroSpam\CHECKLIST_REPLICACAO_FILTRO_SPAM.txt
  - Passo a passo completo de implantação (incluindo macro VBA e agendamento).

* C:\FiltroSpam\README.txt
  - Este documento com a memória técnica e instruções operacionais.

--------------------------------------------------------------------------------
3. GESTÃO DE CREDENCIAIS E SEGURANÇA (API OPENROUTER)
--------------------------------------------------------------------------------
* Provedor: OpenRouter (https://openrouter.ai/)
* Modelo de IA padrão: google/gemini-3.8-flash (parametrizável via -ModeloIA)
* Cadeia de fallback automática (HTTP 402/404):
  google/gemini-3.1-flash-lite, google/gemini-3.5-flash, google/gemini-2.5-flash-lite
* Armazenamento da Chave:
  - A chave de API NÃO é gravada em nenhum arquivo deste repositório.
  - Ela é persistida no Registro do Windows no escopo do perfil de usuário:
    Variável de Ambiente: OPENROUTER_API_KEY
    Target: User ([System.EnvironmentVariableTarget]::User)

* Como configurar ou rotacionar a chave no futuro:
  Abra o PowerShell do seu usuário (sem privilégios de Administrador) e execute:
  [System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY", "SUA_NOVA_CHAVE", [System.EnvironmentVariableTarget]::User)

--------------------------------------------------------------------------------
4. AGENDAMENTO E EXECUÇÃO AUTOMÁTICA
--------------------------------------------------------------------------------
O pipeline roda de forma autônoma pelo Agendador de Tarefas do Windows (Task Scheduler).

* Nome da Tarefa: SincronizarSpamOutlookIA
* Caminho da Tarefa: \SincronizarSpamOutlookIA
* Gatilho: Semanal, todas as sextas-feiras às 18:00.
* Resiliência configurada:
  - StartWhenAvailable: Ativo (executa na primeira oportunidade se o PC estiver desligado no horário).
  - AllowStartIfOnBatteries / DontStopIfGoingOnBatteries: Ativo (não falha em notebooks fora da tomada).
  - Execução vinculada à sessão do usuário (evita conflitos com a fábrica COM do Outlook).

--------------------------------------------------------------------------------
5. COMANDOS ÚTEIS PARA MANUTENÇÃO (POWERSHELL)
--------------------------------------------------------------------------------
* Simular sincronização sem alterar padroes.txt (modo seguro):
  C:\FiltroSpam\Sincronizar-Spam-IA.ps1 -DryRun -Verbose

* Executar sincronização manualmente (ou trocando modelo / sem IA):
  C:\FiltroSpam\Sincronizar-Spam-IA.ps1
  C:\FiltroSpam\Sincronizar-Spam-IA.ps1 -ModeloIA "google/gemini-3.5-flash"
  C:\FiltroSpam\Sincronizar-Spam-IA.ps1 -SemIA

* Forçar a execução imediata da tarefa agendada:
  Start-ScheduledTask -TaskName "SincronizarSpamOutlookIA"

* Verificar o status da última execução (0 = sucesso):
  Get-ScheduledTask -TaskName "SincronizarSpamOutlookIA" | Get-ScheduledTaskInfo

* Inspecionar as últimas 15 regras geradas na base:
  Get-Content C:\FiltroSpam\padroes.txt -Tail 15

* Desbloquear instâncias presas do Outlook caso o processo trave:
  Get-Process -Name "OUTLOOK", "olk" -ErrorAction SilentlyContinue | Stop-Process -Force

================================================================================
