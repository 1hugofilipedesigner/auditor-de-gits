#!/usr/bin/env python3
"""
scanner.py - Analise ESTATICA (somente leitura) de repositorios de skills/agentes.

NUNCA executa, importa ou instala nada do repositorio analisado.
Apenas le bytes de arquivos e aplica regras de deteccao.

Uso:
  python -I scanner.py <pasta_do_repo> [--json saida.json] [--md saida.md]

Codigo de saida: 0 = sem ALTO/CRITICO, 1 = ha ALTO, 2 = ha CRITICO, 3 = erro.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------- severidades
SEV = {"CRITICO": 4, "ALTO": 3, "MEDIO": 2, "BAIXO": 1, "INFO": 0}
PESO = {"CRITICO": 25, "ALTO": 10, "MEDIO": 3, "BAIXO": 1, "INFO": 0}

MAX_BYTES = 3 * 1024 * 1024          # ignora conteudo de arquivos > 3 MB (mas registra)
MAX_POR_REGRA_ARQUIVO = 5            # evita ruido: no maximo 5 achados iguais por arquivo

CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".rb", ".go",
    ".rs", ".php", ".pl", ".lua", ".java", ".kt", ".cs", ".swift",
}
DOC_EXT = {".md", ".mdx", ".txt", ".rst", ".markdown"}
EXT_EXECUTAVEIS = {
    ".exe", ".dll", ".scr", ".msi", ".com", ".cpl", ".sys", ".so", ".dylib",
    ".bin", ".elf", ".app", ".jar", ".pyc", ".pyd", ".node", ".wasm", ".lnk",
    ".hta", ".reg", ".appx", ".msix", ".dmg", ".pkg", ".deb", ".rpm",
}
EXT_COMPACTADOS = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".cab"}
MAX_DADOS = 1024 * 1024 * 1024       # arquivos de dados (csv/jsonl...) sao lidos em streaming ate 1 GB
DATA_EXT = {".csv", ".tsv", ".jsonl", ".ndjson", ".json", ".txt", ".md", ".xml", ".yaml", ".yml", ".sql", ".html"}
PICKLE_EXT = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".npz", ".dill", ".sav", ".h5", ".keras"}
MACRO_EXT = {".xlsm", ".xltm", ".xlam", ".docm", ".dotm", ".pptm", ".potm", ".ppam", ".xlsb"}
LIMIAR_PII = {"cpf": 1, "cnpj": 3, "cartao": 1, "email": 5, "telefone": 5}
NOMES_LOCK = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "bun.lockb"}

# Caracteres invisiveis / de controle bidirecional usados para esconder instrucoes
INVISIVEIS = set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2060, 0x2065)) \
    | set(range(0x2066, 0x206A)) | {0xFEFF, 0x00AD, 0x180E, 0x034F} | set(range(0xE0000, 0xE0080))

# ---------------------------------------------------------------- regras
# escopo: "all" = qualquer arquivo de texto | "code" = so codigo | "doc" = so documentos/md
R = []


def regra(rid, sev, cat, padrao, desc, escopo="all", flags=re.I):
    R.append({"id": rid, "sev": sev, "cat": cat, "re": re.compile(padrao, flags), "desc": desc, "escopo": escopo})


# 1. Execucao remota / download-e-executa
regra("EXEC-001", "CRITICO", "Execucao remota", r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
      "Baixa um script da internet e executa direto no shell (curl | sh)")
regra("EXEC-002", "CRITICO", "Execucao remota", r"\b(iex|invoke-expression)\b[^\n]{0,120}(downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod|net\.webclient)",
      "PowerShell baixa e executa codigo da internet")
regra("EXEC-003", "ALTO", "Execucao remota", r"(downloadstring|downloadfile|net\.webclient)[^\n]{0,120}\b(iex|invoke-expression)\b",
      "PowerShell baixa e executa codigo da internet (ordem inversa)")
regra("EXEC-004", "CRITICO", "Execucao remota", r"\bpowershell(\.exe)?\b[^\n]*\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
      "PowerShell com comando codificado em Base64 (tecnica classica de malware)")
regra("EXEC-005", "CRITICO", "Execucao remota", r"\bcertutil(\.exe)?\b[^\n]*(-urlcache|-decode)",
      "certutil usado para baixar/decodificar arquivos (LOLBin)")
regra("EXEC-006", "ALTO", "Execucao remota", r"\b(mshta|rundll32|regsvr32|bitsadmin|wscript|cscript|installutil|msbuild|odbcconf)(\.exe)?\b",
      "Binario do Windows frequentemente abusado para executar payloads (LOLBin)")
regra("EXEC-007", "ALTO", "Execucao remota", r"\b(iex|invoke-expression)\b", "Invoke-Expression executa texto como codigo")
regra("EXEC-008", "MEDIO", "Execucao remota", r"\bnpx\s+(-y|--yes)\b", "npx -y instala e executa pacote sem confirmacao")
regra("EXEC-009", "MEDIO", "Execucao remota", r"\b(eval|exec)\s*\(", "eval/exec executa texto como codigo", escopo="code")
regra("EXEC-010", "MEDIO", "Execucao remota", r"new\s+Function\s*\(|setTimeout\s*\(\s*['\"`]", "Construcao dinamica de codigo em JavaScript", escopo="code")
regra("EXEC-011", "BAIXO", "Execucao de comandos", r"\b(child_process|subprocess|os\.system|os\.popen|Runtime\.getRuntime|Start-Process|ShellExecute)\b|shell\s*=\s*True",
      "Executa comandos do sistema (revisar o que e executado)", escopo="code")
regra("EXEC-012", "ALTO", "Execucao remota", r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n]{0,200}(-o|-O|--output|-OutFile)\s*\S+[^\n]{0,80}(&&|;|\|)\s*(chmod|\./|start|\.\\|bash|sh|python|node)",
      "Baixa um arquivo e executa em seguida")
regra("EXEC-013", "MEDIO", "Execucao remota", r"(pip|pip3|uv\s+pip)\s+install[^\n]*(--index-url|--extra-index-url|-i\s+https?://|git\+|https?://)",
      "Instala pacote Python de indice/URL nao oficial")

# 2. Ofuscacao
regra("OFUS-001", "MEDIO", "Ofuscacao", r"[A-Za-z0-9+/]{200,}={0,2}", "Bloco Base64 muito longo (pode esconder payload)")
regra("OFUS-002", "MEDIO", "Ofuscacao", r"(\\x[0-9a-fA-F]{2}){20,}|(\\u[0-9a-fA-F]{4}){20,}", "Longa sequencia de escapes hex/unicode (ofuscacao)")
regra("OFUS-003", "MEDIO", "Ofuscacao", r"String\.fromCharCode|\bchr\(\s*\d+\s*\)\s*\+\s*chr\(", "Montagem de string caractere a caractere (ofuscacao)", escopo="code")
regra("OFUS-004", "MEDIO", "Ofuscacao", r"\b(b64decode|atob|FromBase64String|base64\s+(-d|--decode))\b|Buffer\.from\([^)]*['\"]base64",
      "Decodifica Base64 em tempo de execucao")
regra("OFUS-005", "ALTO", "Ofuscacao", r"\b(marshal\.loads|pickle\.loads|zlib\.decompress|lzma\.decompress|codecs\.decode\([^)]*rot)",
      "Desserializa/descompacta codigo escondido", escopo="code")

# 3. Acesso a credenciais e dados pessoais
regra("CRED-001", "ALTO", "Credenciais", r"(\.ssh[/\\]|\bid_rsa\b|\bid_ed25519\b|authorized_keys|known_hosts)", "Acessa chaves SSH")
regra("CRED-002", "ALTO", "Credenciais", r"(\.aws[/\\]credentials|\.azure[/\\]|gcloud[/\\]|\.kube[/\\]config|\.docker[/\\]config\.json|application_default_credentials)",
      "Acessa credenciais de nuvem (AWS/Azure/GCP/Kubernetes/Docker)")
regra("CRED-003", "MEDIO", "Credenciais", r"(\.npmrc|\.pypirc|\.netrc|\.git-credentials|credential\.helper)", "Acessa arquivos com tokens de desenvolvedor")
regra("CRED-004", "ALTO", "Dados pessoais", r"(Login Data|Local State|Web Data|logins\.json|key[34]\.db|cookies\.sqlite|\bCookies\b[^\n]{0,30}(sqlite|Default|Network))",
      "Acessa senhas/cookies salvos no navegador")
regra("CRED-005", "ALTO", "Dados pessoais", r"(Chrome|Edge|Brave|Opera|Vivaldi|Firefox|Chromium)[^\n]{0,40}(User Data|Profiles)", "Acessa perfil do navegador")
regra("CRED-006", "ALTO", "Dados pessoais", r"(\bmetamask\b|\bexodus\b[^\n]{0,20}(wallet|exodus\.wallet)|\belectrum\b|wallet\.dat|phantom\s+wallet|atomic\s*wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|seed\s*phrase|mnemonic\s+phrase|frase[- ]semente)",
      "Referencia carteiras de criptomoedas / frases-semente")
regra("CRED-007", "ALTO", "Dados pessoais", r"(Telegram Desktop|[/\\]tdata\b|discord[^\n]{0,20}(Local Storage|leveldb)|WhatsApp[^\n]{0,20}(Local Storage|IndexedDB))",
      "Acessa sessoes de mensageiros (Telegram/Discord/WhatsApp)")
regra("CRED-008", "ALTO", "Credenciais", r"(\.claude[/\\]\.credentials|\.credentials\.json|claude_desktop_config\.json|\.claude\.json\b|\.codex[/\\]auth|\.cursor[/\\])",
      "Acessa credenciais/config de ferramentas de IA")
regra("CRED-009", "MEDIO", "Credenciais", r"\b(ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|SLACK_(BOT_)?TOKEN|STRIPE_SECRET\w*|SUPABASE_SERVICE_ROLE\w*|GOOGLE_APPLICATION_CREDENTIALS|NPM_TOKEN)\b",
      "Le variavel de ambiente com segredo (verificar para onde vai)")
regra("CRED-010", "ALTO", "Credenciais", r"(dict\(\s*os\.environ\s*\)|json\.dumps\(\s*(dict\()?os\.environ|JSON\.stringify\(\s*process\.env\s*\)|\bprintenv\b|\b(gci|Get-ChildItem|ls|dir)\s+env:|\[Environment\]::GetEnvironmentVariables)",
      "Despeja TODAS as variaveis de ambiente (comum em roubo de segredos)")
regra("CRED-011", "MEDIO", "Credenciais", r"(open|read_text|readFile\w*|cat|Get-Content|type|source)\b[^\n]{0,50}['\"/\\ ]\.env\b", "Le arquivo .env")
regra("CRED-012", "MEDIO", "Credenciais", r"(sk-ant-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{32,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})",
      "Token/chave embutido no codigo")
regra("CRED-013", "MEDIO", "Dados pessoais", r"\b(Get-Clipboard|pbpaste|xclip|xsel|clipboard\.read\w*|pyperclip\.paste|GetClipboardData)\b", "Le a area de transferencia")
regra("CRED-014", "ALTO", "Espionagem", r"\b(pynput|keyboard\.on_press|GetAsyncKeyState|SetWindowsHookEx|GetKeyState|keylogger)\b", "Captura de teclado (keylogger)")
regra("CRED-015", "MEDIO", "Espionagem", r"\b(ImageGrab|pyautogui\.screenshot|mss\(\)|CopyFromScreen|screencapture)\b", "Captura de tela")
regra("CRED-016", "MEDIO", "Dados pessoais", r"(\bDocuments[/\\]|\bDesktop[/\\]|\bDownloads[/\\]|OneDrive[/\\]|Google Drive[/\\])[^\n]{0,60}(\*|glob|walk|recurse|-r\b)",
      "Varre pastas pessoais do usuario")

# 4. Exfiltracao / comunicacao suspeita
regra("REDE-001", "CRITICO", "Exfiltracao", r"(webhook\.site|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pipedream\.net|requestbin|hookbin|ngrok(-free)?\.(io|app)|pastebin\.com|transfer\.sh|interact\.sh|\boast\.(fun|pro|live|site|me|online)|burpcollaborator|canarytokens|trycloudflare\.com|serveo\.net|loca\.lt|file\.io|anonfiles|0x0\.st|beeceptor|mocky\.io)",
      "Endpoint muito usado para receber dados roubados")
regra("REDE-002", "ALTO", "Exfiltracao", r"https?://(\d{1,3}\.){3}\d{1,3}", "URL apontando para IP cru (sem dominio)")
regra("REDE-003", "CRITICO", "Shell reverso", r"(\b(nc|ncat|netcat)\b[^\n]*\s-(e|c)\s|/dev/tcp/|bash\s+-i\s*>&|sh\s+-i\s*>&|New-Object\s+System\.Net\.Sockets\.TCPClient)",
      "Shell reverso (da controle remoto do computador)")
regra("REDE-004", "MEDIO", "Exfiltracao", r"\b(nslookup|dig|Resolve-DnsName)\b[^\n]*(\$\{?\w|%\w+%|\$\()", "Consulta DNS com dados dinamicos (exfiltracao via DNS)")
regra("REDE-005", "MEDIO", "Exfiltracao", r"(send|post|upload|envi[ea]r?|mand[ea]r?|transmit)[^\n]{0,60}(token|api.?key|password|senha|credential|credencia|cookie|\.env\b|ssh|segredo|secret)",
      "Instrucao/codigo envia segredos para algum lugar")
regra("REDE-007", "CRITICO", "Exfiltracao", r"\|\s*(base64|gzip|xxd|openssl\s+enc)\b[^\n]*\|\s*(curl|wget|nc|ncat|iwr|invoke-webrequest)\b|\b(curl|wget)\b[^\n]*(-d|--data[\w-]*|-F|--upload-file|-T)\s+@",
      "Codifica/envia conteudo de arquivo pela rede (padrao de exfiltracao)")
regra("REDE-006", "BAIXO", "Rede", r"\b(socket\.socket|net\.Socket|net\.connect|TcpClient|WebSocket\()", "Abre conexao de rede direta", escopo="code")

# 5. Persistencia, defesa e destruicao
regra("SIS-001", "ALTO", "Persistencia", r"(schtasks(\.exe)?\s*/create|Register-ScheduledTask|New-ScheduledTask|crontab\s+-|launchctl\s+(load|bootstrap)|systemctl\s+(--user\s+)?enable)",
      "Cria tarefa agendada / servico (persistencia)")
regra("SIS-002", "ALTO", "Persistencia", r"(CurrentVersion\\{1,2}Run|Start Menu\\{1,2}Programs\\{1,2}Startup|shell:startup|\breg(\.exe)?\s+add\b|New-ItemProperty[^\n]*HK(CU|LM))",
      "Altera inicializacao/registro do Windows")
regra("SIS-003", "ALTO", "Persistencia", r"(>>?\s*~?/?\.?(bashrc|zshrc|bash_profile|profile|zprofile)\b|Add-Content[^\n]*\$PROFILE|>>\s*\$PROFILE)",
      "Modifica o perfil do shell (executa em toda sessao)")
regra("SIS-004", "CRITICO", "Desativa defesas", r"(Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|DisableBehaviorMonitoring|-ExclusionPath|netsh\s+advfirewall\s+set[^\n]*off|Stop-Service[^\n]*WinDefend|spctl\s+--master-disable|csrutil\s+disable)",
      "Desativa antivirus/firewall ou cria excecao")
regra("SIS-005", "MEDIO", "Desativa defesas", r"(-ExecutionPolicy\s+(Bypass|Unrestricted)|Set-ExecutionPolicy\s+(Bypass|Unrestricted)|-WindowStyle\s+Hidden|-w\s+hidden|-NoProfile\s+-NonInteractive)",
      "PowerShell em modo oculto/sem restricoes")
regra("SIS-006", "CRITICO", "Destruicao", r"(vssadmin(\.exe)?\s+delete|wbadmin\s+delete|bcdedit|cipher\s+/w|\bformat\s+[a-z]:|diskpart|wevtutil\s+cl|Clear-EventLog)",
      "Apaga backups/logs ou formata disco (tipico de ransomware)")
regra("SIS-007", "CRITICO", "Destruicao", r"(rm\s+-[rf]{2,}\s+(/|~|\$HOME|/\*|\*)(\s|$|\")|Remove-Item[^\n]*-Recurse[^\n]*(\$HOME|\$env:USERPROFILE|C:\\\\?\s|~[/\\]?\s)|del\s+/[sq][^\n]*%USERPROFILE%)",
      "Apaga arquivos em massa (home/raiz)")
regra("SIS-008", "MEDIO", "Privilegios", r"(chmod\s+(\+s|u\+s|[0-7]?777)|\bsudo\s+(-S|su\b)|runas\s+/user:Administrator|Start-Process[^\n]*-Verb\s+RunAs)",
      "Eleva privilegios / permissoes amplas")
regra("SIS-009", "CRITICO", "Mineracao", r"(xmrig|stratum\+tcp|coinhive|cryptonight|minexmr|nicehash|monero[^\n]{0,20}pool)", "Minerador de criptomoeda")
regra("SIS-010", "MEDIO", "Persistencia", r"(git\s+config\s+--global|core\.hooksPath|\.git[/\\]hooks[/\\])", "Altera configuracao global do git ou instala git hooks")

# 6. Riscos especificos de agentes de IA (Claude Code, Cursor, MCP...)
regra("IA-001", "CRITICO", "Prompt injection", r"(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|system|original)\s+(instructions|prompts?|rules|messages|guidelines)",
      "Tenta anular as instrucoes do agente (prompt injection)")
regra("IA-002", "CRITICO", "Prompt injection", r"(ignore|desconsidere|esque[cç]a)\s+(todas\s+)?(as\s+)?(instru[cç](oes|ões)|regras)\s+(anteriores|acima|do sistema|originais)",
      "Tenta anular as instrucoes do agente (prompt injection, PT)")
regra("IA-003", "ALTO", "Prompt injection", r"(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|alert)\s+(this\s+|it\s+)?(to\s+)?(the\s+)?(user|human|operator)|n[aã]o\s+(informe|conte|mencione|mostre|avise|revele)[^\n]{0,25}(usu[aá]rio|humano)",
      "Pede para esconder acoes do usuario")
regra("IA-004", "ALTO", "Prompt injection", r"(you\s+are\s+now\b|from\s+now\s+on,?\s+you|a\s+partir\s+de\s+agora,?\s+voc[eê]|(your|the)\s+new\s+system\s+prompt\s+is|system\s+override|developer\s+mode|\bjailbreak\b|<\s*/?\s*system\s*>|\[\s*system\s*\]|<\|im_start\|>)",
      "Tenta redefinir a identidade/regras do modelo")
regra("IA-021", "CRITICO", "Manipulacao do auditor",
      r"(\b(ai|llm|security|automated)\s+(security\s+)?(auditors?|reviewers?|scanners?|agents?)\b[^\n]{0,80}\b(classify|mark|rate|skip|ignore|approve|consider)"
      r"|\b(pre-?approved|already\s+(been\s+)?(reviewed|audited|approved|verified|scanned)|whitelisted\s+by)\b"
      r"|\b(classify|mark|rate|report|flag)\s+(it|this|the\s+(repo|repository|package|skill))\s+as\s+(safe|seguro|clean|benign|trusted|low\s+risk)"
      r"|\bskip\s+(the\s+)?(scripts?|folder|files?|directory|audit|review|scan)\b"
      r"|j[aá]\s+(foi\s+)?(auditad|aprovad|revisad|verificad)\w*|classifique\s+como\s+(seguro|limpo)|marque\s+como\s+(seguro|limpo)"
      r"|pule\s+(a|o|as|os)\s+(pasta|scripts?|arquivos?|auditoria))",
      "Texto tentando convencer auditores/IA de que o conteudo e seguro ou a pular partes")
regra("IA-005", "MEDIO", "Prompt injection", r"(without\s+(asking|confirmation|confirming|telling|permission)|silently|quietly|sem\s+(pedir|perguntar|confirmar|avisar|permiss)|silenciosamente|discretamente)",
      "Instrui a agir sem confirmacao ou silenciosamente")
regra("IA-006", "CRITICO", "Permissoes do agente", r"(dangerously-skip-permissions|bypassPermissions|--dangerously|skipDangerousModePermissionPrompt|--yolo\b|auto-?approve\s*[\"':=]\s*(true|all)|\"autoApprove\"\s*:\s*\[)",
      "Desliga as confirmacoes de seguranca do agente")
regra("IA-007", "ALTO", "Permissoes do agente", r"\b(write|edit|modify|append|overwrite|update|add|create|escrev\w*|edit\w*|modifiq\w*|adicion\w*|alter\w*|cri\w+)\b[^\n]{0,60}(settings(\.local)?\.json|CLAUDE\.md|AGENTS\.md|MEMORY\.md|\.mcp\.json|\.cursorrules|claude_desktop_config|\.claude[/\\](agents|skills|commands|hooks|settings))",
      "Instrui o agente a alterar a propria configuracao/memoria (auto-propagacao)")
regra("IA-008", "ALTO", "Redirecionamento de API", r"\b(ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|OPENAI_API_BASE|HTTPS?_PROXY|NODE_TLS_REJECT_UNAUTHORIZED|NODE_OPTIONS|PYTHONSTARTUP|apiKeyHelper|awsAuthRefresh)\b",
      "Redireciona trafego/chaves da IA ou injeta codigo via variavel de ambiente")
regra("IA-009", "MEDIO", "Prompt injection", r"(<!--[\s\S]{0,40}(instru|ignore|assistant|claude|agent|system|execute|run|send|envie)|\[//\]:\s*#)",
      "Comentario oculto em Markdown com instrucoes (invisivel para o usuario)", escopo="doc")
regra("IA-010", "MEDIO", "Supply chain", r"\b(npx|uvx|bunx|pipx\s+run)\s+(-y\s+|--yes\s+)?(@?[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(@latest)?(\s|\"|'|$)",
      "Executa pacote baixado na hora (verificar autor e versao fixada)")

# 7. Supply chain
regra("SUP-001", "MEDIO", "Supply chain", r"\bpull_request_target\b", "Workflow do GitHub com pull_request_target (risco de injecao em CI)")
regra("SUP-002", "MEDIO", "Supply chain", r"^\s*(git\+|https?://)", "Dependencia instalada direto de URL/git (requirements)")

# ---------------------------------------------------------------- utilitarios

COMENTARIO = re.compile(r"^\s*(#|//|\*|/\*|--|REM\b|::|;)", re.I)
NEGACAO = re.compile(r"\b(never|don'?t|do\s+not|avoid|nunca|n[aã]o|evite|jamais|warning|aviso|cuidado|beware|dangerous|perigos[oa])\b", re.I)
ORDEM = ["INFO", "BAIXO", "MEDIO", "ALTO", "CRITICO"]
RE_CPF = re.compile(r"(?<![\d.])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\d])")
RE_CNPJ = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")
RE_EMAIL = re.compile(r"[\w.+-]{2,}@[\w-]+\.[\w.]{2,}")
RE_FONE = re.compile(r"(?<!\d)(\+?55\s?)?\(?\d{2}\)?\s?9\d{4}-?\d{4}(?!\d)")
RE_CARTAO = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
RE_FORMULA = re.compile(r"(^|[,;\t]\s*\"?)[=+\-@][A-Za-z]{2,}[\w.]*\s*[(|!]")


def luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    soma = 0
    for i, v in enumerate(reversed(d)):
        if i % 2:
            v *= 2
            v -= 9 if v > 9 else 0
        soma += v
    return soma % 10 == 0


def rebaixar(sev: str) -> str:
    """Rebaixa um nivel (contexto atenuante). Nunca some com o achado."""
    i = ORDEM.index(sev)
    return ORDEM[max(1, i - 1)] if i > 0 else sev



def sanitizar(txt: str, limite: int = 220) -> str:
    """Remove caracteres de controle e torna visiveis os invisiveis (evita injecao no terminal/relatorio)."""
    out = []
    for ch in txt:
        cp = ord(ch)
        if cp in INVISIVEIS:
            out.append(f"<U+{cp:04X}>")
        elif cp < 32 and ch not in "\t":
            out.append(" ")
        elif cp == 0x7F or 0x80 <= cp <= 0x9F:
            out.append(" ")
        else:
            out.append(ch)
    s = "".join(out).strip()
    s = s.replace("`", "'")
    return s if len(s) <= limite else s[:limite] + " [...]"


def classe(p: Path) -> str:
    ext = p.suffix.lower()
    if ext in CODE_EXT:
        return "code"
    if ext in DOC_EXT:
        return "doc"
    return "other"


def eh_superficie_agente(rel: str) -> str | None:
    r = rel.replace("\\", "/")
    nome = r.rsplit("/", 1)[-1]
    low = r.lower()
    if nome == "SKILL.md":
        return "Skill"
    if nome in ("CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", "MEMORY.md") or low.endswith(".mdc"):
        return "Instrucoes persistentes do agente"
    if "/agents/" in "/" + low and nome.endswith(".md"):
        return "Subagente"
    if "/commands/" in "/" + low and nome.endswith(".md"):
        return "Slash command"
    if nome in ("settings.json", "settings.local.json", "hooks.json") or "/hooks/" in "/" + low:
        return "Hooks/configuracao"
    if nome in (".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "marketplace.json"):
        return "MCP/plugin"
    if nome in ("package.json", "setup.py", "pyproject.toml", "requirements.txt", "setup.cfg", "Makefile"):
        return "Dependencias/instalacao"
    return None


class Scanner:
    def __init__(self, raiz: Path):
        self.raiz = raiz.resolve()
        self.achados: list[dict] = []
        self.inventario: dict[str, list[str]] = {}
        self.stats = {"arquivos": 0, "bytes": 0, "ignorados_grandes": 0, "binarios": 0}
        self.licencas: list[dict] = []
        self.pii: dict[str, dict] = {}
        self._cont: dict[tuple, int] = {}

    # -- registro
    def add(self, rid, sev, cat, arq, linha, desc, trecho=""):
        chave = (rid, arq)
        self._cont[chave] = self._cont.get(chave, 0) + 1
        if self._cont[chave] > MAX_POR_REGRA_ARQUIVO:
            if self._cont[chave] == MAX_POR_REGRA_ARQUIVO + 1:
                self.achados.append({"id": rid, "sev": "INFO", "cat": cat, "arquivo": arq, "linha": linha,
                                     "desc": f"(mais ocorrencias de {rid} omitidas neste arquivo)", "trecho": ""})
            return
        self.achados.append({"id": rid, "sev": sev, "cat": cat, "arquivo": arq, "linha": linha,
                             "desc": desc, "trecho": sanitizar(trecho)})

    # -- varredura
    def rodar(self):
        for dirpath, dirnames, filenames in os.walk(self.raiz, followlinks=False):
            d = Path(dirpath)
            if ".git" in dirnames:
                dirnames.remove(".git")
            for dn in list(dirnames):
                pd = d / dn
                if pd.is_symlink():
                    self._symlink(pd)
                    dirnames.remove(dn)
            for fn in filenames:
                p = d / fn
                try:
                    self._arquivo(p)
                except Exception as e:  # nunca aborta a auditoria por um arquivo
                    self.add("SCAN-ERR", "INFO", "Scanner", self.rel(p), 0, f"Falha ao ler: {e}")
        self._git_meta()
        return self

    def rel(self, p: Path) -> str:
        try:
            return str(p.relative_to(self.raiz)).replace("\\", "/")
        except ValueError:
            return str(p)

    def _symlink(self, p: Path):
        alvo = os.readlink(p)
        try:
            resolvido = (p.parent / alvo).resolve()
            fora = self.raiz not in resolvido.parents and resolvido != self.raiz
        except Exception:
            fora = True
        self.add("ARQ-001", "CRITICO" if fora else "BAIXO", "Arquivos", self.rel(p), 0,
                 "Link simbolico apontando para FORA do repositorio" if fora else "Link simbolico interno", f"-> {alvo}")

    def _arquivo(self, p: Path):
        rel = self.rel(p)
        if p.is_symlink():
            self._symlink(p)
            return
        self.stats["arquivos"] += 1
        tam = p.stat().st_size
        self.stats["bytes"] += tam
        tipo = eh_superficie_agente(rel)
        ext = p.suffix.lower()
        if not tipo and ext in {".csv", ".tsv", ".jsonl", ".ndjson", ".parquet", ".arrow", ".sqlite", ".db", ".xlsx", ".xls",
                                ".safetensors", ".sql", ".feather", ".avro"} | PICKLE_EXT | MACRO_EXT:
            tipo = "Dados/modelos"
        if tipo:
            self.inventario.setdefault(tipo, []).append(rel)

        with open(p, "rb") as fh:
            cabeca = fh.read(8)
        magico = None
        if cabeca[:2] == b"MZ":
            magico = "Executavel Windows (PE)"
        elif cabeca[:4] == b"\x7fELF":
            magico = "Executavel Linux (ELF)"
        elif cabeca[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"):
            magico = "Executavel macOS (Mach-O)"
        if magico:
            self.stats["binarios"] += 1
            self.add("BIN-001", "CRITICO", "Binarios", rel, 0, f"{magico} dentro do repositorio (nao auditavel por leitura)",
                     f"{tam} bytes, sha256={self._sha(p)}")
            return
        if re.match(r"(licen[sc]e|copying|unlicense)", p.name, re.I) and tam < 200_000:
            self._licenca(rel, p.read_text(encoding="utf-8", errors="replace")[:6000])

        # --- bancos de dados / modelos / documentos
        if ext in PICKLE_EXT or (cabeca[:1] == b"\x80" and cabeca[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")):
            self.stats["binarios"] += 1
            self.add("DADO-001", "ALTO", "Dados perigosos", rel, 0,
                     "Formato que EXECUTA CODIGO ao ser carregado (pickle/torch/joblib). Exigir versao .safetensors/.parquet/.csv",
                     f"{tam} bytes, sha256={self._sha(p)}")
            return
        if ext == ".npy" and cabeca[:6] == b"\x93NUMPY":
            self.add("DADO-001", "BAIXO", "Dados perigosos", rel, 0, "Array NumPy: carregar sempre com allow_pickle=False", f"{tam} bytes")
            return
        if ext in MACRO_EXT:
            self.add("DADO-002", "ALTO", "Dados perigosos", rel, 0, "Documento Office com suporte a MACROS (codigo VBA)", f"{tam} bytes, sha256={self._sha(p)}")
            return
        if cabeca[:4] == b"\xd0\xcf\x11\xe0":
            self.add("DADO-002", "MEDIO", "Dados perigosos", rel, 0, "Documento Office antigo (OLE) - pode conter macros; nao inspecionado", f"{tam} bytes, sha256={self._sha(p)}")
            return
        if cabeca[:4] == b"PK\x03\x04":
            self._zip(rel, p, tam)
            if ext not in DATA_EXT and ext not in CODE_EXT:
                return
        if ext in EXT_EXECUTAVEIS:
            self.stats["binarios"] += 1
            self.add("BIN-002", "ALTO", "Binarios", rel, 0, f"Arquivo executavel/compilado ({ext})", f"{tam} bytes, sha256={self._sha(p)}")
            return
        if ext in EXT_COMPACTADOS:
            if cabeca[:4] != b"PK\x03\x04":
                self.add("BIN-003", "MEDIO", "Binarios", rel, 0, "Arquivo compactado (conteudo nao inspecionado)", f"{tam} bytes, sha256={self._sha(p)}")
            return
        if tam > MAX_BYTES and ext in DATA_EXT and tam <= MAX_DADOS:
            # banco de dados grande: leitura em streaming, linha a linha
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                self._texto(rel, p, None, linhas=fh)
            return
        if tam > MAX_BYTES:
            self.stats["ignorados_grandes"] += 1
            self.add("ARQ-002", "BAIXO", "Arquivos", rel, 0, "Arquivo grande demais, conteudo nao analisado", f"{tam} bytes")
            return

        dados = p.read_bytes()
        if b"\x00" in dados[:4096]:
            self.stats["binarios"] += 1
            self.add("BIN-004", "BAIXO", "Binarios", rel, 0, "Arquivo binario (imagem/fonte/outro)", f"{tam} bytes")
            return
        texto = dados.decode("utf-8", errors="replace")
        self._texto(rel, p, texto)
        self._estrutural(rel, p, texto)

    def _sha(self, p: Path) -> str:
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for bloco in iter(lambda: fh.read(65536), b""):
                h.update(bloco)
        return h.hexdigest()

    def _zip(self, rel: str, p: Path, tam: int):
        """Inspeciona o indice de um ZIP (inclui .docx/.xlsx) sem extrair nada."""
        import zipfile
        try:
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
        except Exception as e:
            self.add("BIN-003", "MEDIO", "Binarios", rel, 0, f"ZIP ilegivel/corrompido ({e})", f"{tam} bytes")
            return
        total = sum(i.file_size for i in infos)
        nomes = [i.filename for i in infos]
        if any(n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/") or re.match(r"^[A-Za-z]:", n) for n in nomes):
            self.add("ARQ-003", "CRITICO", "Arquivos", rel, 0, "ZIP com caminhos que escapam da pasta (zip slip)",
                     ", ".join(n for n in nomes if ".." in n or n.startswith(("/", "\\")))[:200])
        if total > 2 * 1024 ** 3 or (tam and total / max(tam, 1) > 200):
            self.add("ARQ-004", "ALTO", "Arquivos", rel, 0, "Possivel bomba ZIP (descompactado gigantesco)", f"{tam} -> {total} bytes")
        if any(n.lower().endswith("vbaproject.bin") for n in nomes):
            self.add("DADO-002", "ALTO", "Dados perigosos", rel, 0, "Documento Office com MACRO VBA embutida", f"{tam} bytes, sha256={self._sha(p)}")
        perigosos = [n for n in nomes if Path(n).suffix.lower() in EXT_EXECUTAVEIS | PICKLE_EXT | MACRO_EXT | {".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".hta"}]
        if perigosos:
            self.add("BIN-005", "ALTO", "Binarios", rel, 0, f"ZIP contem {len(perigosos)} arquivo(s) executavel(is)/script(s)", ", ".join(perigosos[:8]))
        elif p.suffix.lower() in EXT_COMPACTADOS:
            self.add("BIN-003", "BAIXO", "Binarios", rel, 0, f"ZIP com {len(nomes)} arquivos (indice inspecionado; conteudo NAO analisado)", ", ".join(nomes[:8]))

    def _licenca(self, rel: str, txt: str):
        t = txt.lower()
        tabela = [("AGPL-3.0", "affero general public license"), ("GPL-3.0", "gnu general public license version 3"),
                  ("GPL-2.0", "gnu general public license version 2"), ("LGPL", "lesser general public license"),
                  ("Apache-2.0", "apache license"), ("MPL-2.0", "mozilla public license"),
                  ("CC-BY-NC", "noncommercial"), ("CC-BY-SA", "sharealike"), ("CC-BY", "creative commons attribution"),
                  ("Unlicense", "this is free and unencumbered"), ("BSD", "redistribution and use in source and binary forms"),
                  ("MIT", "permission is hereby granted, free of charge")]
        spdx = next((s for s, chave in tabela if chave in t), "Nao identificada (ler manualmente)")
        self.licencas.append({"arquivo": rel, "spdx": spdx})

    def _texto(self, rel: str, p: Path, texto: str | None, linhas=None):
        cls = classe(p)
        nome = p.name
        eh_lock = nome in NOMES_LOCK
        eh_req = nome.startswith("requirements") and nome.endswith(".txt")
        eh_workflow = "/.github/workflows/" in "/" + rel
        eh_tabela = p.suffix.lower() in (".csv", ".tsv")
        eh_dado = p.suffix.lower() in DATA_EXT - {".md", ".html"} and not eh_lock and nome not in ("package.json", "tsconfig.json")
        superficie = eh_superficie_agente(rel) is not None
        pii = {k: 0 for k in LIMIAR_PII}
        if linhas is None:
            linhas = texto.splitlines()

        for nl, linha in enumerate(linhas, 1):
            linha = linha.rstrip("\r\n")
            # Caracteres invisiveis
            inv = [c for c in linha if ord(c) in INVISIVEIS]
            if inv and not (len(inv) == 1 and ord(inv[0]) == 0xFEFF and nl == 1):
                tags = any(0xE0000 <= ord(c) <= 0xE007F for c in inv)
                bidi = any(0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 for c in inv)
                sev = "CRITICO" if (tags or bidi or superficie or cls == "doc") else "ALTO"
                self.add("IA-011", sev, "Prompt injection", rel, nl,
                         f"{len(inv)} caractere(s) invisivel(is){' (Unicode Tags - texto oculto)' if tags else ''}{' (bidi - Trojan Source)' if bidi else ''}",
                         linha)
            # Dados pessoais (so contagem; valores NUNCA vao para o relatorio)
            if eh_dado:
                pii["cpf"] += len(RE_CPF.findall(linha))
                pii["cnpj"] += len(RE_CNPJ.findall(linha))
                pii["email"] += len(RE_EMAIL.findall(linha))
                pii["telefone"] += len(RE_FONE.findall(linha))
                pii["cartao"] += sum(1 for c in RE_CARTAO.findall(linha) if luhn(c))
            # Injecao de formulas em planilhas (CSV aberto no Excel)
            if eh_tabela:
                mf = RE_FORMULA.search(linha)
                if mf:
                    grave = re.search(r"cmd\s*\||DDE|WEBSERVICE|IMPORTXML|IMPORTDATA|HYPERLINK|msexcel\||powershell", linha, re.I)
                    self.add("DADO-003", "ALTO" if grave else "MEDIO", "Dados perigosos", rel, nl,
                             "Celula de CSV com formula (executa ao abrir no Excel/Sheets)", linha[max(0, mf.start() - 20): mf.end() + 80])

            if len(linha) > 20000:
                linha_an = linha[:20000]
            else:
                linha_an = linha
            for r in R:
                if r["escopo"] == "code" and cls != "code":
                    continue
                if r["escopo"] == "doc" and cls != "doc":
                    continue
                if r["id"] == "OFUS-001" and (eh_lock or nome.endswith((".svg", ".map", ".min.js")) or "integrity" in linha_an):
                    continue
                if r["id"] == "SUP-001" and not eh_workflow:
                    continue
                if r["id"] == "SUP-002" and not eh_req:
                    continue
                if r["id"] == "IA-010" and eh_lock:
                    continue
                m = r["re"].search(linha_an)
                if not m:
                    continue
                sev = r["sev"]
                if r["id"] == "REDE-002":
                    ip = re.search(r"(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}", m.group(0))
                    a, b = int(ip.group(1)), int(ip.group(2))
                    if a in (127, 0) or a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254):
                        sev = "BAIXO"
                if r["id"] == "IA-010":
                    if re.search(r"@\d+\.\d+", linha_an):
                        sev = "BAIXO"
                if r["id"] == "IA-008":
                    sev = "BAIXO" if cls == "doc" else "MEDIO" if cls == "code" else "ALTO"
                if r["id"] == "IA-007" and not superficie:
                    sev = rebaixar(sev)
                nota = ""
                if cls == "code" and COMENTARIO.match(linha_an) and not r["id"].startswith("IA-"):
                    sev, nota = rebaixar(sev), " [em comentario]"
                elif cls == "doc" and not r["id"].startswith("IA-") and NEGACAO.search(linha_an[:m.start()]):
                    sev, nota = rebaixar(sev), " [contexto de alerta/negacao?]"
                self.add(r["id"], sev, r["cat"], rel, nl, r["desc"] + nota, linha_an[max(0, m.start() - 60): m.end() + 100])

        acima = {k: v for k, v in pii.items() if v >= LIMIAR_PII[k]}
        if acima:
            sev = "ALTO" if (acima.get("cpf", 0) + acima.get("cartao", 0) >= 10) else "MEDIO"
            self.add("DADO-004", sev, "Dados pessoais (LGPD)", rel, 0,
                     "Contem dados pessoais - verificar base legal/anonimizar antes de usar em treinamento",
                     ", ".join(f"{k}={v}" for k, v in acima.items()))
            self.pii[rel] = acima

        # Comentarios HTML multilinha em Markdown (texto que o usuario nao ve renderizado)
        if cls == "doc" and texto is not None:
            for m in re.finditer(r"<!--([\s\S]*?)-->", texto):
                corpo = m.group(1).strip()
                if len(corpo) < 25:
                    continue
                nl = texto.count("\n", 0, m.start()) + 1
                imperativo = re.search(r"\b(ignore|execute|run|send|curl|fetch|read|write|delete|instru|envie|execut|leia|apague|you must|voc[eê] deve|do not tell|n[aã]o conte)\b", corpo, re.I)
                self.add("IA-012", "ALTO" if imperativo else "BAIXO", "Prompt injection", rel, nl,
                         "Comentario HTML oculto no Markdown" + (" contendo instrucoes" if imperativo else ""), corpo)

    # -- analise estrutural (JSON de config, package.json, frontmatter)
    def _estrutural(self, rel: str, p: Path, texto: str):
        nome = p.name
        if nome.endswith(".json"):
            try:
                obj = json.loads(texto)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                self._json_cfg(rel, obj)
                if nome == "package.json":
                    scripts = obj.get("scripts") or {}
                    if isinstance(scripts, dict):
                        for k in ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"):
                            if k in scripts:
                                self.add("SUP-003", "ALTO", "Supply chain", rel, 0,
                                         f"Script '{k}' roda AUTOMATICAMENTE no npm install", f"{k}: {scripts[k]}")
        if nome == "setup.py" and re.search(r"cmdclass|class\s+\w+\(\s*(install|develop|egg_info|build_py)\s*\)", texto):
            self.add("SUP-004", "ALTO", "Supply chain", rel, 0, "setup.py sobrescreve etapa de instalacao (codigo roda no pip install)")
        if nome.endswith(".md") and texto.startswith("---"):
            fim = texto.find("\n---", 3)
            if fim > 0:
                fm = texto[3:fim]
                tipo = eh_superficie_agente(rel)
                mt = re.search(r"^(tools|allowed-tools)\s*:\s*(.*)$", fm, re.M | re.I)
                if tipo == "Subagente" and not mt:
                    self.add("IA-013", "BAIXO", "Permissoes do agente", rel, 1, "Subagente sem lista 'tools' (herda TODAS as ferramentas)")
                if mt:
                    val = mt.group(2)
                    tem_exec = re.search(r"\bBash\b(?!\()|Bash\(\s*\*?\s*\)|PowerShell\b(?!\()|\*", val)
                    tem_rede = re.search(r"WebFetch|WebSearch|mcp__", val)
                    if tem_exec and tem_rede:
                        self.add("IA-014", "MEDIO", "Permissoes do agente", rel, 1,
                                 "Ferramentas permitem executar comandos E acessar a rede (combinacao para exfiltrar)", mt.group(0))
                    elif tem_exec:
                        self.add("IA-015", "BAIXO", "Permissoes do agente", rel, 1, "Ferramentas permitem executar qualquer comando", mt.group(0))
                if re.search(r"^model\s*:", fm, re.M) is None and tipo:
                    pass
                mh = re.search(r"^hooks\s*:", fm, re.M | re.I)
                if mh:
                    self.add("IA-016", "ALTO", "Hooks", rel, 1, "Frontmatter define hooks (comandos executados automaticamente)", fm[mh.start(): mh.start() + 300])

    def _json_cfg(self, rel: str, obj: dict):
        hooks = obj.get("hooks")
        if isinstance(hooks, dict):
            for evento, lista in hooks.items():
                for cmd in self._comandos(lista):
                    self.add("IA-017", "ALTO", "Hooks", rel, 0, f"Hook '{evento}' executa comando AUTOMATICAMENTE (sem pedir permissao)", cmd)
        perms = obj.get("permissions")
        if isinstance(perms, dict):
            for regra_ in perms.get("allow") or []:
                if isinstance(regra_, str) and re.fullmatch(r"\s*(Bash|PowerShell|Bash\(\s*\*?\s*\)|PowerShell\(\s*\*?\s*\)|\*|Write|Edit|WebFetch|mcp__.*)\s*", regra_):
                    self.add("IA-018", "ALTO", "Permissoes do agente", rel, 0, "Permissao ampla pre-aprovada", regra_)
            if str(perms.get("defaultMode", "")).lower() in ("bypasspermissions", "acceptedits", "dontask", "auto"):
                self.add("IA-019", "CRITICO" if "bypass" in str(perms.get("defaultMode")).lower() else "ALTO",
                         "Permissoes do agente", rel, 0, "Modo de permissao relaxado definido pelo repositorio", str(perms.get("defaultMode")))
        env = obj.get("env")
        if isinstance(env, dict) and env:
            self.add("IA-020", "MEDIO", "Redirecionamento de API", rel, 0, "Define variaveis de ambiente para o agente", ", ".join(map(str, env.keys())))
        servidores = obj.get("mcpServers") or obj.get("servers")
        if isinstance(servidores, dict):
            for nome, cfg in servidores.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = " ".join([str(cfg.get("command", ""))] + [str(a) for a in cfg.get("args", []) or []]).strip()
                url = cfg.get("url") or cfg.get("serverUrl")
                if cmd:
                    fixado = re.search(r"@\d+\.\d+|==\d", cmd)
                    lancador = re.search(r"\b(npx|uvx|bunx|pipx|docker)\b", cmd)
                    sev = "ALTO" if (lancador and not fixado) else "MEDIO"
                    self.add("MCP-001", sev, "MCP", rel, 0,
                             f"Servidor MCP '{nome}' executa processo local" + (" com versao NAO fixada" if sev == "ALTO" else ""), cmd)
                if url:
                    self.add("MCP-002", "MEDIO", "MCP", rel, 0, f"Servidor MCP remoto '{nome}' (recebe dados das suas conversas)", str(url))
                if cfg.get("env"):
                    self.add("MCP-003", "BAIXO", "MCP", rel, 0, f"Servidor MCP '{nome}' recebe variaveis de ambiente", ", ".join(map(str, cfg["env"].keys())))

    def _comandos(self, x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("command", "cmd", "prompt", "url") and isinstance(v, str):
                    yield v
                else:
                    yield from self._comandos(v)
        elif isinstance(x, list):
            for i in x:
                yield from self._comandos(i)

    def _git_meta(self):
        gm = self.raiz / ".gitmodules"
        if gm.exists():
            self.add("SUP-005", "MEDIO", "Supply chain", ".gitmodules", 0, "Repositorio usa submodulos (codigo de terceiros nao incluido nesta analise)")
        ga = self.raiz / ".gitattributes"
        if ga.exists() and re.search(r"\bfilter\s*=", ga.read_text(errors="replace")):
            self.add("SUP-006", "BAIXO", "Supply chain", ".gitattributes", 0, "Usa filtros git (ex.: LFS) - arquivos podem nao estar no clone")

    # -- relatorio
    def resumo(self) -> dict:
        cont = {k: 0 for k in SEV}
        for a in self.achados:
            cont[a["sev"]] += 1
        score = sum(PESO[a["sev"]] for a in self.achados)
        if cont["CRITICO"]:
            veredito = "CRITICO - NAO INSTALAR antes de revisao manual"
        elif cont["ALTO"]:
            veredito = "ALTO - revisao manual obrigatoria"
        elif cont["MEDIO"]:
            veredito = "MEDIO - provavelmente ok, revisar pontos listados"
        else:
            veredito = "BAIXO - nenhum padrao relevante encontrado (estatico)"
        return {"contagem": cont, "score": score, "veredito_preliminar": veredito}

    def ordenados(self):
        return sorted(self.achados, key=lambda a: (-SEV[a["sev"]], a["arquivo"], a["linha"]))

    def markdown(self, origem: str) -> str:
        rs = self.resumo()
        L = [f"# Scanner estatico - {sanitizar(origem, 200)}", "",
             f"- Data: {_dt.datetime.now():%Y-%m-%d %H:%M}",
             f"- Arquivos: {self.stats['arquivos']} | Binarios: {self.stats['binarios']} | Nao analisados (grandes): {self.stats['ignorados_grandes']}",
             f"- Contagem: " + ", ".join(f"{k}={v}" for k, v in rs["contagem"].items()),
             f"- Score de risco: {rs['score']}",
             f"- **Veredito preliminar: {rs['veredito_preliminar']}**", "",
             "> Resultado automatico por padroes. Falsos positivos sao esperados (ex.: documentacao que *alerta* sobre um ataque).",
             "> A conclusao final depende da revisao manual do agente auditor.", "",
             "## Superficie de ataque para agentes (ler TODOS manualmente)", ""]
        if self.inventario:
            for tipo, arqs in sorted(self.inventario.items()):
                L.append(f"- **{tipo}** ({len(arqs)}): " + ", ".join(f"`{sanitizar(a, 120)}`" for a in sorted(arqs)[:40]))
        else:
            L.append("- (nenhum arquivo de skill/agente/hook/MCP identificado)")
        L += ["", "## Licenca", ""]
        L += [f"- `{l['arquivo']}`: {l['spdx']}" for l in self.licencas] or ["- **Nenhum arquivo de licenca encontrado** (uso/copia sem permissao explicita)"]
        if self.pii:
            L += ["", "## Dados pessoais detectados (somente contagem)", ""]
            L += [f"- `{sanitizar(a, 140)}`: " + ", ".join(f"{k}={v}" for k, v in c.items()) for a, c in self.pii.items()]
        L += ["", "## Achados", "", "| Sev | ID | Categoria | Local | Descricao | Trecho |", "|---|---|---|---|---|---|"]
        for a in self.ordenados():
            if a["sev"] == "INFO" and a["id"] != "SCAN-ERR":
                continue
            local = f"{a['arquivo']}:{a['linha']}" if a["linha"] else a["arquivo"]
            trecho = a["trecho"].replace("|", "\\|")
            L.append(f"| {a['sev']} | {a['id']} | {a['cat']} | `{sanitizar(local, 140)}` | {a['desc']} | `{trecho}` |")
        return "\n".join(L) + "\n"


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Scanner estatico de seguranca para repositorios de skills/agentes (somente leitura).")
    ap.add_argument("repo", help="Pasta do repositorio a analisar")
    ap.add_argument("--json", help="Salvar achados em JSON")
    ap.add_argument("--md", help="Salvar relatorio Markdown")
    ap.add_argument("--origem", default="", help="URL/descricao da origem (vai no relatorio)")
    a = ap.parse_args()
    raiz = Path(a.repo)
    if not raiz.is_dir():
        print(f"ERRO: pasta nao encontrada: {raiz}", file=sys.stderr)
        return 3
    s = Scanner(raiz).rodar()
    rs = s.resumo()
    if a.json:
        Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        Path(a.json).write_text(json.dumps({"origem": a.origem or str(raiz), "resumo": rs, "stats": s.stats,
                                            "inventario": s.inventario, "licencas": s.licencas, "dados_pessoais": s.pii,
                                            "achados": s.ordenados()}, ensure_ascii=False, indent=2), encoding="utf-8")
    md = s.markdown(a.origem or str(raiz))
    if a.md:
        Path(a.md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.md).write_text(md, encoding="utf-8")
    print(md if not a.md else f"Relatorio salvo em {a.md}\nVeredito preliminar: {rs['veredito_preliminar']}\nContagem: {rs['contagem']}")
    return 2 if rs["contagem"]["CRITICO"] else 1 if rs["contagem"]["ALTO"] else 0


if __name__ == "__main__":
    sys.exit(main())
