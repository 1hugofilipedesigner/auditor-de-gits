#!/usr/bin/env python3
"""
clonar_seguro.py - Baixa um repositorio git para QUARENTENA sem executar nada.

Protecoes:
  - clone raso (--depth 1), sem submodulos, sem hooks/templates locais
  - Git LFS desligado (nenhum filtro smudge roda)
  - symlinks NAO sao criados (viram arquivos de texto)
  - protocolos file:// e ext:: bloqueados
  - quarentena FORA da pasta do projeto: o Claude Code nao carrega CLAUDE.md,
    skills ou settings do repositorio suspeito automaticamente

Uso:
  python -I clonar_seguro.py <url_https> [--ref branch_ou_tag] [--destino PASTA]
Imprime o caminho da pasta clonada e o commit exato analisado.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

QUARENTENA_PADRAO = Path.home() / "auditor-quarentena"


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--ref", help="branch ou tag especifica")
    ap.add_argument("--destino", default=str(QUARENTENA_PADRAO))
    ap.add_argument("--com-lfs", action="store_true",
                    help="baixa tambem arquivos grandes (Git LFS) - necessario para bancos de dados/modelos. So download, nada e executado.")
    a = ap.parse_args()

    url = a.url.strip()
    m = re.fullmatch(r"https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|huggingface\.co)/((?:datasets/|spaces/)?[\w.-]+)/([\w.-]+?)(\.git)?/?", url)
    if m and m.group(1) != "huggingface.co" and "/" in m.group(2):
        m = None
    if not m:
        m2 = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)/(tree|blob)/([^/]+)", url)
        if m2:
            print(f"Dica: URL de subpasta. Use: https://github.com/{m2.group(1)}/{m2.group(2)} --ref {m2.group(4)}", file=sys.stderr)
        print("ERRO: aceito apenas URLs https de github.com, gitlab.com, bitbucket.org ou codeberg.org (formato https://host/dono/repo).", file=sys.stderr)
        return 2
    if a.ref and not re.fullmatch(r"[\w./-]{1,100}", a.ref) or (a.ref or "").startswith("-"):
        print("ERRO: ref invalida", file=sys.stderr)
        return 2

    dono, repo = m.group(2).replace("/", "-"), m.group(3)
    base = Path(a.destino)
    base.mkdir(parents=True, exist_ok=True)
    alvo = base / f"{m.group(1).split('.')[0]}__{dono}__{repo}"
    if alvo.exists():
        shutil.rmtree(alvo, onerror=lambda f, p, e: (os.chmod(p, 0o700), f(p)))

    env = dict(os.environ)
    env.update({"GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_ASKPASS": "", "SSH_ASKPASS": ""})
    cfg = ["-c", "core.symlinks=false", "-c", "core.fsmonitor=false", "-c", "core.longpaths=true",
           "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
           "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
           "-c", "submodule.recurse=false", "-c", "core.hooksPath=" + str(base / ".sem-hooks"),
           "-c", "advice.detachedHead=false"]
    cmd = ["git", *cfg, "clone", "--depth", "1", "--no-recurse-submodules", "--template=", "--single-branch"]
    if a.ref:
        cmd += ["--branch", a.ref]
    cmd += ["--", url, str(alvo)]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        print("ERRO no clone:\n" + r.stderr[-2000:], file=sys.stderr)
        return 1
    if a.com_lfs:
        # git-lfs e uma ferramenta local confiavel; apenas baixa os arquivos grandes (nenhum codigo do repo roda)
        lfs = subprocess.run(["git", "-C", str(alvo), "-c", "core.hooksPath=" + str(base / ".sem-hooks"),
                              "lfs", "pull"], env={**env, "GIT_LFS_SKIP_SMUDGE": "0"}, capture_output=True, text=True, timeout=3600)
        if lfs.returncode != 0:
            print("AVISO: git lfs pull falhou (git-lfs instalado?). Arquivos grandes ficaram como ponteiros:\n" + lfs.stderr[-800:], file=sys.stderr)
    commit = subprocess.run(["git", "-C", str(alvo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    print(f"PASTA={alvo}")
    print(f"COMMIT={commit}")
    print(f"ORIGEM={url}" + (f" (ref {a.ref})" if a.ref else ""))
    print("Nada foi executado. Analise somente por leitura.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
