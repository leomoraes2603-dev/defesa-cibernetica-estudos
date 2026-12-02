"""Utilitario defensivo de monitoramento de integridade de arquivos (FIM) via SHA-256."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def calcular_sha256(arquivo: Path, bloco: int = 65536) -> str:
    """Calcula o digest SHA-256 de um arquivo lendo em blocos."""
    hasher = hashlib.sha256()
    with arquivo.open("rb") as handle:
        while pedaco := handle.read(bloco):
            hasher.update(pedaco)
    return hasher.hexdigest()


def coletar_hashes(diretorio: Path, ignorar: set[Path] | None = None) -> dict[str, str]:
    """Percorre um diretorio recursivamente e mapeia caminhos relativos para SHA-256."""
    raiz = diretorio.resolve()
    caminhos_ignorados = {p.resolve() for p in (ignorar or set())}
    resultados: list[tuple[str, str]] = []

    for item in raiz.rglob("*"):
        if not item.is_file() or item.resolve() in caminhos_ignorados:
            continue
        relativo = item.relative_to(raiz).as_posix()
        resultados.append((relativo, calcular_sha256(item)))

    resultados.sort(key=lambda par: par[0])
    return dict(resultados)


def gerar_baseline(diretorio: Path, saida_json: Path) -> dict[str, str]:
    """Gera e grava o arquivo JSON de linha de base de hashes SHA-256."""
    hashes = coletar_hashes(diretorio, ignorar={saida_json})
    saida_json.parent.mkdir(parents=True, exist_ok=True)
    saida_json.write_text(
        json.dumps(hashes, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return hashes


def verificar_integridade(diretorio: Path, baseline_json: Path) -> dict[str, list[str]]:
    """Compara o estado atual do diretorio com o baseline JSON salvo."""
    esperado: dict[str, str] = json.loads(baseline_json.read_text(encoding="utf-8"))
    atual = coletar_hashes(diretorio, ignorar={baseline_json})

    modificados = sorted(k for k in esperado if k in atual and esperado[k] != atual[k])
    removidos = sorted(k for k in esperado if k not in atual)
    adicionados = sorted(k for k in atual if k not in esperado)

    return {
        "modificados": modificados,
        "removidos": removidos,
        "adicionados": adicionados,
    }


def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Monitoramento defensivo de integridade de arquivos e backups (SHA-256).",
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_base = sub.add_parser("baseline", help="Gera baseline SHA-256 de um diretorio.")
    p_base.add_argument("diretorio", type=Path, help="Diretorio alvo a monitorar.")
    p_base.add_argument("--saida", type=Path, required=True, help="Caminho do JSON de baseline.")

    p_ver = sub.add_parser("verificar", help="Verifica alteracoes em relacao ao baseline.")
    p_ver.add_argument("diretorio", type=Path, help="Diretorio alvo a auditar.")
    p_ver.add_argument("--baseline", type=Path, required=True, help="Caminho do JSON de baseline.")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _construir_parser().parse_args(argv)
    diretorio: Path = args.diretorio

    if not diretorio.is_dir():
        print(f"Erro: diretorio nao encontrado: {diretorio}", file=sys.stderr)
        return 1

    if args.comando == "baseline":
        hashes = gerar_baseline(diretorio, args.saida)
        print(f"Baseline gerada com {len(hashes)} arquivo(s) em: {args.saida}")
        return 0

    if not args.baseline.is_file():
        print(f"Erro: arquivo de baseline nao encontrado: {args.baseline}", file=sys.stderr)
        return 1

    resultado = verificar_integridade(diretorio, args.baseline)
    print(json.dumps(resultado, indent=2, ensure_ascii=False))
    houve_alteracao = any(resultado.values())
    return 2 if houve_alteracao else 0


if __name__ == "__main__":
    raise SystemExit(main())
