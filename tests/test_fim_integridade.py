"""Testes automatizados para o verificador defensivo de integridade (FIM)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ_PROJETO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ_PROJETO / "scripts"))

import fim_integridade  # noqa: E402


class TestFimIntegridade(unittest.TestCase):
    """Valida geracao de baseline SHA-256, verificacao limpa e deteccao de desvios."""

    def test_baseline_e_verificacao_sem_alteracoes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "dados"
            pasta.mkdir()
            (pasta / "doc1.txt").write_text("conteudo original", encoding="utf-8")
            (pasta / "sub").mkdir()
            (pasta / "sub" / "doc2.txt").write_text("backup integro", encoding="utf-8")

            baseline = pasta / "baseline_interno.json"
            hashes = fim_integridade.gerar_baseline(pasta, baseline)

            self.assertEqual(sorted(hashes.keys()), ["doc1.txt", "sub/doc2.txt"])
            resultado = fim_integridade.verificar_integridade(pasta, baseline)
            self.assertEqual(
                resultado,
                {"modificados": [], "removidos": [], "adicionados": []},
            )

    def test_detecta_modificacao_remocao_e_adicao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "dados"
            pasta.mkdir()
            (pasta / "a.txt").write_text("v1", encoding="utf-8")
            (pasta / "b.txt").write_text("v1", encoding="utf-8")
            baseline = Path(tmp) / "baseline.json"

            fim_integridade.gerar_baseline(pasta, baseline)

            (pasta / "a.txt").write_text("alterado", encoding="utf-8")
            (pasta / "b.txt").unlink()
            (pasta / "c.txt").write_text("novo", encoding="utf-8")

            resultado = fim_integridade.verificar_integridade(pasta, baseline)
            self.assertEqual(resultado["modificados"], ["a.txt"])
            self.assertEqual(resultado["removidos"], ["b.txt"])
            self.assertEqual(resultado["adicionados"], ["c.txt"])

    def test_cli_codigos_de_retorno(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "dados"
            pasta.mkdir()
            (pasta / "config.txt").write_text("seguro", encoding="utf-8")
            baseline = Path(tmp) / "baseline.json"

            code_base = fim_integridade.main(["baseline", str(pasta), "--saida", str(baseline)])
            self.assertEqual(code_base, 0)

            code_ok = fim_integridade.main(["verificar", str(pasta), "--baseline", str(baseline)])
            self.assertEqual(code_ok, 0)

            (pasta / "config.txt").write_text("modificado", encoding="utf-8")
            code_diff = fim_integridade.main(["verificar", str(pasta), "--baseline", str(baseline)])
            self.assertEqual(code_diff, 2)

            dados = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertIn("config.txt", dados)


if __name__ == "__main__":
    unittest.main()
