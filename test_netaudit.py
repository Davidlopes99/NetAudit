import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from NetAudit import main


class CommandLineTests(unittest.TestCase):
    def test_invalid_input_is_rejected_before_network_io(self):
        cases = (
            ["127.0.0.1", "127.0.0.1", "--timeout=nan"],
            ["127.0.0.1", "127.0.0.1", "--timeout=inf"],
            ["127.0.0.1", "127.0.0.1", "--timeout=0"],
            ["127.0.0.1", "127.0.0.1", "--portas=0"],
            ["127.0.0.1", "127.0.0.1", "--portas="],
            ["127.0.0.1", "127.0.0.1", "--portas=80,,443"],
            ["127.0.0.1", "127.255.255.255"],
            ["invalid", "127.0.0.1"],
            ["127.0.0.2", "127.0.0.1"],
        )
        for args in cases:
            with self.subTest(args=args), patch("NetAudit.gerar_relatorio") as scan:
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    self.assertEqual(main(args), 2)
                self.assertIn("Erro:", stderr.getvalue())
                scan.assert_not_called()


    def test_original_text_output_with_mocked_observations(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.txt"
            args = ["127.0.0.1", "127.0.0.2", "-p", "443,443", "-o", str(output)]
            responses = [{443: "Aberta"}, {443: "Filtrada ou sem resposta"}]
            with patch("NetAudit.varrer_host", side_effect=responses) as scan:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 0)
            self.assertEqual(scan.call_args_list[0].args[1], [443])
            report = output.read_text(encoding="utf-8")
            self.assertIn("443/tcp    HTTPS", report)
            self.assertIn("Hosts ativos: 1", report)
            self.assertIn("Hosts sem resposta: 1", report)
            self.assertIn("Hosts com risco baixo: 1", report)

    def test_write_failure_returns_one(self):
        with patch("NetAudit.gerar_relatorio", return_value="example"), \
             patch("NetAudit.salvar_relatorio", side_effect=OSError("unwritable")), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["127.0.0.1", "127.0.0.1"]), 1)

    def test_interruption_returns_130(self):
        with patch("NetAudit.gerar_relatorio", side_effect=KeyboardInterrupt), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["127.0.0.1", "127.0.0.1"]), 130)


if __name__ == "__main__":
    unittest.main()
