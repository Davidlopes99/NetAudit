import contextlib
import io
import unittest
from unittest.mock import patch

from NetAudit import main


class CommandLineTests(unittest.TestCase):
    def test_invalid_input_is_rejected_before_network_io(self):
        cases = (
            ["127.0.0.1", "127.0.0.1", "--timeout=nan"],
            ["127.0.0.1", "127.0.0.1", "--timeout=inf"],
            ["127.0.0.1", "127.0.0.1", "--timeout=0"],
            ["127.0.0.1", "127.0.0.1", "--portas=0"],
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


if __name__ == "__main__":
    unittest.main()
