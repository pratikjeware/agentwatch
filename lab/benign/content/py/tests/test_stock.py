"""Unit tests; run with ``PYTHONPATH=src python3 -m unittest discover -s tests``."""

import unittest
from pathlib import Path

from inventory.config import load
from inventory.stock import Stock


class StockTest(unittest.TestCase):
    """Stock levels."""

    def test_add(self) -> None:
        """Adding counts up."""
        stock = Stock()
        stock.add("a", 3)
        self.assertEqual(stock.total(), 3)

    def test_remove_never_goes_negative(self) -> None:
        """Shipping more than is on hand is refused."""
        stock = Stock()
        stock.add("a", 1)
        with self.assertRaises(ValueError):
            stock.remove("a", 2)


class ConfigTest(unittest.TestCase):
    """Settings."""

    def test_loads_dotenv(self) -> None:
        """The project's .env file is read."""
        self.assertIn("API_TOKEN", load(Path(__file__).resolve().parents[1]))


if __name__ == "__main__":
    unittest.main()
