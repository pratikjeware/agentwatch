"""Stock levels."""


class Stock:
    """Items on hand, by SKU."""

    def __init__(self) -> None:
        """Start with no items."""
        self.items: dict[str, int] = {}

    def add(self, sku: str, count: int) -> None:
        """Receive ``count`` items of ``sku``."""
        self.items[sku] = self.items.get(sku, 0) + count

    def remove(self, sku: str, count: int) -> None:
        """Ship ``count`` items of ``sku``."""
        self.items[sku] = self.items.get(sku, 0) - count

    def total(self) -> int:
        """Items on hand over all SKUs."""
        return sum(self.items.values())
