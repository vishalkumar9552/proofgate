"""Sample billing module used for the ProofGate live Best Save PR demo."""


def apply_discount(price: float, percent: float) -> float:
    if price < 0:
        raise ValueError("Price must be non-negative")
    if percent < 0 or percent > 100:
        raise ValueError("Discount percent must be between 0 and 100")
    return round(price * (1.0 - percent / 100.0), 2)
