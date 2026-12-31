import unittest
from demo_app.pricing import apply_discount


class TestPricing(unittest.TestCase):
    def test_apply_discount_standard(self):
        self.assertEqual(apply_discount(200.0, 20.0), 160.0)

    def test_apply_discount_fifteen_percent(self):
        self.assertEqual(apply_discount(100.0, 15.0), 85.0)

    def test_apply_discount_negative_price(self):
        with self.assertRaises(ValueError):
            apply_discount(-10.0, 20.0)


if __name__ == "__main__":
    unittest.main()
