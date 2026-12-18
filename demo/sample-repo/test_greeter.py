import unittest

from greeter import greet, greet_formal


class TestGreeter(unittest.TestCase):
    def test_greet(self):
        self.assertEqual(greet("Ada"), "Hello, Ada!")

    def test_greet_strips(self):
        self.assertEqual(greet("  Bo  "), "Hello, Bo!")

    def test_greet_empty_raises(self):
        with self.assertRaises(ValueError):
            greet("")

    def test_formal(self):
        self.assertEqual(greet_formal("Ada", "Dr"), "Good day, Dr. Ada!")


if __name__ == "__main__":
    unittest.main()
