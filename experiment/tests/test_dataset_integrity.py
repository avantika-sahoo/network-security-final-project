"""Verify the integrity of the final research dataset."""

import unittest

from scripts.verify_dataset import verify_dataset


class TestDatasetIntegrity(unittest.TestCase):

    def test_dataset_integrity(self):
        verify_dataset()


if __name__ == "__main__":
    unittest.main()
