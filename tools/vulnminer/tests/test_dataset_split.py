import unittest

from src.semma.sample import generate_samples
from src.semma.split import split_dataset


class DatasetSplitTests(unittest.TestCase):
    def test_groups_and_normalized_hashes_do_not_cross_partitions(self):
        train, validation, test = split_dataset(generate_samples())
        partitions = [train, validation, test]
        for column in ["group_id", "content_hash"]:
            values = [set(partition[column]) for partition in partitions]
            self.assertFalse(values[0] & values[1])
            self.assertFalse(values[0] & values[2])
            self.assertFalse(values[1] & values[2])


if __name__ == "__main__":
    unittest.main()
