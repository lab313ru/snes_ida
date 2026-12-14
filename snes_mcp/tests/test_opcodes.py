"""Offline regression checks for all processor opcodes."""
import unittest

from snes_mcp.opcodes import annotate, describe, lookup


class OpcodeTests(unittest.TestCase):
    def test_all_encodings(self):
        for m in (False, True):
            for x in (False, True):
                rows = lookup(list(range(256)), m, x)["opcodes"]
                self.assertEqual(len(rows), 256)
                for opcode, row in enumerate(rows):
                    self.assertEqual(int(row["opcode"], 16), opcode)
                    self.assertIn(row["size"], range(1, 5))
                    self.assertTrue(row["operation"])
                    self.assertTrue(row["addressing"])
                    self.assertEqual(len(set(row["flags_read"])), len(row["flags_read"]))

    def test_accumulator_and_status(self):
        dec, xba = lookup(["$3A", "0xeb"])["opcodes"]
        self.assertEqual(dec["addressing"], "accumulator")
        self.assertEqual(dec["registers_written"], ["A"])
        self.assertEqual(xba["registers_read"], ["A", "B"])
        for row in (dec, xba):
            self.assertEqual(row["size"], 1)
            self.assertEqual(row["flags_modified"], ["N", "Z"])
        self.assertEqual(describe(0x89)["flags_modified"], ["Z"])
        self.assertEqual(describe(0x2C)["flags_modified"], ["N", "V", "Z"])
        self.assertEqual(describe(0xC2, operand=0x30)["flags_modified"], ["M", "X"])
        self.assertNotIn("A", describe(0xCE)["registers_written"])

    def test_widths_and_banks(self):
        self.assertEqual(describe(0xA9)["size_by_flag"], {"M=1": 2, "M=0": 3})
        self.assertEqual(describe(0xA9, True, False)["size"], 2)
        self.assertEqual(describe(0xA2, True, False)["size"], 3)
        self.assertEqual(describe(0x3A, False)["width_bits"], 16)
        self.assertNotIn("DBR", describe(0xF4)["registers_read"])
        self.assertEqual(describe(0xB1)["registers_read"], ["D", "DBR", "Y"])
        self.assertIn("PBR", describe(0xFC)["registers_read"])
        self.assertIn("DBR", describe(0x54)["registers_written"])
        row = dict(bytes="A9 11", size=2, m=False, x=False)
        annotate({"instructions": [row]})
        self.assertEqual((row["size"], row["expected_size"]), (2, 3))

    def test_invalid_requests(self):
        for bad in (True, -1, 256, "XYZ", [], [0] * 257, ["EB", "100"]):
            with self.assertRaises(ValueError):
                lookup(bad)


if __name__ == "__main__":
    unittest.main()
