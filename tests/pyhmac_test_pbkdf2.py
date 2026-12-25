#!/usr/bin/env python3
#
# Tests for the PBKDF2 functions.
#
# Copyright (C) 2011-2026, Joachim Metz <joachim.metz@gmail.com>
#
# Refer to AUTHORS for acknowledgements.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import hashlib
import unittest

import pyhmac


class PBKDF2FunctionsTests(unittest.TestCase):
    """Tests the PBKDF2 functions."""

    def test_calculate_pbkdf2(self):
        """Tests the calculate_pbkdf2 functions."""
        for algorithm in ("sha1", "sha224", "sha256", "sha512"):
            calculate_pbkdf2 = getattr(pyhmac, f"{algorithm}_calculate_pbkdf2")

            for password, salt, number_of_iterations, output_size in (
                (b"password", b"salt", 1, 1),
                (b"pass\0word", b"sa\0lt", 3, 200),
                (b"", b"", 2, 16),
            ):
                expected_output = hashlib.pbkdf2_hmac(
                    algorithm, password, salt, number_of_iterations, output_size
                )
                output = calculate_pbkdf2(
                    password, salt, number_of_iterations, output_size
                )
                self.assertEqual(output, expected_output)

            with self.assertRaises(TypeError):
                calculate_pbkdf2("password", b"salt", 1, 16)

            with self.assertRaises(TypeError):
                calculate_pbkdf2(b"password", None, 1, 16)

            for number_of_iterations in (-1, 0, 1 << 32):
                with self.assertRaises((ArithmeticError, ValueError)):
                    calculate_pbkdf2(b"password", b"salt", number_of_iterations, 16)

            for output_size in (-1, 0):
                with self.assertRaises(ValueError):
                    calculate_pbkdf2(b"password", b"salt", 1, output_size)


if __name__ == "__main__":
    unittest.main(verbosity=2)
