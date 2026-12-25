/*
 * Library SHA-512 context type testing program
 *
 * Copyright (C) 2011-2026, Joachim Metz <joachim.metz@gmail.com>
 *
 * Refer to AUTHORS for acknowledgements.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#if !defined( LIBHMAC_DEPRECATED )
#define LIBHMAC_DEPRECATED
#endif

#include <common.h>
#include <memory.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "hmac_test_libcerror.h"
#include "hmac_test_libhmac.h"
#include "hmac_test_macros.h"
#include "hmac_test_memory.h"
#include "hmac_test_unused.h"

#include "../libhmac/libhmac_definitions.h"

typedef struct hmac_test_sha512_test_vector hmac_test_sha512_test_vector_t;

struct hmac_test_sha512_test_vector
{
	/* The description
	 */
	const char *description;

	/* The key
	 */
	uint8_t key[ 144 ];

	/* The key size
	 */
	size_t key_size;

	/* The data
	 */
	uint8_t data[ 164 ];

	/* The data size
	 */
	size_t data_size;

	/* The expected hmac
	 */
	uint8_t hmac[ LIBHMAC_SHA512_HASH_SIZE ];

	/* The hmac size
	 */
	size_t hmac_size;
};

typedef struct hmac_test_sha512_pbkdf2_test_vector hmac_test_sha512_pbkdf2_test_vector_t;

struct hmac_test_sha512_pbkdf2_test_vector
{
	/* The description
	 */
	const char *description;

	/* The password
	 */
	const char *password;

	/* The password size
	 */
	size_t password_size;

	/* The salt
	 */
	const char *salt;

	/* The salt size
	 */
	size_t salt_size;

	/* The number of iterations
	 */
	uint32_t number_of_iterations;

	/* The expected output data
	 */
	uint8_t output_data[ 129 ];

	/* The output data size
	 */
	size_t output_data_size;
};

/* Tests the libhmac_sha512_calculate function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_calculate(
     void )
{
	uint8_t data[ 208 ];
	uint8_t hash[ LIBHMAC_SHA512_HASH_SIZE ];

	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Initialize test
	 */
	if( memory_set(
	     data,
	     0,
	     208 ) == NULL )
	{
		goto on_error;
	}

	/* Test regular cases
	 */
	result = libhmac_sha512_calculate(
	          data,
	          208,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_calculate with malloc failing in libhmac_sha512_context_initialize
	 */
	hmac_test_malloc_attempts_before_fail = 0;

	result = libhmac_sha512_calculate(
	          data,
	          208,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	if( hmac_test_malloc_attempts_before_fail != -1 )
	{
		hmac_test_malloc_attempts_before_fail = -1;
	}
	else
	{
		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test libhmac_sha512_calculate with libhmac_sha512_context_update failing
	 */
	result = libhmac_sha512_calculate(
	          NULL,
	          208,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test libhmac_sha512_calculate with libhmac_sha512_context_finalize failing
	 */
	result = libhmac_sha512_calculate(
	          data,
	          208,
	          NULL,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_calculate_hmac function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_calculate_hmac(
     void )
{
	uint8_t hmac[ LIBHMAC_SHA512_HASH_SIZE ];
	uint8_t long_key[ 131 ];

	hmac_test_sha512_test_vector_t test_vectors[ 7 ] = {
		/* RFC 4231 test vectors
		 */
		{ "RFC 4231 test vector 1",
                  { 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
		    0x0b, 0x0b, 0x0b, 0x0b }, 20,
		  { 'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e' }, 8,
		  { 0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d, 0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
		    0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78, 0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
		    0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02, 0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
		    0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70, 0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54 }, 64 },
		{ "RFC 4231 test vector 2",
                  { 'J', 'e', 'f', 'e' }, 4,
                  { 'w', 'h', 'a', 't', ' ', 'd', 'o', ' ', 'y', 'a', ' ', 'w', 'a', 'n', 't', ' ',
		    'f', 'o', 'r', ' ', 'n', 'o', 't', 'h', 'i', 'n', 'g', '?' }, 28,
		  { 0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2, 0xe3, 0x95, 0xfb, 0xe7, 0x3b, 0x56, 0xe0, 0xa3,
		    0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6, 0x10, 0x27, 0x0c, 0xd7, 0xea, 0x25, 0x05, 0x54,
		    0x97, 0x58, 0xbf, 0x75, 0xc0, 0x5a, 0x99, 0x4a, 0x6d, 0x03, 0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd,
		    0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b, 0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37 }, 64 },
		{ "RFC 4231 test vector 3",
                  { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		    0xaa, 0xaa, 0xaa, 0xaa }, 20,
                  { 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		    0xdd, 0xdd }, 50,
		  { 0xfa, 0x73, 0xb0, 0x08, 0x9d, 0x56, 0xa2, 0x84, 0xef, 0xb0, 0xf0, 0x75, 0x6c, 0x89, 0x0b, 0xe9,
		    0xb1, 0xb5, 0xdb, 0xdd, 0x8e, 0xe8, 0x1a, 0x36, 0x55, 0xf8, 0x3e, 0x33, 0xb2, 0x27, 0x9d, 0x39,
		    0xbf, 0x3e, 0x84, 0x82, 0x79, 0xa7, 0x22, 0xc8, 0x06, 0xb4, 0x85, 0xa4, 0x7e, 0x67, 0xc8, 0x07,
		    0xb9, 0x46, 0xa3, 0x37, 0xbe, 0xe8, 0x94, 0x26, 0x74, 0x27, 0x88, 0x59, 0xe1, 0x32, 0x92, 0xfb }, 64 },
		{ "RFC 4231 test vector 4",
		  { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19 }, 25,
                  { 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		    0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		    0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		    0xcd, 0xcd }, 50,
		  { 0xb0, 0xba, 0x46, 0x56, 0x37, 0x45, 0x8c, 0x69, 0x90, 0xe5, 0xa8, 0xc5, 0xf6, 0x1d, 0x4a, 0xf7,
		    0xe5, 0x76, 0xd9, 0x7f, 0xf9, 0x4b, 0x87, 0x2d, 0xe7, 0x6f, 0x80, 0x50, 0x36, 0x1e, 0xe3, 0xdb,
		    0xa9, 0x1c, 0xa5, 0xc1, 0x1a, 0xa2, 0x5e, 0xb4, 0xd6, 0x79, 0x27, 0x5c, 0xc5, 0x78, 0x80, 0x63,
		    0xa5, 0xf1, 0x97, 0x41, 0x12, 0x0c, 0x4f, 0x2d, 0xe2, 0xad, 0xeb, 0xeb, 0x10, 0xa2, 0x98, 0xdd }, 64 },
		{ "RFC 4231 test vector 5",
                  { 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c,
		    0x0c, 0x0c, 0x0c, 0x0c }, 20,
		  { 'T', 'e', 's', 't', ' ', 'W', 'i', 't', 'h', ' ', 'T', 'r', 'u', 'n', 'c', 'a',
		    't', 'i', 'o', 'n' }, 20,
		  { 0x41, 0x5f, 0xad, 0x62, 0x71, 0x58, 0x0a, 0x53, 0x1d, 0x41, 0x79, 0xbc, 0x89, 0x1d, 0x87, 0xa6 }, 16 },
		{ "RFC 4231 test vector 6",
                  { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		    0xaa, 0xaa, 0xaa }, 131,
		  { 'T', 'e', 's', 't', ' ', 'U', 's', 'i', 'n', 'g', ' ', 'L', 'a', 'r', 'g', 'e',
		    'r', ' ', 'T', 'h', 'a', 'n', ' ', 'B', 'l', 'o', 'c', 'k', '-', 'S', 'i', 'z',
		    'e', ' ', 'K', 'e', 'y', ' ', '-', ' ', 'H', 'a', 's', 'h', ' ', 'K', 'e', 'y',
		    ' ', 'F', 'i', 'r', 's', 't' }, 54,
		  { 0x80, 0xb2, 0x42, 0x63, 0xc7, 0xc1, 0xa3, 0xeb, 0xb7, 0x14, 0x93, 0xc1, 0xdd, 0x7b, 0xe8, 0xb4,
		    0x9b, 0x46, 0xd1, 0xf4, 0x1b, 0x4a, 0xee, 0xc1, 0x12, 0x1b, 0x01, 0x37, 0x83, 0xf8, 0xf3, 0x52,
		    0x6b, 0x56, 0xd0, 0x37, 0xe0, 0x5f, 0x25, 0x98, 0xbd, 0x0f, 0xd2, 0x21, 0x5d, 0x6a, 0x1e, 0x52,
		    0x95, 0xe6, 0x4f, 0x73, 0xf6, 0x3f, 0x0a, 0xec, 0x8b, 0x91, 0x5a, 0x98, 0x5d, 0x78, 0x65, 0x98 }, 64 },
		{ "RFC 4231 test vector 7",
                  { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		    0xaa, 0xaa, 0xaa }, 131,
		  { 'T', 'h', 'i', 's', ' ', 'i', 's', ' ', 'a', ' ', 't', 'e', 's', 't', ' ', 'u',
		    's', 'i', 'n', 'g', ' ', 'a', ' ', 'l', 'a', 'r', 'g', 'e', 'r', ' ', 't', 'h',
		    'a', 'n', ' ', 'b', 'l', 'o', 'c', 'k', '-', 's', 'i', 'z', 'e', ' ', 'k', 'e',
		    'y', ' ', 'a', 'n', 'd', ' ', 'a', ' ', 'l', 'a', 'r', 'g', 'e', 'r', ' ', 't',
		    'h', 'a', 'n', ' ', 'b', 'l', 'o', 'c', 'k', '-', 's', 'i', 'z', 'e', ' ', 'd',
		    'a', 't', 'a', '.', ' ', 'T', 'h', 'e', ' ', 'k', 'e', 'y', ' ', 'n', 'e', 'e',
		    'd', 's', ' ', 't', 'o', ' ', 'b', 'e', ' ', 'h', 'a', 's', 'h', 'e', 'd', ' ',
		    'b', 'e', 'f', 'o', 'r', 'e', ' ', 'b', 'e', 'i', 'n', 'g', ' ', 'u', 's', 'e',
		    'd', ' ', 'b', 'y', ' ', 't', 'h', 'e', ' ', 'H', 'M', 'A', 'C', ' ', 'a', 'l',
		    'g', 'o', 'r', 'i', 't', 'h', 'm', '.' }, 152,
		  { 0xe3, 0x7b, 0x6a, 0x77, 0x5d, 0xc8, 0x7d, 0xba, 0xa4, 0xdf, 0xa9, 0xf9, 0x6e, 0x5e, 0x3f, 0xfd,
		    0xde, 0xbd, 0x71, 0xf8, 0x86, 0x72, 0x89, 0x86, 0x5d, 0xf5, 0xa3, 0x2d, 0x20, 0xcd, 0xc9, 0x44,
		    0xb6, 0x02, 0x2c, 0xac, 0x3c, 0x49, 0x82, 0xb1, 0x0d, 0x5e, 0xeb, 0x55, 0xc3, 0xe4, 0xde, 0x15,
		    0x13, 0x46, 0x76, 0xfb, 0x6d, 0xe0, 0x44, 0x60, 0x65, 0xc9, 0x74, 0x40, 0xfa, 0x8c, 0x6a, 0x58 }, 64 },
	};

	libcerror_error_t *error                  = NULL;
	int result                                = 0;
	int test_number                           = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
#if defined( HAVE_LIBCRYPTO )
	int number_of_long_key_malloc_fail_tests  = 2;
	int number_of_short_key_malloc_fail_tests = 4;
	int number_of_short_key_memcpy_fail_tests = 1;
	int number_of_short_key_memset_fail_tests = 3;
#else
	int number_of_long_key_malloc_fail_tests  = 6;
	int number_of_short_key_malloc_fail_tests = 5;
	int number_of_short_key_memcpy_fail_tests = 10;
	int number_of_short_key_memset_fail_tests = 26;
#endif
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Initialize test
	 */
	if( memory_set(
	     long_key,
	     0xaa,
	     131 ) == NULL )
	{
		goto on_error;
	}

	/* Test regular cases
	 */
	for( test_number = 0;
	     test_number < 7;
	     test_number++ )
	{
		result = libhmac_sha512_calculate_hmac(
		          test_vectors[ test_number ].key,
		          test_vectors[ test_number ].key_size,
		          test_vectors[ test_number ].data,
		          test_vectors[ test_number ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		HMAC_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = memory_compare(
		          hmac,
		          test_vectors[ test_number ].hmac,
		          test_vectors[ test_number ].hmac_size );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 0 );
	}
	/* Test error cases
	 */
	result = libhmac_sha512_calculate_hmac(
	          NULL,
	          test_vectors[ 0 ].key_size,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_calculate_hmac(
	          test_vectors[ 0 ].key,
	          (size_t) SSIZE_MAX + 1,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_calculate_hmac(
	          test_vectors[ 0 ].key,
	          test_vectors[ 0 ].key_size,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          0,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_calculate_hmac(
	          test_vectors[ 0 ].key,
	          test_vectors[ 0 ].key_size,
	          NULL,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_calculate_hmac(
	          test_vectors[ 0 ].key,
	          test_vectors[ 0 ].key_size,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          NULL,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_calculate_hmac with key size <= block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_hmac with key size <= block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_memcpy_fail_tests;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memcpy_attempts_before_fail != -1 )
		{
			hmac_test_memcpy_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_hmac with key size <= block size and memset failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_memset_fail_tests;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_hmac with key size > block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_long_key_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          long_key,
		          131,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#if !defined( HAVE_LIBCRYPTO )

	/* Test libhmac_sha512_calculate_hmac with key size > block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < 8;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          long_key,
		          131,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memcpy_attempts_before_fail != -1 )
		{
			hmac_test_memcpy_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_hmac with key size > block size and memset failing
	 */
	for( test_number = 0;
	     test_number < 12;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_hmac(
		          long_key,
		          131,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* !defined( HAVE_LIBCRYPTO ) */

#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_calculate_pbkdf2 function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_calculate_pbkdf2(
     void )
{
	uint8_t output_data[ 130 ];
	uint8_t password[ 8 ] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
	uint8_t salt[ 4 ]     = { 's', 'a', 'l', 't' };

	/* The expected output is calculated with Python hashlib
	 */
	hmac_test_sha512_pbkdf2_test_vector_t test_vectors[ 11 ] = {
		{ "RFC 6070 test vector 3 input",
		  "password", 8,
		  "salt", 4,
		  4096,
		  { 0xd1, 0x97, 0xb1, 0xb3, 0x3d, 0xb0, 0x14, 0x3e, 0x01, 0x8b, 0x12, 0xf3, 0xd1, 0xd1, 0x47, 0x9e,
		    0x6c, 0xde, 0xbd, 0xcc, 0x97, 0xc5, 0xc0, 0xf8, 0x7f, 0x69, 0x02, 0xe0, 0x72, 0xf4, 0x57, 0xb5,
		    0x14, 0x3f, 0x30, 0x60, 0x26, 0x41, 0xb3, 0xd5, 0x5c, 0xd3, 0x35, 0x98, 0x8c, 0xb3, 0x6b, 0x84,
		    0x37, 0x60, 0x60, 0xec, 0xd5, 0x32, 0xe0, 0x39, 0xb7, 0x42, 0xa2, 0x39, 0x43, 0x4a, 0xf2, 0xd5 }, 64 },
		{ "RFC 6070 test vector 5 input",
		  "passwordPASSWORDpassword", 24,
		  "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36,
		  4096,
		  { 0x8c, 0x05, 0x11, 0xf4, 0xc6, 0xe5, 0x97, 0xc6, 0xac, 0x63, 0x15, 0xd8, 0xf0, 0x36, 0x2e, 0x22,
		    0x5f, 0x3c, 0x50, 0x14, 0x95, 0xba, 0x23, 0xb8, 0x68 }, 25 },
		{ "empty password",
		  "", 0,
		  "salt", 4,
		  2,
		  { 0xcc, 0x5e, 0xac, 0xbb, 0x05, 0x7f, 0x2a, 0x59, 0x82, 0xfc, 0xe6, 0x7b, 0xf7, 0x0f, 0x79, 0xfc,
		    0xcf, 0x4a, 0xdf, 0x28, 0x5f, 0x5c, 0xba, 0xe1, 0xa5, 0xa1, 0xc5, 0xdf, 0x01, 0x2a, 0x63, 0x0a,
		    0x5c, 0xd0, 0x35, 0xda, 0x88, 0x80, 0x3f, 0x2a, 0x8b, 0x7a, 0xd7, 0xd3, 0x11, 0x80, 0x25, 0xe9,
		    0xd8, 0x48, 0x28, 0x0b, 0x73, 0x3c, 0x39, 0xc5, 0x7a, 0x76, 0xd3, 0xfa, 0x89, 0x5f, 0x24, 0x4c }, 64 },
		{ "empty salt",
		  "password", 8,
		  "", 0,
		  2,
		  { 0x52, 0xb0, 0x5e, 0x3b, 0x51, 0x89, 0x3d, 0x18, 0x48, 0x88, 0x08, 0xec, 0xe2, 0xa6, 0xb8, 0xbd,
		    0x4e, 0xfc, 0xd0, 0x0e, 0x48, 0xdb, 0x98, 0x2b, 0x03, 0xe5, 0x22, 0x4d, 0x87, 0x2a, 0xa5, 0x23,
		    0x1f, 0x3e, 0x77, 0x84, 0xe0, 0x86, 0x01, 0xc8, 0x0f, 0x90, 0xce, 0x44, 0x09, 0x9f, 0x5b, 0xe4,
		    0x7c, 0xfa, 0xc9, 0xa1, 0x40, 0xb7, 0x78, 0xb9, 0x89, 0xff, 0x57, 0x46, 0xb0, 0x9d, 0x97, 0xab }, 64 },
		{ "empty password and salt",
		  "", 0,
		  "", 0,
		  1,
		  { 0x6d, 0x2e, 0xcb, 0xbb, 0xfb, 0x2e, 0x6d, 0xcd, 0x70, 0x56, 0xfa, 0xf9, 0xaf, 0x6a, 0xa0, 0x6e,
		    0xae, 0x59, 0x43, 0x91, 0xdb, 0x98, 0x32, 0x79, 0xa6, 0xbf, 0x27, 0xe0, 0xeb, 0x22, 0x86, 0x14,
		    0x3a, 0xb0, 0xc9, 0x96, 0xf3, 0x3c, 0xa4, 0xb6, 0x67, 0xe9, 0x45, 0x82, 0x9e, 0xa6, 0x93, 0x34,
		    0x0f, 0x28, 0x31, 0x79, 0x73, 0x24, 0xe5, 0xf3, 0x1d, 0xf1, 0x8e, 0xd1, 0x71, 0xd1, 0x8c, 0x97 }, 64 },
		{ "password of block size",
		  "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp"
		  "pppppppppppppppppppppppppppppppppppppppppppppppppppppppp", 128,
		  "salt", 4,
		  2,
		  { 0xf6, 0xda, 0x08, 0xf6, 0xef, 0xfa, 0x8c, 0x30, 0x28, 0x53, 0x20, 0x4f, 0x39, 0x14, 0xae, 0x44,
		    0xb3, 0x14, 0xd5, 0xbe, 0x76, 0x46, 0xaa, 0xca, 0xf0, 0x3c, 0xdb, 0x3e, 0x72, 0x99, 0xbc, 0x6d,
		    0x2c, 0x7f, 0xaa, 0xc4, 0x5f, 0x24, 0xf6, 0x9b, 0xb7, 0x7c, 0x6d, 0x13, 0xcd, 0x7a, 0x5a, 0x6c,
		    0x5f, 0x3b, 0xb2, 0x43, 0x15, 0x53, 0x84, 0x80, 0xad, 0x37, 0x05, 0x21, 0x28, 0xb4, 0x2e, 0xee }, 64 },
		{ "password larger than block size",
		  "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp"
		  "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", 129,
		  "salt", 4,
		  2,
		  { 0xaf, 0x15, 0x4c, 0x6c, 0x75, 0x7c, 0xa8, 0xca, 0x61, 0x3a, 0xef, 0xd7, 0x50, 0x24, 0x85, 0xfd,
		    0x3b, 0x79, 0xeb, 0x3b, 0xe3, 0x82, 0x69, 0x7b, 0x12, 0x30, 0x8b, 0x7a, 0x6b, 0x79, 0xa0, 0x8d,
		    0x0d, 0x6e, 0xd2, 0x8d, 0x7c, 0x5f, 0x45, 0xc9, 0x2f, 0xaf, 0xe4, 0x4f, 0x13, 0x55, 0x5c, 0x45,
		    0x75, 0x85, 0xf3, 0x22, 0x47, 0xac, 0xe9, 0x41, 0x72, 0xff, 0xef, 0xa8, 0xa8, 0xcc, 0xfd, 0xda }, 64 },
		{ "salt larger than block size",
		  "password", 8,
		  "ssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss"
		  "sssssssssssssssssssssssssssssssssssssssssssssssssssssssss", 129,
		  2,
		  { 0xc0, 0x09, 0x80, 0x39, 0xc5, 0x44, 0x59, 0xe5, 0x0e, 0xf8, 0x59, 0xe4, 0x3a, 0x55, 0x85, 0x5d,
		    0xd1, 0x0e, 0x51, 0xde, 0x18, 0x5e, 0xc5, 0x0c, 0xc3, 0x26, 0xa5, 0x7a, 0xa9, 0x5f, 0x00, 0x9d,
		    0x0d, 0xf5, 0x93, 0xbf, 0xb1, 0x97, 0xdd, 0xbe, 0x5c, 0x63, 0x77, 0x7d, 0x0c, 0x07, 0x5a, 0xa8,
		    0x91, 0xe2, 0x18, 0x49, 0xec, 0x7c, 0x44, 0x0a, 0x4d, 0xfe, 0xb9, 0xda, 0xda, 0x71, 0x8e, 0x20 }, 64 },
		{ "output of 1 byte",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0xb6 }, 1 },
		{ "output of 2 blocks",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0xb6, 0xb0, 0x7c, 0xb2, 0xce, 0xbf, 0x4a, 0xd8, 0x44, 0x68, 0x39, 0x1a, 0x54, 0x38, 0x24, 0xfc,
		    0xcf, 0xfe, 0x0e, 0x07, 0x69, 0xdb, 0xe6, 0xbd, 0xdf, 0x10, 0xa6, 0x56, 0x73, 0xc4, 0xb6, 0x48,
		    0xe6, 0x12, 0xd4, 0x49, 0x18, 0xf9, 0xce, 0x9a, 0x19, 0xa1, 0x29, 0x4c, 0xf5, 0x14, 0x06, 0x28,
		    0x08, 0x4b, 0xa9, 0x94, 0xc3, 0xb2, 0x1a, 0x4e, 0xf4, 0x74, 0x12, 0x20, 0xb8, 0x11, 0xc6, 0x33,
		    0xcf, 0xc0, 0x64, 0x1f, 0xcc, 0xbc, 0xc4, 0x16, 0x4f, 0x1b, 0xbf, 0xcb, 0x1f, 0x33, 0xf5, 0x95,
		    0xae, 0x9a, 0xa4, 0xa3, 0x3d, 0xdc, 0xce, 0x57, 0x01, 0x57, 0x77, 0x59, 0x80, 0x36, 0x2c, 0x0e,
		    0xe2, 0x8a, 0xa3, 0x40, 0xc8, 0x42, 0xa3, 0xae, 0x84, 0x71, 0x01, 0x67, 0xae, 0xa2, 0xf9, 0xba,
		    0x34, 0x83, 0x3c, 0xbf, 0x66, 0xa8, 0x92, 0x2e, 0x5f, 0x16, 0x5d, 0x88, 0x68, 0x68, 0xfd, 0x3f }, 128 },
		{ "output of 2 blocks and 1 byte",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0xb6, 0xb0, 0x7c, 0xb2, 0xce, 0xbf, 0x4a, 0xd8, 0x44, 0x68, 0x39, 0x1a, 0x54, 0x38, 0x24, 0xfc,
		    0xcf, 0xfe, 0x0e, 0x07, 0x69, 0xdb, 0xe6, 0xbd, 0xdf, 0x10, 0xa6, 0x56, 0x73, 0xc4, 0xb6, 0x48,
		    0xe6, 0x12, 0xd4, 0x49, 0x18, 0xf9, 0xce, 0x9a, 0x19, 0xa1, 0x29, 0x4c, 0xf5, 0x14, 0x06, 0x28,
		    0x08, 0x4b, 0xa9, 0x94, 0xc3, 0xb2, 0x1a, 0x4e, 0xf4, 0x74, 0x12, 0x20, 0xb8, 0x11, 0xc6, 0x33,
		    0xcf, 0xc0, 0x64, 0x1f, 0xcc, 0xbc, 0xc4, 0x16, 0x4f, 0x1b, 0xbf, 0xcb, 0x1f, 0x33, 0xf5, 0x95,
		    0xae, 0x9a, 0xa4, 0xa3, 0x3d, 0xdc, 0xce, 0x57, 0x01, 0x57, 0x77, 0x59, 0x80, 0x36, 0x2c, 0x0e,
		    0xe2, 0x8a, 0xa3, 0x40, 0xc8, 0x42, 0xa3, 0xae, 0x84, 0x71, 0x01, 0x67, 0xae, 0xa2, 0xf9, 0xba,
		    0x34, 0x83, 0x3c, 0xbf, 0x66, 0xa8, 0x92, 0x2e, 0x5f, 0x16, 0x5d, 0x88, 0x68, 0x68, 0xfd, 0x3f,
		    0xd4 }, 129 },
	};

	libcerror_error_t *error  = NULL;
	size_t output_data_size   = 0;
	int result                = 0;
	int test_number           = 0;

#if ( SIZEOF_SIZE_T > 4 )
	int number_of_error_tests = 9;
#else
	int number_of_error_tests = 8;
#endif
#if defined( HAVE_HMAC_TEST_MEMORY )
	uint8_t long_password[ 129 ];

#if defined( HAVE_LIBCRYPTO )
	int number_of_malloc_fail_tests = 2;
#else
	int number_of_malloc_fail_tests = 3;
#endif
	if( memory_set(
	     long_password,
	     'p',
	     129 ) == NULL )
	{
		goto on_error;
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test regular cases
	 */
	for( test_number = 0;
	     test_number < 11;
	     test_number++ )
	{
		output_data[ test_vectors[ test_number ].output_data_size ] = 0xa5;

		result = libhmac_sha512_calculate_pbkdf2(
		          (uint8_t *) test_vectors[ test_number ].password,
		          test_vectors[ test_number ].password_size,
		          (uint8_t *) test_vectors[ test_number ].salt,
		          test_vectors[ test_number ].salt_size,
		          test_vectors[ test_number ].number_of_iterations,
		          output_data,
		          test_vectors[ test_number ].output_data_size,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		HMAC_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = memory_compare(
		          output_data,
		          test_vectors[ test_number ].output_data,
		          test_vectors[ test_number ].output_data_size );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 0 );

		HMAC_TEST_ASSERT_EQUAL_UINT8(
		 "output_data[ output_data_size ]",
		 output_data[ test_vectors[ test_number ].output_data_size ],
		 0xa5 );
	}
	/* Test error cases, with one invalid argument each
	 */
	for( test_number = 0;
	     test_number < number_of_error_tests;
	     test_number++ )
	{
		output_data_size = LIBHMAC_SHA512_HASH_SIZE;

		if( test_number == 6 )
		{
			output_data_size = 0;
		}
		else if( test_number == 7 )
		{
			output_data_size = (size_t) SSIZE_MAX + 1;
		}
		else if( test_number == 8 )
		{
			/* More than 2^32 - 1 blocks
			 */
			output_data_size = ( (size_t) UINT32_MAX * LIBHMAC_SHA512_HASH_SIZE ) + 1;
		}
		result = libhmac_sha512_calculate_pbkdf2(
		          ( test_number == 0 ) ? NULL : password,
		          ( test_number == 1 ) ? (size_t) SSIZE_MAX + 1 : 8,
		          ( test_number == 2 ) ? NULL : salt,
		          ( test_number == 3 ) ? (size_t) SSIZE_MAX + 1 : 4,
		          ( test_number == 4 ) ? 0 : 1,
		          ( test_number == 5 ) ? NULL : output_data,
		          output_data_size,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_calculate_pbkdf2 with password size <= block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_pbkdf2 with password size > block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < 1;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_pbkdf2(
		          long_password,
		          129,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#if !defined( HAVE_LIBCRYPTO )

	/* Test libhmac_sha512_calculate_pbkdf2 with password size <= block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < 18;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memcpy_attempts_before_fail != -1 )
		{
			hmac_test_memcpy_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* Test libhmac_sha512_calculate_pbkdf2 with password size <= block size and memset failing
	 */
	for( test_number = 0;
	     test_number < 17;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* !defined( HAVE_LIBCRYPTO ) */

#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_initialize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_initialize(
     void )
{
	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	int result                        = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int number_of_malloc_fail_tests   = 1;
	int number_of_memset_fail_tests   = 1;
	int test_number                   = 0;
#endif

	/* Test error cases
	 */
	result = libhmac_sha512_initialize(
	          NULL,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	context = (libhmac_sha512_context_t *) 0x12345678UL;

	result = libhmac_sha512_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	context = NULL;

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* 1 fail in memory_allocate
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_initialize with malloc failing
		 */
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_initialize(
		          &context,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha512_free(
				 &context,
				 NULL );
			}
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NULL(
			 "context",
			 context );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* 1 fail in memory_set
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_initialize with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_initialize(
		          &context,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha512_free(
				 &context,
				 NULL );
			}
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NULL(
			 "context",
			 context );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test a valid initialize and free
	 */
	result = libhmac_sha512_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( context != NULL )
	{
		libhmac_sha512_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_free function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libhmac_sha512_free(
	          NULL,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_update function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_update(
     void )
{
	uint8_t data[ 128 ];

	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	size_t maximum_size               = 0;
	int result                        = 0;

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )
	int number_of_memcpy_fail_tests   = 1;
	int number_of_memset_fail_tests   = 1;
	int test_number                   = 0;
#endif

	maximum_size = (size_t) SSIZE_MAX;

	/* Initialize test
	 */
	result = libhmac_sha512_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Initialize data
	 */
	if( memory_set(
	     data,
	     0,
	     128 ) == NULL )
	{
		goto on_error;
	}

	/* Test regular cases
	 */
	result = libhmac_sha512_update(
	          context,
	          data,
	          128,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_update(
	          context,
	          data,
	          0,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libhmac_sha512_update(
	          NULL,
	          data,
	          128,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_update(
	          context,
	          NULL,
	          128,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	if( maximum_size > 0 )
	{
		result = libhmac_sha512_update(
		          context,
		          data,
		          maximum_size + 1,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )

	/* 1 fail in memory_copy
	 */
	for( test_number = 0;
	     test_number < number_of_memcpy_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_update with memcpy failing
		 */
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha512_update(
		          context,
		          data,
		          128,
		          &error );

		if( hmac_test_memcpy_attempts_before_fail != -1 )
		{
			hmac_test_memcpy_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* 1 fail in memory_set
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_update with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_update(
		          context,
		          data,
		          128,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO ) */

	/* Clean up
	 */
	result = libhmac_sha512_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( context != NULL )
	{
		libhmac_sha512_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_finalize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_finalize(
     void )
{
	uint8_t data[ 128 ];
	uint8_t hash[ LIBHMAC_SHA512_HASH_SIZE ];

	uint8_t expected_hash[ LIBHMAC_SHA512_HASH_SIZE ] = {
		0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
		0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
		0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
		0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
		0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
		0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
		0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
		0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f };

	libcerror_error_t *error        = NULL;
	libhmac_sha512_context_t *context  = NULL;
	size_t maximum_size             = 0;
	int result                      = 0;

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )
	int number_of_memset_fail_tests = 2;
	int test_number                 = 0;
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )
	maximum_size = (size_t) SSIZE_MAX;
#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )
	maximum_size = (size_t) UINT_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif

	/* Initialize test
	 */
	result = libhmac_sha512_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases: SHA-512 of "abc"
	 */
	data[ 0 ] = (uint8_t) 'a';
	data[ 1 ] = (uint8_t) 'b';
	data[ 2 ] = (uint8_t) 'c';

	result = libhmac_sha512_update(
	          context,
	          data,
	          3,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Check the SHA-512 value of "abc"
	 */
	result = memory_compare(
	          hash,
	          expected_hash,
	          LIBHMAC_SHA512_HASH_SIZE );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = libhmac_sha512_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libhmac_sha512_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_finalize(
	          NULL,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libhmac_sha512_finalize(
	          context,
	          NULL,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	if( maximum_size > 0 )
	{
		result = libhmac_sha512_finalize(
		          context,
		          hash,
		          maximum_size + 1,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	result = libhmac_sha512_finalize(
	          context,
	          hash,
	          63,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )

	/* 2 fails in memory_set
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_finalize with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_finalize(
		          context,
		          hash,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO ) */

	/* Clean up
	 */
	result = libhmac_sha512_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( context != NULL )
	{
		libhmac_sha512_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* The main program
 */
#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
int wmain(
     int argc HMAC_TEST_ATTRIBUTE_UNUSED,
     wchar_t * const argv[] HMAC_TEST_ATTRIBUTE_UNUSED )
#else
int main(
     int argc HMAC_TEST_ATTRIBUTE_UNUSED,
     char * const argv[] HMAC_TEST_ATTRIBUTE_UNUSED )
#endif
{
	HMAC_TEST_UNREFERENCED_PARAMETER( argc )
	HMAC_TEST_UNREFERENCED_PARAMETER( argv )

	HMAC_TEST_RUN(
	 "libhmac_sha512_calculate",
	 hmac_test_sha512_calculate );

	HMAC_TEST_RUN(
	 "libhmac_sha512_calculate_hmac",
	 hmac_test_sha512_calculate_hmac );

	HMAC_TEST_RUN(
	 "libhmac_sha512_calculate_pbkdf2",
	 hmac_test_sha512_calculate_pbkdf2 );

	HMAC_TEST_RUN(
	 "libhmac_sha512_initialize",
	 hmac_test_sha512_initialize );

	HMAC_TEST_RUN(
	 "libhmac_sha512_free",
	 hmac_test_sha512_free );

	HMAC_TEST_RUN(
	 "libhmac_sha512_update",
	 hmac_test_sha512_update );

	HMAC_TEST_RUN(
	 "libhmac_sha512_finalize",
	 hmac_test_sha512_finalize );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
