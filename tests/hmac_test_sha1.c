/*
 * Library SHA1 context type testing program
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

typedef struct hmac_test_sha1_test_vector hmac_test_sha1_test_vector_t;

struct hmac_test_sha1_test_vector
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
	uint8_t hmac[ LIBHMAC_SHA1_HASH_SIZE ];

	/* The hmac size
	 */
	size_t hmac_size;
};

typedef struct hmac_test_sha1_pbkdf2_test_vector hmac_test_sha1_pbkdf2_test_vector_t;

struct hmac_test_sha1_pbkdf2_test_vector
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
	uint8_t output_data[ 41 ];

	/* The output data size
	 */
	size_t output_data_size;
};

/* Tests the libhmac_sha1_calculate function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_calculate(
     void )
{
	uint8_t data[ 208 ];
	uint8_t hash[ LIBHMAC_SHA1_HASH_SIZE ];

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
	result = libhmac_sha1_calculate(
	          data,
	          208,
	          hash,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate with malloc failing in libhmac_sha1_context_initialize
	 */
	hmac_test_malloc_attempts_before_fail = 0;

	result = libhmac_sha1_calculate(
	          data,
	          208,
	          hash,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate with libhmac_sha1_context_update failing
	 */
	result = libhmac_sha1_calculate(
	          NULL,
	          208,
	          hash,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate with libhmac_sha1_context_finalize failing
	 */
	result = libhmac_sha1_calculate(
	          data,
	          208,
	          NULL,
	          LIBHMAC_SHA1_HASH_SIZE,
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

/* Tests the libhmac_sha1_calculate_hmac function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_calculate_hmac(
     void )
{
	uint8_t hmac[ LIBHMAC_SHA1_HASH_SIZE ];
	uint8_t long_key[ 72 ];

	hmac_test_sha1_test_vector_t test_vectors[ 7 ] = {
		/* RFC 2202 test vector key/data pairs, HMAC-SHA-1 digests
		 */
		{ "RFC 2202 test vector 1",
		          { 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
		            0x0b, 0x0b, 0x0b, 0x0b }, 20,
		          { 0x48, 0x69, 0x20, 0x54, 0x68, 0x65, 0x72, 0x65 }, 8,
		          { 0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37, 0x8c, 0x8e,
		            0xf1, 0x46, 0xbe, 0x00 }, 20 },
		{ "RFC 2202 test vector 2",
		          { 0x4a, 0x65, 0x66, 0x65 }, 4,
		          { 0x77, 0x68, 0x61, 0x74, 0x20, 0x64, 0x6f, 0x20, 0x79, 0x61, 0x20, 0x77, 0x61, 0x6e, 0x74, 0x20,
		            0x66, 0x6f, 0x72, 0x20, 0x6e, 0x6f, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x3f }, 28,
		          { 0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c,
		            0x25, 0x9a, 0x7c, 0x79 }, 20 },
		{ "RFC 2202 test vector 3",
		          { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa }, 20,
		          { 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		            0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		            0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
		            0xdd, 0xdd }, 50,
		          { 0x12, 0x5d, 0x73, 0x42, 0xb9, 0xac, 0x11, 0xcd, 0x91, 0xa3, 0x9a, 0xf4, 0x8a, 0xa1, 0x7b, 0x4f,
		            0x63, 0xf1, 0x75, 0xd3 }, 20 },
		{ "RFC 2202 test vector 4",
		          { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19 }, 25,
		          { 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		            0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		            0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd,
		            0xcd, 0xcd }, 50,
		          { 0x4c, 0x90, 0x07, 0xf4, 0x02, 0x62, 0x50, 0xc6, 0xbc, 0x84, 0x14, 0xf9, 0xbf, 0x50, 0xc8, 0x6c,
		            0x2d, 0x72, 0x35, 0xda }, 20 },
		{ "RFC 2202 test vector 5",
		          { 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7, 0xc7,
		            0xc7, 0xc7 }, 18,
		          { 0x54, 0x65, 0x73, 0x74, 0x20, 0x57, 0x69, 0x74, 0x68, 0x20, 0x54, 0x72, 0x75, 0x6e, 0x63, 0x61,
		            0x74, 0x69, 0x6f, 0x6e }, 20,
		          { 0xf2, 0xb8, 0xd8, 0xa0, 0xe5, 0x7b, 0x21, 0xa2, 0x2a, 0xb4, 0xc2, 0xa7, 0xd4, 0x96, 0x3c, 0xbb,
		            0x4f, 0x2c, 0xd4, 0x8a }, 20 },
		{ "RFC 2202 test vector 6",
		          { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa }, 131,
		          { 0x54, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67, 0x20, 0x55, 0x73, 0x69, 0x6e, 0x67, 0x20, 0x4c, 0x61,
		            0x72, 0x67, 0x65, 0x72, 0x20, 0x54, 0x68, 0x61, 0x6e, 0x20, 0x42, 0x6c, 0x6f, 0x63, 0x6b, 0x2d,
		            0x53, 0x69, 0x7a, 0x65, 0x20, 0x4b, 0x65, 0x79, 0x20, 0x2d, 0x20, 0x48, 0x61, 0x73, 0x68, 0x20,
		            0x4b, 0x65, 0x79, 0x20, 0x46, 0x69, 0x72, 0x73, 0x74 }, 57,
		          { 0xd4, 0x71, 0xf0, 0x02, 0x31, 0x6b, 0x54, 0x48, 0x54, 0x30, 0x30, 0xa9, 0x2f, 0x61, 0x42, 0xed,
		            0xca, 0xcc, 0x86, 0xe0 }, 20 },
		{ "RFC 2202 test vector 7",
		          { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
		            0xaa, 0xaa, 0xaa }, 131,
		          { 0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x61, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x75,
		            0x73, 0x69, 0x6e, 0x67, 0x20, 0x61, 0x20, 0x6c, 0x61, 0x72, 0x67, 0x65, 0x72, 0x20, 0x74, 0x68,
		            0x61, 0x6e, 0x20, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x2d, 0x73, 0x69, 0x7a, 0x65, 0x20, 0x6b, 0x65,
		            0x79, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x61, 0x20, 0x6c, 0x61, 0x72, 0x67, 0x65, 0x72, 0x20, 0x74,
		            0x68, 0x61, 0x6e, 0x20, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x2d, 0x73, 0x69, 0x7a, 0x65, 0x20, 0x64,
		            0x61, 0x74, 0x61, 0x2e, 0x20, 0x54, 0x68, 0x65, 0x20, 0x6b, 0x65, 0x79, 0x20, 0x6e, 0x65, 0x65,
		            0x64, 0x73, 0x20, 0x74, 0x6f, 0x20, 0x62, 0x65, 0x20, 0x68, 0x61, 0x73, 0x68, 0x65, 0x64, 0x20,
		            0x62, 0x65, 0x66, 0x6f, 0x72, 0x65, 0x20, 0x62, 0x65, 0x69, 0x6e, 0x67, 0x20, 0x75, 0x73, 0x65,
		            0x64, 0x20, 0x62, 0x79, 0x20, 0x74, 0x68, 0x65, 0x20, 0x48, 0x4d, 0x41, 0x43, 0x20, 0x61, 0x6c,
		            0x67, 0x6f, 0x72, 0x69, 0x74, 0x68, 0x6d, 0x2e }, 152,
		          { 0x21, 0x7e, 0x44, 0xbb, 0x08, 0xb6, 0xe0, 0x6a, 0x2d, 0x6c, 0x30, 0xf3, 0xcb, 0x9f, 0x53, 0x7f,
		            0x97, 0xc6, 0x33, 0x56 }, 20 },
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
	     72 ) == NULL )
	{
		goto on_error;
	}

	/* Test regular cases
	 */
	for( test_number = 0;
	     test_number < 7;
	     test_number++ )
	{
		result = libhmac_sha1_calculate_hmac(
		          test_vectors[ test_number ].key,
		          test_vectors[ test_number ].key_size,
		          test_vectors[ test_number ].data,
		          test_vectors[ test_number ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	result = libhmac_sha1_calculate_hmac(
	          NULL,
	          test_vectors[ 0 ].key_size,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	result = libhmac_sha1_calculate_hmac(
	          test_vectors[ 0 ].key,
	          (size_t) SSIZE_MAX + 1,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	result = libhmac_sha1_calculate_hmac(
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

	result = libhmac_sha1_calculate_hmac(
	          test_vectors[ 0 ].key,
	          test_vectors[ 0 ].key_size,
	          NULL,
	          test_vectors[ 0 ].data_size,
	          hmac,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	result = libhmac_sha1_calculate_hmac(
	          test_vectors[ 0 ].key,
	          test_vectors[ 0 ].key_size,
	          test_vectors[ 0 ].data,
	          test_vectors[ 0 ].data_size,
	          NULL,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate_hmac with key size <= block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_hmac with key size <= block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_memcpy_fail_tests;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_hmac with key size <= block size and memset failing
	 */
	for( test_number = 0;
	     test_number < number_of_short_key_memset_fail_tests;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          test_vectors[ 0 ].key,
		          test_vectors[ 0 ].key_size,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_hmac with key size > block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_long_key_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          long_key,
		          72,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate_hmac with key size > block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < 8;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          long_key,
		          72,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_hmac with key size > block size and memset failing
	 */
	for( test_number = 0;
	     test_number < 12;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_hmac(
		          long_key,
		          72,
		          test_vectors[ 0 ].data,
		          test_vectors[ 0 ].data_size,
		          hmac,
		          LIBHMAC_SHA1_HASH_SIZE,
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

/* Tests the libhmac_sha1_calculate_pbkdf2 function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_calculate_pbkdf2(
     void )
{
	uint8_t output_data[ 42 ];
	uint8_t password[ 8 ] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
	uint8_t salt[ 4 ]     = { 's', 'a', 'l', 't' };

	/* The expected output of the RFC test vectors is that of the RFC, the other is calculated with Python hashlib
	 */
	hmac_test_sha1_pbkdf2_test_vector_t test_vectors[ 14 ] = {
		{ "RFC 6070 test vector 1",
		  "password", 8,
		  "salt", 4,
		  1,
		  { 0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06,
		    0x2f, 0xe0, 0x37, 0xa6 }, 20 },
		{ "RFC 6070 test vector 2",
		  "password", 8,
		  "salt", 4,
		  2,
		  { 0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d, 0x41, 0xf0,
		    0xd8, 0xde, 0x89, 0x57 }, 20 },
		{ "RFC 6070 test vector 3",
		  "password", 8,
		  "salt", 4,
		  4096,
		  { 0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7, 0x21, 0xd0,
		    0x65, 0xa4, 0x29, 0xc1 }, 20 },
		{ "RFC 6070 test vector 5",
		  "passwordPASSWORDpassword", 24,
		  "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36,
		  4096,
		  { 0x3d, 0x2e, 0xec, 0x4f, 0xe4, 0x1c, 0x84, 0x9b, 0x80, 0xc8, 0xd8, 0x36, 0x62, 0xc0, 0xe4, 0x4a,
		    0x8b, 0x29, 0x1a, 0x96, 0x4c, 0xf2, 0xf0, 0x70, 0x38 }, 25 },
		{ "RFC 6070 test vector 6",
		  "pass\0word", 9,
		  "sa\0lt", 5,
		  4096,
		  { 0x56, 0xfa, 0x6a, 0xa7, 0x55, 0x48, 0x09, 0x9d, 0xcc, 0x37, 0xd7, 0xf0, 0x34, 0x25, 0xe0, 0xc3 }, 16 },
		{ "empty password",
		  "", 0,
		  "salt", 4,
		  2,
		  { 0x13, 0x3a, 0x4c, 0xe8, 0x37, 0xb4, 0xd2, 0x52, 0x1e, 0xe2, 0xbf, 0x03, 0xe1, 0x1c, 0x71, 0xca,
		    0x79, 0x4e, 0x07, 0x97 }, 20 },
		{ "empty salt",
		  "password", 8,
		  "", 0,
		  2,
		  { 0x28, 0x00, 0x7d, 0x55, 0x46, 0x1a, 0xc8, 0x0b, 0xa1, 0x3c, 0xda, 0x42, 0x2e, 0x16, 0x4b, 0x8c,
		    0x74, 0x8c, 0xe7, 0x06 }, 20 },
		{ "empty password and salt",
		  "", 0,
		  "", 0,
		  1,
		  { 0x1e, 0x43, 0x7a, 0x1c, 0x79, 0xd7, 0x5b, 0xe6, 0x1e, 0x91, 0x14, 0x1d, 0xae, 0x20, 0xaf, 0xfc,
		    0x48, 0x92, 0xcc, 0x99 }, 20 },
		{ "password of block size",
		  "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", 64,
		  "salt", 4,
		  2,
		  { 0x1a, 0x33, 0x76, 0x5a, 0x70, 0x13, 0xc4, 0x34, 0x06, 0xb2, 0x73, 0x5f, 0x11, 0x8a, 0xf0, 0x0a,
		    0xe6, 0xd2, 0x3b, 0x00 }, 20 },
		{ "password larger than block size",
		  "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", 65,
		  "salt", 4,
		  2,
		  { 0x07, 0x1d, 0xe0, 0xb7, 0x87, 0xc6, 0xf0, 0xe3, 0x19, 0xd7, 0x54, 0x6f, 0xaa, 0x7e, 0x02, 0x07,
		    0xef, 0xf5, 0x7f, 0xf6 }, 20 },
		{ "salt larger than block size",
		  "password", 8,
		  "sssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss", 65,
		  2,
		  { 0xe6, 0xc3, 0xb4, 0xcc, 0xe0, 0x60, 0xa4, 0x4d, 0xf0, 0x7b, 0xf2, 0x10, 0x07, 0x9d, 0xb9, 0x12,
		    0x38, 0xf1, 0x05, 0x9b }, 20 },
		{ "output of 1 byte",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0x6b }, 1 },
		{ "output of 2 blocks",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0x6b, 0x4e, 0x26, 0x12, 0x5c, 0x25, 0xcf, 0x21, 0xae, 0x35, 0xea, 0xd9, 0x55, 0xf4, 0x79, 0xea,
		    0x2e, 0x71, 0xf6, 0xff, 0x9e, 0x40, 0x00, 0x29, 0xf0, 0x48, 0x10, 0xee, 0xce, 0x31, 0x35, 0x55,
		    0x33, 0xbb, 0x2e, 0xd3, 0x48, 0xe6, 0x04, 0xda }, 40 },
		{ "output of 2 blocks and 1 byte",
		  "password", 8,
		  "salt", 4,
		  3,
		  { 0x6b, 0x4e, 0x26, 0x12, 0x5c, 0x25, 0xcf, 0x21, 0xae, 0x35, 0xea, 0xd9, 0x55, 0xf4, 0x79, 0xea,
		    0x2e, 0x71, 0xf6, 0xff, 0x9e, 0x40, 0x00, 0x29, 0xf0, 0x48, 0x10, 0xee, 0xce, 0x31, 0x35, 0x55,
		    0x33, 0xbb, 0x2e, 0xd3, 0x48, 0xe6, 0x04, 0xda, 0x70 }, 41 },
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
	uint8_t long_password[ 65 ];

#if defined( HAVE_LIBCRYPTO )
	int number_of_malloc_fail_tests = 2;
#else
	int number_of_malloc_fail_tests = 3;
#endif
	if( memory_set(
	     long_password,
	     'p',
	     65 ) == NULL )
	{
		goto on_error;
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test regular cases
	 */
	for( test_number = 0;
	     test_number < 14;
	     test_number++ )
	{
		output_data[ test_vectors[ test_number ].output_data_size ] = 0xa5;

		result = libhmac_sha1_calculate_pbkdf2(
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
		output_data_size = LIBHMAC_SHA1_HASH_SIZE;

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
			output_data_size = ( (size_t) UINT32_MAX * LIBHMAC_SHA1_HASH_SIZE ) + 1;
		}
		result = libhmac_sha1_calculate_pbkdf2(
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

	/* Test libhmac_sha1_calculate_pbkdf2 with password size <= block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_pbkdf2 with password size > block size and malloc failing
	 */
	for( test_number = 0;
	     test_number < 1;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_pbkdf2(
		          long_password,
		          65,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA1_HASH_SIZE,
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

	/* Test libhmac_sha1_calculate_pbkdf2 with password size <= block size and memcpy failing
	 */
	for( test_number = 0;
	     test_number < 18;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	/* Test libhmac_sha1_calculate_pbkdf2 with password size <= block size and memset failing
	 */
	for( test_number = 0;
	     test_number < 17;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_calculate_pbkdf2(
		          password,
		          8,
		          salt,
		          4,
		          1,
		          output_data,
		          LIBHMAC_SHA1_HASH_SIZE,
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

/* Tests the libhmac_sha1_initialize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_initialize(
     void )
{
	libcerror_error_t *error        = NULL;
	libhmac_sha1_context_t *context = NULL;
	int result                      = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int number_of_malloc_fail_tests = 1;
	int number_of_memset_fail_tests = 1;
	int test_number                 = 0;
#endif

	/* Test error cases
	 */
	result = libhmac_sha1_initialize(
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

	context = (libhmac_sha1_context_t *) 0x12345678UL;

	result = libhmac_sha1_initialize(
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
		/* Test libhmac_sha1_initialize with malloc failing
		 */
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha1_initialize(
		          &context,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha1_free(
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
		/* Test libhmac_sha1_initialize with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_initialize(
		          &context,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha1_free(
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
	result = libhmac_sha1_initialize(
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

	result = libhmac_sha1_free(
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
		libhmac_sha1_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha1_free function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libhmac_sha1_free(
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

/* Tests the libhmac_sha1_update function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_update(
     void )
{
	uint8_t data[ 128 ];

	libcerror_error_t *error        = NULL;
	libhmac_sha1_context_t *context = NULL;
	size_t maximum_size             = 0;
	int result                      = 0;

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )
	int number_of_memcpy_fail_tests = 1;
	int number_of_memset_fail_tests = 1;
	int test_number                 = 0;
#endif

	maximum_size = (size_t) SSIZE_MAX;

	/* Initialize test
	 */
	result = libhmac_sha1_initialize(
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
	result = libhmac_sha1_update(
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

	result = libhmac_sha1_update(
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
	result = libhmac_sha1_update(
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

	result = libhmac_sha1_update(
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
		result = libhmac_sha1_update(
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
		/* Test libhmac_sha1_update with memcpy failing
		 */
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = libhmac_sha1_update(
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
		/* Test libhmac_sha1_update with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_update(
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
	result = libhmac_sha1_free(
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
		libhmac_sha1_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha1_finalize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha1_finalize(
     void )
{
	uint8_t data[ 128 ];
	uint8_t hash[ LIBHMAC_SHA1_HASH_SIZE ];

	uint8_t expected_hash[ LIBHMAC_SHA1_HASH_SIZE ] = {
		0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
		0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
		0x9c, 0xd0, 0xd8, 0x9d };

	libcerror_error_t *error        = NULL;
	libhmac_sha1_context_t *context = NULL;
	size_t maximum_size             = 0;
	int result                      = 0;

#if defined( HAVE_HMAC_TEST_MEMORY ) && !defined( HAVE_LIBCRYPTO )
	int number_of_memset_fail_tests = 2;
	int test_number                 = 0;
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA_DIGEST_LENGTH )
	maximum_size = (size_t) SSIZE_MAX;
#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA1 )
	maximum_size = (size_t) UINT_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif

	/* Initialize test
	 */
	result = libhmac_sha1_initialize(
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

	/* Test regular cases: SHA1 of "abc"
	 */
	data[ 0 ] = (uint8_t) 'a';
	data[ 1 ] = (uint8_t) 'b';
	data[ 2 ] = (uint8_t) 'c';

	result = libhmac_sha1_update(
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

	result = libhmac_sha1_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA1_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Check the SHA1 value of "abc"
	 */
	result = memory_compare(
	          hash,
	          expected_hash,
	          LIBHMAC_SHA1_HASH_SIZE );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = libhmac_sha1_free(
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
	result = libhmac_sha1_initialize(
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

	result = libhmac_sha1_finalize(
	          NULL,
	          hash,
	          LIBHMAC_SHA1_HASH_SIZE,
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

	result = libhmac_sha1_finalize(
	          context,
	          NULL,
	          LIBHMAC_SHA1_HASH_SIZE,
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
		result = libhmac_sha1_finalize(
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
	result = libhmac_sha1_finalize(
	          context,
	          hash,
	          19,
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
		/* Test libhmac_sha1_finalize with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha1_finalize(
		          context,
		          hash,
		          LIBHMAC_SHA1_HASH_SIZE,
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
	result = libhmac_sha1_free(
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
		libhmac_sha1_free(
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
	 "libhmac_sha1_calculate",
	 hmac_test_sha1_calculate );

	HMAC_TEST_RUN(
	 "libhmac_sha1_calculate_hmac",
	 hmac_test_sha1_calculate_hmac );

	HMAC_TEST_RUN(
	 "libhmac_sha1_calculate_pbkdf2",
	 hmac_test_sha1_calculate_pbkdf2 );

	HMAC_TEST_RUN(
	 "libhmac_sha1_initialize",
	 hmac_test_sha1_initialize );

	HMAC_TEST_RUN(
	 "libhmac_sha1_free",
	 hmac_test_sha1_free );

	HMAC_TEST_RUN(
	 "libhmac_sha1_update",
	 hmac_test_sha1_update );

	HMAC_TEST_RUN(
	 "libhmac_sha1_finalize",
	 hmac_test_sha1_finalize );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
