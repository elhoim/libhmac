/*
 * Tools hmacsum program test program
 *
 * Copyright (C) 2011-2027, Joachim Metz <joachim.metz@gmail.com>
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

#include <common.h>
#include <file_stream.h>
#include <memory.h>
#include <narrow_string.h>
#include <system_string.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#if defined( HAVE_SIGNAL_H )
#include <signal.h>
#endif

#include "hmac_test_function_hooks.h"
#include "hmac_test_libcerror.h"
#include "hmac_test_macros.h"
#include "hmac_test_memory.h"
#include "hmac_test_unused.h"

/* The main function of hmacsum is renamed so that it can be called by the tests
 */
#define main	hmacsum_main
#define wmain	hmacsum_wmain

#include "../hmactools/hmacsum.c"

#undef main
#undef wmain

#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
#define hmacsum_main	hmacsum_wmain
#endif

#define HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME		"hmac_test_tools_hmacsum.tmp"
#define HMAC_TEST_TOOLS_HMACSUM_MAXIMUM_ARGUMENTS	8

typedef struct hmac_test_tools_hmacsum_test_vector hmac_test_tools_hmacsum_test_vector_t;

struct hmac_test_tools_hmacsum_test_vector
{
	/* The description
	 */
	const char *description;

	/* The arguments, terminated by NULL
	 */
	const system_character_t *arguments[ 5 ];

	/* The expected exit status
	 */
	int expected_result;
};

/* Creates the test input file that consists of abc
 * Returns 1 if successful or 0 if not
 */
static int hmac_test_tools_hmacsum_create_input_file(
            void )
{
	FILE *stream       = NULL;
	size_t write_count = 0;
	int result         = 0;

	stream = fopen(
	          HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME,
	          "wb" );

	if( stream == NULL )
	{
		return( 0 );
	}
	write_count = fwrite(
	               "abc",
	               1,
	               3,
	               stream );

	if( write_count != 3 )
	{
		fclose(
		 stream );

		return( 0 );
	}
	result = fclose(
	          stream );

	if( result != 0 )
	{
		return( 0 );
	}
	return( 1 );
}

/* Runs the hmacsum main function with the arguments
 * The list of arguments is terminated by NULL
 * Returns the exit status of the main function
 */
static int hmac_test_tools_hmacsum_run(
            const system_character_t *arguments[] )
{
	system_character_t *argument_values[ HMAC_TEST_TOOLS_HMACSUM_MAXIMUM_ARGUMENTS ];

	int argument_count = 0;

	argument_values[ argument_count++ ] = (system_character_t *) _SYSTEM_STRING( "hmacsum" );

	while( ( argument_count < ( HMAC_TEST_TOOLS_HMACSUM_MAXIMUM_ARGUMENTS - 1 ) )
	    && ( arguments[ argument_count - 1 ] != NULL ) )
	{
		argument_values[ argument_count ] = (system_character_t *) arguments[ argument_count - 1 ];

		argument_count++;
	}
	argument_values[ argument_count ] = NULL;

	/* Restart the option parsing
	 */
	optind = 1;

	return( hmacsum_main(
	         argument_count,
	         argument_values ) );
}

/* Tests the usage_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_hmacsum_usage_fprint(
     void )
{
	char buffer[ 2048 ];

	FILE *stream        = NULL;
	char *search_result = NULL;
	void *memset_result = NULL;
	size_t read_count   = 0;
	int result          = 0;

	/* Test error cases
	 */
	usage_fprint(
	 NULL );

	/* Test regular cases
	 */
	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	usage_fprint(
	 stream );

	rewind(
	 stream );

	memset_result = memory_set(
	                 buffer,
	                 0,
	                 sizeof( buffer ) );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	read_count = file_stream_read(
	              stream,
	              buffer,
	              sizeof( buffer ) - 1 );

	HMAC_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

	search_result = narrow_string_search_string(
	                 buffer,
	                 "Usage: hmacsum",
	                 14 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	search_result = narrow_string_search_string(
	                 buffer,
	                 "print version",
	                 13 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	result = fclose(
	          stream );

	stream = NULL;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	if( stream != NULL )
	{
		fclose(
		 stream );
	}
	return( 0 );
}

/* Tests the main function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_hmacsum_main(
     void )
{
	hmac_test_tools_hmacsum_test_vector_t test_vectors[ 12 ] = {
		{ "help",
		  { _SYSTEM_STRING( "-h" ),
		    NULL },
		  EXIT_SUCCESS },
		{ "version",
		  { _SYSTEM_STRING( "-V" ),
		    NULL },
		  EXIT_SUCCESS },
		{ "source",
		  { _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_SUCCESS },
		{ "all digest types",
		  { _SYSTEM_STRING( "-v" ),
		    _SYSTEM_STRING( "-d" ),
		    _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_SUCCESS },
		{ "process buffer size",
		  { _SYSTEM_STRING( "-p" ),
		    _SYSTEM_STRING( "64" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_SUCCESS },
		{ "unsupported process buffer size",
		  { _SYSTEM_STRING( "-p" ),
		    _SYSTEM_STRING( "10EiB" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_SUCCESS },
		{ "invalid option",
		  { _SYSTEM_STRING( "-x" ),
		    NULL },
		  EXIT_FAILURE },
		{ "missing source",
		  { _SYSTEM_STRING( "-v" ),
		    NULL },
		  EXIT_FAILURE },
		{ "invalid process buffer size",
		  { _SYSTEM_STRING( "-p" ),
		    _SYSTEM_STRING( "x" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_FAILURE },
		{ "process buffer size of 0",
		  { _SYSTEM_STRING( "-p" ),
		    _SYSTEM_STRING( "0" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_FAILURE },
		{ "empty digest types",
		  { _SYSTEM_STRING( "-d" ),
		    _SYSTEM_STRING( "" ),
		    _SYSTEM_STRING( HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME ),
		    NULL },
		  EXIT_FAILURE },
		{ "non-existent source",
		  { _SYSTEM_STRING( "hmac_test_tools_hmacsum.missing" ),
		    NULL },
		  EXIT_FAILURE } };

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )
	/* The functions that fail in order of: setvbuf in hmactools_output_initialize,
	 * signal in hmactools_signal_attach, signal in hmactools_signal_detach,
	 * read in sum_handle_process_input and close in sum_handle_close
	 */
	int *fail_counters[ 5 ] = {
		&hmac_test_setvbuf_attempts_before_fail,
		&hmac_test_signal_attempts_before_fail,
		&hmac_test_signal_attempts_before_fail,
		&hmac_test_read_attempts_before_fail,
		&hmac_test_close_attempts_before_fail };

	int attempts_before_fail[ 5 ] = {
		0, 0, 1, 0, 0 };

	/* A failure to attach or detach the signal handler is not fatal
	 */
	int expected_results[ 5 ] = {
		EXIT_FAILURE, EXIT_SUCCESS, EXIT_SUCCESS, EXIT_FAILURE, EXIT_FAILURE };
#endif

	int result      = 0;
	int test_number = 0;

	/* Initialize test
	 */
	result = hmac_test_tools_hmacsum_create_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Test regular and error cases
	 */
	for( test_number = 0;
	     test_number < 12;
	     test_number++ )
	{
		result = hmac_test_tools_hmacsum_run(
		          test_vectors[ test_number ].arguments );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 test_vectors[ test_number ].description,
		 result,
		 test_vectors[ test_number ].expected_result );

		HMAC_TEST_ASSERT_IS_NULL(
		 "hmacsum_sum_handle",
		 hmacsum_sum_handle );
	}
	/* Test that the input is not read when abort was signalled
	 */
	hmacsum_abort = 1;

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )
	hmac_test_read_attempts_before_fail = 0;
#endif

	result = hmac_test_tools_hmacsum_run(
	          test_vectors[ 2 ].arguments );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 EXIT_FAILURE );

	HMAC_TEST_ASSERT_IS_NULL(
	 "hmacsum_sum_handle",
	 hmacsum_sum_handle );

	hmacsum_abort = 0;

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmac_test_read_attempts_before_fail",
	 hmac_test_read_attempts_before_fail,
	 0 );

	hmac_test_read_attempts_before_fail = -1;

	/* Test the main function with system functions failing
	 */
	for( test_number = 0;
	     test_number < 5;
	     test_number++ )
	{
		*( fail_counters[ test_number ] ) = attempts_before_fail[ test_number ];

		result = hmac_test_tools_hmacsum_run(
		          test_vectors[ 2 ].arguments );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 expected_results[ test_number ] );

		HMAC_TEST_ASSERT_IS_NULL(
		 "hmacsum_sum_handle",
		 hmacsum_sum_handle );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "attempts_before_fail",
		 *( fail_counters[ test_number ] ),
		 -1 );
	}
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test malloc failing in sum_handle_initialize
	 */
	hmac_test_malloc_attempts_before_fail = 0;

	result = hmac_test_tools_hmacsum_run(
	          test_vectors[ 2 ].arguments );

	if( hmac_test_malloc_attempts_before_fail != -1 )
	{
		hmac_test_malloc_attempts_before_fail = -1;
	}
	else
	{
		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 EXIT_FAILURE );
	}
	HMAC_TEST_ASSERT_IS_NULL(
	 "hmacsum_sum_handle",
	 hmacsum_sum_handle );

#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test an interrupt signal while the input is read
	 * Note that the signal handler closes stdin
	 */
	hmac_test_read_raise_signal = SIGINT;

	result = hmac_test_tools_hmacsum_run(
	          test_vectors[ 2 ].arguments );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 EXIT_FAILURE );

	HMAC_TEST_ASSERT_IS_NULL(
	 "hmacsum_sum_handle",
	 hmacsum_sum_handle );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmac_test_read_raise_signal",
	 hmac_test_read_raise_signal,
	 0 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmacsum_abort",
	 hmacsum_abort,
	 1 );

	hmacsum_abort = 0;

#endif /* defined( HAVE_HMAC_TEST_FUNCTION_HOOKS ) */

	/* Clean up
	 */
	result = remove(
	          HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	hmacsum_abort = 0;

	remove(
	 HMAC_TEST_TOOLS_HMACSUM_INPUT_FILENAME );

	return( 0 );
}

/* Tests the hmacsum_signal_handler function
 * Note that the signal handler closes stdin
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_hmacsum_signal_handler(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Initialize test
	 */
	result = sum_handle_initialize(
	          &hmacsum_sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	hmacsum_signal_handler(
	 0 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmacsum_abort",
	 hmacsum_abort,
	 1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmacsum_sum_handle->abort",
	 hmacsum_sum_handle->abort,
	 1 );

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )

	/* Test hmacsum_signal_handler with close failing
	 */
	hmac_test_close_attempts_before_fail = 0;

	hmacsum_signal_handler(
	 0 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "hmac_test_close_attempts_before_fail",
	 hmac_test_close_attempts_before_fail,
	 -1 );

#endif /* defined( HAVE_HMAC_TEST_FUNCTION_HOOKS ) */

	/* Clean up
	 */
	hmacsum_abort = 0;

	result = sum_handle_free(
	          &hmacsum_sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	hmacsum_abort = 0;

	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( hmacsum_sum_handle != NULL )
	{
		sum_handle_free(
		 &hmacsum_sum_handle,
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
	 "usage_fprint",
	 hmac_test_tools_hmacsum_usage_fprint );

	HMAC_TEST_RUN(
	 "main",
	 hmac_test_tools_hmacsum_main );

	HMAC_TEST_RUN(
	 "hmacsum_signal_handler",
	 hmac_test_tools_hmacsum_signal_handler );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}

