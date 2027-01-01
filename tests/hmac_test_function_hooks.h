/*
 * Function hooks for testing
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

#if !defined( _HMAC_TEST_FUNCTION_HOOKS_H )
#define _HMAC_TEST_FUNCTION_HOOKS_H

#include <common.h>
#include <types.h>

#if defined( __cplusplus )
extern "C" {
#endif

#if defined( HAVE_MEMORY_TESTS )

/* Function hooks only support aarch64, x86 or x86-64 architectures
 */
#if defined( __aarch64__ ) || defined( __x86__ ) || defined( __x86_64__ )

/* Function hooks cannot be used in combination with DLLs or CygWin
 */
#if !defined( LIBHMAC_DLL_IMPORT ) && !defined( __CYGWIN__ )

/* Function hooks require dlsym and cannot be used with clang
 */
#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ )

#define HAVE_HMAC_TEST_FUNCTION_HOOKS	1

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) */
#endif /* !defined( LIBHMAC_DLL_IMPORT ) && !defined( __CYGWIN__ ) */
#endif /* defined( __aarch64__ ) || defined( __x86__ ) || defined( __x86_64__ ) */
#endif /* defined( HAVE_MEMORY_TESTS ) */

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )

extern int hmac_test_close_attempts_before_fail;

extern int hmac_test_fclose_attempts_before_fail;

extern int hmac_test_fprintf_attempts_before_fail;

extern int hmac_test_localeconv_attempts_before_fail;

extern int hmac_test_read_attempts_before_fail;

extern ssize_t hmac_test_read_fail_result;

extern int hmac_test_read_raise_signal;

extern int hmac_test_setvbuf_attempts_before_fail;

extern int hmac_test_signal_attempts_before_fail;

extern int hmac_test_snprintf_attempts_before_fail;

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H )

extern int hmac_test_evp_digestfinal_ex_attempts_before_fail;

extern int hmac_test_evp_digestupdate_attempts_before_fail;

extern int hmac_test_evp_md_ctx_free_attempts_before_arm;

extern int *hmac_test_evp_md_ctx_free_armed_counter;

extern int hmac_test_evp_md_ctx_free_armed_value;

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) */

#endif /* defined( HAVE_HMAC_TEST_FUNCTION_HOOKS ) */

#if defined( __cplusplus )
}
#endif

#endif /* !defined( _HMAC_TEST_FUNCTION_HOOKS_H ) */
