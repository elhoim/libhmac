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

#include <common.h>
#include <types.h>

#if defined( HAVE_ERRNO_H ) || defined( WINAPI )
#include <errno.h>
#endif

#if defined( HAVE_LOCALE_H ) || defined( WINAPI )
#include <locale.h>
#endif

#if defined( HAVE_SIGNAL_H )
#include <signal.h>
#endif

#if defined( HAVE_STDIO_H )
#include <stdio.h>
#endif

#if defined( HAVE_UNISTD_H )
#include <unistd.h>
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H )
#include <openssl/evp.h>
#endif

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ )
#if !defined( __USE_GNU )
#define __USE_GNU
#define HMAC_TEST_DEFINITION_GNU
#endif

#include <dlfcn.h>
#include <stdarg.h>

#if defined( HMAC_TEST_DEFINITION_GNU )
#undef __USE_GNU
#undef HMAC_TEST_DEFINITION_GNU
#endif
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) */

#include "hmac_test_function_hooks.h"

#if defined( HAVE_HMAC_TEST_FUNCTION_HOOKS )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ )

static int (*hmac_test_real_vfprintf)(FILE *, const char *, va_list) = NULL;
int hmac_test_fprintf_attempts_before_fail                           = -1;

/* Custom fprintf for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns the number of characters printed or -1 on error
 */
int fprintf(
     FILE *stream,
     const char *format,
     ... )
{
	va_list argument_list;

	int result = 0;

	if( hmac_test_real_vfprintf == NULL )
	{
		hmac_test_real_vfprintf = dlsym(
		                           RTLD_NEXT,
		                           "vfprintf" );

		if( hmac_test_real_vfprintf == NULL )
		{
			return( -1 );
		}
	}
	if( hmac_test_fprintf_attempts_before_fail == 0 )
	{
		hmac_test_fprintf_attempts_before_fail = -1;

		return( -1 );
	}
	else if( hmac_test_fprintf_attempts_before_fail > 0 )
	{
		hmac_test_fprintf_attempts_before_fail--;
	}
	va_start(
	 argument_list,
	 format );

	result = hmac_test_real_vfprintf(
	          stream,
	          format,
	          argument_list );

	va_end(
	 argument_list );

	return( result );
}

static int (*hmac_test_real_fclose)(FILE *) = NULL;
int hmac_test_fclose_attempts_before_fail   = -1;

/* Custom fclose for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns 0 on success or EOF on error
 */
int fclose(
     FILE *stream )
{
	int result = 0;

	if( hmac_test_real_fclose == NULL )
	{
		hmac_test_real_fclose = dlsym(
		                         RTLD_NEXT,
		                         "fclose" );

		if( hmac_test_real_fclose == NULL )
		{
			return( EOF );
		}
	}
	if( hmac_test_fclose_attempts_before_fail == 0 )
	{
		hmac_test_fclose_attempts_before_fail = -1;

		return( EOF );
	}
	else if( hmac_test_fclose_attempts_before_fail > 0 )
	{
		hmac_test_fclose_attempts_before_fail--;
	}
	result = hmac_test_real_fclose(
	          stream );

	return( result );
}

static int (*hmac_test_real_setvbuf)(FILE *, char *, int, size_t) = NULL;
int hmac_test_setvbuf_attempts_before_fail                        = -1;

/* Custom setvbuf for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns 0 on success or non-zero on error
 */
int setvbuf(
     FILE *stream,
     char *buffer,
     int mode,
     size_t size )
{
	int result = 0;

	if( hmac_test_real_setvbuf == NULL )
	{
		hmac_test_real_setvbuf = dlsym(
		                          RTLD_NEXT,
		                          "setvbuf" );

		if( hmac_test_real_setvbuf == NULL )
		{
			return( -1 );
		}
	}
	if( hmac_test_setvbuf_attempts_before_fail == 0 )
	{
		hmac_test_setvbuf_attempts_before_fail = -1;

		return( -1 );
	}
	else if( hmac_test_setvbuf_attempts_before_fail > 0 )
	{
		hmac_test_setvbuf_attempts_before_fail--;
	}
	result = hmac_test_real_setvbuf(
	          stream,
	          buffer,
	          mode,
	          size );

	return( result );
}

static int (*hmac_test_real_close)(int)  = NULL;
int hmac_test_close_attempts_before_fail = -1;

/* Custom close for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns 0 on success or -1 on error
 */
int close(
     int file_descriptor )
{
	if( hmac_test_real_close == NULL )
	{
		hmac_test_real_close = dlsym(
		                        RTLD_NEXT,
		                        "close" );

		if( hmac_test_real_close == NULL )
		{
			return( -1 );
		}
	}
	if( hmac_test_close_attempts_before_fail == 0 )
	{
		hmac_test_close_attempts_before_fail = -1;

		errno = EIO;

		return( -1 );
	}
	else if( hmac_test_close_attempts_before_fail > 0 )
	{
		hmac_test_close_attempts_before_fail--;
	}
	return( hmac_test_real_close(
	         file_descriptor ) );
}

static ssize_t (*hmac_test_real_read)(int, void *, size_t) = NULL;
int hmac_test_read_attempts_before_fail                    = -1;
ssize_t hmac_test_read_fail_result                         = -1;
int hmac_test_read_raise_signal                            = 0;

/* Custom read for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns the number of bytes read or hmac_test_read_fail_result on failure
 */
ssize_t read(
         int file_descriptor,
         void *buffer,
         size_t size )
{
	if( hmac_test_real_read == NULL )
	{
		hmac_test_real_read = dlsym(
		                       RTLD_NEXT,
		                       "read" );

		if( hmac_test_real_read == NULL )
		{
			return( -1 );
		}
	}
	if( hmac_test_read_raise_signal != 0 )
	{
		raise(
		 hmac_test_read_raise_signal );

		hmac_test_read_raise_signal = 0;
	}
	if( hmac_test_read_attempts_before_fail == 0 )
	{
		hmac_test_read_attempts_before_fail = -1;

		errno = EIO;

		return( hmac_test_read_fail_result );
	}
	else if( hmac_test_read_attempts_before_fail > 0 )
	{
		hmac_test_read_attempts_before_fail--;
	}
	return( hmac_test_real_read(
	         file_descriptor,
	         buffer,
	         size ) );
}

#if defined( HAVE_LOCALE_H )

static struct lconv *(*hmac_test_real_localeconv)(void) = NULL;
int hmac_test_localeconv_attempts_before_fail               = -1;

/* Custom localeconv for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns the locale data or NULL on error
 */
struct lconv *localeconv(
     void )
{
	if( hmac_test_real_localeconv == NULL )
	{
		hmac_test_real_localeconv = dlsym(
		                             RTLD_NEXT,
		                             "localeconv" );

		if( hmac_test_real_localeconv == NULL )
		{
			return( NULL );
		}
	}
	if( hmac_test_localeconv_attempts_before_fail == 0 )
	{
		hmac_test_localeconv_attempts_before_fail = -1;

		return( NULL );
	}
	else if( hmac_test_localeconv_attempts_before_fail > 0 )
	{
		hmac_test_localeconv_attempts_before_fail--;
	}
	return( hmac_test_real_localeconv() );
}

#endif /* defined( HAVE_LOCALE_H ) */

static int (*hmac_test_real_vsnprintf)(char *, size_t, const char *, va_list) = NULL;
int hmac_test_snprintf_attempts_before_fail                                   = -1;

/* Custom snprintf for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns the number of characters printed or -1 on error
 */
int snprintf(
     char *string,
     size_t size,
     const char *format,
     ... )
{
	va_list argument_list;

	int result = 0;

	if( hmac_test_real_vsnprintf == NULL )
	{
		hmac_test_real_vsnprintf = dlsym(
		                            RTLD_NEXT,
		                            "vsnprintf" );

		if( hmac_test_real_vsnprintf == NULL )
		{
			return( -1 );
		}
	}
	if( hmac_test_snprintf_attempts_before_fail == 0 )
	{
		hmac_test_snprintf_attempts_before_fail = -1;

		return( -1 );
	}
	else if( hmac_test_snprintf_attempts_before_fail > 0 )
	{
		hmac_test_snprintf_attempts_before_fail--;
	}
	va_start(
	 argument_list,
	 format );

	result = hmac_test_real_vsnprintf(
	          string,
	          size,
	          format,
	          argument_list );

	va_end(
	 argument_list );

	return( result );
}

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H )

static int (*hmac_test_real_EVP_DigestUpdate)(EVP_MD_CTX *, const void *, size_t) = NULL;
int hmac_test_evp_digestupdate_attempts_before_fail                               = -1;

/* Custom EVP_DigestUpdate for testing function error cases
 * Returns 1 on success or 0 on error
 */
int EVP_DigestUpdate(
     EVP_MD_CTX *context,
     const void *data,
     size_t size )
{
	if( hmac_test_real_EVP_DigestUpdate == NULL )
	{
		hmac_test_real_EVP_DigestUpdate = dlsym(
		                                   RTLD_NEXT,
		                                   "EVP_DigestUpdate" );

		if( hmac_test_real_EVP_DigestUpdate == NULL )
		{
			return( 0 );
		}
	}
	if( hmac_test_evp_digestupdate_attempts_before_fail == 0 )
	{
		hmac_test_evp_digestupdate_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_evp_digestupdate_attempts_before_fail > 0 )
	{
		hmac_test_evp_digestupdate_attempts_before_fail--;
	}
	return( hmac_test_real_EVP_DigestUpdate(
	         context,
	         data,
	         size ) );
}

static int (*hmac_test_real_EVP_DigestFinal_ex)(EVP_MD_CTX *, unsigned char *, unsigned int *) = NULL;
int hmac_test_evp_digestfinal_ex_attempts_before_fail                                          = -1;

/* Custom EVP_DigestFinal_ex for testing function error cases
 * Returns 1 on success or 0 on error
 */
int EVP_DigestFinal_ex(
     EVP_MD_CTX *context,
     unsigned char *hash,
     unsigned int *hash_size )
{
	if( hmac_test_real_EVP_DigestFinal_ex == NULL )
	{
		hmac_test_real_EVP_DigestFinal_ex = dlsym(
		                                     RTLD_NEXT,
		                                     "EVP_DigestFinal_ex" );

		if( hmac_test_real_EVP_DigestFinal_ex == NULL )
		{
			return( 0 );
		}
	}
	if( hmac_test_evp_digestfinal_ex_attempts_before_fail == 0 )
	{
		hmac_test_evp_digestfinal_ex_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_evp_digestfinal_ex_attempts_before_fail > 0 )
	{
		hmac_test_evp_digestfinal_ex_attempts_before_fail--;
	}
	return( hmac_test_real_EVP_DigestFinal_ex(
	         context,
	         hash,
	         hash_size ) );
}

static void (*hmac_test_real_EVP_MD_CTX_free)(EVP_MD_CTX *) = NULL;
int hmac_test_evp_md_ctx_free_attempts_before_arm           = -1;
int *hmac_test_evp_md_ctx_free_armed_counter                = NULL;
int hmac_test_evp_md_ctx_free_armed_value                   = 0;

/* Custom EVP_MD_CTX_free that arms another failure counter after the context was freed
 * This allows to fail a specific memory function call that follows the free
 */
void EVP_MD_CTX_free(
      EVP_MD_CTX *context )
{
	if( hmac_test_real_EVP_MD_CTX_free == NULL )
	{
		hmac_test_real_EVP_MD_CTX_free = dlsym(
		                                  RTLD_NEXT,
		                                  "EVP_MD_CTX_free" );

		if( hmac_test_real_EVP_MD_CTX_free == NULL )
		{
			return;
		}
	}
	hmac_test_real_EVP_MD_CTX_free(
	 context );

	if( hmac_test_evp_md_ctx_free_attempts_before_arm == 0 )
	{
		hmac_test_evp_md_ctx_free_attempts_before_arm = -1;

		if( hmac_test_evp_md_ctx_free_armed_counter != NULL )
		{
			*hmac_test_evp_md_ctx_free_armed_counter = hmac_test_evp_md_ctx_free_armed_value;
		}
	}
	else if( hmac_test_evp_md_ctx_free_attempts_before_arm > 0 )
	{
		hmac_test_evp_md_ctx_free_attempts_before_arm--;
	}
}

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) */

#if defined( HAVE_SIGNAL_H )

/* The type of a signal handler function
 */
typedef void (*hmac_test_sighandler_t)(int);

static hmac_test_sighandler_t (*hmac_test_real_signal)(int, hmac_test_sighandler_t) = NULL;
int hmac_test_signal_attempts_before_fail                                           = -1;

/* Custom signal for testing function error cases
 * Note this function might fail if compiled with optimization
 * Returns the previous handler on success or SIG_ERR on error
 */
hmac_test_sighandler_t signal(
                        int signum,
                        hmac_test_sighandler_t handler )
{
	hmac_test_sighandler_t result = NULL;

	if( hmac_test_real_signal == NULL )
	{
		hmac_test_real_signal = dlsym(
		                         RTLD_NEXT,
		                         "signal" );

		if( hmac_test_real_signal == NULL )
		{
			return( SIG_ERR );
		}
	}
	if( hmac_test_signal_attempts_before_fail == 0 )
	{
		hmac_test_signal_attempts_before_fail = -1;

		return( SIG_ERR );
	}
	else if( hmac_test_signal_attempts_before_fail > 0 )
	{
		hmac_test_signal_attempts_before_fail--;
	}
	result = hmac_test_real_signal(
	          signum,
	          handler );

	return( result );
}

#endif /* defined( HAVE_SIGNAL_H ) */
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) */
#endif /* defined( HAVE_HMAC_TEST_FUNCTION_HOOKS ) */
