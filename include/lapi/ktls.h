/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 SUSE LLC Avinesh Kumar <avinesh.kumar@suse.com>
 */

#ifndef LAPI_KTLS_H__
#define LAPI_KTLS_H__

#include "config.h"

#include <stdint.h>

#ifdef HAVE_LINUX_TLS_H
#include <linux/tls.h>
#endif

#ifndef HAVE_LINUX_TLS_H

/**
 * struct tls_crypto_info - kTLS cipher parameters.
 * @version: TLS protocol version.
 * @cipher_type: cipher suite identifier.
 */
struct tls_crypto_info {
	uint16_t version;
	uint16_t cipher_type;
};

/**
 * struct tls12_crypto_info_aes_gcm_128 - kTLS AES-GCM-128 parameters.
 * @info: protocol version and cipher suite.
 * @iv: initialisation vector.
 * @key: encryption key.
 * @salt: key salt.
 * @rec_seq: record sequence number.
 */
struct tls12_crypto_info_aes_gcm_128 {
	struct tls_crypto_info info;
	unsigned char iv[8];
	unsigned char key[16];
	unsigned char salt[4];
	unsigned char rec_seq[8];
};

/* TLS socket options and AES-GCM-128 cipher parameters. */
# define TLS_TX				1
# define TLS_1_2_VERSION		0x0303
# define TLS_CIPHER_AES_GCM_128		51
# define TLS_CIPHER_AES_GCM_128_IV_SIZE	8
# define TLS_CIPHER_AES_GCM_128_TAG_SIZE	16

#endif

#endif /* LAPI_KTLS_H__ */
