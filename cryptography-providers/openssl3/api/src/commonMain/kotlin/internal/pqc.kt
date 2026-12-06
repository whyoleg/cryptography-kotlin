/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.openssl3.internal

import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.openssl3.internal.cinterop.*
import kotlinx.cinterop.*
import platform.posix.*

// ML-KEM, ML-DSA and SLH-DSA are available since OpenSSL 3.5
@OptIn(UnsafeNumber::class)
internal val isPqcSupported: Boolean by lazy {
    val version: Long = OpenSSL_version_num().convert()
    version >= 0x30500000L
}

@OptIn(UnsafeNumber::class)
internal fun pqcDecodeRawPublicKey(algorithm: String, bytes: ByteArray): CPointer<EVP_PKEY> = checkError(
    EVP_PKEY_new_raw_public_key_ex(null, algorithm, null, bytes.safeRefToU(0), bytes.size.convert())
)

@OptIn(UnsafeNumber::class)
internal fun pqcDecodeRawPrivateKey(algorithm: String, bytes: ByteArray): CPointer<EVP_PKEY> = checkError(
    EVP_PKEY_new_raw_private_key_ex(null, algorithm, null, bytes.safeRefToU(0), bytes.size.convert())
)

// the key pair is deterministically generated from the seed
@OptIn(UnsafeNumber::class)
internal fun pqcGenerateKey(algorithm: String, seed: ByteArray?): CPointer<EVP_PKEY> = with_PKEY_CTX(algorithm) { context ->
    checkError(EVP_PKEY_keygen_init(context))
    if (seed != null) checkError(
        EVP_PKEY_CTX_set_params(
            context,
            OSSL_PARAM_array(OSSL_PARAM_construct_octet_string("seed".cstr.ptr, seed.safeRefTo(0), seed.size.convert()))
        )
    )
    val pkeyVar = alloc<CPointerVar<EVP_PKEY>>()
    checkError(EVP_PKEY_generate(context, pkeyVar.ptr))
    checkError(pkeyVar.value)
}

// returns `null` if the key was created without seed (e.g., from the expanded private key)
@OptIn(UnsafeNumber::class)
internal fun pqcGetSeed(key: CPointer<EVP_PKEY>, seedSize: Int): ByteArray? = memScoped {
    val seed = ByteArray(seedSize)
    val lenVar = alloc<size_tVar>()
    val result = seed.usePinned {
        EVP_PKEY_get_octet_string_param(key, "seed", it.safeAddressOfU(0), seed.size.convert(), lenVar.ptr)
    }
    if (result != 1) {
        ERR_clear_error()
        return null
    }
    seed.ensureSizeExactly(lenVar.value.convert())
}

internal fun MemScope.pqcSignatureParams(
    context: ByteArray?,
    deterministic: Boolean,
    // when `true`, the message is passed as is to the internal signing function (e.g., for pre-hash variants)
    rawMessage: Boolean,
): CValuesRef<OSSL_PARAM>? = OSSL_PARAM_array(
    context?.let {
        @OptIn(UnsafeNumber::class)
        OSSL_PARAM_construct_octet_string("context-string".cstr.ptr, it.safeRefTo(0), it.size.convert())
    },
    if (deterministic) OSSL_PARAM_construct_int("deterministic".cstr.ptr, alloc<IntVar> { value = 1 }.ptr) else null,
    if (rawMessage) OSSL_PARAM_construct_int("message-encoding".cstr.ptr, alloc<IntVar> { value = 0 }.ptr) else null,
)

@OptIn(UnsafeNumber::class)
internal fun pqcSign(
    key: CPointer<EVP_PKEY>,
    data: ByteArray,
    createParams: MemScope.() -> CValuesRef<OSSL_PARAM>?,
): ByteArray = memScoped {
    val context = checkError(EVP_MD_CTX_new())
    try {
        checkError(EVP_DigestSignInit_ex(context, null, null, null, null, key, createParams()))
        data.usePinned {
            val siglen = alloc<size_tVar>()
            checkError(EVP_DigestSign(context, null, siglen.ptr, it.safeAddressOfU(0), data.size.convert()))
            val signature = ByteArray(siglen.value.convert())
            checkError(EVP_DigestSign(context, signature.refToU(0), siglen.ptr, it.safeAddressOfU(0), data.size.convert()))
            signature.ensureSizeExactly(siglen.value.convert())
        }
    } finally {
        EVP_MD_CTX_free(context)
    }
}

// returns `null` if the signature is valid, or an error message otherwise
@OptIn(UnsafeNumber::class)
internal fun pqcVerify(
    key: CPointer<EVP_PKEY>,
    data: ByteArray,
    signature: ByteArray,
    createParams: MemScope.() -> CValuesRef<OSSL_PARAM>?,
): String? = memScoped {
    val context = checkError(EVP_MD_CTX_new())
    try {
        checkError(EVP_DigestVerifyInit_ex(context, null, null, null, null, key, createParams()))
        val result = data.usePinned { dataPin ->
            signature.usePinned { sigPin ->
                EVP_DigestVerify(
                    context,
                    sigPin.safeAddressOfU(0),
                    signature.size.convert(),
                    dataPin.safeAddressOfU(0),
                    data.size.convert()
                )
            }
        }
        when (result) {
            1    -> null
            else -> {
                // malformed signatures (e.g., with wrong size) are reported as errors
                ERR_clear_error()
                "Signature verification failed"
            }
        }
    } finally {
        EVP_MD_CTX_free(context)
    }
}

@OptIn(UnsafeNumber::class)
internal fun pqcEncapsulate(key: CPointer<EVP_PKEY>): Pair<ByteArray, ByteArray> = with_PKEY_CTX(key) { context ->
    checkError(EVP_PKEY_encapsulate_init(context, null))
    val ciphertextLen = alloc<size_tVar>()
    val secretLen = alloc<size_tVar>()
    checkError(EVP_PKEY_encapsulate(context, null, ciphertextLen.ptr, null, secretLen.ptr))
    val ciphertext = ByteArray(ciphertextLen.value.convert())
    val secret = ByteArray(secretLen.value.convert())
    checkError(EVP_PKEY_encapsulate(context, ciphertext.refToU(0), ciphertextLen.ptr, secret.refToU(0), secretLen.ptr))
    secret.ensureSizeExactly(secretLen.value.convert()) to ciphertext.ensureSizeExactly(ciphertextLen.value.convert())
}

@OptIn(UnsafeNumber::class)
internal fun pqcDecapsulate(key: CPointer<EVP_PKEY>, ciphertext: ByteArray): ByteArray = with_PKEY_CTX(key) { context ->
    checkError(EVP_PKEY_decapsulate_init(context, null))
    ciphertext.usePinned { pin ->
        val secretLen = alloc<size_tVar>()
        checkError(EVP_PKEY_decapsulate(context, null, secretLen.ptr, pin.safeAddressOfU(0), ciphertext.size.convert()))
        val secret = ByteArray(secretLen.value.convert())
        checkError(EVP_PKEY_decapsulate(context, secret.refToU(0), secretLen.ptr, pin.safeAddressOfU(0), ciphertext.size.convert()))
        secret.ensureSizeExactly(secretLen.value.convert())
    }
}
