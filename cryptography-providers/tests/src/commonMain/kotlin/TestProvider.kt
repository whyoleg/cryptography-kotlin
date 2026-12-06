/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests

import kotlinx.serialization.*

@Serializable
sealed class TestProvider {
    @Serializable
    sealed class JDK : TestProvider() {
        @SerialName("jdk.default")
        @Serializable
        data object Default : JDK() {
            override fun toString(): String = "JDK.Default"
        }

        @SerialName("jdk.bc")
        @Serializable
        data object BouncyCastle : JDK() {
            override fun toString(): String = "JDK.BouncyCastle"
        }
    }

    @SerialName("bouncycastle")
    @Serializable
    data object BouncyCastle : TestProvider()

    @SerialName("webcrypto")
    @Serializable
    data object WebCrypto : TestProvider()

    @SerialName("apple")
    @Serializable
    data object Apple : TestProvider()

    @SerialName("openssl3")
    @Serializable
    data class OpenSSL3(val version: String) : TestProvider() {
        // version has format like `OpenSSL 3.5.1 1 Jul 2025`
        fun isAtLeast(major: Int, minor: Int): Boolean {
            val (actualMajor, actualMinor) = version.substringAfter(" ").split(".").take(2).map(String::toInt)
            return actualMajor > major || (actualMajor == major && actualMinor >= minor)
        }
    }

    @SerialName("cryptokit")
    @Serializable
    data object CryptoKit : TestProvider()
}

val TestProvider.isJdk: Boolean get() = this is TestProvider.JDK
val TestProvider.isJdkDefault: Boolean get() = this == TestProvider.JDK.Default
val TestProvider.isJdkBouncyCastle: Boolean get() = this == TestProvider.JDK.BouncyCastle
val TestProvider.isBouncyCastle: Boolean get() = this == TestProvider.BouncyCastle
val TestProvider.isWebCrypto: Boolean get() = this == TestProvider.WebCrypto
val TestProvider.isApple: Boolean get() = this == TestProvider.Apple
val TestProvider.isCryptoKit: Boolean get() = this == TestProvider.CryptoKit
val TestProvider.isOpenssl3: Boolean get() = this is TestProvider.OpenSSL3
inline fun TestProvider.isOpenssl3(block: TestProvider.OpenSSL3.() -> Boolean): Boolean = this is TestProvider.OpenSSL3 && block(this)
