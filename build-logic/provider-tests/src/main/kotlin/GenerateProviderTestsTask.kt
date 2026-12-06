/*
 * Copyright (c) 2024-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package ckbuild.providertests

import org.gradle.api.*
import org.gradle.api.file.*
import org.gradle.api.provider.*
import org.gradle.api.tasks.*

//@CacheableTask
abstract class GenerateProviderTestsTask : DefaultTask() {
    @get:Input
    abstract val packageName: Property<String>

    @get:Input
    abstract val imports: ListProperty<String>

    @get:Input
    abstract val providerInitializers: MapProperty<String, String>

    @get:Input
    abstract val testProviders: MapProperty<String, String>

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun generateTests() {
        val outputDirectory = outputDirectory.get().asFile

        check(outputDirectory.deleteRecursively()) { "Failed to cleanup files" }
        check(outputDirectory.mkdirs()) { "Failed to create directories" }

        val testProviders = testProviders.get()
        providerInitializers.get().forEach { (classifier, providerInitialization) ->
            outputDirectory.resolve("${classifier}_tests.kt").writeText(
                testsFileContent(
                    packageName = packageName.get(),
                    imports = imports.get(),
                    providerClassifier = classifier,
                    providerInitialization = providerInitialization,
                    testProvider = testProviders[classifier] ?: throw GradleException("Test provider is not declared for '$classifier'"),
                )
            )
        }
    }

    private fun testsFileContent(
        packageName: String,
        imports: List<String>,
        providerClassifier: String,
        providerInitialization: String,
        testProvider: String,
    ): String = buildString {
        appendLine("@file:Suppress(\"ClassName\")").appendLine()
        append("package ").appendLine(packageName).appendLine()

        (defaultImports + imports).forEach { append("import ").appendLine(it) }
        appendLine()

        appendLine("private val CRYPTOGRAPHY_PROVIDER = registerTestProvider($providerInitialization, $testProvider)").appendLine()

        testClasses.forEach { testClassName ->
            appendLine("class ${providerClassifier}_$testClassName : $testClassName(CRYPTOGRAPHY_PROVIDER)")
        }
        appendLine()
    }

    private companion object {
        private val defaultImports = listOf(
            "dev.whyoleg.cryptography.*",
            "dev.whyoleg.cryptography.tests.*",
            "dev.whyoleg.cryptography.tests.algorithms.*",
        )

        private val testClasses = listOf(
            "DefaultProviderTest",

            "Md5AlgorithmTest",
            "Sha1AlgorithmTest",
            "Sha224AlgorithmTest",
            "Sha256AlgorithmTest",
            "Sha384AlgorithmTest",
            "Sha512AlgorithmTest",
            "Sha3B224AlgorithmTest",
            "Sha3B256AlgorithmTest",
            "Sha3B384AlgorithmTest",
            "Sha3B512AlgorithmTest",
            "Ripemd160AlgorithmTest",

            "EdDsaAlgorithmTest",
            "HmacAlgorithmTest",

            "AesCmacAlgorithmTest",
            "AesEcbAlgorithmTest",
            "AesCbcAlgorithmTest",
            "AesCtrAlgorithmTest",
            "AesCfbAlgorithmTest",
            "AesCfb8AlgorithmTest",
            "AesOfbAlgorithmTest",
            "AesGcmAlgorithmTest",
            "AesCcmAlgorithmTest",
            "ChaCha20Poly1305AlgorithmTest",

            "EcdsaAlgorithmTest",
            "EcdhAlgorithmTest",
            "XdhAlgorithmTest",

            "DhAlgorithmTest",
            "DsaAlgorithmTest",

            "RsaPssAlgorithmTest",
            "RsaPkcs1SignatureAlgorithmTest",
            "RsaPkcs1EncryptionAlgorithmTest",
            "RsaOaepAlgorithmTest",
            "RsaRawAlgorithmTest",

            "HkdfAlgorithmTest",
            "Pbkdf2AlgorithmTest",
            "ScryptAlgorithmTest",
        )
    }
}
