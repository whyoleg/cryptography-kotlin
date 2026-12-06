/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

import ckbuild.*

plugins {
    id("ckbuild.multiplatform-library")
    id("ckbuild.multiplatform-provider-tests")
    id("ckbuild.multiplatform-xcframework")
}

description = "cryptography-kotlin OpenSSL3 provider (prebuilt) based on NativeBuilds"

kotlin {
    nativeTargets()

    compilerOptions {
        optIn.addAll(
            OptIns.ExperimentalForeignApi,
        )
    }

    sourceSets {
        commonMain.dependencies {
            api(projects.cryptographyProviderOpenssl3Api)
            api(libs.nativebuilds.openssl.libcrypto)
        }
    }
}

providerTests {
    packageName.set("dev.whyoleg.cryptography.providers.openssl3.prebuiltnativebuilds")
    imports.addAll(
        "dev.whyoleg.cryptography.providers.openssl3.*",
        "dev.whyoleg.cryptography.providers.openssl3.internal.cinterop.*",
    )
    providerInitializers.put("OpenSSL3_Prebuilt_NativeBuilds", "CryptographyProvider.Openssl3")
    testProviders.put("OpenSSL3_Prebuilt_NativeBuilds", "TestProvider.OpenSSL3(version = \"\${OPENSSL_version_major()}.\${OPENSSL_version_minor()}.\${OPENSSL_version_patch()}\")")
}
