/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

import ckbuild.*

plugins {
    id("ckbuild.multiplatform-provider-tests")
}

kotlin {
    androidLibraryTarget()

    sourceSets {
        commonTest.dependencies {
            implementation(projects.cryptographyProviderBouncycastle)
        }
    }
}

providerTests {
    packageName.set("dev.whyoleg.cryptography.providers.bouncycastle.android")
    imports.addAll("dev.whyoleg.cryptography.providers.bouncycastle.*")
    providerInitializers.put("BouncyCastle_Android", "CryptographyProvider.BouncyCastle")
}
