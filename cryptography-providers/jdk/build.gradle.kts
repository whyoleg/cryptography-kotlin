/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

import ckbuild.*

plugins {
    id("ckbuild.multiplatform-library")
    id("ckbuild.multiplatform-provider-tests")
}

description = "cryptography-kotlin JDK provider"

kotlin {
    // JDK 25 and 26 are used to test post-quantum algorithms (available since JDK 24)
    jvmTarget(jdkAdditionalTestVersions = setOf(8, 11, 17, 25, 26), useJdkRelease8 = false)

    compilerOptions {
        optIn.addAll(
            OptIns.DelicateCryptographyApi,
            OptIns.CryptographyProviderApi,
        )
    }

    sourceSets {
        jvmMain.dependencies {
            api(projects.cryptographyCore)
            implementation(projects.cryptographyProviderBase)
        }
    }
}

providerTests {
    packageName.set("dev.whyoleg.cryptography.providers.jdk")
    providerInitializers.put("JDK_Default", "CryptographyProvider.JDK")
}
