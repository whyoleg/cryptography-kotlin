/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

import ckbuild.*

plugins {
    id("ckbuild.multiplatform-library")
    id("ckbuild.multiplatform-provider-tests")
}

description = "cryptography-kotlin BouncyCastle provider"

kotlin {
    jvmTarget()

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
            implementation(libs.bouncycastle)

            // only needed to provide `JdkExtension` for JDK provider, if it's used
            compileOnly(projects.cryptographyProviderJdk)
        }
        jvmTest.dependencies {
            implementation(projects.cryptographyProviderJdk)
        }
    }
}

providerTests {
    packageName.set("dev.whyoleg.cryptography.providers.bouncycastle")
    imports.addAll("dev.whyoleg.cryptography.providers.bouncycastle.*")
    providerInitializers.put("BouncyCastle", "CryptographyProvider.BouncyCastle")
}
