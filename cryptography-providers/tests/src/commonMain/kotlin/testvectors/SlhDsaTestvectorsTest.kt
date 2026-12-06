/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.testvectors

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import kotlin.test.*

// Test vectors from NIST ACVP (https://github.com/usnistgov/ACVP-Server), FIPS 205
// big outputs are compared via SHA-256 of their values
abstract class SlhDsaTestvectorsTest(provider: CryptographyProvider) : AlgorithmTest<SLHDSA>(SLHDSA, provider) {

    private class KeyVector(
        val tcId: Int,
        val parameterSet: SLHDSA.ParameterSet,
        val privateKey: String,
        val publicKey: String,
    )

    // deterministic signing
    private class SigGenVector(
        val tcId: Int,
        val parameterSet: SLHDSA.ParameterSet,
        val privateKey: String,
        val publicKey: String,
        val message: String,
        val context: String,
        val preHashDigest: CryptographyAlgorithmId<Digest>?,
        val signatureSha256: String,
    )

    private val keyVectors = listOf(
        KeyVector(
            tcId = 1,
            parameterSet = SLHDSA.ParameterSet.SHA2_128s,
            privateKey = (
                "1010a04fbdbbe331ef54e52b4e58bcb00a7334ac5998af386cd155d989d6246c50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465" +
                "d64b2056"
            ),
            publicKey = "50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465d64b2056",
        ),
        KeyVector(
            tcId = 11,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128s,
            privateKey = (
                "c13b555bad20c172b8702e3089583b24be3132e870df144768c86f9cf7c0300554196874e067b61054299203378df038c4745d9ca27f6a09ca30b1e6" +
                "6f77c406"
            ),
            publicKey = "54196874e067b61054299203378df038c4745d9ca27f6a09ca30b1e66f77c406",
        ),
        KeyVector(
            tcId = 21,
            parameterSet = SLHDSA.ParameterSet.SHA2_128f,
            privateKey = (
                "e5a7e79dc46b94bde6cbffc93ecad53c2598a43798e5e2b37ce6554ee2e0b94a0fe9f62e3bfe273ba8e205bf8b4d8e2487bdf348ee063567c9e4f05f" +
                "bd7bd7a6"
            ),
            publicKey = "0fe9f62e3bfe273ba8e205bf8b4d8e2487bdf348ee063567c9e4f05fbd7bd7a6",
        ),
        KeyVector(
            tcId = 31,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128f,
            privateKey = (
                "f90d489f34b126b49fa16c118464c33a59bb92c38104a17ec8a779a284f1c8814da13165d75c1ab54de5ef827cd52e57e638b304afe165140d9fd093" +
                "4b110563"
            ),
            publicKey = "4da13165d75c1ab54de5ef827cd52e57e638b304afe165140d9fd0934b110563",
        ),
        KeyVector(
            tcId = 41,
            parameterSet = SLHDSA.ParameterSet.SHA2_192s,
            privateKey = (
                "d08bb6f89d7de5cd278a63db307e7b1e03b451581f4c96d2fc2a0a9952b69f67b0d6f36f9ffb7b187b5950b1a717c96cdab8eb6860170221ce520c3a" +
                "8eb37b0b1c5a2dc4af309f50895b8a319ca3fa026cd4d8a1f17f91746c32f85522bcba51"
            ),
            publicKey = "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50895b8a319ca3fa026cd4d8a1f17f91746c32f85522bcba51",
        ),
        KeyVector(
            tcId = 51,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192s,
            privateKey = (
                "4714a7bfa4ddbcf724a11b7cd6006b664b9e9f533a487115e5f3a9ea93b669d91175fcb484f614893b5e8ac276aa9a76fb6f1c24674cc50cdb8827f5" +
                "b9c4005c6ef76358d2d8e1b89c153106848c16a7b9b207b4ebac125da62f1bad86be5908"
            ),
            publicKey = "fb6f1c24674cc50cdb8827f5b9c4005c6ef76358d2d8e1b89c153106848c16a7b9b207b4ebac125da62f1bad86be5908",
        ),
        KeyVector(
            tcId = 61,
            parameterSet = SLHDSA.ParameterSet.SHA2_192f,
            privateKey = (
                "b27ae7a63b7a295414c67ed07a71de294ca8b787ab3e7296faef2a73b959ddd85927461b7d55139cdb371fb2392bed800df84829bdde95a709996f8c" +
                "9a2a8cf7af25b8380426cf4a292b3c5f632b9af915571cbb3c53cc0ce904336242234715"
            ),
            publicKey = "0df84829bdde95a709996f8c9a2a8cf7af25b8380426cf4a292b3c5f632b9af915571cbb3c53cc0ce904336242234715",
        ),
        KeyVector(
            tcId = 71,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192f,
            privateKey = (
                "34ce82763faca5c55561f7c757403f752965b3de6a244299d376fcb8fa65f0c8191c7a9b0d16f468a0b84f34503c9c744bba54e1d3ef9f8725f51476" +
                "41f6ef7417b8969c3a42e82f8493848f37617a2e4c955b928f7c9475a69a4e429c412f9a"
            ),
            publicKey = "4bba54e1d3ef9f8725f5147641f6ef7417b8969c3a42e82f8493848f37617a2e4c955b928f7c9475a69a4e429c412f9a",
        ),
        KeyVector(
            tcId = 81,
            parameterSet = SLHDSA.ParameterSet.SHA2_256s,
            privateKey = (
                "d4466e3880072adab7912c3f611586dfab5a1eb795ac29346dbb3ebc78a99886c5353a37929df10759c1563b51f6b220d9181f9fd048247038059561" +
                "ec0b2c79350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e29306f92e3d8649facaab44b854c963e587cd93b9b7f146b6" +
                "78f3b1f0e74c9fdd"
            ),
            publicKey = (
                "350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e29306f92e3d8649facaab44b854c963e587cd93b9b7f146b678f3b1f0" +
                "e74c9fdd"
            ),
        ),
        KeyVector(
            tcId = 91,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256s,
            privateKey = (
                "ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d4" +
                "3f73d7550251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f165" +
                "5c8db8755af5b4d6"
            ),
            publicKey = (
                "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db875" +
                "5af5b4d6"
            ),
        ),
        KeyVector(
            tcId = 101,
            parameterSet = SLHDSA.ParameterSet.SHA2_256f,
            privateKey = (
                "c4711bde138615ea3fb84b813eef63b512f375956fac116688f95331282325644ba9e6cd1b3ee36c195b76bd61bfaee3a40d9fce630adb99a0830698" +
                "4c59b3f9b3d367c8b4df405782060f5b302fe1074a715540a5a44ee0af79a71ce176e7a0768d3ae1da73026e447a987de208ff5561eb27100f23d72c" +
                "9826d1bc8f33e971"
            ),
            publicKey = (
                "b3d367c8b4df405782060f5b302fe1074a715540a5a44ee0af79a71ce176e7a0768d3ae1da73026e447a987de208ff5561eb27100f23d72c9826d1bc" +
                "8f33e971"
            ),
        ),
        KeyVector(
            tcId = 111,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256f,
            privateKey = (
                "8d2961b709d8e78fc87292d681889c88b3a641ff2b8b7d478fd80c09560a838be6d7ce3422c74210f9aa6d694b4e02543f8fcd664094bea369e0fc8d" +
                "7cfbc538d435bd344b6c021bcb24de12b5b59857c26132fd17dd1fbc8b252a453af3fd53d5996acc6a94aa14e576382ecde5a5f7d712bf94900db608" +
                "721fa450d30348f0"
            ),
            publicKey = (
                "d435bd344b6c021bcb24de12b5b59857c26132fd17dd1fbc8b252a453af3fd53d5996acc6a94aa14e576382ecde5a5f7d712bf94900db608721fa450" +
                "d30348f0"
            ),
        ),
    )

    private val sigGenVectors = listOf(
        SigGenVector(
            tcId = 4,
            parameterSet = SLHDSA.ParameterSet.SHA2_128f,
            privateKey = (
                "752364b11c55174659b4f7fb2ddc81df0365d75a7cc3291a18481e1acf6435c6cd5fe6e49fc41d8235a6afec23aa4ef68ff25fd2b175c845d1c119e4" +
                "a114927d"
            ),
            publicKey = "cd5fe6e49fc41d8235a6afec23aa4ef68ff25fd2b175c845d1c119e4a114927d",
            message = "b2",
            context = (
                "c775c2f94d6eb8224be18e524116740943105ee4ed109bd8ce24907dd4a9d1844a92bfce30a7b0eeb0ffec44426eb6e0f7dd99a843bdbb8744f3a1fe" +
                "5d69213726d0c0f8f76ce7dcb9a2a2a897dfcc7022ede7f5e1f7550b8ab63b17846a9053a884240fded9ceded37aa098c8453d7f0b2668eebcc9bb4b" +
                "df9fd1c64bba57593a6aeed55fd7978bdca3bf9c4335aa5c7c86d2dcc4cbbd975984e77564aa829217e3cd73a2ba06dd022cba7a6015cfc6153570ce" +
                "4c6e3d08de909065b599b8961e1fb212fbc091ed541e4a01d49c27eaea9c0f1c41a1b2c9f6c93433a85afc4d2e8e178800ba632552b16fff3734d212" +
                "c439c0b1e6e62435a8"
            ),
            preHashDigest = null,
            signatureSha256 = "1fc7c2f71d5ce21ea1aaf22d59fe793e69a54c7ca17cd31f67bed5ef4cc634d9",
        ),
        SigGenVector(
            tcId = 16,
            parameterSet = SLHDSA.ParameterSet.SHA2_128f,
            privateKey = (
                "a2bbdbd2c0cc5fbcbaba403b45c691feaf7ad5a889bbaf37d51f2b64ecb20c639bf64a91405be9afe8fbecd48c693899dd89f7d44dd67cbf50416053" +
                "64bb2f1e"
            ),
            publicKey = "9bf64a91405be9afe8fbecd48c693899dd89f7d44dd67cbf5041605364bb2f1e",
            message = "9e",
            context = (
                "b6da10d96ff6530f8c60712a2dc4e026e1fa23522fc3ceb879ff2b362f5e7f40bab764a6af3e5abfc6c74b16e3e7265202ce44bd9b54991a80bf18c9" +
                "b619d6d87755125417e3f426b8bfa7c9de4e7891c9e1500536f695cd0b7b89a364127e6d902a645c79ef3453d37bb43122a59609637ddc34876602dc" +
                "b18c444b36c8a16df0c96e7457dc0ea515d86c39d2475950c6c06c067f6e37ff9ebc3888954a2c40b487787cf55dc9cf835ca3bf66a098e914d99563" +
                "0855f4684664d121ab9201b998d2da6b316e2a5c23745b74d77d6370dee41a9703c4138ef2a9eb20b9ec44dfd07b3dc91076cd2f7199271ce4e71231" +
                "848b0ef071d234d59cebe2ff"
            ),
            preHashDigest = SHA3_512,
            signatureSha256 = "de512da21a976e9d0bd33fec770c99bdf255a91f5bf8b9ed8a0c8cfbf53db9b8",
        ),
        SigGenVector(
            tcId = 25,
            parameterSet = SLHDSA.ParameterSet.SHA2_192f,
            privateKey = (
                "8b6a01dba43d620d320522d0489f771a402c250a14056ce15e9f33d90a44b2d6c5961cc92e365bdb9415010c93e61ce7f068d6ec756d0a621934983e" +
                "ed2c7a01e099c696faf40c3da60b8f1c0702d0da5809c04170de5ea15017835515345b22"
            ),
            publicKey = "f068d6ec756d0a621934983eed2c7a01e099c696faf40c3da60b8f1c0702d0da5809c04170de5ea15017835515345b22",
            message = "cb",
            context = "",
            preHashDigest = null,
            signatureSha256 = "1f99a8dc9274eb9929d225ea83f89ea7f84486dfbb6ed6f578e5886ab90eca83",
        ),
        SigGenVector(
            tcId = 37,
            parameterSet = SLHDSA.ParameterSet.SHA2_192f,
            privateKey = (
                "328546e7398ee401f7e6c817517dbda6bd4892b38a8e8ddb84c0ffceae4ff813c9cd35453d85b72a7a86b32b130a2e7dccb1a9425f260236f3913587" +
                "850c5b089596839bd9efb080b6c74d1f86e4e4ca065ac32c38662dd45f4fc89333f35ff6"
            ),
            publicKey = "ccb1a9425f260236f3913587850c5b089596839bd9efb080b6c74d1f86e4e4ca065ac32c38662dd45f4fc89333f35ff6",
            message = "16",
            context = (
                "e5bf07c96b270492690e3eca6b564edc2521b938f4162aa72e69c816041a24d5b37323a4a0a6e565668d2f6120ce7cb6c27953403ab5690864a86f50" +
                "8d6a20996f5f98e80c10557961f3ed5d1f8e509eb9558125b393344b5b2fb5f61f475954ea4eef716c360b439e07d46e01c438199e8e97e6be0be75e" +
                "d0041e1753f4803662ef2157a8ee2d513b3f309bf204507a4709eaa07dbc430ca6985f99884682cea2c773523e8023892f15a202178df7309ea65ed6" +
                "c223fed64260d8cb775c67de414829ea35ef21a6dfadc37b92856d7e64d7f6ef25c4"
            ),
            preHashDigest = SHA512,
            signatureSha256 = "5298dbae4fe3cfaa39af20f7daafb3123a732ddc1d39e26e34ce25dc03cd1618",
        ),
        SigGenVector(
            tcId = 42,
            parameterSet = SLHDSA.ParameterSet.SHA2_256f,
            privateKey = (
                "7ab0d9cd2b74030c6989b1986d28d55dd0aab6318924e6ca9e96d2aeec6b4b65f1d16b5dabdf01c1b3e6f07714ca9cd94556ffc7ee94103b5074c5b1" +
                "06a1e192cff2c8e5af44eefba2029c0f31512fad0da29b1c8832d861971fa41550f6aa352b2cc7608e20a4fd31545e4805aed730fdd8ff1015d36928" +
                "f95f8bd91066f06e"
            ),
            publicKey = (
                "cff2c8e5af44eefba2029c0f31512fad0da29b1c8832d861971fa41550f6aa352b2cc7608e20a4fd31545e4805aed730fdd8ff1015d36928f95f8bd9" +
                "1066f06e"
            ),
            message = "3e",
            context = "",
            preHashDigest = null,
            signatureSha256 = "5826e6297eabe292c3f5501fdad2b45f875f473c2b00f9f835c581842a8faf77",
        ),
        SigGenVector(
            tcId = 49,
            parameterSet = SLHDSA.ParameterSet.SHA2_256f,
            privateKey = (
                "115bca1abf215f1fa6cd02a648df9f0aba42252f81c8f3b00bd5465bef0a3bd9e5f11624fbd0636ed7f29295d51a2b9eb5240e391833ff421c20a844" +
                "39bd442e2cf825d8e0cae5529b7b85afee206b3b106cb4cfa706c27e61750968ea53b7981c9248e3ea7278427adfa67d72263c0cd12b292c4646250e" +
                "77ce49d2fec19db4"
            ),
            publicKey = (
                "2cf825d8e0cae5529b7b85afee206b3b106cb4cfa706c27e61750968ea53b7981c9248e3ea7278427adfa67d72263c0cd12b292c4646250e77ce49d2" +
                "fec19db4"
            ),
            message = "0d",
            context = (
                "983d451d4f1cf90facd050b5c6cf0ced4fea836a463370fe4cb55c118b7008fb815578e7316437ba40870b2d57d3110601d188720d2b181124778186" +
                "d63997b8fda888d8d60ebfd85d91965e449475cd3c334b222906a30a2e4ef5f03c944bd6e650c1cda14d3a4df3b179b03646601968be1b22107d08bf" +
                "752925105bb28ad642cca5a4aedd8c57565b9f31c61834535f50a3c66b8ea28bf570ab2da490a893e340c96a9abf6a0c8586b0b308fd2f2056caa104" +
                "466d160b363f6419ea11dd070ea82ff6398b1e0154ea348199d9ca5989953e8298b73b123602f5b8c0bff6b9084a8cd356b9b5954d39bb82804d"
            ),
            preHashDigest = SHA3_256,
            signatureSha256 = "fd60147c389cb6335cdea66dfe67a2236802fdd3f0dd2af0ec4f77b8686a68aa",
        ),
        SigGenVector(
            tcId = 62,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128f,
            privateKey = (
                "8d53072d85564b96e50ddaa51b5c7cf04157a415f203fd3e96e05d488d1bb87f87e6f2ad19827a9d36adbd08fc69e0b2e5eb4dd21e4c15eefa4ee6bb" +
                "ef1cf1d6"
            ),
            publicKey = "87e6f2ad19827a9d36adbd08fc69e0b2e5eb4dd21e4c15eefa4ee6bbef1cf1d6",
            message = "7e",
            context = (
                "f0ccde371c634cb5b78778b17c44fc163cdb63f12c797705041d31a57050f2cbd536ee6f60134c32a50911f4d4e13321c421435cfcfaa8df3c3e4a69" +
                "95f1bfc87b4c93b065c0387f375fecd558b3444e86c79630186e1769e653309992849291de69a71830bae85a515bca14638e336cd8dded27829e3223" +
                "65c36a4d1b8adb027450638b1f1c2b73ef19ce4b917c2c50a14b236e8606e142f5c6345b2dd77420a75c9190ded4b7fb4b732e64e028e99a1f98258f" +
                "aa825e05e04160d61776e71d7daf737b174ce8c6dbcdf0e50bc284569d4cd215f4f2d01ad7a8dcc69b92c93b59392665"
            ),
            preHashDigest = null,
            signatureSha256 = "2ec7639d6e76cc6d58864f5efa19b29e667949a0ea5175200c56155b4f0cb5d0",
        ),
        SigGenVector(
            tcId = 72,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128f,
            privateKey = (
                "6276aee380ce6fadb13432d97d965f1ca11b71924a1f67c4f1cd71e4299da10a06da866e8390cd2ddbd617103c138493b483c15962c97cfb1bce8b7a" +
                "a5908939"
            ),
            publicKey = "06da866e8390cd2ddbd617103c138493b483c15962c97cfb1bce8b7aa5908939",
            message = (
                "eb8a1d6b635d816bd211f878c5a04a48224a0ae9040e456677d217dc0b3242291c20e7401178cb1f0b79e350b8f69a82ea5ce1b8c24434d3cb2fe42e" +
                "7d8de4b562b06f602234a40403cd2d38e110965c019569efe7a5da8c800a75b67cceec39b2c5614e529b18544bc95d9dd0b4dd40e661fd6ac6967ac4" +
                "ffc2fc3b88efcd616afeedbf517cbdfe0030856269d94e7d45fda64a2f57389f84b2ca109a1884d02bc7771f31233e8cab2cc2fe36ff77cad296530c" +
                "c0f828e11e1fe38f08682bc22ebb61e0a42113990a6642583856bf6742d379c5dbb38c8ca81b4045bd49f3ee85fa55f566b99d4b5c2fbf4d85d0fc5f" +
                "65a0d8fc56b0bd84b1c89a426d6fc8cab4c72935b524071bcfcf7598373d54425daeb58614a7b5ae300a1a6ed46d1bd1c7f68ad9135a0d1a26eca30c" +
                "5eee8ecb366eaf894190c13ea13c90c33f2e0773dcd486c5098bb10d37f616d5e657eac0cd599ddce0f8a64ebc9465c46745113dc2896449ae5c25d3" +
                "4b9081e8df7ed30600f808506bcafc401d35212f5ffc9eb9dff654b95eeab8d5aa08a6dd38c484dec4c4c106fef0331643c2346732d0dcf26db9ac64" +
                "5d97cbc1fe06419fe13f02519d54003cef0c728b5ab1512aacb6dceca7881d3b152132c500b012717c8ec794ece01e0ebd847a8bf5c2868f5dcc7110" +
                "78bd2ea8d4ef32bb63bdc06997684de141aef71ec754aad530f12b48dd9582c119a9d9ca6f0843e4ffe563675aab7c200a6325df8e8bb951879eb118" +
                "d331a1c6251a1413885844668e85aa81a63174e20aff797f5ca7dc2ebd6222b46fd269a9670999ce8d861f84e382876aba77b3aa5321ea3dda08d0be" +
                "e9a29aa8dd28e916ef64f85adcc704f43c54882c65c5d1580a00dd58e8590d5f647595927b5bd96bafed2f8bcfbeaa307ad296e76834337e341604b6" +
                "9398031ff0c81887f77ec7d33cf1619943066e0eb670f1ec79fd287cfc8c10432f155c108673923dcc61a16bbf0fe591b12f0b455933cbf0a98a9382" +
                "06e5e898ea86e3218213c94e4cc74182619a760c802e62e424fac91237de234fc2de050ee30205351c65bf13142f40224503cfcdda55610bf3cc9aef" +
                "bcff874127dd7e8dea878530675161e13956b0bfea8611be204b2d416bef9569326c867d46f869c5ef2ba957c2ef180796ccfa8935cd5c437cce3a90" +
                "a26eb893de48207f58f7ae34dfe68c47c98e8d5adbd0af248374b153ecdf75f42c49ab7c7373e54f4af3d745f17dfee7204823f2c367da4eea2c06c4" +
                "976b73303d9fb1decead90ec8150c2b61e9950893949be5f10b394de287a290460669f0daaf6df41073730dfa833a5574503c81430662b36781e271c" +
                "e1b915fe8d392026a707b9e7ad81f0647f377d37cf75973d78b73d808d471564dd8cc3f79cb017256b75cddd4041cb6de7b97d8d8204a9a4b0b2afa4" +
                "5e8b9b74e5fa2878efd71dfdc5003c781a48ef285b9b0c29bbfa5f0605b2cfbaaddc25a7ede72530692709f3e23988e20aae57806c5d818433895c0b" +
                "2b92a0f9cb00374de2472771c85c85dd203fb218058b98a5ab9abae42908ef1458ee8def042a3394518d6da353021a2642ab8c229eb4f9b882a423fe" +
                "9488db50eb7a73e382c888ac6250ccff441a49ce984f6d0458da8fccd20fb88cd695e51e8db1be9dd1b375b0b0e4fc2d81cbc83a30f99379a76802a9" +
                "184596f87838915e7e4ecb0c557ac82cc8146d5a83a811690830c467f4636c58be131799df3ec41d3e80d59235d16af56187dd13c1c0bd30de76373c" +
                "55cfde54e000ddbf6f29b4a6282e1a40d8efdf3f6d1a37d2b74d599cd387c294e4ec4c59c1ae821510d70f985a94601a5d90b7a10b1c29a1299f0263" +
                "15ee977ec10e3b884977d18f91eb5c96bb6172bab06e8b6b0684a2207595d1923e14006d6ecbf9cd4f1189e8fcbd26ad3c9f36fb324077155c064abb" +
                "db8a9ad260ce4db7999836f25ca5fa2884e77250407eaa106731618bcb9905a5bd56724a390ecf6e0e662ce7af9e2d94cc43ae61ab07114ed4d4e02f" +
                "3d5c1ec57fe5918939c76b33491e5852cd7ee448619ee8e95f858a4fdfac11a541188c66b8fa6694e78e32b42d0de73656f1fae57a2248c9c3d6c0e5" +
                "7978186c7b98413054af43c8645e6aaa68abc01f6b04c7f8188c3e8249e116fcc2caf352399a5fed2c533b1ee91372b8a592abd9d282b06cca51"
            ),
            context = (
                "087259b1b3b14e466784b9a4945415e2485ff6fd06a7f9fd353bf773d371c0f122ba480c6eb95a9f603031a35a47f6c95680152274d40b517fc86b0e" +
                "51af76982813"
            ),
            preHashDigest = SHA224,
            signatureSha256 = "a0221674a80a5bf0b37dd034a64624e4fadf85c5ff9f6c2a57904a9e4fe60026",
        ),
        SigGenVector(
            tcId = 78,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192f,
            privateKey = (
                "ba69c7afa67698593d62d759c7cbe84abc6d3ba834057ce1b6ccf98b405f600d5f631648fb654e24db4d9cbcfc8caf9b43f567710aa3ef9bae0071af" +
                "f8984a12196d28bd3cfb3e0d3115d15d1dc9dde7e3d1699768c7865eb8d0b32ab026ef76"
            ),
            publicKey = "43f567710aa3ef9bae0071aff8984a12196d28bd3cfb3e0d3115d15d1dc9dde7e3d1699768c7865eb8d0b32ab026ef76",
            message = "35",
            context = (
                "5595be6a787314d9c32e685f1ebbdbe9356d61e481e64ef320b436eb1600ed405e43511e921a4a34523891b3e9c5a4f919e5682d5597a8a6b45184c2" +
                "a8661154e25224c2b4f5ce9e9bb77b2a8c0344a576de522855cf928306061361b8e6ebce621eb62d6a1bd76c0dbdfde81aaeacc8b23da89334737398" +
                "7f8fdd8b61dc5b999f96d939cbf7e21f71879cc8681212e392753e147f8b643b5882244d3b49f3aa8666fa2d923e3df151281e99afcb1aa4dd18d555" +
                "87e2ff9ac46b7808e8344890214b9483b6f0fc67cac6f77e2528a7d08a0d8283da15f61ae9b11d8fa607b749a644c2569ba5b15f9baf6a7dfde84be1" +
                "fb1e10a07eeed5e3a22f29684f9816"
            ),
            preHashDigest = null,
            signatureSha256 = "2ab8ae9a3e012e29a7276ddf435c1e3e07c0066966b39601019d6de87f6fec83",
        ),
        SigGenVector(
            tcId = 91,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192f,
            privateKey = (
                "d8fe249543a9e4dcd26db6ab64f6a4f0c32dce67401439652218ca72ba2ef8ad1bce2d4cab1b91b934b63bc2d73d3dbeaf86c29b19abc1eeb4005690" +
                "29813c3a40bf5215859ba0a7a067667b6deee205572e0ee0e0d85bd5345e51a498a25cf0"
            ),
            publicKey = "af86c29b19abc1eeb400569029813c3a40bf5215859ba0a7a067667b6deee205572e0ee0e0d85bd5345e51a498a25cf0",
            message = "16",
            context = (
                "3fa8c227639c03a28142b015119bf08f73a684879cb6d885f06624b67797d27f28dc18ffdbc0a5a4b6db1b8346e426b7cc10e06cc8321e58a89de809" +
                "41ba7d9cc5f7fa3753bda054124cb9bb0e8022d86f6671f533977723146bbd7b15b8f07096290369bd951d3d0514033f5533c36518fdc1322a14c6c9" +
                "61b8cd71fba668168c0eeed2e53bd530989b09fa61d8dbe1dcb8217dce7d7e84fce9a593c6b6d90f0f65183014a01d397b8fafa998c2b3064b9327d5" +
                "b5787ca53e0372037551c04745a1bd14df2675048dd6f54a22bd876eec1ae487fe1eb0cc7af7568aa4ab1071dad1661f319f21301b25f46544f69c95" +
                "8d"
            ),
            preHashDigest = SHA384,
            signatureSha256 = "b2a6a72b149925f43a1f7a566137d72014aea46a7ddcf739758cec17672772f9",
        ),
        SigGenVector(
            tcId = 97,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256f,
            privateKey = (
                "311a007bc49d284dd62b2b0f43ec14709f3f8734362aaa6b45d8b997b2aa0ed46aca141c6e64d4e3a9c986ed92704d0705969012e98e0da93f94dd9b" +
                "ffc3e5c294222579c71c1a1c3b4387902ebd9792bdc3429c019aac7f92043fc34e74f9909013945fbe83632a9595b07d874d6fbbd9f64a62a21b6372" +
                "05b3f78d10709f51"
            ),
            publicKey = (
                "94222579c71c1a1c3b4387902ebd9792bdc3429c019aac7f92043fc34e74f9909013945fbe83632a9595b07d874d6fbbd9f64a62a21b637205b3f78d" +
                "10709f51"
            ),
            message = "43",
            context = "42481b195923",
            preHashDigest = null,
            signatureSha256 = "5db20607a85a7a02da92b77f96d770f363da484ecd4e3316e523b4cff56cad19",
        ),
        SigGenVector(
            tcId = 103,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256f,
            privateKey = (
                "bc1d558c0820894660cec5c69593f31dc99ea487a715e60a8dd39da07e8524bab401cb7d16382456f5d44479ce7a598bccd9fca6d13b8ede4fd8030d" +
                "4ae5cf1a13d1c2cae8f4effad5434fda337d54b049bafc8937b7441b1abc53bfb78d58c8926c126c9b39e99e45458f17d4f8ad155097871a3c0960c6" +
                "886c33497c01ee6b"
            ),
            publicKey = (
                "13d1c2cae8f4effad5434fda337d54b049bafc8937b7441b1abc53bfb78d58c8926c126c9b39e99e45458f17d4f8ad155097871a3c0960c6886c3349" +
                "7c01ee6b"
            ),
            message = "8d",
            context = "",
            preHashDigest = SHA384,
            signatureSha256 = "cf7ad4efe705c2fd60c9c2e6274be3dbe51dd95cfe66b5dd3bdcd1a6f95434cc",
        ),
        SigGenVector(
            tcId = 160,
            parameterSet = SLHDSA.ParameterSet.SHA2_128s,
            privateKey = (
                "ca58593f2303fb6eaf4784ab999f13da13a87cae95364fb9a5d11bcfb9967396d4e33a6b717c95b9248fba2ecdda072ee8640389b0c5cc723bd07642" +
                "f59f6357"
            ),
            publicKey = "d4e33a6b717c95b9248fba2ecdda072ee8640389b0c5cc723bd07642f59f6357",
            message = "e7",
            context = (
                "ebee60c0e22046d478968a115c54ab447b1d8a9407d634da348b1b8659272d1502ae626c7f3a609e3a0072e3db9b8a7f38f5f053f200b14e5bdffa42" +
                "bf80d4eb7a66ac"
            ),
            preHashDigest = null,
            signatureSha256 = "174d85454652fac6a43517dbc38012de37acf14ff603291ba754d46c4a0cc83a",
        ),
        SigGenVector(
            tcId = 165,
            parameterSet = SLHDSA.ParameterSet.SHA2_128s,
            privateKey = (
                "de2be8a780619fe2c336fce5aca4d5f33de156fb35393f14336f844948d4de08f59493d19fe976009604cace866ec04313524a8d47d3bb24b511a2ea" +
                "f2c947e9"
            ),
            publicKey = "f59493d19fe976009604cace866ec04313524a8d47d3bb24b511a2eaf2c947e9",
            message = "e6",
            context = (
                "5aa6993a227a844bddbdfe54a9a12a94404c55631a4d8b292e2434056cc90cc9fd2ab4ef3c25486a7c0ab2837b59ac0ab7c96db27efa170f95d55f6b" +
                "e5005690417aad56ace15daeffd35e325d20fe8d901906c25a4e44aa8061d09ad3473eda3d10a47ae73d24bd8cc801c2a59871656f32b323db93a0"
            ),
            preHashDigest = SHA3_384,
            signatureSha256 = "5ed550ea2ad9f9feb037b1c6e088c568bc47de622179af8b7d9a99730392fe48",
        ),
        SigGenVector(
            tcId = 180,
            parameterSet = SLHDSA.ParameterSet.SHA2_192s,
            privateKey = (
                "6195855eb6bb672ebae08eebde4c7600e97d6ea4e2358c955de20d085c011a369f76cf761ef0491b9667e9651751a28f5f44c29ea1c2b60f1684661d" +
                "0152d3f60f84ef6a2972b3d08b549f3c24f8e495c9795349c80e5c1848d82c53e7cdf6e3"
            ),
            publicKey = "5f44c29ea1c2b60f1684661d0152d3f60f84ef6a2972b3d08b549f3c24f8e495c9795349c80e5c1848d82c53e7cdf6e3",
            message = "f0",
            context = (
                "00932d081fa5a5ccfb8435c0413cb1d33a25849d0ca628c03fb036dad323c49a0668db8582061622bfa6173061a2adc17575f95140970ddc19af0f36" +
                "c8657312b59763effd27493477c5341a8241704fe7fe3f46367a326957d8adcb3b8ee8f3c19972d1f195bfb5bc2fcc720065b4c67b4ac4b05934ac27" +
                "695484bddd05644338357f3708eb99acaf987be2a29bbddb968ad19fd1202940d07abd8b416f4e38126e0ebe414b514cea96d082757ca227e0c52c2c" +
                "3e77b246f4c082593884437f1b"
            ),
            preHashDigest = null,
            signatureSha256 = "1aeae92245ef8eff34063dfcfee8641cbfceac61aa272272c78f483b576c42fa",
        ),
        SigGenVector(
            tcId = 185,
            parameterSet = SLHDSA.ParameterSet.SHA2_192s,
            privateKey = (
                "a6d649aa79ccbca62748331ff9de9980430fe50e8168f09394947129d894b3549617a44235e0cf98b0a4e2b264697b9a01e5135250612ef49d90ab7b" +
                "93e7c11a4aedc5ae3bd565b3f0b020240bcc582835b6881af6abe041ab8bf1b2f1dd71d2"
            ),
            publicKey = "01e5135250612ef49d90ab7b93e7c11a4aedc5ae3bd565b3f0b020240bcc582835b6881af6abe041ab8bf1b2f1dd71d2",
            message = "a5",
            context = "f7a07795d380a0424410fbe3f622a91b83bd801b96e1d301690d4cb0d5e7287cfeb5f62436",
            preHashDigest = SHA512,
            signatureSha256 = "6e3078df470bec7659b32cfa9449f0db9f80c88ef3450e4ae43756d344b317c7",
        ),
        SigGenVector(
            tcId = 195,
            parameterSet = SLHDSA.ParameterSet.SHA2_256s,
            privateKey = (
                "66056493f4ef7e3f680b4f79de3a4aeb7456fe0818b2692d7887bdc880590ce9c8e492cd4a40f1009a5cee846e54fc990c016883aa54f58be7dd66f9" +
                "42cb8daaf91a932508413131bbe29610975be27cd7e560fb8352526c847a13327a6e4b640e5dda2a846b6daf4cabd5da2ee72f16794d377e7a9fa8de" +
                "d1200812d4294d9b"
            ),
            publicKey = (
                "f91a932508413131bbe29610975be27cd7e560fb8352526c847a13327a6e4b640e5dda2a846b6daf4cabd5da2ee72f16794d377e7a9fa8ded1200812" +
                "d4294d9b"
            ),
            message = "11",
            context = "6f725838d95e71d10149b269cdb84c37ebcd690ba09ed89b3201d08186d986f937468b",
            preHashDigest = null,
            signatureSha256 = "1c4bb208dae34b037f17405a6c03253a26f15fd1e9290999bee5989a427c3b24",
        ),
        SigGenVector(
            tcId = 212,
            parameterSet = SLHDSA.ParameterSet.SHA2_256s,
            privateKey = (
                "7c04757e7c44942346d810c962201c4d4b985e773c8a1f468ea041c939057888d00f23fc3516be9f779aa8864d0c3e24c7372f7be116860f7baa05d4" +
                "6257675aeb7e75ef15c2e0ccb2f6b66840587d5cf4cbf6fa4252a4714777360710e20d1b740df8dc8741dfc508841e4443e20b968dfbe45c7a093843" +
                "e017329cc531e518"
            ),
            publicKey = (
                "eb7e75ef15c2e0ccb2f6b66840587d5cf4cbf6fa4252a4714777360710e20d1b740df8dc8741dfc508841e4443e20b968dfbe45c7a093843e017329c" +
                "c531e518"
            ),
            message = (
                "2ca6f95add000bdae96559d5c59e28b749ce2c53bcb35694ad21426ee0a71a5ea7776fa5185800b22dc03746c0d6b0c5826f9ce1183a539c4b12b2de" +
                "b3389a20ab19ab7663ab27e6af458d1050a2a660fff5a77ac7c57853edd3503f3eb0f7bad087e86637b0ba29ea64a7918d416f9b51f18eaaf36aa794" +
                "80e3261ed4124a56d61a52bf3ef8528ea09ae56e5af93614f125528906ced52246265f8a3e5bc3d0d2018bc35560c1a37b9478c88deebbe06d657998" +
                "e21d5761dea820ff9ccd231963735c15d9a3796abe34a65d30b4ca6726fc57617427442f166467cfcb7fd822f2a97c5855e1dcc5c6edbf274d6dc646" +
                "77"
            ),
            context = "85da0383ef2c298e82138ff5c6b992dc",
            preHashDigest = SHA3_512,
            signatureSha256 = "35dfb5dfae3f5eb7fcc6e868990159cbc9ab1a9152be2e1a6eafb71a616a538c",
        ),
        SigGenVector(
            tcId = 219,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128s,
            privateKey = (
                "65e036b9ce7a7b60c1ca96b00af30fc0ed79f3324efd25d4665b20e8fb36176edfdcf04a4dbfe61dfdba85189788f2327ba882a7dd5bf6a6bd736230" +
                "bc401190"
            ),
            publicKey = "dfdcf04a4dbfe61dfdba85189788f2327ba882a7dd5bf6a6bd736230bc401190",
            message = "ea",
            context = "",
            preHashDigest = null,
            signatureSha256 = "861d0518a851fe6edb76eee88f6fe91334a4187ad01a69b58f76b19522476228",
        ),
        SigGenVector(
            tcId = 226,
            parameterSet = SLHDSA.ParameterSet.SHAKE_128s,
            privateKey = (
                "5a62bf370be6ca405b74acb508e90c9f7ccd18ada0d59ad8813b04c089752f259357d311f46a8c37a987adff3927aae498eb4bbc5b35bc29dd006578" +
                "65bd9c1a"
            ),
            publicKey = "9357d311f46a8c37a987adff3927aae498eb4bbc5b35bc29dd00657865bd9c1a",
            message = "e5",
            context = "8d276afc28add4d71a2f67d19b118f580c1051",
            preHashDigest = SHA384,
            signatureSha256 = "2712fb9a1d0dfb0d2d57b62a6f507263cac3c8f0c5184baf8084ab9ca649dc9d",
        ),
        SigGenVector(
            tcId = 238,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192s,
            privateKey = (
                "8b2e0860faaa900b20ae0c2b3c16a719ab236c1944e1af99e181153c8e15dbf459775950337ec37c44abf3a29b34b25db1d07b8e67bfd1fc25088738" +
                "67e655819049416469c2b9fe8610a3d3f0182e218545a0b628fff7a25f05371d70be70dd"
            ),
            publicKey = "b1d07b8e67bfd1fc2508873867e655819049416469c2b9fe8610a3d3f0182e218545a0b628fff7a25f05371d70be70dd",
            message = "19",
            context = "",
            preHashDigest = null,
            signatureSha256 = "03f656a3d71548e93bc2bee52d4e968c55197aed2e7e49146b49a1d742c47fed",
        ),
        SigGenVector(
            tcId = 251,
            parameterSet = SLHDSA.ParameterSet.SHAKE_192s,
            privateKey = (
                "e25cb19afcec82f90611c08f1c43a61fdb53e95fede30c584327ebb15499148c6ac93462b43f0e356e3df35324cf7020c5a45d8081e6d4692c882f1a" +
                "efcd01b0a65c62a3ec772182e56f94cbd60f5f104b0b8ae6b8ef39a72a969f9308b44e19"
            ),
            publicKey = "c5a45d8081e6d4692c882f1aefcd01b0a65c62a3ec772182e56f94cbd60f5f104b0b8ae6b8ef39a72a969f9308b44e19",
            message = "b8",
            context = "1babfa1131de5e4259e7cf140918b0558d8ea698d0a98dd6f32133b27c24c2a604dceb6c8b5d50da66610399b1d2cb507b32a28c4834300718866f81",
            preHashDigest = SHA512,
            signatureSha256 = "90002963a74f9e33c53264b7b8c6ba59426bd65fb6c8d0d0437e47d7842af12c",
        ),
        SigGenVector(
            tcId = 252,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256s,
            privateKey = (
                "cf4e8b85e8c928e53aa372bdba1ee190f693f05815ffd5bd72e20b4b110f0ad832ecfa42232bd46765e6fe939719d9a79eb03659f9a774181fc8c0ab" +
                "e408304c1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c930873df08068bd056b9c6fa1343b2bcf54cd82723cbda8271801" +
                "2edd43fd2aa48929"
            ),
            publicKey = (
                "1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c930873df08068bd056b9c6fa1343b2bcf54cd82723cbda82718012edd43fd" +
                "2aa48929"
            ),
            message = "87",
            context = (
                "bc06f3155a65390150893fb890dbcfc2cbf2185b7520ab6321e2599b376322e7d9cc3a5437a51becc8e80969d140417edb070db7edc6edf65b2abb75" +
                "5101ea59f211f9d15aaac9d8aa05226217068ddd58aa9d21bc15f8d29e94fe017ec5f2ea4b206f5f1d99297828cacde5988c8a592b3a3b43ec357962" +
                "70166b8322f2a377ebbaefa260b91793ee8957367769e9091821f3213ddea53ac2d019352c17017f00444e8196a27b1e5b782191703c32894c979a24" +
                "71a3bc3a3c8545dbd8720b0f1ac872aaf235a1b24664c5fa18e2c008acf1a838261c4773ee41b73755c18321723a743144de7bf4d0c141b917ab7cf4" +
                "bd9b9d5c947e4a8ef9b7886d297274"
            ),
            preHashDigest = null,
            signatureSha256 = "904e441072dcbeb1302458db3bf6bd1a106e2553b25546382beddc040b84fabe",
        ),
        SigGenVector(
            tcId = 268,
            parameterSet = SLHDSA.ParameterSet.SHAKE_256s,
            privateKey = (
                "16ef4c5a3e5dda9fc1f8c99908580676746aab8bbcaee44a3a99039567cddeaffddf5aa5bac80be5e5300a4197dd148b1f4b2f8bd513e777ba74618f" +
                "cd87b4631c14ba9984e8a18458d5576f45b33e8e6f3623b6b2919d9114e59c24d65897f593c582236fcbeea8f1dbe9a7c378de74aaf34f16f535cf17" +
                "86c803e43cf63ceb"
            ),
            publicKey = (
                "1c14ba9984e8a18458d5576f45b33e8e6f3623b6b2919d9114e59c24d65897f593c582236fcbeea8f1dbe9a7c378de74aaf34f16f535cf1786c803e4" +
                "3cf63ceb"
            ),
            message = "07",
            context = "a0aa7489d67b60b4825200c29d8e9aa7662b58d5c22e7e79a305c82feefa74d6f4e015",
            preHashDigest = SHA256,
            signatureSha256 = "fa014d9b5c7fe7049d594e6a48b2b490d6435e5f190048392b5fa466448c160e",
        ),
    )

    @Test
    fun testKeys() = testWithAlgorithm {
        keyVectors.forEach { vector ->
            if (!supportsParameterSet(vector.parameterSet)) return@forEach
            logger.log { "tcId = ${vector.tcId}" }

            val privateKey = algorithm.privateKeyDecoder(vector.parameterSet)
                .decodeFromByteArray(SLHDSA.PrivateKey.Format.RAW, vector.privateKey.hexToByteArray())

            assertEquals(vector.privateKey, privateKey.encodeToByteArray(SLHDSA.PrivateKey.Format.RAW).toHexString())
            assertEquals(vector.publicKey, privateKey.getPublicKey().encodeToByteArray(SLHDSA.PublicKey.Format.RAW).toHexString())
        }
    }

    @Test
    fun testSigGen() = testWithAlgorithm {
        if (!supportsDeterministicSignature()) return@testWithAlgorithm

        sigGenVectors.forEach { vector ->
            if (!supportsParameterSet(vector.parameterSet)) return@forEach
            if (vector.context.isNotEmpty() && !supportsSignatureContext()) return@forEach
            if (vector.preHashDigest != null && !supportsPreHashDigest(vector.preHashDigest)) return@forEach
            logger.log { "tcId = ${vector.tcId}" }

            val privateKey = algorithm.privateKeyDecoder(vector.parameterSet)
                .decodeFromByteArray(SLHDSA.PrivateKey.Format.RAW, vector.privateKey.hexToByteArray())
            val publicKey = algorithm.publicKeyDecoder(vector.parameterSet)
                .decodeFromByteArray(SLHDSA.PublicKey.Format.RAW, vector.publicKey.hexToByteArray())

            val message = vector.message.hexToByteArray()
            val context = vector.context.hexToByteArray()
            val signature = privateKey.signatureGenerator(context, vector.preHashDigest, deterministic = true)
                .generateSignature(message)

            assertEquals(vector.signatureSha256, sha256Hex(signature), "signature, tcId = ${vector.tcId}")
            publicKey.signatureVerifier(context, vector.preHashDigest).assertVerifySignature(message, signature)
        }
    }
}
