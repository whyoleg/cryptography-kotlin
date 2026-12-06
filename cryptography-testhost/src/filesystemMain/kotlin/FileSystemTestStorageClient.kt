/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.testhost

import kotlinx.io.*
import kotlinx.io.files.*

internal expect fun getenv(key: String): String?

internal class FileSystemTestStorageClient private constructor(
    private val root: Path,
    private val fileSystem: FileSystem,
) : TestStorageClient {
    constructor() : this(
        root = Path(
            requireNotNull(getenv("CK_FILESYSTEM_ROOT_PATH")) { "CK_FILESYSTEM_ROOT_PATH environment variable is not set" }
        ),
        fileSystem = SystemFileSystem,
    )

    override suspend fun get(path: TestStorageClient.Path): String {
        val path = Path(root, *path)
        return fileSystem.source(path).buffered().use(Source::readString)
    }

    override suspend fun save(path: TestStorageClient.Path, content: String) {
        val path = Path(root, *path)
        createDirectories(path.parent!!)
        fileSystem.sink(path).buffered().use {
            it.writeString(content)
        }
    }

    override suspend fun list(path: TestStorageClient.Path): List<TestStorageClient.PathComponent> {
        val path = Path(root, *path)
        if (fileSystem.metadataOrNull(path)?.isDirectory != true) return emptyList()
        return fileSystem.list(path).filter {
            fileSystem.metadataOrNull(it)!!.isRegularFile
        }.map {
            it.name
        }
    }

    // the storage is shared by test processes running in parallel (f.e. tests of different providers),
    // so directories could be created concurrently, which fails `createDirectories` when it tries to create an existing directory
    private fun createDirectories(path: Path) {
        repeat(MAX_CREATE_DIRECTORIES_ATTEMPTS) { attempt ->
            try {
                return fileSystem.createDirectories(path)
            } catch (cause: IOException) {
                if (fileSystem.metadataOrNull(path)?.isDirectory == true) return
                if (attempt == MAX_CREATE_DIRECTORIES_ATTEMPTS - 1) throw cause
            }
        }
    }

    private companion object {
        const val MAX_CREATE_DIRECTORIES_ATTEMPTS = 5
    }
}
